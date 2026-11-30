import {createNativeWorker} from './compat-worker.mjs';
import {decode} from './src/wire.ts';
import {adapter,fingerprint,privilegedAllowed} from './adapter.mjs';
import {initialize} from './initializer.mjs';
import {revoke} from './revocation.mjs';
const names=new Set(['llmd_ping','llmd_echo','llmd_system_status','llmd_job_status','llmd_job_cancel','llmd_job_result']);
const routes=new Set(['heartbeat','claim','events','complete','renew','receipt','reconcile'].map(x=>'/v2/agent/'+x));
const modes=['INIT','QUEUE','REVOKE'];
function mode(env){
  const values=modes.map(m=>env['LLMD_'+m+'_ENABLED']);
  if(values.some(v=>v!=='true'&&v!=='false')||values.filter(v=>v==='true').length!==1)return null;
  return modes[values.indexOf('true')];
}
const privileged=(name,description)=>({name,description,inputSchema:{type:'object',properties:{},additionalProperties:false}});
export function createFullWorker(deps={adapter,fingerprint,initialize,revoke,privilegedAllowed}){
  async function owner(req,env){
    // Platform-injected identity only. Live trust boundary is a separate gate.
    const id=req.headers.get('oai-authenticated-user-id');
    if(!id||!/^[\x21-\x7e]{1,256}$/.test(id)||!env.DB||
       !/^[0-9a-f]{64}$/.test(env.LLMD_OWNER_FINGERPRINT||''))return null;
    return await deps.fingerprint(id)===env.LLMD_OWNER_FINGERPRINT?id:null;
  }
  return createNativeWorker({
    knows:name=>names.has(name)||name==='llmd_initialize'||name==='llmd_revoke',
    validate(name,args,raw){
      if(name==='llmd_initialize'||name==='llmd_revoke'){
        if(Object.keys(args).length)throw Error('unexpected args');
        return args;
      }
      if(raw===undefined)throw Error('missing args');
      // Slice the decoded source by UTF-16 indices, then encode EXACT bytes.
      return decode(new TextEncoder().encode(raw));
    },
    async tools(req,env){
      const m=mode(env);if(!m)return [];
      const id=await owner(req,env);if(!id)return [];
      if(m==='INIT')return await deps.privilegedAllowed(env,id,'init') ? [privileged('llmd_initialize','Initialize one configured synthetic namespace')] : [];
      if(m==='REVOKE')return await deps.privilegedAllowed(env,id,'revoke') ? [privileged('llmd_revoke','Revoke one configured synthetic namespace')] : [];
      const descriptors=await deps.adapter(env).tools(id);
      return descriptors.filter(d=>names.has(d.name));
    },
    async call(req,env,name,args){
      const m=mode(env);
      if(!m||(name==='llmd_initialize'?m!=='INIT':name==='llmd_revoke'?m!=='REVOKE':m!=='QUEUE'))throw Error('disabled');
      const id=await owner(req,env);if(!id)throw Error('unauthorized');
      if(name==='llmd_initialize')return deps.initialize(env,id);
      if(name==='llmd_revoke')return deps.revoke(env,id);
      return deps.adapter(env).call(id,name,args);
    },
    async device(req,env){
      const u=new URL(req.url);
      if(mode(env)!=='QUEUE'||req.method!=='POST'||u.search||req.url.includes('?')||!routes.has(u.pathname))return new Response(null,{status:404});
      return deps.adapter(env).fetch(req);
    }
  });
}
export default createFullWorker();
