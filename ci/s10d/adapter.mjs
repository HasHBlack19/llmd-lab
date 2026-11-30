import {SyntheticSite} from './src/site.ts';
const map={llmd_ping:'llmd.ping',llmd_echo:'llmd.echo',llmd_system_status:'llmd.system.status',llmd_job_status:'llmd.job.status',llmd_job_cancel:'llmd.job.cancel',llmd_job_result:'llmd.job.result'};
const routes=new Set(['heartbeat','claim','events','complete','renew','receipt','reconcile'].map(x=>'/v2/agent/'+x));
const validId=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,64}$/.test(x);
const digest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
export async function fingerprint(id){
 if(typeof id!=='string'||!/^[\x21-\x7e]{1,256}$/.test(id))return null;
 return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode('llmd-owner-identity-v1\0'+id))),b=>b.toString(16).padStart(2,'0')).join('');
}
// Trusted server settings only, never populated from request input.
export function config(env,mode){
 if(!env||!['queue','init','revoke'].includes(mode))return null;
 for(const m of ['queue','init','revoke'])if(env['LLMD_'+m.toUpperCase()+'_ENABLED']!==(m===mode?'true':'false'))return null;
 const {LLMD_AGENT:agent,LLMD_ACTOR:actor,LLMD_OWNER_FINGERPRINT:owner,LLMD_EPOCH:epoch,LLMD_OPERATOR_GENERATION:operatorGeneration,LLMD_DEVICE_GENERATION:deviceGeneration,LLMD_DEVICE_HASH:deviceHash,DB:db}=env;
 if(![agent,actor,epoch,operatorGeneration,deviceGeneration].every(validId)||!digest(owner)||!digest(deviceHash)||typeof db?.prepare!=='function'||typeof db?.withSession!=='function')return null;
 return Object.freeze({agent,actor,owner,epoch,operatorGeneration,deviceGeneration,deviceHash});
}
export async function ownerConfig(env,verifiedId,mode){
 const c=config(env,mode);
 return c&&await fingerprint(verifiedId)===c.owner?c:null;
}
export function primary(db){
 const session=db.withSession('first-primary');
 if(typeof session?.prepare!=='function')throw Error('primary unavailable');
 return session;
}
export function authorityValues(c){return [c.agent,c.actor,c.owner,c.epoch,c.operatorGeneration,c.deviceGeneration,c.operatorGeneration,c.deviceGeneration,c.deviceHash];}
export const authorityGuard='agent_id=? AND actor=? AND owner_id=? AND epoch=? AND operator_generation=? AND device_generation=? AND bound_operator_generation=? AND bound_device_generation=? AND device_hash=?';
// Discovery is a read-only hint, not the authorization for a later mutation.
// Native dispatcher uses this for privileged tool descriptors after envelope validation.
export async function privilegedAllowed(env,verifiedId,mode){
 if(mode!=='init'&&mode!=='revoke')return false;
 const c=await ownerConfig(env,verifiedId,mode);
 if(!c)return false;
 try{
  const db=primary(env.DB);
  const statement=mode==='init'
   ?db.prepare('SELECT 1 AS ok WHERE NOT EXISTS (SELECT 1 FROM llmd_site_authority WHERE agent_id=? OR epoch=?) AND NOT EXISTS (SELECT 1 FROM llmd_v2_device_state WHERE agent_id=?)').bind(c.agent,c.epoch,c.agent)
   :db.prepare('SELECT 1 AS ok FROM llmd_site_authority WHERE '+authorityGuard+' AND operator_enabled=1 AND device_enabled=1').bind(...authorityValues(c));
  return (await statement.first())?.ok===1;
 }catch{return false;}
}
export function adapter(env,Factory=SyntheticSite){
 const c=config(env,'queue');const instance=c?new Factory(env.DB,c):null;
 return {
  async tools(verifiedId){
   if(!instance||await fingerprint(verifiedId)!==c.owner)return [];
   // Failed/stale authority is never advertised; baseline remains available.
   try{const descriptors=await instance.operatorTools(c.owner);return Object.entries(map).map(([name,source])=>{const d=descriptors.find(x=>x.name===source);if(!d)throw Error('missing descriptor');return {...d,name};});}catch{return [];}
  },
  async call(verifiedId,name,args){
   if(!instance||await fingerprint(verifiedId)!==c.owner||!Object.hasOwn(map,name))throw Error('unauthorized');
   return instance.operatorCall(c.owner,map[name],args);
  },
  async fetch(request){const u=new URL(request.url);if(!instance||request.method!=='POST'||u.search||u.hash||!routes.has(u.pathname))return new Response('Not found',{status:404});return instance.fetch(request);}
 };
}
