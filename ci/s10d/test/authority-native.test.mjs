import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import worker from '../bundle.mjs';
import {fingerprint} from '../adapter.mjs';
test('exact bundled native privileged modes, owner and empty args; one-shot durable revoke',async()=>{
 const sql=new DatabaseSync(':memory:');
 try{
  for(const p of ['0001_v2_device_state','0002_site_authority'])sql.exec(readFileSync(new URL('../drizzle/'+p+'.sql',import.meta.url),'utf8'));
  let writes=0;
  function statement(q,primary){let v=[];return {bind(...a){v=a;return this;},async first(){assert.ok(primary);return sql.prepare(q).get(...v)??null;},async run(){assert.ok(!primary);writes++;return {success:true,meta:{changes:Number(sql.prepare(q).run(...v).changes)}};}};}
  const DB={prepare:q=>statement(q,false),withSession(c){assert.equal(c,'first-primary');return {prepare:q=>statement(q,true)};}};
  const identity='fixture-owner', settings={DB,LLMD_AGENT:'agent',LLMD_ACTOR:'actor',LLMD_EPOCH:'epoch',LLMD_OPERATOR_GENERATION:'og',LLMD_DEVICE_GENERATION:'dg',LLMD_DEVICE_HASH:'a'.repeat(64),LLMD_OWNER_FINGERPRINT:await fingerprint(identity)};
  const env=mode=>({...settings,LLMD_INIT_ENABLED:String(mode==='init'),LLMD_REVOKE_ENABLED:String(mode==='revoke'),LLMD_QUEUE_ENABLED:String(mode==='queue')});
  async function rpc(e,who,method,params){
   const headers={'content-type':'application/json'};if(who)headers['oai-authenticated-user-id']=who;
   const res=await worker.fetch(new Request('https://fixture.invalid/mcp',{method:'POST',headers,body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})}),e);
   return res.json();
  }
  const names=async(e,who)=>(await rpc(e,who,'tools/list',{})).result.tools.map(t=>t.name);
  const call=(e,who,name,args={})=>rpc(e,who,'tools/call',{name,arguments:args});
  const denied=x=>assert.ok(x.error||x.result?.isError===true);
  assert.ok(!(await names(env('off'),identity)).some(n=>n.startsWith('llmd_')));
  assert.ok((await names(env('init'),identity)).includes('llmd_initialize'));
  assert.ok(!(await names(env('init'),'wrong')).includes('llmd_initialize'));
  assert.ok(!(await names({...env('init'),LLMD_DEVICE_HASH:undefined},identity)).includes('llmd_initialize'));
  denied(await call(env('init'),'wrong','llmd_initialize'));
  denied(await call(env('init'),identity,'llmd_initialize',{agent:'wrong'}));
  assert.equal(writes,0);
  assert.deepEqual(JSON.parse((await call(env('init'),identity,'llmd_initialize')).result.content[0].text),{inserted:true});
  denied(await call(env('init'),identity,'llmd_initialize'));
  assert.ok(!(await names(env('init'),identity)).includes('llmd_initialize'));
  assert.ok((await names(env('queue'),identity)).includes('llmd_echo'));
  assert.ok(!(await names(env('queue'),identity)).includes('llmd_revoke'));
  assert.ok((await names(env('revoke'),identity)).includes('llmd_revoke'));
  assert.ok(!(await names({...env('revoke'),LLMD_EPOCH:'stale'},identity)).includes('llmd_revoke'));
  denied(await call(env('revoke'),'wrong','llmd_revoke'));
  denied(await call(env('revoke'),identity,'llmd_revoke',{agent:'wrong'}));
  denied(await call(env('queue'),identity,'llmd_revoke'));
  assert.deepEqual(JSON.parse((await call(env('revoke'),identity,'llmd_revoke')).result.content[0].text),{revoked:true});
  denied(await call(env('revoke'),identity,'llmd_revoke'));
  assert.ok(!(await names(env('revoke'),identity)).includes('llmd_revoke'));
  assert.ok(!(await names(env('queue'),identity)).some(n=>n.startsWith('llmd_')));
  assert.deepEqual({...sql.prepare('SELECT operator_enabled,device_enabled FROM llmd_site_authority').get()},{operator_enabled:0,device_enabled:0});
  assert.equal(sql.prepare('SELECT count(*) n FROM llmd_v2_device_state').get().n,0);
 }finally{sql.close();}
});
