import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {createFullWorker} from '../worker.mjs';
import bundle from '../bundle.mjs';
import {adapter,fingerprint} from '../adapter.mjs';
import {initialize} from '../initializer.mjs';
import {revoke} from '../revocation.mjs';
import {deviceDigest} from '../src/site.ts';
import {FIXED_WRITE} from '../src/queue.ts';
import {VERSION} from '../src/wire.ts';

const origin='https://fixture.invalid', owner='test-owner', agent='new-agent', actor='new-actor', token='R'.repeat(43), now=1000;
const kinds=['terminal_open','terminal_write','terminal_read','terminal_resize','terminal_close'];
const hb={capabilities:kinds,accepting:true};
const deadline=20000, sid='fixed-session';
Date.now=()=>now;
async function harness(){
 const sql=new DatabaseSync(':memory:');
 for(const tag of ['0000_s7_probe','0001_v2_device_state','0002_site_authority'])sql.exec(readFileSync(new URL('../drizzle/'+tag+'.sql',import.meta.url),'utf8'));
 const legacy=['legacy-agent','legacy-actor','f'.repeat(64),'legacy-epoch','old-op','old-dev','old-op','old-dev','e'.repeat(64),0,0];
 sql.prepare('INSERT INTO llmd_site_authority VALUES(?,?,?,?,?,?,?,?,?,?,?)').run(...legacy);
 sql.prepare('INSERT INTO llmd_v2_device_state VALUES(?,?,?)').run('legacy-agent',1,'{"legacy":true}');
 const legacyBefore=sql.prepare('SELECT * FROM llmd_site_authority').get();
 sql.exec(readFileSync(new URL('../drizzle/0003_fixed_real_profile.sql',import.meta.url),'utf8'));
 assert.deepEqual({...sql.prepare('SELECT * FROM llmd_site_authority').get()}, {...legacyBefore,profile:'synthetic'});
 let hook, lose=false, writes=0, reads=0, sessions=0, seq=0;
 function statement(q,primary){
  let args=[];
  return {bind(...v){args=v;return this;},
    async first(){assert.ok(primary);reads++;return sql.prepare(q).get(...args)??null;},
    async run(){assert.ok(!primary);const f=hook;hook=undefined;if(f)await f(q);writes++;const changes=Number(sql.prepare(q).run(...args).changes);if(lose){lose=false;throw Error('lost committed response');}return {success:true,meta:{changes}};}
  };
 }
 const DB={prepare:q=>statement(q,false),withSession(c){assert.equal(c,'first-primary');sessions++;let used=false;return {prepare(q){assert.ok(!used);used=true;return statement(q,true);}};}};
 const settings={DB,LLMD_INIT_ENABLED:'false',LLMD_QUEUE_ENABLED:'false',LLMD_REVOKE_ENABLED:'false',LLMD_REAL_AGENT:agent,LLMD_REAL_ACTOR:actor,LLMD_REAL_EPOCH:'new-epoch',LLMD_REAL_OPERATOR_GENERATION:'new-op',LLMD_REAL_DEVICE_GENERATION:'new-dev',LLMD_REAL_OWNER_FINGERPRINT:await fingerprint(owner),LLMD_REAL_DEVICE_HASH:await deviceDigest(token),LLMD_REAL_ORIGIN:origin};
 const mode=m=>({...settings,LLMD_REAL_INIT_ENABLED:String(m==='init'),LLMD_REAL_QUEUE_ENABLED:String(m==='queue'),LLMD_REAL_REVOKE_ENABLED:String(m==='revoke')});
 const native=async(msg,env=mode('queue'),identity=owner,worker=createFullWorker())=>worker.fetch(new Request(origin+'/mcp',{method:'POST',headers:{'content-type':'application/json','oai-authenticated-user-id':identity},body:typeof msg==='string'?msg:JSON.stringify(msg)}),env);
 const call=async(name,args,env=mode('queue'),worker=createFullWorker())=>{
   const r=await native({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}},env,owner,worker);
   const v=await r.json();if(v.error||v.result?.isError)throw Error('denied');return JSON.parse(v.result.content[0].text);
 };
 const list=async(env=mode('queue'),worker=createFullWorker())=>(await (await native({jsonrpc:'2.0',id:1,method:'tools/list'},env,owner,worker)).json()).result.tools.map(x=>x.name);
 const send=async(route,payload,request_id='r'+ ++seq,env=mode('queue'),credential=token,url=origin,worker=createFullWorker())=>{
   const r=await worker.fetch(new Request(url+'/v2/agent/'+route,{method:'POST',headers:{'content-type':'application/json',authorization:'Bearer '+credential},body:JSON.stringify({protocol_version:VERSION,agent_id:agent,request_id,deadline,payload})}),env);
   return {status:r.status,body:r.status===404?null:await r.json()};
 };
 const row=()=>sql.prepare('SELECT * FROM llmd_v2_device_state WHERE agent_id=?').get(agent);
 const enqueue=(kind,payload,job_id=kind)=>call('llmd_'+kind,{agent_id:agent,job_id,request_id:'req-'+job_id,deadline,...payload});
 const seed=()=>initialize(mode('init'),owner);
 return {sql,settings,mode,native,call,list,send,row,enqueue,seed,hook:f=>{hook=f;},lose:()=>{lose=true;},stats:()=>({writes,reads,sessions})};
}
const steps=[
 ['terminal_open',{profile_id:'personal-shell',rows:24,cols:80,ttl_ms:30000},{kind:'terminal_opened',payload:{session_id:sid,expires_at:31000}}],
 ['terminal_write',{session_id:sid,write_id:'write-fixed',data:{encoding:'hex',data:FIXED_WRITE}},{kind:'terminal_written',payload:{session_id:sid,write_id:'write-fixed',bytes:FIXED_WRITE.length/2}}],
 ['terminal_read',{session_id:sid,cursor:0,max_bytes:256},{kind:'terminal_read',payload:{cursor:0,next_cursor:8,data:{encoding:'hex',data:'4c4c4d445f4f4b0a'},eof:false}}],
 ['terminal_resize',{session_id:sid,rows:30,cols:90},{kind:'terminal_resized',payload:{session_id:sid,rows:30,cols:90}}],
 ['terminal_close',{session_id:sid},{kind:'terminal_closed',payload:{session_id:sid,state:'stopped_verified'}}]
];
async function stage(h,i,value=steps[i][2],beforeComplete=()=>{}){
 const [kind,payload]=steps[i];await h.enqueue(kind,payload);
 const heartbeat=await h.send('heartbeat',hb);assert.equal(heartbeat.status,200);
 const claim=await h.send('claim',{limit:1});assert.equal(claim.status,200);
 assert.equal(claim.body.payload.jobs.length,1);const {request,lease}=claim.body.payload.jobs[0];
 assert.equal(request.job_id,kind);assert.deepEqual(request.operation,{kind,payload});
 assert.equal((await h.send('events',{job_id:kind,lease,seq:1,timestamp:now,body:{kind:'state',payload:'running'}})).status,200);
 const completion={job_id:kind,lease,timestamp:now,body:{status:'succeeded',value}};
 await beforeComplete();
 const done=await h.send('complete',completion,'complete-'+kind);
 if(done.status!==200)return {done,completion,lease};
 const receipt=await h.send('receipt',{route:'complete',original_request_id:'complete-'+kind,job_id:kind,lease});
 assert.equal(receipt.body.payload.status,'found');assert.deepEqual(receipt.body.payload.value.original.payload.payload,completion);
 const result=await h.call('llmd_job_result',{agent_id:agent,job_id:kind});
 assert.equal(result.stored_state,'succeeded');assert.deepEqual(result.completion,completion);
 return {done,completion,lease};
}
test('real lifecycle through independent native Worker instances; exact receipts and no cross-mode effects',async()=>{
 const h=await harness();try{
  assert.equal((await h.list(h.mode('off'),bundle)).length,4);
  assert.deepEqual((await h.list(h.mode('init'),bundle)).filter(x=>x.startsWith('llmd_')),['llmd_real_initialize']);
  await h.call('llmd_real_initialize',{},h.mode('init'),bundle);
  assert.equal((await h.list(h.mode('queue'),bundle)).filter(x=>x.startsWith('llmd_')).length,8);
  assert.equal((await h.send('claim',{limit:1})).body.payload.jobs.length,0);
  await assert.rejects(()=>h.enqueue('terminal_write',steps[1][1]));
  await assert.rejects(()=>h.enqueue('terminal_open',{...steps[0][1],ttl_ms:30001}));
  for(let i=0;i<5;i++)assert.equal((await stage(h,i)).done.status,200);
  assert.equal(JSON.parse(h.row().data).session.state,'fixture_closed');
  assert.equal(h.row().profile,'fixed-real-v1');
  await assert.rejects(()=>h.enqueue('terminal_open',steps[0][1],'second'));
  assert.equal(h.stats().reads,h.stats().sessions);
 }finally{h.sql.close();}
});
test('full guard rejects stale expected config and actual generation changes; CAS insert/update lose to revoke',async()=>{
 for(const existing of [false,true]){const h=await harness();try{
  await h.seed();if(existing)assert.equal((await h.send('heartbeat',hb)).status,200);
  const old=h.row();
  for(const key of ['AGENT','ACTOR','EPOCH','OPERATOR_GENERATION','DEVICE_GENERATION']){
    const env={...h.mode('queue'),['LLMD_REAL_'+key]:'different'};
    assert.equal((await h.list(env)).length,4);
    assert.equal((await h.send('heartbeat',hb,undefined,env)).status,401);
  }
  h.hook(async q=>{assert.match(q,/llmd_v2_device_state/);assert.deepEqual(await revoke(h.mode('revoke'),owner),{revoked:true});});
  assert.equal((await h.send('heartbeat',hb)).status,401);assert.deepEqual(h.row(),old);
  assert.equal((await h.list()).length,4);
  assert.equal((await h.send('receipt',{route:'heartbeat',original_request_id:'r1',job_id:null,lease:null})).status,401);
  await assert.rejects(()=>h.seed());
 }finally{h.sql.close();}}
 for(const col of ['operator_generation','device_generation','bound_operator_generation','bound_device_generation','device_hash']){
  const h=await harness();try{await h.seed();const old=h.row();h.hook(()=>h.sql.prepare('UPDATE llmd_site_authority SET '+col+'=? WHERE agent_id=?').run(col==='device_hash'?'a'.repeat(64):'changed',agent));
   assert.equal((await h.send('heartbeat',hb)).status,401);assert.deepEqual(h.row(),old);
  }finally{h.sql.close();}
 }
});
test('profile migration preserves legacy row and old unprofiled inserts cannot enter real namespace',async()=>{
 const h=await harness();try{
  await h.seed();
  assert.throws(()=>h.sql.prepare('INSERT INTO llmd_v2_device_state(agent_id,rev,data) VALUES(?,?,?)').run(agent,1,'{}'));
  assert.throws(()=>h.sql.prepare("UPDATE llmd_site_authority SET profile='synthetic' WHERE agent_id=?").run(agent));
  assert.equal(h.sql.prepare("SELECT data FROM llmd_v2_device_state WHERE agent_id='legacy-agent'").get().data,'{"legacy":true}');
  await assert.rejects(()=>initialize({...h.mode('init'),LLMD_REAL_AGENT:'legacy-agent'},owner));
  await assert.rejects(()=>initialize({...h.mode('init'),LLMD_REAL_ACTOR:'legacy-actor'},owner));
  await assert.rejects(()=>initialize({...h.mode('init'),LLMD_REAL_DEVICE_GENERATION:'old-op'},owner));
 }finally{h.sql.close();}
});
test('flags, host, identity, raw lexemes, notification and capability denial',async()=>{
 const h=await harness();try{
  await h.seed();
  for(const env of [h.mode('off'),{...h.mode('queue'),LLMD_REAL_INIT_ENABLED:'true'},{...h.mode('queue'),LLMD_QUEUE_ENABLED:'true'},{...h.mode('queue'),LLMD_REAL_REVOKE_ENABLED:undefined}]){
    assert.equal((await h.list(env)).length,4);assert.equal((await h.send('heartbeat',hb,undefined,env)).status,404);
  }
  const msg={jsonrpc:'2.0',id:1,method:'tools/call',params:{name:'llmd_terminal_open',arguments:{agent_id:agent,job_id:'j',request_id:'q',deadline,...steps[0][1]}}};
  const raw=JSON.stringify(msg).replace('"deadline":20000','"deadline":2e4');
  assert.equal((await (await h.native(raw)).json()).error.code,-32602);
  const noId={...msg};delete noId.id;assert.equal((await h.native(noId)).status,202);
  assert.ok((await (await h.native(msg,h.mode('queue'),'wrong-owner')).json()).result.isError);
  const spoof=structuredClone(msg);spoof.params.arguments.actor=actor;assert.ok((await (await h.native(spoof)).json()).result.isError);
  assert.equal((await h.send('heartbeat',hb,undefined,h.mode('queue'),token,'https://other.invalid')).status,404);
  assert.equal((await h.send('heartbeat',hb,undefined,h.mode('queue'),'X'.repeat(43))).status,401);
  assert.equal((await h.send('heartbeat',{capabilities:['terminal_open_live'],accepting:true})).status,403);
  assert.equal(h.row(),undefined);
 }finally{h.sql.close();}
});
test('lost committed response recovers exact receipt without another write, then revoked history is inaccessible',async()=>{
 const h=await harness();try{
  await h.seed();h.lose();assert.equal((await h.send('heartbeat',hb,'lost')).status,500);
  const row=h.row();assert.ok(row);const w=h.stats().writes;
  assert.equal((await h.send('heartbeat',hb,'lost')).status,200);
  assert.equal(h.stats().writes,w);assert.deepEqual(h.row(),row);
  assert.equal((await h.send('receipt',{route:'heartbeat',original_request_id:'lost',job_id:null,lease:null})).body.payload.status,'found');
  await revoke(h.mode('revoke'),owner);assert.equal((await h.send('heartbeat',hb,'lost')).status,401);assert.deepEqual(h.row(),row);
 }finally{h.sql.close();}
});
test('read command echo without standalone marker and close without verified stop quarantine',async()=>{
 for(const i of [2,4]){const h=await harness();try{
  await h.seed();for(let j=0;j<i;j++)assert.equal((await stage(h,j)).done.status,200);
  const bad=i===2?{kind:'terminal_read',payload:{cursor:0,next_cursor:12,data:{encoding:'utf8',data:'echo LLMD_OK'},eof:false}}:{kind:'terminal_closed',payload:{session_id:sid,state:'unknown'}};
  assert.equal((await stage(h,i,bad)).done.status,409);
  assert.equal(JSON.parse(h.row().data).session.state,'unknown');
 }finally{h.sql.close();}}
});
test('receipt polling ceiling still reserves one close path',async()=>{
 const h=await harness();try{
  await h.seed();for(let i=0;i<4;i++)assert.equal((await stage(h,i)).done.status,200);
  const row=h.row(),s=JSON.parse(row.data),template=s.receipts.find(x=>x.rec.original.payload.route==='heartbeat');
  while(s.receipts.length<2016){const rec=structuredClone(template);const id='history-'+s.receipts.length;rec.rec.original.request_id=id;rec.rec.reply.request_id=id;s.receipts.push(rec);}
  h.sql.prepare('UPDATE llmd_v2_device_state SET data=? WHERE agent_id=?').run(JSON.stringify(s),agent);
  assert.equal((await h.send('heartbeat',hb)).status,413);
  assert.equal((await stage(h,4)).done.status,200);
 }finally{h.sql.close();}
});
