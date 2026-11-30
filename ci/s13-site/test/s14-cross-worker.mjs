// Offline fixture only, derived from pinned real-site.test.mjs.
import {createInterface} from 'node:readline';
import {writeFileSync} from 'node:fs';
import {join} from 'node:path';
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

const origin='https://fixture.invalid', owner='test-owner', agent='agent', actor='trusted-actor', token='R'.repeat(43), now=100;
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

const [heartbeatPath,readPath,outDir,mode='normal']=process.argv.slice(2);
assert.ok(heartbeatPath&&readPath&&outDir);
const samples=readFileSync(heartbeatPath,'utf8').trim().split('\n').map(JSON.parse);
assert.deepEqual(samples.map(x=>x.state),['before_open','active','after_close','final_idle']);
assert.equal(new Set(samples.map(x=>x.heartbeat.request_id)).size,4);
const readResult=JSON.parse(readFileSync(readPath,'utf8'));
const h=await harness();
const fixture=new DatabaseSync(join(outDir,'client.sqlite'));
fixture.exec('CREATE TABLE jobs(id TEXT PRIMARY KEY, actor TEXT, intent BLOB, lease BLOB, recovered INTEGER); CREATE TABLE outbox(ord INTEGER PRIMARY KEY,id TEXT UNIQUE,job TEXT,request BLOB,actor TEXT,receipt BLOB,attempted INTEGER,quarantined INTEGER)');
const snapshot=path=>{
 const row=h.row();assert.ok(row);
 writeFileSync(join(outDir,path),JSON.stringify({agent_id:row.agent_id,rev:row.rev,data:row.data}));
};
async function heartbeat(i){
 const raw=samples[i].heartbeat;
 assert.equal(raw.agent_id,agent);
 assert.ok(raw.deadline>now);
 const r=await createFullWorker().fetch(new Request(origin+'/v2/agent/heartbeat',{
 method:'POST',headers:{'content-type':'application/json',authorization:'Bearer '+token},
 body:JSON.stringify(raw)}),h.mode('queue'));
 assert.equal(r.status,200,await r.clone().text());
}
const verbs=['open','write','read','resize','close'];
const valueFor={
 open:{kind:'terminal_opened',payload:{session_id:sid,expires_at:now+30000}},
 write:{kind:'terminal_written',payload:{session_id:sid,write_id:'write-fixed',bytes:FIXED_WRITE.length/2}},
 read:readResult,
 resize:{kind:'terminal_resized',payload:{session_id:sid,rows:30,cols:90}},
 close:{kind:'terminal_closed',payload:{session_id:sid,state:'stopped_verified'}}
};
let stageIndex=0;
async function complete(verb){
 assert.equal(verb,verbs[stageIndex++]);
 const claim=await h.send('claim',{limit:1});
 assert.equal(claim.status,200);assert.equal(claim.body.payload.jobs.length,1);
 const {request,lease}=claim.body.payload.jobs[0];
 assert.equal(request.job_id,verb);assert.equal(request.operation.kind,'terminal_'+verb);
 assert.equal((await h.send('events',{job_id:verb,lease,seq:1,timestamp:now,body:{kind:'state',payload:'running'}})).status,200);
 const completion={job_id:verb,lease,timestamp:now,body:{status:'succeeded',value:valueFor[verb]}};
 const rid='cross-complete-'+verb;
 assert.equal((await h.send('complete',completion,rid)).status,200);
 const lookup=await h.send('receipt',{route:'complete',original_request_id:rid,job_id:verb,lease});
 assert.equal(lookup.status,200);assert.equal(lookup.body.payload.status,'found');
 const receipt=lookup.body.payload.value;
 assert.deepEqual(receipt.original.payload.payload,completion);
 // SQLite local store MODEL, not Rust persistence or broker attempt journal.
 fixture.prepare('INSERT INTO jobs VALUES(?,?,?,?,0)').run(verb,actor,JSON.stringify({request,lease}),JSON.stringify(lease));
 fixture.prepare('INSERT INTO outbox(id,job,request,actor,receipt,attempted,quarantined) VALUES(?,?,?,?,?,1,0)')
 .run(rid,verb,JSON.stringify(receipt.original),actor,JSON.stringify(receipt));
 if(verb==='open')await heartbeat(1);
 if(verb==='close'){
   await heartbeat(2);assert.equal((await h.send('claim',{limit:1})).body.payload.jobs.length,0);
   await heartbeat(3);assert.equal((await h.send('claim',{limit:1})).body.payload.jobs.length,0);
 }
}
try {
 await h.seed();await heartbeat(0);
 assert.equal((await h.send('claim',{limit:1})).body.payload.jobs.length,0);
 snapshot('cloud-initial.json');
 process.stdout.write(JSON.stringify({ready:true})+'\n');
 const input=createInterface({input:process.stdin,crlfDelay:Infinity});
 for await(const line of input){
   const q=JSON.parse(line);
   if(q.finish===true){snapshot('cloud-final.json');break;}
   assert.equal(typeof q.raw,'string');
   const msg=JSON.parse(q.raw);
   const name=msg.params.name;
   const response=await h.native(q.raw);
   const raw=await response.text();
   const decoded=JSON.parse(raw);
   assert.equal(decoded.id,msg.id);
   if(name.startsWith('llmd_terminal_')&&!decoded.error&&!decoded.result?.isError){
     const verb=msg.params.arguments.job_id;
     if(mode==='lost'){
       assert.equal(JSON.parse(h.row().data).jobs.length,1);
       snapshot('cloud-final.json');
       process.stdout.write(JSON.stringify({lost:true})+'\n');
       break;
     }
     await complete(verb);
   }
   process.stdout.write(JSON.stringify({raw})+'\n');
 }
} finally {fixture.close();h.sql.close();}
