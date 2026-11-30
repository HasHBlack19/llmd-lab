import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {adapter,fingerprint,ownerConfig,privilegedAllowed} from '../adapter.mjs';
import {initialize} from '../initializer.mjs';
import {revoke} from '../revocation.mjs';
import {deviceDigest,SiteSnapshotStore} from '../src/site.ts';
import {VERSION,encode} from '../src/wire.ts';

const owner='fixture-owner', token='a'.repeat(43), agent='agent', actor='actor';
const authority='llmd_site_authority', state='llmd_v2_device_state';
async function harness(){
 const sql=new DatabaseSync(':memory:');
 for(const p of ['0001_v2_device_state','0002_site_authority'])sql.exec(readFileSync(new URL('../drizzle/'+p+'.sql',import.meta.url),'utf8'));
 let writes=0,reads=0,sessions=0,hook,loseWrite=false,loseRead=false,badChanges=false;
 function statement(q,isPrimary){
  let args=[];
  return {bind(...v){args=v;return this;},
   async first(){assert.ok(isPrimary,'authority SELECT not primary');reads++;if(loseRead){loseRead=false;throw Error('lost primary response');}return sql.prepare(q).get(...args)??null;},
   async run(){
    assert.ok(!isPrimary,'writes must use primary DB binding');
    const f=hook;hook=undefined;if(f)await f(q);
    writes++;const changes=Number(sql.prepare(q).run(...args).changes);
    if(loseWrite){loseWrite=false;throw Error('lost committed response');}
    if(badChanges){badChanges=false;return {success:true,meta:{}};}
    return {success:true,meta:{changes}};
   }
  };
 }
 const DB={prepare:q=>statement(q,false),withSession(c){assert.equal(c,'first-primary');sessions++;let used=false;return {prepare(q){assert.ok(!used,'reused primary session');used=true;return statement(q,true);}};}};
 const settings={DB,LLMD_OWNER_FINGERPRINT:await fingerprint(owner),LLMD_AGENT:agent,LLMD_ACTOR:actor,LLMD_EPOCH:'epoch',LLMD_OPERATOR_GENERATION:'og',LLMD_DEVICE_GENERATION:'dg',LLMD_DEVICE_HASH:await deviceDigest(token)};
 const mode=m=>({...settings,LLMD_INIT_ENABLED:m==='init'?'true':'false',LLMD_QUEUE_ENABLED:m==='queue'?'true':'false',LLMD_REVOKE_ENABLED:m==='revoke'?'true':'false'});
 const row=()=>sql.prepare('SELECT * FROM '+state).all();
 const auth=()=>sql.prepare('SELECT * FROM '+authority).all();
 const enqueue=(a=adapter(mode('queue')),job='job')=>a.call(owner,'llmd_echo',{agent_id:agent,job_id:job,request_id:'req-'+job,deadline:60000,text:'hello'});
 let seq=0;
 const send=async(a,route,payload,credential=token,target=agent,request_id='r'+ ++seq)=>{
  const response=await a.fetch(new Request('https://fixture.invalid/v2/agent/'+route,{method:'POST',headers:{'content-type':'application/json',authorization:'Bearer '+credential},body:encode({protocol_version:VERSION,agent_id:target,request_id,deadline:60000,payload})}));
  return response.status;
 };
 return {sql,settings,mode,row,auth,enqueue,send,seed:()=>initialize(mode('init'),owner),hook:f=>{hook=f;},loseWrite:()=>{loseWrite=true;},loseRead:()=>{loseRead=true;},badChanges:()=>{badChanges=true;},stats:()=>({writes,reads,sessions})};
}
const heartbeat={capabilities:['echo'],accepting:true};
const query={agent_id:agent,job_id:'job'};
Date.now=()=>1000;

test('all fields of stale internally consistent authority deny operator and device',async()=>{
 const h=await harness();try{
  await h.seed();const before=h.auth(), stateBefore=h.row();
  const cases=[
   ['LLMD_AGENT','different',owner,token],
   ['LLMD_ACTOR','different',owner,token],
   ['LLMD_OWNER_FINGERPRINT',await fingerprint('other-owner'),'other-owner',token],
   ['LLMD_EPOCH','different',owner,token],
   ['LLMD_OPERATOR_GENERATION','different',owner,token],
   ['LLMD_DEVICE_GENERATION','different',owner,token],
   ['LLMD_DEVICE_HASH',await deviceDigest('b'.repeat(43)),owner,'b'.repeat(43)]
  ];
  for(const [key,value,identity,credential] of cases){
   const a=adapter({...h.mode('queue'),[key]:value});
   assert.deepEqual(await a.tools(identity),[],key);
   await assert.rejects(()=>a.call(identity,'llmd_job_result',query),undefined,key);
   assert.equal(await h.send(a,'heartbeat',heartbeat,credential,key==='LLMD_AGENT'?value:agent),401,key);
   assert.deepEqual(h.auth(),before);assert.deepEqual(h.row(),stateBefore);
  }
  assert.equal((await adapter(h.mode('queue')).tools(owner)).length,6);
  assert.equal(h.stats().reads,h.stats().sessions);
 }finally{h.sql.close();}
});
test('bound generations and enabled flags separately fence discovery, read and mutation',async()=>{
 for(const [col,v] of [['bound_operator_generation','other'],['bound_device_generation','other'],['operator_enabled',0],['device_enabled',0]]){
  const h=await harness();try{
   await h.seed();await h.enqueue();const before=h.row();
   h.sql.prepare('UPDATE '+authority+' SET '+col+'=?').run(v);
   const a=adapter(h.mode('queue'));assert.deepEqual(await a.tools(owner),[]);
   await assert.rejects(()=>a.call(owner,'llmd_job_result',query));
   assert.equal(await h.send(a,'heartbeat',heartbeat),401);
   assert.deepEqual(h.row(),before);
  }finally{h.sql.close();}
 }
});
test('expected config fenced again on guarded read, both CAS paths lose to actual durable revoke',async()=>{
 for(const existing of [false,true]){
  const h=await harness();try{
   await h.seed();const a=adapter(h.mode('queue'));
   if(existing)await h.enqueue(a);
   const before=h.row();
   const c=await ownerConfig(h.mode('queue'),owner,'queue');
   const store=new SiteSnapshotStore(h.settings.DB,{agent_id:c.agent,actor:c.actor,owner_id:c.owner,epoch:c.epoch,operator_generation:c.operatorGeneration,device_generation:c.deviceGeneration,device_hash:c.deviceHash});
   const read=await store.read(agent);
   assert.equal(read.rev===0,!existing);
   let revoked=0;
   h.hook(async q=>{assert.ok(q.includes(state));assert.deepEqual(await revoke(h.mode('revoke'),owner),{revoked:true});revoked++;});
   assert.equal(await store.cas(agent,read.rev,{...read.data,owner:actor}),false);
   assert.equal(revoked,1);
   assert.deepEqual(h.row(),before);
   await assert.rejects(()=>store.read(agent));
   assert.deepEqual(await a.tools(owner),[]);
   await assert.rejects(()=>a.call(owner,'llmd_job_result',query));
   await assert.rejects(()=>h.enqueue(a,'new'));
   assert.equal(await h.send(a,'receipt',{route:'heartbeat',original_request_id:'r1',job_id:null,lease:null}),401);
   assert.equal(await h.send(a,'heartbeat',heartbeat),401);
   await assert.rejects(()=>revoke(h.mode('revoke'),owner));
   await assert.rejects(()=>h.seed());
   assert.equal(h.auth()[0].operator_enabled,0);assert.equal(h.auth()[0].device_enabled,0);assert.deepEqual(h.row(),before);
  }finally{h.sql.close();}
 }
});
test('revoke after valid prior receipt retains exact history but denies all access and replay',async()=>{
 const h=await harness();try{
  await h.seed();const a=adapter(h.mode('queue'));await h.enqueue(a);
  assert.equal(await h.send(a,'heartbeat',heartbeat,token,agent,'hb'),200);
  assert.equal(await h.send(a,'receipt',{route:'heartbeat',original_request_id:'hb',job_id:null,lease:null}),200);
  const before=h.row();await revoke(h.mode('revoke'),owner);
  assert.equal(await h.send(a,'heartbeat',heartbeat,token,agent,'hb'),401);
  assert.equal(await h.send(a,'receipt',{route:'heartbeat',original_request_id:'hb',job_id:null,lease:null}),401);
  await assert.rejects(()=>a.call(owner,'llmd_job_result',query));
  assert.deepEqual(h.row(),before);
 }finally{h.sql.close();}
});
test('one shot init/revoke ambiguous commit, changes or post-read never retry or reset',async()=>{
 for(const operation of ['init','revoke'])for(const kind of ['loseWrite','badChanges','loseRead']){
  const h=await harness();try{
   if(operation==='revoke')await h.seed();
   const call=()=>operation==='init'?h.seed():revoke(h.mode('revoke'),owner);
   const w=h.stats().writes;h[kind]();await assert.rejects(call);
   assert.equal(h.stats().writes,w+1,'blind retry');
   const before=h.auth();assert.equal(before.length,1);
   assert.equal(before[0].operator_enabled,operation==='init'?1:0);
   assert.equal(before[0].device_enabled,operation==='init'?1:0);
   await assert.rejects(call);assert.deepEqual(h.auth(),before);assert.deepEqual(h.row(),[]);
  }finally{h.sql.close();}
 }
});
test('concurrent init/revoke each one winner, existing agent/epoch/snapshot permanently excludes init',async()=>{
 const h=await harness();try{
  let results=await Promise.allSettled([h.seed(),h.seed()]);
  assert.equal(results.filter(x=>x.status==='fulfilled').length,1);
  await assert.rejects(()=>initialize({...h.mode('init'),LLMD_AGENT:'new'},owner));
  await assert.rejects(()=>initialize({...h.mode('init'),LLMD_EPOCH:'new'},owner));
  h.sql.prepare('INSERT INTO '+state+' VALUES(?,?,?)').run('new',1,'{}');
  await assert.rejects(()=>initialize({...h.mode('init'),LLMD_AGENT:'new',LLMD_EPOCH:'new'},owner));
  results=await Promise.allSettled([revoke(h.mode('revoke'),owner),revoke(h.mode('revoke'),owner)]);
  assert.equal(results.filter(x=>x.status==='fulfilled').length,1);
  assert.equal(h.auth().length,1);
 }finally{h.sql.close();}
});
test('invalid mode/defaults, missing primary, wrong owner/token/agent and stale revoke deny without effects',async()=>{
 const h=await harness();try{
  await h.seed();const before=h.auth(),w=h.stats().writes;
  for(let n=0;n<8;n++){
   if([1,2,4].includes(n))continue;
   const env={...h.settings,LLMD_QUEUE_ENABLED:String(!!(n&1)),LLMD_INIT_ENABLED:String(!!(n&2)),LLMD_REVOKE_ENABLED:String(!!(n&4))};
   assert.deepEqual(await adapter(env).tools(owner),[]);
   assert.equal(await h.send(adapter(env),'heartbeat',heartbeat),404);
   await assert.rejects(()=>initialize(env,owner));await assert.rejects(()=>revoke(env,owner));
  }
  for(const bad of [{LLMD_REVOKE_ENABLED:undefined},{LLMD_REVOKE_ENABLED:false},{LLMD_EPOCH:undefined},{LLMD_DEVICE_HASH:'xyz'},{DB:{prepare:h.settings.DB.prepare}}]){
   const env={...h.mode('queue'),...bad};assert.deepEqual(await adapter(env).tools(owner),[]);assert.equal(await h.send(adapter(env),'heartbeat',heartbeat),404);
  }
  for(const k of ['LLMD_AGENT','LLMD_ACTOR','LLMD_EPOCH','LLMD_OPERATOR_GENERATION','LLMD_DEVICE_GENERATION','LLMD_DEVICE_HASH']){
   await assert.rejects(()=>revoke({...h.mode('revoke'),[k]:k==='LLMD_DEVICE_HASH'?'b'.repeat(64):'different'},owner));
  }
  await assert.rejects(()=>revoke(h.mode('revoke'),'wrong'));await assert.rejects(()=>initialize(h.mode('init'),'wrong'));
  const a=adapter(h.mode('queue'));
  assert.deepEqual(await a.tools(token),[]);
  await assert.rejects(()=>a.call(token,'llmd_ping',{}));
  assert.equal(await h.send(a,'heartbeat',heartbeat,'b'.repeat(43)),401);
  assert.equal(await h.send(a,'heartbeat',heartbeat,token,'other'),403);
  assert.equal(await h.send(a,'heartbeat',heartbeat,owner),401);
  assert.deepEqual(h.auth(),before);assert.deepEqual(h.row(),[]);
  assert.equal(h.stats().writes,w+6,'only guarded zero-row stale revoke writes allowed');
 }finally{h.sql.close();}
});
test('CAS ambiguous write not retried; subsequent correlated request recovers before revoke only',async()=>{
 const h=await harness();try{
  await h.seed();const a=adapter(h.mode('queue'));const w=h.stats().writes;h.loseWrite();
  assert.equal(await h.send(a,'heartbeat',heartbeat,token,agent,'hb'),500);
  assert.equal(h.stats().writes,w+1);
  const before=h.row();assert.equal(before.length,1);
  assert.equal(await h.send(a,'heartbeat',heartbeat,token,agent,'hb'),200);assert.deepEqual(h.row(),before);
  await revoke(h.mode('revoke'),owner);
  assert.equal(await h.send(a,'heartbeat',heartbeat,token,agent,'hb'),401);assert.deepEqual(h.row(),before);
 }finally{h.sql.close();}
});

test('privileged discovery validates full config, primary row and one-shot namespace',async()=>{
 const h=await harness();try{
  assert.equal(await privilegedAllowed(h.mode('init'),owner,'init'),true);
  assert.equal(await privilegedAllowed(h.mode('init'),'wrong','init'),false);
  assert.equal(await privilegedAllowed({...h.mode('init'),LLMD_DEVICE_HASH:undefined},owner,'init'),false);
  assert.equal(await privilegedAllowed(h.mode('revoke'),owner,'revoke'),false);
  await h.seed();
  assert.equal(await privilegedAllowed(h.mode('init'),owner,'init'),false);
  assert.equal(await privilegedAllowed(h.mode('revoke'),owner,'revoke'),true);
  assert.equal(await privilegedAllowed({...h.mode('revoke'),LLMD_EPOCH:'stale'},owner,'revoke'),false);
  h.loseRead();assert.equal(await privilegedAllowed(h.mode('revoke'),owner,'revoke'),false);
  await revoke(h.mode('revoke'),owner);
  assert.equal(await privilegedAllowed(h.mode('revoke'),owner,'revoke'),false);
 }finally{h.sql.close();}
});
