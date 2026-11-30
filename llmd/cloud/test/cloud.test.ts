
import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync,mkdtempSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {DatabaseSync} from "node:sqlite";
import {Cloud,FixtureAuth} from "../src/cloud.ts";
import {MemoryStore,MAX_RECEIPTS,RESERVE,type SnapshotStore} from "../src/queue.ts";
import {D1SnapshotStore,type D1Database} from "../src/d1.ts";
import {decode,encode,request,Fault,VERSION,budget,receipt,reply,type Route,type DeviceRequest} from "../src/wire.ts";
import {R2Objects,hash,type R2Bucket} from "../src/r2.ts";
const auth=new FixtureAuth();
auth.register("dev",{actor:"a",agent:"agent",role:"device"});
auth.register("op",{actor:"a",agent:"agent",role:"operator"});
auth.register("other",{actor:"b",agent:"agent",role:"device"});
let now=1000;
const env=(request_id:string,payload:unknown,deadline=90000)=>({protocol_version:VERSION,request_id,agent_id:"agent",deadline,payload});
const send=async(c:Cloud,route:Route,r:unknown,token="dev")=>{const x=await c.device("POST","/v2/agent/"+route,token,encode(r));return {status:x.status,body:JSON.parse(new TextDecoder().decode(x.body))};};
const fixture=(store:SnapshotStore=new MemoryStore())=>new Cloud(store,auth,()=>now);
const enqueue=(c:Cloud,kind="ping",jid="job")=>c.mcp("op",encode({name:"llmd."+kind,args:{agent_id:"agent",job_id:jid,request_id:"job-"+jid,deadline:now+60000,...(kind==="echo"?{text:"hello"}:{})}}));
const hb=(c:Cloud,r="h")=>send(c,"heartbeat",env(r,{capabilities:["ping","echo","system.status"],accepting:true}));
async function claim(c:Cloud){await hb(c);const x=await send(c,"claim",env("c",{limit:1}));assert.equal(x.status,200);return x.body.payload.jobs[0].lease;}
const event=(lease:unknown,seq=1)=>({job_id:"job",lease,seq,timestamp:now,body:{kind:"state",payload:"running"}});
test("canonical request vectors and strict JSON",()=>{
  const v=JSON.parse(readFileSync(new URL("../../tests/fixtures/v2/vectors.json",import.meta.url),"utf8"));
  for(const x of v.strict_json){if(x.valid)decode(new TextEncoder().encode(x.json));else assert.throws(()=>decode(new TextEncoder().encode(x.json)));}
  for(const [r,x] of Object.entries(v.requests))assert.deepEqual(request(decode(encode(x)),r as Route),x);
  for(const x of v.typed_negative){if(["heartbeat","claim","events","complete","renew","receipt","reconcile"].includes(x.type))assert.throws(()=>request(decode(new TextEncoder().encode(x.json)),x.type),(e:unknown)=>e instanceof Fault&&e.code===x.code);}
});
test("concurrent claims and immutable exact replay",async()=>{
  now=1000;const c=fixture();await enqueue(c);await hb(c);
  const rs=await Promise.all([send(c,"claim",env("c1",{limit:1})),send(c,"claim",env("c2",{limit:1}))]);
  assert.equal(rs.reduce((n,r)=>n+r.body.payload.jobs.length,0),1);
  const original=env("c1",{limit:1});assert.deepEqual(await send(c,"claim",original),rs[0]);
  assert.equal((await send(c,"heartbeat",env("c1",{capabilities:[],accepting:false}))).status,409);
});
test("renew CAS, expired historical receipt, no requeue",async()=>{
  now=1000;const c=fixture();await enqueue(c);const l=await claim(c);
  now=2000;const r=env("renew",{job_id:"job",old_lease:l,requested_expires_at:40000});
  const grant=await send(c,"renew",r);assert.equal(grant.body.payload.approved_expires_at,32000);
  assert.equal((await send(c,"renew",{...r,request_id:"new"})).status,409);
  now=33000;const lookup=env("lookup",{route:"renew",original_request_id:"renew",job_id:"job",lease:l});
  const found=await send(c,"receipt",lookup);assert.equal(found.body.payload.status,"found");
  assert.deepEqual(found.body.payload.value.original.payload.payload,r.payload);
  assert.deepEqual(await send(c,"renew",r),grant);
  const rec=await send(c,"reconcile",env("rec",{job_id:"job",historical_lease:l,outcome:"unknown_outcome",reconciliation_id:"x"}));assert.equal(rec.status,200);
  await enqueue(c,"ping","next");await hb(c,"fresh");assert.deepEqual((await send(c,"claim",env("next",{limit:1}))).body.payload.jobs,[]);
});
test("heartbeat replay does not refresh and wrong roles/revocation denied",async()=>{
  now=1000;const c=fixture();await enqueue(c);const h=await hb(c);
  now=31000;assert.deepEqual(await hb(c),h);assert.deepEqual((await send(c,"claim",env("c",{limit:1}))).body.payload.jobs,[]);
  assert.equal((await send(c,"claim",env("c",{limit:1}),"op")).status,403);
  assert.equal((await send(c,"claim",env("c",{limit:1}),"other")).status,403);
  auth.register("rev",{actor:"a",agent:"agent",role:"device"});auth.revoke("rev");
  assert.equal((await send(c,"claim",env("c",{limit:1}),"rev")).status,401);
});
test("receipt budget rejects escaped oversized event atomically; missing is not ack",async()=>{
  now=1000;const c=fixture();await enqueue(c);const l=await claim(c);assert.equal((await send(c,"events",env("run",event(l)))).status,200);
  const oversized={job_id:"job",lease:l,seq:2,timestamp:now,body:{kind:"output",payload:{seq:1,stream:"stdout",text:"",truncated:false}}};
  const room=65536-encode(env("big",oversized)).length;
  oversized.body.payload.text="\u0000".repeat(Math.floor(room/6))+"x".repeat(room%6);
  assert.equal(encode(env("big",oversized)).length,65536);
  assert.equal((await send(c,"events",env("big",oversized))).status,413);
  const q=env("lookup",{route:"events",original_request_id:"big",job_id:"job",lease:l});assert.equal((await send(c,"receipt",q)).body.payload.status,"missing");
  oversized.body.payload.text="ok";assert.equal((await send(c,"events",env("small",oversized))).status,200);
});
test("full receipt envelope boundary and unicode",()=>{
  const r=env("r",{text:""}),s=reply(r,{accepted:true});
  const rec=receipt("events",r,s);
  const initial=encode(reply({...r,request_id:"x".repeat(64)},{status:"found",value:rec})).length;
  rec.original.payload.payload={text:"x".repeat(65536-initial)};
  budget(r,s,rec);
  rec.original.payload.payload={text:"x".repeat(65537-initial)};
  assert.throws(()=>budget(r,s,rec),(e:unknown)=>e instanceof Fault&&e.code==="quota_exceeded");
});
test("completion correlation and immutable result",async()=>{
  now=1000;const c=fixture();await enqueue(c,"echo");const l=await claim(c);
  await send(c,"events",env("run",event(l)));
  const body={status:"succeeded",value:{kind:"echo",payload:{text:"bad"}}};
  const r=env("done",{job_id:"job",lease:l,timestamp:now,body});
  assert.equal((await send(c,"complete",r)).status,409);
  body.value.payload.text="hello";assert.equal((await send(c,"complete",r)).status,200);
  body.value.payload.text="bad";assert.equal((await send(c,"complete",r)).status,409);
});
test("finite receipt reserve",async()=>{
  now=1000;const c=fixture();for(let i=0;i<MAX_RECEIPTS-RESERVE;i++)assert.equal((await hb(c,"h"+i)).status,200);
  assert.equal((await hb(c,"last")).status,413);
  assert.equal((await hb(c,"h0")).status,200);
});
function sqlite(db:DatabaseSync):D1Database{
  return {prepare(sql:string){
    const stmt=db.prepare(sql);let args:(string|number)[]=[];
    const s={bind(...v:(string|number)[]){args=v;return s;},async first<T>(){return (stmt.get(...args)??null) as T|null;},async run(){return {success:true,meta:{changes:Number(stmt.run(...args).changes)}};}};
    return s;
  }};
}
test("SQLite D1 emulator restart and lost committed reply",async()=>{
  now=1000;const dir=mkdtempSync(join(tmpdir(),"llmd-d08-")),path=join(dir,"state.db");
  let db=new DatabaseSync(path);
  try{
    db.exec(readFileSync(new URL("../migrations/0001_v2_device_state.sql",import.meta.url),"utf8"));
    const store=new D1SnapshotStore(sqlite(db));let drop=false;
    const lost:SnapshotStore={read:a=>store.read(a),async cas(a,r,s){const yes=await store.cas(a,r,s);if(yes&&drop)throw Error("lost reply");return yes;}};
    const c=fixture(lost);await enqueue(c);await hb(c);drop=true;
    const req=env("c",{limit:1});assert.equal((await send(c,"claim",req)).status,500);
    db.close();db=new DatabaseSync(path);
    const reopened=fixture(new D1SnapshotStore(sqlite(db)));
    const recovered=await send(reopened,"claim",req);assert.equal(recovered.body.payload.jobs.length,1);
    assert.deepEqual(await send(reopened,"claim",req),recovered);
    assert.deepEqual((await send(reopened,"claim",env("new",{limit:1}))).body.payload.jobs,[]);
  }finally{db.close();rmSync(dir,{recursive:true,force:true});}
});
test("R2 conditional fixture adapter no overwrite",async()=>{
  let item:{data:Uint8Array,sha256:string}|undefined;
  const bucket:R2Bucket={async put(_k,data,o){if(item)return null;item={data:data.slice(),sha256:o.customMetadata.sha256};return {};},async get(){if(!item)return null;const x=item;return {size:x.data.length,customMetadata:{sha256:x.sha256},body:new ReadableStream({start(c){c.enqueue(x.data);c.close();}})};}};
  const o=new R2Objects(bucket),data=new Uint8Array([1,2]);
  assert.deepEqual(await o.putFixture("a","agent","job",1,"art",data,hash(data)),{size:2,sha256:hash(data)});
  await o.putFixture("a","agent","job",1,"art",data,hash(data));
  await assert.rejects(o.putFixture("a","agent","job",1,"art",new Uint8Array([2,3]),hash(new Uint8Array([2,3]))));
});

test("golden response and historical receipt serialization",()=>{
  const v=JSON.parse(readFileSync(new URL("../../tests/fixtures/v2/vectors.json",import.meta.url),"utf8"));
  for(const route of ["heartbeat","claim","events","complete","renew","reconcile"] as const){
    const req=request(decode(encode(v.requests[route])),route);
    const s=reply(req,v.responses[route].payload);
    assert.deepEqual(JSON.parse(new TextDecoder().decode(encode(s))),v.responses[route]);
    if(route==="renew"){
      const query=request(decode(encode(v.requests.receipt)),"receipt");
      assert.deepEqual(reply(query,{status:"found",value:receipt(route,req,s)}),v.responses.receipt);
      assert.deepEqual(reply(query,{status:"missing"}),v.responses.receipt_missing);
    }
  }
});
test("restart requires fresh heartbeat; exact replay does not renew freshness",async()=>{
  now=1000;const store=new MemoryStore(),a=fixture(store);await enqueue(a);const first=await hb(a);
  const b=fixture(store);
  assert.deepEqual(await hb(b),first);
  assert.deepEqual((await send(b,"claim",env("before",{limit:1}))).body.payload.jobs,[]);
  await hb(b,"fresh");assert.equal((await send(b,"claim",env("after",{limit:1}))).body.payload.jobs.length,1);
});

test("S1 count reserve: concurrent nonterminal admission cannot consume terminal slots",async()=>{
  now=1000;const store=new MemoryStore(),c=fixture(store),p=auth.get("op")!;
  const before=await store.read("agent");
  assert.equal((await c.queue.capacity(p)).receipts,0);
  assert.deepEqual(await store.read("agent"),before);
  await enqueue(c);
  for(let i=0;i<MAX_RECEIPTS-RESERVE-1;i++)assert.equal((await hb(c,"poll"+i)).status,200);
  const got=await send(c,"claim",env("claim",{limit:1}));assert.equal(got.status,200);
  const l=got.body.payload.jobs[0].lease;
  const run=event(l);
  assert.equal((await send(c,"events",env("run",run))).status,200);
  while((await c.queue.capacity(p)).unreserved_receipts>1){
    const n=(await c.queue.capacity(p)).receipts;
    assert.equal((await send(c,"events",env("dup"+n,run))).status,200);
  }
  const rs=await Promise.all([send(c,"events",env("race1",run)),send(c,"events",env("race2",run))]);
  assert.deepEqual(rs.map(x=>x.status).sort(),[200,413]);
  const full=await store.read("agent"),cap=await c.queue.capacity(p);
  assert.equal(cap.reserved_receipts,2);assert.equal(cap.unreserved_receipts,0);
  assert.equal((await send(c,"events",env("reject",run))).status,413);
  assert.deepEqual(await store.read("agent"),full);
  const done=env("done",{job_id:"job",lease:l,timestamp:now,body:{status:"unknown_outcome"}});
  const result=await send(c,"complete",done);assert.equal(result.status,200);
  assert.equal((await c.queue.capacity(p)).reserved_receipts,1);
  const pre=await store.read("agent");
  assert.equal((await send(c,"complete",{...done,request_id:"fresh-duplicate"})).status,413);
  assert.deepEqual(await store.read("agent"),pre);
  const reconcile=env("rec",{job_id:"job",historical_lease:l,outcome:"unknown_outcome",reconciliation_id:"r"});
  assert.equal((await send(c,"reconcile",reconcile)).status,200);
  assert.equal((await c.queue.capacity(p)).receipts,MAX_RECEIPTS);
  assert.equal((await c.queue.capacity(p)).reserved_receipts,0);
  const saturated=await store.read("agent");
  now=91000;const restarted=fixture(store);
  assert.deepEqual(await send(restarted,"complete",done),result);
  assert.equal((await send(restarted,"receipt",env("lookup",{route:"complete",original_request_id:"done",job_id:"job",lease:l},100000))).body.payload.status,"found");
  assert.equal((await send(restarted,"complete",done,"other")).status,403);
  await assert.rejects(restarted.queue.capacity(auth.get("dev")!),(e:unknown)=>e instanceof Fault&&e.code==="forbidden");
  const wrong=new FixtureAuth();wrong.register("wrong",{actor:"b",agent:"agent",role:"operator"});
  const stranger=new Cloud(store,wrong,()=>now);
  await assert.rejects(stranger.queue.capacity(wrong.get("wrong")!),(e:unknown)=>e instanceof Fault&&e.code==="forbidden");
  assert.deepEqual(await store.read("agent"),saturated);
});
test("S1 byte saturation preserves maximum escaped completion and restart",async()=>{
  now=1000;const dir=mkdtempSync(join(tmpdir(),"llmd-s1-")),path=join(dir,"state.db");
  let db=new DatabaseSync(path);
  try{
    db.exec(readFileSync(new URL("../migrations/0001_v2_device_state.sql",import.meta.url),"utf8"));
    let store=new D1SnapshotStore(sqlite(db)),c=fixture(store);
    const p=auth.get("op")!,big="\u0000".repeat(4096);
    await c.mcp("op",encode({name:"llmd.echo",args:{agent_id:"agent",job_id:"job",request_id:"job-req",deadline:60000,text:big}}));
    const l=await claim(c);
    assert.equal((await send(c,"events",env("run",event(l)))).status,200);
    let rejected=false;
    for(let i=2;i<=64;i++){
      const old=await store.read("agent");
      const r=await send(c,"events",env("output"+i,{job_id:"job",lease:l,seq:i,timestamp:now,body:{kind:"output",payload:{seq:i,stream:"stdout",text:"x".repeat(16384),truncated:false}}}));
      if(r.status===413){assert.deepEqual(await store.read("agent"),old);rejected=true;break;}
      assert.equal(r.status,200);
    }
    assert.equal(rejected,true);const cap=await c.queue.capacity(p);
    assert.equal(cap.reserve_deficit,false);assert.equal(cap.reserved_receipts,2);
    assert.ok(cap.unreserved_receipts>0);
    db.close();db=new DatabaseSync(path);store=new D1SnapshotStore(sqlite(db));c=fixture(store);
    assert.deepEqual(await c.queue.capacity(p),cap);
    const done=env("done",{job_id:"job",lease:l,timestamp:now,body:{status:"succeeded",value:{kind:"echo",payload:{text:big}}}});
    const response=await send(c,"complete",done);assert.equal(response.status,200);
    assert.deepEqual(await send(c,"complete",done),response);
    assert.equal((await c.queue.capacity(p)).reserved_receipts,0);
  }finally{db.close();rmSync(dir,{recursive:true,force:true});}
});
test("S1 capacity read and expired lease retain first reconciliation reserve",async()=>{
  now=1000;const store=new MemoryStore(),c=fixture(store),p=auth.get("op")!;
  await enqueue(c);const l=await claim(c);const before=await store.read("agent");
  now=32000;const cap=await c.queue.capacity(p);
  assert.equal(cap.reserved_receipts,2);assert.deepEqual(await store.read("agent"),before);
  const rec=env("rec",{job_id:"job",historical_lease:l,outcome:"unknown_outcome",reconciliation_id:"first"});
  assert.equal((await send(c,"reconcile",rec)).status,200);
  assert.equal((await c.queue.capacity(p)).reserved_receipts,0);
  assert.equal((await c.queue.status(p,"job")).state,"unknown_outcome");
});
