import test from "node:test";
import assert from "node:assert/strict";
import {Cloud,FixtureAuth} from "../src/cloud.ts";
import {MemoryStore,FIXTURE_PROFILE,MAX_RECEIPTS,RESERVE,type SnapshotStore} from "../src/queue.ts";
import {VERSION,encode,operation,result,matches,bytes,request,reply,receipt,budget,type Event,type Route} from "../src/wire.ts";
import {D1SnapshotStore,RetainedD1SnapshotStore,type RetainedDatabase,type D1Database} from "../src/d1.ts";
import {performance} from "node:perf_hooks";
import {DatabaseSync} from "node:sqlite";
import {mkdtempSync,rmSync,readFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
let harnessSequence=0;
function harness(store:SnapshotStore=new MemoryStore(),enabled=true,live=false){
  const requestPrefix="h"+ ++harnessSequence+"-r";
  let now=1000,seq=0;const auth=new FixtureAuth();
  auth.register("dev",{actor:"actor",agent:"agent",role:"device"});
  auth.register("op",{actor:"actor",agent:"agent",role:"operator"});
  const cloud=new Cloud(store,auth,()=>now,enabled,live);
  const env=(payload:unknown,request_id=requestPrefix+ ++seq)=>({protocol_version:VERSION,agent_id:"agent",request_id,deadline:now+60000,payload});
  const send=async(route:Route,payload:unknown,request_id?:string,token="dev")=>{
    const r=await cloud.device("POST","/v2/agent/"+route,token,encode(env(payload,request_id)));return {status:r.status,body:JSON.parse(new TextDecoder().decode(r.body))};
  };
  // JobRequest must not contain a device envelope payload.
  const queue=(job_id:string,operation:unknown)=>cloud.queue.enqueue(auth.get("op")!,{protocol_version:VERSION,agent_id:"agent",request_id:"job-"+job_id,deadline:now+60000,job_id,operation});
  const hb=(accepting=true,advertiseLive=live)=>send("heartbeat",{capabilities:["ping","echo","system.status","terminal_open","terminal_write","terminal_read","terminal_resize","terminal_close",...(advertiseLive?["terminal_open_live"]:[])],accepting});
  const claim=async()=>{const x=await send("claim",{limit:1});assert.equal(x.status,200);return x.body.payload.jobs;};
  const running=(job_id:string,lease:unknown)=>send("events",{job_id,lease,seq:1,timestamp:now,body:{kind:"state",payload:"running"}});
  const complete=(job_id:string,lease:unknown,value:unknown,request_id?:string)=>send("complete",{job_id,lease,timestamp:now,body:{status:"succeeded",value}},request_id);
  const open=async()=>{await queue("open",{kind:"terminal_open",payload:{profile_id:FIXTURE_PROFILE,rows:24,cols:80,ttl_ms:120000}});await hb();const [j]=await claim();assert.ok(j);assert.equal((await running("open",j.lease)).status,200);assert.equal((await complete("open",j.lease,{kind:"terminal_opened",payload:{session_id:"sess",expires_at:121000}},"opened")).status,200);return j.lease;};
  return {store,auth,cloud,send,queue,hb,claim,running,complete,open,setNow:(n:number)=>{now=n;}};
}
const write=(data={encoding:"utf8",data:"a"})=>({kind:"terminal_write",payload:{session_id:"sess",write_id:"w",data}});
test("S2 explicit mode, lease-independent session, exact receipt, write replay, close",async()=>{
  const off=harness(new MemoryStore(),false);await assert.rejects(off.queue("open",{kind:"terminal_open",payload:{profile_id:FIXTURE_PROFILE,rows:24,cols:80,ttl_ms:120000}}));
  const h=harness();const l=await h.open();
  const found=await h.send("receipt",{route:"complete",original_request_id:"opened",job_id:"open",lease:l});
  assert.equal(found.body.payload.status,"found");
  h.setNow(20000);await h.hb();h.setNow(32000);await h.hb();
  await assert.rejects(h.queue("foreign",{kind:"terminal_close",payload:{session_id:"wrong"}}));
  await assert.rejects(h.queue("echo",{kind:"echo",payload:{text:"no"}}));
  await h.queue("write",write());const [j]=await h.claim();assert.ok(j.lease.expires_at>l.expires_at);
  await h.running("write",j.lease);assert.equal((await h.complete("write",j.lease,{kind:"terminal_written",payload:{session_id:"sess",write_id:"w",bytes:1}})).status,200);
  assert.deepEqual(await h.queue("duplicate",write({encoding:"hex",data:"61"})),{job_id:"write"});
  await assert.rejects(h.queue("changed",write({encoding:"hex",data:"62"})));
  await h.queue("read",{kind:"terminal_read",payload:{session_id:"sess",cursor:0,max_bytes:4}});const [read]=await h.claim();await h.running("read",read.lease);
  assert.equal((await h.complete("read",read.lease,{kind:"terminal_read",payload:{cursor:0,next_cursor:2,data:{encoding:"hex",data:"00ff"},eof:false}})).status,200);
  await h.queue("resize",{kind:"terminal_resize",payload:{session_id:"sess",rows:30,cols:90}});const [rs]=await h.claim();await h.running("resize",rs.lease);
  assert.equal((await h.complete("resize",rs.lease,{kind:"terminal_resized",payload:{session_id:"sess",rows:30,cols:90}})).status,200);
  await h.queue("close",{kind:"terminal_close",payload:{session_id:"sess"}});const [close]=await h.claim();await h.running("close",close.lease);
  assert.equal((await h.complete("close",close.lease,{kind:"terminal_closed",payload:{session_id:"sess",state:"stopped_verified"}})).status,200);
  assert.equal((await h.store.read("agent")).data.session?.state,"fixture_closed");
});
test("S2 partial write quarantines without successful receipt",async()=>{
  const h=harness();await h.open();await h.queue("write",write());const [j]=await h.claim();await h.running("write",j.lease);
  assert.equal((await h.complete("write",j.lease,{kind:"terminal_written",payload:{session_id:"sess",write_id:"w",bytes:0}},"partial")).status,409);
  assert.equal((await h.store.read("agent")).data.session?.state,"unknown");
  assert.equal((await h.send("receipt",{route:"complete",original_request_id:"partial",job_id:"write",lease:j.lease})).body.payload.status,"missing");
  assert.deepEqual(await h.claim(),[]);await assert.rejects(h.queue("ping",{kind:"ping"}));
});
test("S2 stale heartbeat, revoke, restart and expiry fail closed",async()=>{
  for(const reason of ["stale","revoke","restart","expiry","rollback"]){
    const h=harness();await h.open();
    if(reason==="stale"){h.setNow(31000);await h.hb();}
    if(reason==="revoke"){h.auth.revoke("dev");h.auth.register("dev",{actor:"actor",agent:"agent",role:"device"});await h.hb();}
    if(reason==="expiry"){for(const n of [25000,49000,73000,97000,121000]){h.setNow(n);await h.hb();}}
    if(reason==="rollback"){h.setNow(999);assert.equal((await h.hb()).status,503);h.setNow(1000);await h.hb();}
    const active=reason==="restart"?harness(h.store):h;
    if(reason==="restart"){
      // Exact old heartbeat/claim replay returns history, never new admission.
      await active.send("heartbeat",{capabilities:["terminal_close"],accepting:true},"restart-hb");
      assert.deepEqual((await active.send("claim",{limit:1},"restart-claim")).body.payload.jobs,[]);
    }else assert.deepEqual(await active.claim(),[]);
    assert.equal((await h.store.read("agent")).data.session?.state,"unknown");
  }
});
test("S2 lost committed opening response: receipt exact, no repeat open",async()=>{
  const inner=new MemoryStore();let drop=false;
  const store:SnapshotStore={read:a=>inner.read(a),async cas(a,r,s){const ok=await inner.cas(a,r,s);if(ok&&drop){drop=false;throw Error("lost");}return ok;}};
  const h=harness(store);
  await h.queue("open",{kind:"terminal_open",payload:{profile_id:FIXTURE_PROFILE,rows:24,cols:80,ttl_ms:120000}});await h.hb();const [j]=await h.claim();await h.running("open",j.lease);
  const val={kind:"terminal_opened",payload:{session_id:"sess",expires_at:121000}};drop=true;
  assert.equal((await h.complete("open",j.lease,val,"lost")).status,500);
  assert.equal((await h.send("receipt",{route:"complete",original_request_id:"lost",job_id:"open",lease:j.lease})).body.payload.status,"found");
  assert.equal((await h.complete("open",j.lease,val,"lost")).status,200);
  await assert.rejects(h.queue("open2",{kind:"terminal_open",payload:{profile_id:FIXTURE_PROFILE,rows:24,cols:80,ttl_ms:120000}}));
});

test("S2 reserved close and fresh authenticated generation",async()=>{
  const h=harness();await h.open();
  const p=h.auth.get("op")!;
  const cap=await h.cloud.queue.capacity(p);
  assert.equal(cap.reserved_receipts,5);
  for(let i=cap.receipts;i<MAX_RECEIPTS-RESERVE;i++)assert.equal((await h.hb()).status,200);
  await h.queue("close",{kind:"terminal_close",payload:{session_id:"sess"}});
  assert.equal((await h.hb()).status,200);
  assert.equal((await h.hb()).status,413); // one reserved fresh heartbeat only
  const [j]=await h.claim();assert.equal(j.request.job_id,"close");
  assert.equal((await h.running("close",j.lease)).status,200);
  assert.equal((await h.complete("close",j.lease,{kind:"terminal_closed",payload:{session_id:"sess",state:"stopped_verified"}})).status,200);
  assert.equal((await h.cloud.queue.capacity(p)).reserved_receipts,0);
  const g=harness();await g.queue("open",{kind:"terminal_open",payload:{profile_id:FIXTURE_PROFILE,rows:24,cols:80,ttl_ms:120000}});await g.hb();
  g.auth.register("replacement",{actor:"actor",agent:"agent",role:"device"});
  assert.deepEqual((await g.send("claim",{limit:1},undefined,"replacement")).body.payload.jobs,[]);
  assert.equal((await g.claim()).length,1);
});
test("S6 close enqueue discharges its own bytes at the exact snapshot boundary",async()=>{
  const h=harness();
  // Start with valid committed history and a current authenticated session.
  await h.queue("pad",{kind:"ping"});await h.hb();
  const [pad]=await h.claim();assert.equal((await h.running("pad",pad.lease)).status,200);
  assert.equal((await h.complete("pad",pad.lease,{kind:"pong"})).status,200);
  await h.open();
  const p=h.auth.get("op")!,cap=await h.cloud.queue.capacity(p);
  const {rev,data}=await h.store.read("agent"),j=data.jobs.find(j=>j.request.job_id==="pad")!;
  const target=cap.snapshot_limit-cap.reserved_bytes;
  // Seed a boundary snapshot with conforming historical output events and
  // exact receipts, as if received before the ping completion. This avoids
  // thousands of CAS calls; all tested close transitions use real Queue APIs.
  const at=data.receipts.findIndex(x=>x.rec.original.payload.route==="complete");
  assert.ok(at>=0);
  let seq=1,insert=at;
  while(target-bytes(JSON.stringify(data))>1){
    ++seq;assert.ok(seq<=64);
    const event:Event={job_id:"pad",lease:pad.lease,seq,timestamp:1000,body:{kind:"output",payload:{seq,stream:"stdout",text:"",truncated:false}}};
    j.events.push(event);j.streams.stdout=seq;
    const make=()=>{
      const r=request({protocol_version:VERSION,request_id:"historical-output-"+seq,agent_id:"agent",deadline:61000,payload:event},"events");
      const a=reply(r,{accepted:true}),rec=receipt("events",r,a);budget(r,a,rec);
      return {actor:"actor",rec};
    };
    data.receipts.splice(insert,0,make());
    const left=target-bytes(JSON.stringify(data));
    assert.ok(left>=0);
    // Leave adequate space for another event header when nearing the end.
    const length=left>32768?Math.min(15000,Math.floor((left-2048)/2)):Math.floor(left/2);
    assert.ok(length>0&&length<=16384);
    if(event.body.kind!=="output")throw Error("test event shape");
    event.body.payload.text="x".repeat(length);
    data.receipts[insert++]=make();
  }
  assert.equal(await h.store.cas("agent",rev,data),true);
  const full=await h.cloud.queue.capacity(p);
  assert.ok(full.unreserved_bytes<=1);assert.equal(full.reserve_deficit,false);
  const before=await h.store.read("agent");
  await assert.rejects(h.queue("unreserved",{kind:"ping"}));
  assert.deepEqual(await h.store.read("agent"),before);
  // Max-length valid job ID. Enqueue must consume its already reserved bytes,
  // rather than be rejected by a global reserve that never shrinks.
  const close="c".repeat(60);
  await h.queue(close,{kind:"terminal_close",payload:{session_id:"sess"}});
  const queued=await h.cloud.queue.capacity(p);
  assert.equal(queued.reserved_bytes,full.reserved_bytes-4096);
  assert.equal(queued.reserve_deficit,false);
  assert.equal((await h.hb()).status,200);
  const [claimed]=await h.claim();assert.equal(claimed.request.job_id,close);
  assert.equal((await h.running(close,claimed.lease)).status,200);
  assert.equal((await h.complete(close,claimed.lease,{kind:"terminal_closed",payload:{session_id:"sess",state:"stopped_verified"}})).status,200);
  const end=await h.cloud.queue.capacity(p);assert.equal(end.reserve_deficit,false);assert.equal(end.reserved_receipts,0);
});
function sqlite(db:DatabaseSync):D1Database{
  return {prepare(sql:string){
    const stmt=db.prepare(sql);let args:(string|number)[]=[];
    const s={bind(...v:(string|number)[]){args=v;return s;},async first<T>(){return (stmt.get(...args)??null) as T|null;},async run(){return {success:true,meta:{changes:Number(stmt.run(...args).changes)}};}};
    return s;
  }};
}
test("S2 SQLite atomic open receipt survives reopen, session does not resurrect",async()=>{
  const dir=mkdtempSync(join(tmpdir(),"llmd-session-")),path=join(dir,"state.db");let db=new DatabaseSync(path);
  try{
    db.exec(readFileSync(new URL("../migrations/0001_v2_device_state.sql",import.meta.url),"utf8"));
    const first=harness(new D1SnapshotStore(sqlite(db)));const l=await first.open();
    db.close();db=new DatabaseSync(path);
    const second=harness(new D1SnapshotStore(sqlite(db)));
    const receipt=await second.send("receipt",{route:"complete",original_request_id:"opened",job_id:"open",lease:l},"lookup");
    assert.equal(receipt.body.payload.status,"found");
    assert.equal(receipt.body.payload.value.original.payload.payload.body.value.payload.session_id,"sess");
    await second.send("heartbeat",{capabilities:["terminal_close"],accepting:true},"new-hb");
    assert.deepEqual((await second.send("claim",{limit:1},"new-claim")).body.payload.jobs,[]);
    assert.equal((await second.store.read("agent")).data.session?.state,"unknown");
    await assert.rejects(second.queue("close",{kind:"terminal_close",payload:{session_id:"sess"}}));
  }finally{db.close();rmSync(dir,{recursive:true,force:true});}
});

test("S2 rejected expiry observation cannot be rolled back into admission",async()=>{
  const h=harness();await h.open();
  h.setNow(121000);await assert.rejects(h.queue("late",write()));
  h.setNow(1000);assert.equal((await h.hb()).status,503);
  h.setNow(121000);await h.hb();
  assert.deepEqual(await h.claim(),[]);
  assert.equal((await h.store.read("agent")).data.session?.state,"unknown");
});

const liveOpen={kind:"terminal_open_live",payload:{profile_id:FIXTURE_PROFILE,rows:24,cols:80}};
const openedLive=(end:number|null=null)=>({kind:"terminal_opened_live",payload:{session_id:"sess",policy_end_at:end}});
async function startLive(h:ReturnType<typeof harness>,end:number|null=null){
  await h.hb();await h.queue("open",liveOpen);
  const [j]=await h.claim();assert.ok(j);assert.equal((await h.running("open",j.lease)).status,200);
  assert.equal((await h.complete("open",j.lease,openedLive(end),"opened")).status,200);return j.lease;
}
test("live wire exact shape, explicit negotiation and no downgrade",async()=>{
  assert.deepEqual(operation(liveOpen),liveOpen);
  assert.deepEqual(result(openedLive()),openedLive());
  assert.throws(()=>operation({...liveOpen,payload:{...liveOpen.payload,ttl_ms:1}}));
  for(const value of [0,-1,1.5,Number.MAX_SAFE_INTEGER+1,undefined])assert.throws(()=>result({...openedLive(),payload:{session_id:"sess",policy_end_at:value}}));
  assert.throws(()=>result({kind:"terminal_opened_live",payload:{session_id:"sess"}}));
  assert.equal(matches(operation(liveOpen),result({kind:"terminal_opened",payload:{session_id:"sess",expires_at:2000}})),false);
  const off=harness();await assert.rejects(off.queue("open",liveOpen));
  const h=harness(new MemoryStore(),true,true);
  await h.queue("open",liveOpen);await h.hb(true,false);assert.deepEqual(await h.claim(),[]);
  await h.hb();const [j]=await h.claim();assert.equal(j.request.operation.kind,"terminal_open_live");
  await h.running("open",j.lease);
  assert.equal((await h.complete("open",j.lease,{kind:"terminal_opened",payload:{session_id:"sess",expires_at:2000}})).status,409);
  assert.equal((await h.store.read("agent")).data.session?.state,"unknown");
});
test("live session exceeds old time, receipt and job ceilings without reopening",async()=>{
  const h=harness(new MemoryStore(),true,true),l=await startLive(h);
  const historical=await h.send("receipt",{route:"complete",original_request_id:"opened",job_id:"open",lease:l});
  assert.equal(historical.body.payload.value.original.payload.payload.body.value.payload.policy_end_at,null);
  for(let i=1;i<=300;i++){
    h.setNow(1000+i*1000);assert.equal((await h.hb()).status,200);
  }
  h.setNow(302000);await h.hb();
  for(let i=0;i<40;i++){
    const job="write"+i,writeId="w"+i;
    await h.queue(job,{kind:"terminal_write",payload:{session_id:"sess",write_id:writeId,data:{encoding:"utf8",data:"a"}}});
    const [j]=await h.claim();assert.ok(j.lease.expires_at>l.expires_at);assert.equal(j.lease.expires_at,332000);
    assert.equal((await h.running(job,j.lease)).status,200);
    assert.equal((await h.complete(job,j.lease,{kind:"terminal_written",payload:{session_id:"sess",write_id:writeId,bytes:1}})).status,200);
  }
  assert.deepEqual(await h.queue("dup",{kind:"terminal_write",payload:{session_id:"sess",write_id:"w0",data:{encoding:"hex",data:"61"}}}),{job_id:"write0"});
  await assert.rejects(h.queue("bad",{kind:"terminal_write",payload:{session_id:"sess",write_id:"w0",data:{encoding:"hex",data:"62"}}}));
  const cap=await h.cloud.queue.capacity(h.auth.get("op")!);assert.ok(cap.receipts>256&&cap.jobs>32);assert.equal(cap.reserve_deficit,false);
  await h.queue("close",{kind:"terminal_close",payload:{session_id:"sess"}});const [j]=await h.claim();await h.running("close",j.lease);
  assert.equal((await h.complete("close",j.lease,{kind:"terminal_closed",payload:{session_id:"sess",state:"stopped_verified"}})).status,200);
  await h.queue("open2",liveOpen);const [next]=await h.claim();await h.running("open2",next.lease);
  assert.equal((await h.complete("open2",next.lease,openedLive())).status,409);
});
test("live optional policy end, opening deadline, stale link and capability loss",async()=>{
  for(const reason of ["end","stale","disable","capability","revoked","restart"]){
    const h=harness(new MemoryStore(),true,true);await startLive(h,reason==="end"?32000:null);
    if(reason==="end"){h.setNow(20000);await h.hb();h.setNow(32000);await h.hb();}
    if(reason==="stale"){h.setNow(31000);await h.hb();}
    if(reason==="disable")await h.hb(false);
    if(reason==="capability")await h.hb(true,false);
    if(reason==="revoked"){h.auth.revoke("dev");h.auth.register("dev",{actor:"actor",agent:"agent",role:"device"});await h.hb();}
    const current=reason==="restart"?harness(h.store,true,true):h;
    if(reason==="restart")await current.hb();
    assert.deepEqual(await current.claim(),[]);assert.equal((await h.store.read("agent")).data.session?.state,"unknown");
  }
  const h=harness(new MemoryStore(),true,true);await h.hb();await h.queue("open",liveOpen);const [j]=await h.claim();await h.running("open",j.lease);
  h.setNow(20000);await h.hb();h.setNow(31000);
  assert.notEqual((await h.complete("open",j.lease,openedLive(),"late")).status,200);
  assert.deepEqual(await h.claim(),[]);
  assert.equal((await h.send("receipt",{route:"complete",original_request_id:"late",job_id:"open",lease:j.lease})).body.payload.status,"missing");
});
test("legacy snapshot is explicitly bounded, old receipt preserved on migration",async()=>{
  const first=harness();const l=await first.open();const row=await first.store.read("agent");
  const session=row.data.session;assert.ok(session&&session.mode==="bounded");
  // Reproduce the persisted pre-migration shape exactly.
  const {mode,...legacy}=session;assert.equal(mode,"bounded");
  assert.equal(await first.store.cas("agent",row.rev,{...row.data,session:legacy as typeof session}),true);
  const second=harness(first.store,true,true);
  assert.equal((await second.send("receipt",{route:"complete",original_request_id:"opened",job_id:"open",lease:l})).body.payload.status,"found");
  await second.hb();
  const migrated=(await first.store.read("agent")).data.session;
  assert.ok(migrated&&migrated.mode==="bounded");assert.equal(migrated.expiresAt,121000);assert.equal(migrated.state,"unknown");
});

test("S3 retained actual queue: 1025 writes, close, old replay and restart",async t=>{
  const dir=mkdtempSync(join(tmpdir(),"llmd-retained-")),path=join(dir,"state.db");let db=new DatabaseSync(path);
  const adapter=()=>retainedSqlite(db);
  try{
    for(const name of ["0001_v2_device_state.sql","0002_retained_pages.sql"])db.exec(readFileSync(new URL("../migrations/"+name,import.meta.url),"utf8"));
    const store=new RetainedD1SnapshotStore(adapter(),true),h=harness(store,true,true);
    const began=performance.now(),l=await startLive(h);
    let oldLease:unknown;
    for(let i=0;i<1025;i++){
      h.setNow(1000+i*1000);
      assert.equal((await h.hb()).status,200);
      const job="write"+i,writeId="w"+i;
      await h.queue(job,{kind:"terminal_write",payload:{session_id:"sess",write_id:writeId,data:{encoding:"utf8",data:"a"}}});
      const [j]=await h.claim();assert.ok(j);
      if(i===0)oldLease=j.lease;
      assert.equal((await h.running(job,j.lease)).status,200);
      assert.equal((await h.complete(job,j.lease,{kind:"terminal_written",payload:{session_id:"sess",write_id:writeId,bytes:1}},"done"+i)).status,200);
    }
    assert.deepEqual(await h.queue("duplicate",{kind:"terminal_write",payload:{session_id:"sess",write_id:"w0",data:{encoding:"hex",data:"61"}}}),{job_id:"write0"});
    await assert.rejects(h.queue("changed",{kind:"terminal_write",payload:{session_id:"sess",write_id:"w0",data:{encoding:"hex",data:"62"}}}));
    for(let i=0;i<40;i++)assert.equal((await h.hb()).status,200);
    const cap=await h.cloud.queue.capacity(h.auth.get("op")!);
    assert.ok(cap.receipts>4142&&cap.jobs>1024&&cap.snapshot_bytes>1536*1024);assert.equal(cap.reserve_deficit,false);
    const disk=db.prepare("SELECT count(*) AS n, max(length(CAST(body AS BLOB))) AS largest, sum(length(CAST(body AS BLOB))) AS bytes FROM llmd_v2_retained_pages").get()!;
    t.diagnostic(JSON.stringify({elapsed_ms:Math.round(performance.now()-began),capacity:cap,disk}));
    assert.ok(Number(disk.n)>1);assert.ok(Number(disk.largest)<=131072);
    await h.queue("close",{kind:"terminal_close",payload:{session_id:"sess"}});const [j]=await h.claim();
    assert.equal((await h.running("close",j.lease)).status,200);
    assert.equal((await h.complete("close",j.lease,{kind:"terminal_closed",payload:{session_id:"sess",state:"stopped_verified"}})).status,200);
    const before=await store.read("agent");db.close();db=new DatabaseSync(path);
    const reopened=new RetainedD1SnapshotStore(adapter(),true);
    assert.deepEqual(await reopened.read("agent"),before);
    const restart=harness(reopened,true,true);restart.setNow(1026000);
    assert.equal((await restart.send("receipt",{route:"complete",original_request_id:"opened",job_id:"open",lease:l})).body.payload.status,"found");
    assert.equal((await restart.send("receipt",{route:"complete",original_request_id:"done0",job_id:"write0",lease:oldLease})).body.payload.status,"found");
    await assert.rejects(new D1SnapshotStore(sqlite(db)).read("agent"));
  }finally{db.close();rmSync(dir,{recursive:true,force:true});}
});

function retainedSqlite(db:DatabaseSync,fault?:{rollback?:boolean,lost?:boolean}):RetainedDatabase{
  type Result={success:boolean,meta:{changes:number}};
  const runs=new WeakMap<object,()=>Result>();
  return {prepare(sql){
    const stmt=db.prepare(sql);let args:(string|number)[]=[];
    const run=()=>({success:true,meta:{changes:Number(stmt.run(...args).changes)}});
    const s={bind(...v:(string|number)[]){args=v;return s;},async first<T>(){return (stmt.get(...args)??null) as T|null;},
      async all<T>(){return {success:true,results:stmt.all(...args) as T[]};},async run(){return run();}};
    runs.set(s,run);return s;
  },async batch(stmts){
    db.exec("BEGIN IMMEDIATE");
    let result:Result[];
    try{
      result=stmts.map((s,i)=>{const r=runs.get(s)!();if(i===1&&fault?.rollback)throw Error("injected before commit");return r;});
      db.exec("COMMIT");
    }catch(e){db.exec("ROLLBACK");throw e;}
    if(fault?.lost)throw Error("injected lost committed response");
    return result;
  }};
}
test("S3 legacy migration is atomic, stale CAS cannot change winner pages, lost response survives restart",async()=>{
  const db=new DatabaseSync(":memory:");
  try{
    for(const name of ["0001_v2_device_state.sql","0002_retained_pages.sql"])db.exec(readFileSync(new URL("../migrations/"+name,import.meta.url),"utf8"));
    const legacy=new D1SnapshotStore(sqlite(db)),h=harness(legacy,true,true);
    const lease=await startLive(h),original=await legacy.read("agent");
    const fault={rollback:true,lost:false},a=new RetainedD1SnapshotStore(retainedSqlite(db,fault),true),b=new RetainedD1SnapshotStore(retainedSqlite(db),true);
    const start=await a.read("agent");assert.deepEqual(start,original);
    const next=structuredClone(start.data);next.lastNow++;
    await assert.rejects(a.cas("agent",start.rev,next),/injected/);
    assert.deepEqual(await legacy.read("agent"),original);
    assert.equal(Number(db.prepare("SELECT count(*) AS n FROM llmd_v2_retained_pages").get()!.n),0);
    fault.rollback=false;
    await b.read("agent");
    const other=structuredClone(start.data);other.lastNow+=2;
    const results=await Promise.all([a.cas("agent",start.rev,next),b.cas("agent",start.rev,other)]);
    assert.equal(results.filter(Boolean).length,1);
    const winner=await b.read("agent");
    assert.deepEqual(winner,{rev:start.rev+1,data:results[0]?next:other});
    await assert.rejects(legacy.read("agent"));
    // A post-migration CAS, committed but response lost. Read exact old receipt
    // through the new Queue, never repeat the mutation to recover it.
    const c=harness(a,true,true);c.setNow(2000);fault.lost=true;
    const req="migration-hb";
    assert.equal((await c.send("heartbeat",{capabilities:["terminal_open_live"],accepting:true},req)).status,500);
    fault.lost=false;
    const reopened=new RetainedD1SnapshotStore(retainedSqlite(db),true);
    const persisted=await reopened.read("agent");
    assert.equal(persisted.rev,winner.rev+1);
    const restarted=harness(reopened,true,true);restarted.setNow(2000);
    assert.equal((await restarted.send("heartbeat",{capabilities:["terminal_open_live"],accepting:true},req)).status,200);
    assert.equal((await reopened.read("agent")).rev,persisted.rev);
    assert.equal((await restarted.send("receipt",{route:"complete",original_request_id:"opened",job_id:"open",lease})).body.payload.status,"found");
    assert.equal(persisted.data.session?.state,"unknown");
    assert.deepEqual(await restarted.claim(),[]);
  }finally{db.close();}
});
