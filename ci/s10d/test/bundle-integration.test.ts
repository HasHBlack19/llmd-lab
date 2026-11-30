import test from "node:test";
import worker from "../bundle.mjs";
import {fingerprint} from "../adapter.mjs";
Date.now=()=>1000;
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {SyntheticSite,deviceDigest,type HostedD1} from "../src/site.ts";
import {VERSION,encode,type Route} from "../src/wire.ts";


const token="a".repeat(43),config={agent:"synthetic",actor:"actor",owner:"owner"};
const base="https://fixture.invalid";
async function harness(){
  const sql=new DatabaseSync(":memory:");
  sql.exec(readFileSync(new URL("../drizzle/0001_v2_device_state.sql",import.meta.url),"utf8"));
  sql.exec(readFileSync(new URL("../drizzle/0002_site_authority.sql",import.meta.url),"utf8"));
  sql.prepare("INSERT INTO llmd_site_authority VALUES(?,?,?,?,?,?,?,?,?,?,?)").run(config.agent,config.actor,await fingerprint(config.owner),"epoch","op1","dev1","op1","dev1",await deviceDigest(token),1,1);
  let hook:(()=>void)|undefined,ambiguous=false;
  const db:HostedD1={withSession(constraint){assert.equal(constraint,"first-primary");return {prepare:query=>statement(query,true)};},prepare:query=>statement(query,false)};
  function statement(query:string,primary:boolean){
    let args:(string|number)[]=[];
    return {bind(...v){args=v;return this;},async first<T>(){assert.equal(primary,true,"protected reads must use primary");return (sql.prepare(query).get(...args)??null) as T|null;},async run(){
      const f=hook;hook=undefined;f?.();
      const changes=Number(sql.prepare(query).run(...args).changes);
      if(ambiguous){ambiguous=false;throw Error("lost write response");}
      return {success:true,meta:{changes}};
    }};
  }
  const settings={DB:db,LLMD_QUEUE_ENABLED:"true",LLMD_INIT_ENABLED:"false",LLMD_REVOKE_ENABLED:"false",LLMD_EPOCH:"epoch",LLMD_OPERATOR_GENERATION:"op1",LLMD_DEVICE_GENERATION:"dev1",LLMD_DEVICE_HASH:await deviceDigest(token),LLMD_OWNER_FINGERPRINT:await fingerprint(config.owner),LLMD_AGENT:config.agent,LLMD_ACTOR:config.actor};
  const names={"llmd.ping":"llmd_ping","llmd.echo":"llmd_echo","llmd.system.status":"llmd_system_status","llmd.job.status":"llmd_job_status","llmd.job.cancel":"llmd_job_cancel","llmd.job.result":"llmd_job_result"};
  const call=async(owner,name,args)=>{const headers={"content-type":"application/json"};if(owner)headers["oai-authenticated-user-id"]=owner;const req=new Request(base+"/mcp",{method:"POST",headers,body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/call",params:{name:names[name]??name,arguments:args}})});const result=(await (await worker.fetch(req,settings)).json()).result;if(result.isError)throw Error("denied");return JSON.parse(result.content[0].text);};
  const site=()=>({fetch:r=>worker.fetch(r,settings),operatorCall:call,async operatorTools(owner){if(owner!==config.owner)throw Error("denied");const r=await worker.fetch(new Request(base+"/mcp",{method:"POST",headers:{"content-type":"application/json","oai-authenticated-user-id":owner},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list"})}),settings);return (await r.json()).result.tools.filter(x=>x.name.startsWith("llmd_"));}});
  let seq=0;
  const env=(payload:unknown,request_id="r"+ ++seq,agent_id=config.agent)=>({protocol_version:VERSION,agent_id,request_id,deadline:60000,payload});
  const send=async(s:SyntheticSite,route:Route,payload:unknown,request_id?:string,credential=token,agent=config.agent)=>{
    const response=await s.fetch(new Request(base+"/v2/agent/"+route,{method:"POST",headers:{"Content-Type":"application/json","Authorization":"Bearer "+credential},body:new Uint8Array(encode(env(payload,request_id,agent)))}));
    return {status:response.status,body:await response.json()};
  };
  const enqueue=(s:SyntheticSite,job_id="job")=>s.operatorCall(config.owner,"llmd.echo",{agent_id:config.agent,job_id,request_id:"op-"+job_id,deadline:60000,text:"hello"});
  const row=()=>sql.prepare("SELECT rev,data FROM llmd_v2_device_state WHERE agent_id=?").get(config.agent);
  return {sql,db,site,send,enqueue,row,hook:(f:()=>void)=>{hook=f;},ambiguous:()=>{ambiguous=true;}};
}
test("S9 durable epoch and exact receipt/result across independent Worker instances",async()=>{
  const h=await harness();try{
    const a=h.site(),b=h.site();
    await h.enqueue(a);
    assert.equal((await h.send(a,"heartbeat",{capabilities:["echo"],accepting:true})).status,200);
    const claims=await Promise.all([h.send(b,"claim",{limit:1}),h.send(h.site(),"claim",{limit:1})]);
    assert.ok(claims.every(x=>x.status===200));
    const jobs=claims.flatMap(x=>x.body.payload.jobs);assert.equal(jobs.length,1);
    const lease=jobs[0].lease;
    assert.equal((await h.send(h.site(),"events",{job_id:"job",lease,seq:1,timestamp:1000,body:{kind:"state",payload:"running"}})).status,200);
    const completion={job_id:"job",lease,timestamp:1000,body:{status:"succeeded",value:{kind:"echo",payload:{text:"hello"}}}};
    assert.equal((await h.send(h.site(),"complete",completion,"completion")).status,200);
    const row=h.row();
    const receipt=await h.send(h.site(),"receipt",{route:"complete",original_request_id:"completion",job_id:"job",lease});
    assert.equal(receipt.body.payload.status,"found");
    assert.deepEqual(receipt.body.payload.value.original.payload.payload,completion);
    assert.deepEqual((await h.site().operatorCall(config.owner,"llmd.job.result",{agent_id:config.agent,job_id:"job"}) as {completion:unknown}).completion,completion);
    assert.deepEqual(h.row(),row);
    assert.equal((await h.send(h.site(),"complete",completion,"completion")).status,200);assert.deepEqual(h.row(),row);
  }finally{h.sql.close();}
});
test("S9 role, identity, route, body and synthetic capability rejection",async()=>{
  const h=await harness();try{
    const s=h.site();
    assert.equal((await s.operatorTools(config.owner)).length,6);
    await assert.rejects(s.operatorTools(null));await assert.rejects(s.operatorTools(token));
    await assert.rejects(s.operatorCall(token,"llmd.ping",{}));
    await assert.rejects(s.operatorCall(config.owner,"llmd.terminal_open",{}));
    await assert.rejects(s.operatorCall(config.owner,"unknown",{}));
    await assert.rejects(s.operatorCall(config.owner,"llmd.ping",{agent_id:"other",job_id:"x",request_id:"x",deadline:60000}));
    assert.equal((await h.send(s,"claim",{limit:1},undefined,config.owner)).status,401);
    assert.equal((await h.send(s,"claim",{limit:1},undefined,"b".repeat(43))).status,401);
    assert.equal((await h.send(s,"claim",{limit:1},undefined,token,"other")).status,403);
    assert.equal((await h.send(s,"heartbeat",{capabilities:["terminal_open"],accepting:true})).status,403);
    for(const body of ["{"," ".repeat(65537),'{ "request_id":"a","request_id":"b"}']){
      const r=await s.fetch(new Request(base+"/v2/agent/claim",{method:"POST",headers:{"content-type":"application/json",authorization:"Bearer "+token},body}));assert.ok(r.status===400||r.status===413);
    }
    const spoof=new Request(base+"/v2/agent/claim",{method:"POST",headers:{"content-type":"application/json","OAI-User-ID":config.owner},body:"{}"});
    assert.equal((await s.fetch(spoof)).status,401);
    assert.equal((await s.fetch(new Request(base+"/operator",{method:"POST",headers:{authorization:"Bearer "+token},body:"{}"}))).status,404);
    assert.equal(h.row(),undefined);
  }finally{h.sql.close();}
});
test("S9 both generation revocations between read and CAS and stale-history denial",async()=>{
  for(const role of ["operator","device"]){
    const h=await harness();try{
      await h.enqueue(h.site());const before=h.row();
      h.hook(()=>h.sql.exec("UPDATE llmd_site_authority SET "+role+"_generation='rotated'"));
      const result=await h.send(h.site(),"heartbeat",{capabilities:["echo"],accepting:true});
      assert.equal(result.status,401);assert.deepEqual(h.row(),before);
      await assert.rejects(h.site().operatorCall(config.owner,"llmd.job.result",{agent_id:config.agent,job_id:"job"}));
      assert.equal((await h.send(h.site(),"receipt",{route:"heartbeat",original_request_id:"x",job_id:null,lease:null})).status,401);
      assert.deepEqual(h.row(),before);
    }finally{h.sql.close();}
  }
});
test("S9 ambiguous write never blindly retried; exact retry recovers",async()=>{
  const h=await harness();try{
    h.ambiguous();const p={capabilities:["echo"],accepting:true};
    assert.equal((await h.send(h.site(),"heartbeat",p,"hb")).status,500);
    const before=h.row();assert.ok(before);
    assert.equal((await h.send(h.site(),"heartbeat",p,"hb")).status,200);
    assert.deepEqual(h.row(),before);
  }finally{h.sql.close();}
});
test('wrapper cancel, renew and reconcile paths',async()=>{const h=await harness();try{let s=h.site();await h.enqueue(s,'canceljob');await s.operatorCall(config.owner,'llmd.job.cancel',{agent_id:config.agent,job_id:'canceljob'});let cancelled=await s.operatorCall(config.owner,'llmd.job.result',{agent_id:config.agent,job_id:'canceljob'});assert.equal(cancelled.status,'terminal_without_completion');await h.enqueue(s,'job');assert.equal((await h.send(s,'heartbeat',{capabilities:['echo'],accepting:true})).status,200);let claim=await h.send(s,'claim',{limit:1});const lease=claim.body.payload.jobs[0].lease;const renew=await h.send(s,'renew',{job_id:'job',old_lease:lease,requested_expires_at:lease.expires_at+1});assert.equal(renew.status,409);const unknown={job_id:'job',lease,timestamp:1000,body:{status:'unknown_outcome'}};assert.equal((await h.send(s,'complete',unknown)).status,200);const rec=await h.send(s,'reconcile',{job_id:'job',historical_lease:lease,outcome:'unknown_outcome',reconciliation_id:'recon'});assert.equal(rec.status,200);assert.equal(rec.body.payload.accepted,true)}finally{h.sql.close()}});
test('wrapper renew approves extended lease before expiry',async()=>{const h=await harness();try{let s=h.site();await h.enqueue(s);assert.equal((await h.send(s,'heartbeat',{capabilities:['echo'],accepting:true})).status,200);let claim=await h.send(s,'claim',{limit:1});const lease=claim.body.payload.jobs[0].lease;Date.now=()=>1100;const renew=await h.send(s,'renew',{job_id:'job',old_lease:lease,requested_expires_at:lease.expires_at+50});assert.equal(renew.status,200);assert.equal(renew.body.payload.approved_expires_at,lease.expires_at+50)}finally{Date.now=()=>1000;h.sql.close()}});
test('wrapper rejects spoofed identity in arguments without state changes',async()=>{const h=await harness();try{const s=h.site();const before=h.row();await assert.rejects(s.operatorCall(config.owner,'llmd.ping',{agent_id:config.agent,job_id:'job',request_id:'request',deadline:60000,owner_id:'spoof'}));assert.deepEqual(h.row(),before)}finally{h.sql.close()}});
