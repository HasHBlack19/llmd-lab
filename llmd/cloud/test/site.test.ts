import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {SyntheticSite,deviceDigest} from "../src/site.ts";
import {VERSION,encode,type Route} from "../src/wire.ts";
import {type D1Database} from "../src/d1.ts";

const token="a".repeat(43),config={agent:"synthetic",actor:"actor",owner:"owner"};
const base="https://fixture.invalid";
async function harness(){
  const sql=new DatabaseSync(":memory:");
  sql.exec("CREATE TABLE llmd_v2_device_state(agent_id TEXT PRIMARY KEY,rev INTEGER NOT NULL,data TEXT NOT NULL)");
  sql.exec(readFileSync(new URL("../migrations/0003_site_authority.sql",import.meta.url),"utf8"));
  sql.prepare("INSERT INTO llmd_site_authority VALUES(?,?,?,?,?,?,?,?,?,?,?)").run(config.agent,config.actor,config.owner,"epoch","op1","dev1","op1","dev1",await deviceDigest(token),1,1);
  let hook:(()=>void)|undefined,ambiguous=false;
  const db:D1Database={prepare(query){
    let args:(string|number)[]=[];
    return {bind(...v){args=v;return this;},async first<T>(){return (sql.prepare(query).get(...args)??null) as T|null;},async run(){
      const f=hook;hook=undefined;f?.();
      const changes=Number(sql.prepare(query).run(...args).changes);
      if(ambiguous){ambiguous=false;throw Error("lost write response");}
      return {success:true,meta:{changes}};
    }};
  }};
  const site=()=>new SyntheticSite(db,config,()=>1000);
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
    assert.equal((await s.fetch(new Request(base+"/mcp",{method:"POST",headers:{authorization:"Bearer "+token},body:"{}"}))).status,403);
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
