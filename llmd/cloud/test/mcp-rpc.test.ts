import test from "node:test";
import assert from "node:assert/strict";
import {mkdtempSync,rmSync,readFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {execFileSync} from "node:child_process";
import {request as httpsRequest} from "node:https";
import {Cloud,FixtureAuth} from "../src/cloud.ts";
import {MemoryStore,FIXED_WRITE,type Snapshot} from "../src/queue.ts";
import {McpRpc} from "../src/mcp-rpc.ts";
import {LocalAuthority,OPERATOR_TOKEN,DEVICE_TOKEN} from "../src/local-authority.ts";
import {localHost,listenLocal,shutdown} from "../src/local-mcp-host.ts";
import {encode,VERSION,type Route} from "../src/wire.ts";
const parse=(raw:Uint8Array)=>JSON.parse(Buffer.from(raw).toString("utf8"));
const init={jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"test",version:"1"}}};
const initialized={jsonrpc:"2.0",method:"notifications/initialized"};
const rpc=(id:number,method:string,params:object={})=>({jsonrpc:"2.0",id,method,params});
test("JSON-RPC auth, lifecycle, strict input, correlation and notification safety",async()=>{
  const store=new MemoryStore(),auth=new FixtureAuth();
  auth.register("op",{actor:"a",agent:"a",role:"operator"});auth.register("dev",{actor:"a",agent:"a",role:"device"});
  const handler=new McpRpc(new Cloud(store,auth,()=>1000));
  const send=(v:unknown,t="op")=>handler.handle(t,encode(v));
  assert.equal((await send(init,"bad")).status,401);assert.equal((await send(init,"dev")).status,403);
  assert.equal(parse((await send(rpc(2,"tools/list"))).body).error.code,-32002);
  assert.equal(parse((await send(init)).body).result.protocolVersion,"2025-06-18");
  assert.equal((await send(initialized)).status,202);
  assert.equal(parse((await send(rpc(3,"tools/list"))).body).result.tools.length,5);
  for(const raw of [Buffer.from('{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list"}'),Buffer.from([0xff]),Buffer.alloc(65537,32)]){
    assert.equal(parse((await handler.handle("op",raw)).body).error.code,-32700);
  }
  assert.equal(parse((await send(rpc(9,"bad"))).body).id,9);
  const args={agent_id:"a",job_id:"p",request_id:"r",deadline:2000};
  await send({jsonrpc:"2.0",method:"tools/call",params:{name:"llmd.ping",arguments:args}});
  assert.equal((await store.read("a")).data.jobs.length,0);
  const enq=parse((await send(rpc(4,"tools/call",{name:"llmd.ping",arguments:args}))).body);
  assert.deepEqual(enq.result.structuredContent,{job_id:"p"});assert.equal(enq.id,4);
  auth.revoke("op");auth.register("op",{actor:"a",agent:"a",role:"operator"});
  assert.equal(parse((await send(rpc(5,"tools/list"))).body).error.code,-32002);
});
test("local HTTPS external MCP caller drives one exact sequence through existing device routes",async()=>{
  const dir=mkdtempSync(join(tmpdir(),"llmd-mcp-"));const file=(s:string)=>join(dir,s);
  const openssl=(...args:string[])=>execFileSync("openssl",args,{stdio:"ignore",timeout:10000});
  let authority:LocalAuthority|undefined,server:ReturnType<typeof localHost>|undefined;
  try{
    openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=LLMD test CA","-keyout",file("ca.key"),"-out",file("ca.pem"));
    openssl("req","-newkey","rsa:2048","-nodes","-subj","/CN=127.0.0.1","-keyout",file("server.key"),"-out",file("server.csr"));
    openssl("x509","-req","-in",file("server.csr"),"-CA",file("ca.pem"),"-CAkey",file("ca.key"),"-CAcreateserial","-days","1","-copy_extensions","copy","-out",file("unused.pem"));
    // A separate signed leaf with explicit IP SAN.
    openssl("req","-newkey","rsa:2048","-nodes","-subj","/CN=127.0.0.1","-addext","subjectAltName=IP:127.0.0.1","-keyout",file("server.key"),"-out",file("server.csr"));
    openssl("x509","-req","-in",file("server.csr"),"-CA",file("ca.pem"),"-CAkey",file("ca.key"),"-CAserial",file("ca.srl"),"-days","1","-copy_extensions","copy","-out",file("server.pem"));
    const store=authority=new LocalAuthority(file("state.db"));store.register("operator");store.register("device");
    let now=1000,seq=0,rid=10;
    server=localHost(new Cloud(store,store,()=>now,false,false,store),readFileSync(file("server.key")),readFileSync(file("server.pem")));
    const port=await listenLocal(server,0),ca=readFileSync(file("ca.pem"));
    const send=(path:string,value:unknown,token:string,trust:Buffer|undefined=ca,servername?:string)=>new Promise<{status:number,body:any}>((resolve,reject)=>{
      const body=encode(value);
      const req=httpsRequest({hostname:"127.0.0.1",port,path,method:"POST",ca:trust,servername,rejectUnauthorized:true,agent:false,headers:{"content-type":"application/json","content-length":body.length,authorization:"Bearer "+token}},res=>{
        const chunks:Buffer[]=[];res.on("data",c=>chunks.push(c));res.on("end",()=>{const raw=Buffer.concat(chunks);resolve({status:res.statusCode!,body:raw.length?parse(raw):null});});res.on("error",reject);
      });req.setTimeout(5000,()=>req.destroy(Error("timeout")));req.on("error",reject);req.end(body);
    });
    await assert.rejects(send("/mcp",init,OPERATOR_TOKEN,Buffer.from("invalid CA")));
    await assert.rejects(send("/mcp",init,OPERATOR_TOKEN,ca,"wrong.invalid"));
    assert.equal((await send("/mcp",init,DEVICE_TOKEN)).status,403);
    assert.equal((await send("/mcp",init,OPERATOR_TOKEN)).body.result.protocolVersion,"2025-06-18");
    assert.equal((await send("/mcp",initialized,OPERATOR_TOKEN)).status,202);
    const call=async(name:string,args:object)=>(await send("/mcp",rpc(++rid,"tools/call",{name,arguments:args}),OPERATOR_TOKEN)).body;
    const device=async(route:Route,payload:unknown)=>{
      const r=await send("/v2/agent/"+route,{protocol_version:VERSION,request_id:"d"+ ++seq,agent_id:"device-a",deadline:now+30000,payload},DEVICE_TOKEN);
      assert.equal(r.status,200,JSON.stringify(r.body));return r.body.payload;
    };
    const list=(await send("/mcp",rpc(++rid,"tools/list"),OPERATOR_TOKEN)).body.result.tools;
    assert.equal(list.some((t:{name:string})=>t.name==="llmd.terminal_open_live"),false);
    const kinds=["terminal_open","terminal_write","terminal_read","terminal_resize","terminal_close"];
    const hb=()=>device("heartbeat",{capabilities:kinds,accepting:true});
    await hb();assert.deepEqual(await device("claim",{limit:1}),{jobs:[]});
    const common=(j:string)=>({agent_id:"device-a",job_id:j,request_id:"req-"+j,deadline:now+30000});
    const open={profile_id:"personal-shell",rows:24,cols:80,ttl_ms:30000};
    assert.ok((await call("llmd.terminal_open",{...common("bad"),...open,ttl_ms:30001})).result.isError);
    assert.ok((await call("llmd.terminal_write",{...common("early"),session_id:"sess",write_id:"write-fixed",data:{encoding:"hex",data:FIXED_WRITE}})).result.isError);
    const cases=[
      ["terminal_open",open,{kind:"terminal_opened",payload:{session_id:"sess",expires_at:31000}}],
      ["terminal_write",{session_id:"sess",write_id:"write-fixed",data:{encoding:"hex",data:FIXED_WRITE}},{kind:"terminal_written",payload:{session_id:"sess",write_id:"write-fixed",bytes:FIXED_WRITE.length/2}}],
      ["terminal_read",{session_id:"sess",cursor:0,max_bytes:256},{kind:"terminal_read",payload:{cursor:0,next_cursor:9,data:{encoding:"hex",data:"0a4c4c4d445f4f4b0a"},eof:false}}],
      ["terminal_resize",{session_id:"sess",rows:30,cols:90},{kind:"terminal_resized",payload:{session_id:"sess",rows:30,cols:90}}],
      ["terminal_close",{session_id:"sess"},{kind:"terminal_closed",payload:{session_id:"sess",state:"stopped_verified"}}]
    ] as const;
    for(const [kind,args,value] of cases){
      const job=kind;
      if(kind==="terminal_write")assert.ok((await call("llmd."+kind,{...common("wrong"),...args,data:{encoding:"hex",data:"61"}})).result.isError);
      const queued=await call("llmd."+kind,{...common(job),...args});
      assert.deepEqual(queued.result.structuredContent,{job_id:job});
      const lookup=()=>call("llmd.job.result",{agent_id:"device-a",job_id:job});
      assert.equal((await lookup()).result.structuredContent.status,"pending");
      const {jobs:[j]}=await device("claim",{limit:1});assert.equal(j.request.job_id,job);assert.deepEqual(j.request.operation,{kind,payload:args});
      await device("events",{job_id:job,lease:j.lease,seq:1,timestamp:now,body:{kind:"state",payload:"running"}});
      const completion={job_id:job,lease:j.lease,timestamp:now,body:{status:"succeeded",value}};
      await device("complete",completion);
      assert.deepEqual((await lookup()).result.structuredContent.completion,completion);
      assert.deepEqual(await device("claim",{limit:1}),{jobs:[]});
    }
    assert.equal((await store.read("device-a")).data.jobs.length,5);
    assert.ok((await call("llmd.terminal_open",{...common("again"),...open})).result.isError);
    await shutdown(server);server=undefined;store.close();authority=undefined;
    const restarted=authority=new LocalAuthority(file("state.db"));restarted.register("operator");restarted.register("device");
    assert.equal((await restarted.read("device-a")).data.jobs.length,5);
    const cloud=new Cloud(restarted,restarted,()=>now,false,false,restarted);
    await assert.rejects(cloud.mcp(OPERATOR_TOKEN,encode({name:"llmd.terminal_open",args:{...common("again"),...open}})));
  }finally{if(server)await shutdown(server);authority?.close();rmSync(dir,{recursive:true,force:true});}
});
test("SQLite commit-time operator and device generation fence rejects pre-CAS revocation",async()=>{
  for(const role of ["operator","device"] as const){
    const dir=mkdtempSync(join(tmpdir(),"llmd-fence-"));
    class Interleave extends LocalAuthority{
      armed=false;
      override async casFenced(agent:string,rev:number,next:Snapshot,authority:{operator:string,device:string}){
        if(this.armed){this.armed=false;this.revoke(role);}
        return super.casFenced(agent,rev,next,authority);
      }
    }
    const store=new Interleave(join(dir,"state.db"));
    try{
      store.register("operator");store.register("device");
      const cloud=new Cloud(store,store,()=>1000,false,false,store);
      const raw=encode({name:"llmd.terminal_open",args:{agent_id:"device-a",job_id:"open",request_id:"req",deadline:31000,profile_id:"personal-shell",rows:24,cols:80,ttl_ms:30000}});
      store.armed=true;
      await assert.rejects(cloud.mcp(OPERATOR_TOKEN,raw));
      assert.equal((await store.read("device-a")).rev,0);
    }finally{store.close();rmSync(dir,{recursive:true,force:true});}
  }
});

test("S6 queued claim cannot commit after either authoritative generation is revoked",async()=>{
  for(const role of ["operator","device"] as const){
    const dir=mkdtempSync(join(tmpdir(),"llmd-claim-fence-"));
    class Interleave extends LocalAuthority{
      armed=false;
      override async casFenced(agent:string,rev:number,next:Snapshot,authority:{operator:string,device:string}){
        if(this.armed){this.armed=false;this.revoke(role);}
        return super.casFenced(agent,rev,next,authority);
      }
    }
    const store=new Interleave(join(dir,"state.db"));
    try{
      store.register("operator");store.register("device");
      const cloud=new Cloud(store,store,()=>1000,false,false,store);
      const device=(route:Route,request_id:string,payload:unknown)=>cloud.device("POST","/v2/agent/"+route,DEVICE_TOKEN,encode({protocol_version:VERSION,request_id,agent_id:"device-a",deadline:31000,payload}));
      assert.equal((await device("heartbeat","hb",{capabilities:["terminal_open","terminal_close"],accepting:true})).status,200);
      await cloud.mcp(OPERATOR_TOKEN,encode({name:"llmd.terminal_open",args:{agent_id:"device-a",job_id:"open",request_id:"req",deadline:31000,profile_id:"personal-shell",rows:24,cols:80,ttl_ms:30000}}));
      const before=await store.read("device-a");
      assert.equal(before.data.jobs[0].state,"queued");
      store.armed=true;
      assert.equal((await device("claim","claim",{limit:1})).status,401);
      assert.deepEqual(await store.read("device-a"),before);
      assert.equal((await device("claim","claim",{limit:1})).status,401);
      assert.deepEqual(await store.read("device-a"),before);
    }finally{store.close();rmSync(dir,{recursive:true,force:true});}
  }
});
