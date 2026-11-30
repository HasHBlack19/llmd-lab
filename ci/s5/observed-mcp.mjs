// Test-only observer around the exact existing Cloud and HTTPS host.
// No direct executor, preloaded jobs, modified replies or real credentials.
import assert from "node:assert/strict";
import {readFileSync, writeFileSync} from "node:fs";
import {join} from "node:path";
import {Cloud} from "./src/llmd/cloud/src/cloud.ts";
import {LocalAuthority} from "./src/llmd/cloud/src/local-authority.ts";
import {localHost, listenLocal, shutdown} from "./src/llmd/cloud/src/local-mcp-host.ts";
const [root,...extra]=process.argv.slice(2);
assert.equal(root,"/var/lib/llmd-astra03/fixture");assert.equal(extra.length,0);
const file=name=>join(root,name);
const authority=new LocalAuthority(file("state.db"));
authority.register("operator");authority.register("device");
const parse=raw=>JSON.parse(Buffer.from(raw).toString("utf8"));
function monotonic(){const n=Number(process.hrtime.bigint());assert(Number.isSafeInteger(n));return n;}
class ObservedCloud extends Cloud {
  async device(method,path,token,raw){
    const response=await super.device(method,path,token,raw);
    if(path==="/v2/agent/complete"&&response.status===200){
      const request=parse(raw),reply=parse(response.body);
      const {data}=await authority.read("device-a");
      const matches=data.receipts.filter(x=>x.rec.original.request_id===request.request_id);
      assert.equal(matches.length,1);assert.equal(matches[0].actor,"actor-a");
      const rec=matches[0].rec;
      assert.deepEqual(rec.original,{...request,payload:{route:"complete",payload:request.payload}});
      assert.deepEqual(rec.reply,{...reply,payload:{route:"complete",payload:reply.payload}});
      assert.deepEqual(reply.payload,{accepted:true});
      console.log("COMMITTED "+JSON.stringify({mono_ns:monotonic(),request,receipt:rec}));
    }
    return response;
  }
}
const cloud=new ObservedCloud(authority,authority,Date.now,false,false,authority);
const server=localHost(cloud,readFileSync(file("leaf.key")),readFileSync(file("leaf.pem")));
const port=await listenLocal(server,0);
console.log("CLOCK "+JSON.stringify({mono_ns:monotonic()}));
writeFileSync(file("ready"),String(port),{flag:"wx",mode:0o600});
let stopping=false;
const stop=()=>{if(stopping)return;stopping=true;void shutdown(server).then(()=>authority.close()).catch(()=>{process.exitCode=1;});};
process.once("SIGINT",stop);process.once("SIGTERM",stop);
