import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import full from './bundle.mjs';
import {createFullWorker} from './worker.mjs';
const identity='synthetic-owner',digest='a'.repeat(64);
const env={DB:{prepare(){throw Error('stub DB must not be used');}},LLMD_OWNER_FINGERPRINT:digest,LLMD_INIT_ENABLED:'false',LLMD_QUEUE_ENABLED:'true',LLMD_REVOKE_ENABLED:'false'};
let calls=0,discovery=0,devices=0,init=0,revoke=0;
const stub=createFullWorker({
  fingerprint:async id=>id===identity?digest:null,
  adapter:()=>({
    async call(id,name,args){calls++;assert.equal(id,identity);assert.equal(name,'llmd_echo');assert.equal(args.deadline,60000);return {accepted:true};},
    async tools(){discovery++;return [{name:'llmd_echo'},{name:'terminal_open'}];},
    async fetch(){devices++;return new Response('stub device');}
  }),
  async privilegedAllowed(){return true;},
  async initialize(){init++;return {inserted:true};},
  async revoke(){revoke++;return {revoked:true};}
});
function req(body,who=identity,url='https://fixture.invalid/mcp'){
  return new Request(url,{method:'POST',headers:{'content-type':'application/json','oai-authenticated-user-id':who},body:typeof body==='string'?body:JSON.stringify(body)});
}
const echo='{"jsonrpc":"2.0","id":-5,"method":"tools/call","params":{"_meta":{"text":"é😀","arguments":{"deadline":6e4},"progress":-0.5},"name":"llmd_echo","argum\\u0065nts":{"agent_id":"a","job_id":"j","request_id":"r","text":"é","deadline":60000}}}';
const call=(name,id=1,args={})=>({jsonrpc:'2.0',id,method:'tools/call',params:{name,arguments:args}});
const read=async(w,body,e=env,who=identity)=>(await w.fetch(req(body,who),e)).json();
test('actual canonical wire decoder receives exact arguments; adapter boundary stub',async()=>{
  const n=calls;
  assert.equal(JSON.parse((await read(stub,echo)).result.content[0].text).accepted,true);
  assert.equal(calls,n+1);
  for(const token of ['6e4','60000.0','-0','0.5','60000.000000000001']){
    const bad=echo.replace('"deadline":60000','"deadline":'+token);
    assert.equal((await read(stub,bad)).error.code,-32602);
  }
  assert.equal((await read(stub,echo.replace('"deadline":60000','"deadline":60000,"\\u0064eadline":60000'))).error.code,-32700);
  assert.equal(calls,n+1);
});
test('notification and invalid ID cannot reach any privileged or discovery handler',async()=>{
  const before=[calls,discovery,devices,init,revoke];
  for(const name of ['llmd_ping','llmd_echo','llmd_system_status','llmd_job_status','llmd_job_cancel','llmd_job_result','llmd_initialize','llmd_revoke','d1_synthetic_probe']){
    const v=call(name);delete v.id;assert.equal((await stub.fetch(req(v),env)).status,202);
    for(const id of [null,{},true,9007199254740992])assert.equal((await read(stub,call(name,id))).error.code,-32600);
  }
  for(const id of [null,undefined]){
    const v={jsonrpc:'2.0',id,method:'tools/list'};
    assert.equal((await stub.fetch(req(v),env)).status,id===null?400:202);
  }
  assert.deepEqual([calls,discovery,devices,init,revoke],before);
});
test('explicit modes, trusted header, no-argument privileged tools, discovery filter',async()=>{
  const before=[calls,init,revoke];
  const listing={jsonrpc:'2.0',id:1,method:'tools/list'};
  assert.equal((await read(stub,listing)).result.tools.length,5);
  assert.equal((await read(stub,listing,env,'wrong')).result.tools.length,4);
  for(const e of [{...env,LLMD_INIT_ENABLED:'true'},{...env,LLMD_REVOKE_ENABLED:undefined},{...env,LLMD_QUEUE_ENABLED:'false'}]){
    assert.equal((await read(stub,listing,e)).result.tools.length,4);
    assert.equal((await read(stub,echo,e)).result.isError,true);
  }
  assert.equal((await read(stub,echo,env,'wrong')).result.isError,true);
  for(const [name,flag] of [['llmd_initialize','LLMD_INIT_ENABLED'],['llmd_revoke','LLMD_REVOKE_ENABLED']]){
    const e={...env,LLMD_QUEUE_ENABLED:'false',[flag]:'true'};
    assert.equal((await read(stub,listing,e)).result.tools.at(-1).name,name);
    assert.equal((await read(stub,call(name,1,{agent:'bad'}),e)).error.code,-32602);
    assert.equal((await read(stub,call(name),e,'wrong')).result.isError,true);
    assert.ok(!(await read(stub,call(name),e)).result.isError);
  }
  assert.deepEqual([calls,init,revoke],[before[0],before[1]+1,before[2]+1]);
});
test('final escaped response cap, full default ESM disabled and route closure',async()=>{
  const oversized=createFullWorker({fingerprint:async()=>digest,adapter:()=>({async call(){return {text:'"'.repeat(33000)};}})});
  const response=await oversized.fetch(req(echo),env);
  const bytes=new Uint8Array(await response.arrayBuffer());assert.ok(bytes.length<=65536);
  assert.equal(JSON.parse(new TextDecoder().decode(bytes)).result.isError,true);
  const disabled={...env,LLMD_QUEUE_ENABLED:'false'};
  const r=await read(full,{jsonrpc:'2.0',id:1,method:'tools/list'},disabled);assert.equal(r.result.tools.length,4);
  assert.equal((await read(full,echo,disabled)).result.isError,true);
  for(const path of ['heartbeat','claim','events','complete','renew','receipt','reconcile']){
    assert.equal((await full.fetch(req('{}',identity,'https://fixture.invalid/v2/agent/'+path),disabled)).status,404);
  }
  for(const path of ['/operator','/initialize','/revoke','/v2/agent/claim?x=1','/v2/agent/terminal']){
    assert.equal((await stub.fetch(req('{}',identity,'https://fixture.invalid'+path),env)).status,404);
  }
  assert.ok(!readFileSync(new URL('./bundle.mjs',import.meta.url),'utf8').includes(identity));
});
