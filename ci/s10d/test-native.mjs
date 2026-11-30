import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import compat from './compat-bundle.mjs';
import {decodeNative} from './native-json.mjs';
const enc=new TextEncoder();
const endpoint='https://fixture.invalid/mcp';
const fixture={jsonrpc:'2.0',id:1,method:'tools/call',params:{name:'ping',arguments:{},_meta:{progress:-0.5,exp:1e-4,list:['x',-3,0.2]}}};
const msg=(name='ping',args={},id=1)=>({jsonrpc:'2.0',id,method:'tools/call',params:{name,arguments:args}});
async function send(w,input,env={},options={}){
  const headers={'content-type':'application/json; charset=UTF-8',...options.headers};
  const body=typeof input==='string'||input instanceof Uint8Array||input instanceof ReadableStream?input:JSON.stringify(input);
  const request=new Request(options.url||endpoint,{method:'POST',headers,body,...(body instanceof ReadableStream?{duplex:'half'}:{})});
  return w.fetch(request,env);
}
const json=async(w,input,env,opts)=>(await send(w,input,env,opts)).json();
const code=async(w,input,env,opts)=>(await json(w,input,env,opts)).error?.code;
test('compat output ESM physically baseline only; metadata regression and registry',async()=>{
  const artifact=readFileSync(new URL('./compat-bundle.mjs',import.meta.url),'utf8');
  for(const s of ['adapter.mjs','initializer.mjs','revocation.mjs','src/wire.ts','llmd_initialize','llmd_revoke','LLMD_QUEUE_ENABLED','synthetic-owner'])assert.ok(!artifact.includes(s),s);
  const env={LLMD_INIT_ENABLED:'true',LLMD_QUEUE_ENABLED:'true',LLMD_REVOKE_ENABLED:'true',DB:{prepare(){throw Error('unexpected DB');}}};
  assert.equal((await json(compat,fixture,env)).result.content[0].text,'pong');
  for(const method of ['server/discover','initialize','tools/list']){
    const r=await json(compat,{jsonrpc:'2.0',id:1,method,params:{_meta:{progress:-0.5}}},env);
    assert.ok(r.result);
    if(method==='tools/list')assert.deepEqual(r.result.tools.map(x=>x.name).sort(),['d1_synthetic_probe','owner_identity_probe','ping','server_info']);
    if(method==='initialize')assert.equal(r.result.serverInfo.version,'1.0.0');
  }
  for(const name of ['ping','server_info','owner_identity_probe','d1_synthetic_probe']){
    const v=msg(name);delete v.params.arguments;
    assert.ok((await json(compat,v)).result); // probes without identity return tool error, not DB access
    assert.equal(await code(compat,msg(name,{unexpected:1})), -32602);
  }
  assert.equal(await code(compat,msg('llmd_initialize'),env),-32602);
  assert.equal((await send(compat,'{}',env,{url:'https://fixture.invalid/v2/agent/claim'})).status,404);
});
test('native ID, notifications and malformed inputs cannot dispatch',async()=>{
  let touched=0;const env={DB:{prepare(){touched++;throw Error('unexpected DB');}}};
  const opts={headers:{'oai-authenticated-user-id':'synthetic-owner'}};
  for(const id of [0,-5,Number.MAX_SAFE_INTEGER,-Number.MAX_SAFE_INTEGER,'','é😀','x'.repeat(4096)])
    assert.equal((await json(compat,msg('ping',{},id))).id,id);
  for(const token of ['null','true','{}','[]','9007199254740992','9007199254740991.1','1.0000000000000001','1e0','-0','0.5'])
    assert.equal(await code(compat,JSON.stringify(msg('d1_synthetic_probe')).replace('"id":1','"id":'+token),env,opts),-32600);
  assert.equal(await code(compat,msg('ping',{},'x'.repeat(4097))),-32600);
  for(const method of ['tools/list','tools/call','notifications/initialized','initialize','server/discover']){
    const v={jsonrpc:'2.0',method,params:{name:'d1_synthetic_probe',arguments:{}}};
    const r=await send(compat,v,env,opts);assert.equal(r.status,202);assert.equal(await r.text(),'');
  }
  assert.equal(touched,0);
  assert.equal(await code(compat,{...fixture,params:{...fixture.params,_meta:[]}}),-32602);
  assert.equal(await code(compat,{...fixture,params:{...fixture.params,_meta:null}}),-32602);
  assert.equal(await code(compat,{jsonrpc:'2.0',id:1,method:'no-such-method'}),-32601);
  assert.equal(await code(compat,{jsonrpc:'1.0',id:1,method:'tools/list'}),-32600);
});
test('bounded JSON, escaped duplicates, depth, real bytes and route',async()=>{
  for(const input of ['[','{}x','{"a":1,"\\u0061":2}','{"params":{"_meta":{"a":1,"\\u0061":2}}}','{"params":{"arguments":{"a":1,"\\u0061":2}}}','"\\ud800"','{"a":1e999}',new Uint8Array([0xc3,0x28])])
    assert.equal(await code(compat,input),-32700);
  const deep=n=>'['.repeat(n)+'0'+']'.repeat(n);
  assert.doesNotThrow(()=>decodeNative(enc.encode(deep(64))));
  assert.throws(()=>decodeNative(enc.encode(deep(65))));
  const s=JSON.stringify(fixture),pad=s+' '.repeat(65536-enc.encode(s).length);
  assert.equal((await send(compat,pad)).status,200);
  const chunked=v=>new ReadableStream({start(c){const b=enc.encode(v);c.enqueue(b.slice(0,32768));c.enqueue(b.slice(32768));c.close();}});
  assert.equal((await send(compat,chunked(pad))).status,200);
  assert.equal(await code(compat,chunked(pad+' ')),-32700);
  assert.equal(await code(compat,chunked(pad+' '),{}, {headers:{'content-length':'1'}}),-32700);
  assert.equal(await code(compat,s,{}, {headers:{'content-length':'1'}}),-32700);
  assert.equal((await send(compat,s,{}, {headers:{'content-type':'text/plain'}})).status,415);
  assert.equal((await send(compat,s,{}, {url:endpoint+'?x=1'})).status,404);
  assert.equal((await compat.fetch(new Request(endpoint))).status,405);
});
