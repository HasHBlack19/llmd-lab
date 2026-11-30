import test from 'node:test';
import assert from 'node:assert/strict';
import { deflateSync, crc32 } from 'node:zlib';
import { fixtureOrigin, permits, validate, artifact, run } from '../worker.mjs';

const origin='http://127.0.0.1:4321';
const url=origin+'/fixture';
const job=(...actions)=>({timeout_ms:1000,actions:[{kind:'navigate',url},...actions]});
test('canonical local fixture only',()=>{
  assert.equal(fixtureOrigin(origin),origin);
  assert.equal(permits(origin,url),true);
  for(const bad of ['file:///tmp/x','https://example.invalid/','http://localhost:4321/',
    origin+'@evil.invalid/',origin+'0/',origin+'/%2e%2e',origin+'/../a',
    origin+'//a',origin+'/a?x',origin+'/a\n','data:text/html,x']) {
    assert.equal(permits(origin,bad),false,bad);
  }
  assert.throws(()=>fixtureOrigin('http://127.0.0.1:80'));
});
test('typed requests and resource limits',()=>{
  validate(job({kind:'click',selector:'#button'},{kind:'fill',selector:'#input',text:'ok'}),origin);
  assert.throws(()=>validate(job({kind:'click',selector:''}),origin));
  assert.throws(()=>validate(job({kind:'fill',selector:'#input',text:'я'.repeat(2049)}),origin));
  assert.throws(()=>validate(job({kind:'screenshot'},{kind:'screenshot'},{kind:'screenshot'}),origin));
  assert.throws(()=>validate(job({kind:'inspect',script:'alert(1)'}),origin));
  assert.throws(()=>artifact(Buffer.from('not PNG')));
});
function mock({fail=false,closeFail=false}={}) {
  const events=[];
  const page={
    url:()=>url, goto:async()=>({ok:()=>true}),
    evaluate:async()=>({kind:'dom',text:'fixture',truncated:false}),
    locator:()=>({click:async()=>{if(fail)throw new Error('synthetic');events.push('click')},
      fill:async()=>events.push('fill')})
  };
  const context={newPage:async()=>page,on:()=>{},routeWebSocket:async()=>{},
    route:async()=>{},close:async()=>{events.push('context.close');if(closeFail)throw new Error('synthetic')}};
  const chromium={launch:async(opts)=>{assert.equal(opts.chromiumSandbox,true);events.push('launch');
    return {newContext:async(opts)=>{assert.equal(opts.serviceWorkers,'block');events.push('newContext');return context},
      close:async()=>events.push('browser.close')}}};
  return {events,chromium};
}
test('mock click/fill and fresh context, cleanup after each job',async()=>{
  const m=mock();
  const j=job({kind:'click',selector:'#x'},{kind:'fill',selector:'#y',text:'ok'},{kind:'inspect'});
  for(let i=0;i<2;i++) assert.equal((await run(j,origin,m.chromium)).status,'ok');
  assert.deepEqual(m.events,['launch','newContext','click','fill','context.close','browser.close',
    'launch','newContext','click','fill','context.close','browser.close']);
});
test('mock errors clean up, unknown cleanup never succeeds',async()=>{
  const a=mock({fail:true});
  assert.equal((await run(job({kind:'click',selector:'#x'}),origin,a.chromium)).status,'error');
  assert.deepEqual(a.events.slice(-2),['context.close','browser.close']);
  const b=mock({closeFail:true});
  assert.deepEqual(await run(job(),origin,b.chromium),{status:'error',code:'unknown_outcome'});
  assert.equal(b.events.at(-1),'browser.close');
});

test('PNG decode rejects invalid IDAT, trailing bytes and scanline filters',()=>{
  const chunk=(kind,body)=>{
    const head=Buffer.alloc(8);
    head.writeUInt32BE(body.length);head.write(kind,4,'ascii');
    const crc=Buffer.alloc(4);crc.writeUInt32BE(crc32(Buffer.concat([head.subarray(4),body])));
    return Buffer.concat([head,body,crc]);
  };
  const header=Buffer.alloc(13);
  header.writeUInt32BE(800,0);header.writeUInt32BE(600,4);
  header[8]=8;header[9]=2;
  const png=(idat)=>Buffer.concat([Buffer.from('89504e470d0a1a0a','hex'),
    chunk('IHDR',header),chunk('IDAT',idat),chunk('IEND',Buffer.alloc(0))]);
  const rows=Buffer.alloc((800*3+1)*600);
  const valid=png(deflateSync(rows));
  assert.equal(artifact(valid).bytes,valid.length);
  assert.throws(()=>artifact(png(Buffer.from([1,2,3]))));
  assert.throws(()=>artifact(png(deflateSync(Buffer.alloc(20)))));
  rows[0]=5;
  assert.throws(()=>artifact(png(deflateSync(rows))));
  assert.throws(()=>artifact(Buffer.concat([valid,Buffer.from([0])])));
});
