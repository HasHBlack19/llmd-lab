// Run only inside a dedicated unprivileged fixture-only network namespace.
// Requires Playwright Chromium and a functioning Chromium sandbox.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { inflateSync } from 'node:zlib';
import { chromium } from 'playwright';
import { run, LIMIT } from '../worker.mjs';

const html = `<!doctype html><meta charset=utf-8>
<input id="field"><button id="button" onclick="document.querySelector('#result').textContent=document.querySelector('#field').value;localStorage.setItem('fixture','stored')">set</button>
<p id="result"></p><p id="storage"></p>
<script>document.querySelector('#storage').textContent=localStorage.getItem('fixture')||'fresh';</script>`;
test('real isolated loopback browser suite',{timeout:120000},async t=>{
  const server=createServer((req,res)=>{
    res.setHeader('Content-Type','text/html; charset=utf-8');
    if(req.url==='/fixture')res.end(html);
    else if(req.url==='/large')res.end('<p>'+'я'.repeat(20000)+'</p>');
    else if(req.url==='/redirect'){res.writeHead(302,{Location:'http://192.0.2.1/'});res.end();}
    else if(req.url==='/resource')res.end('<img src="http://192.0.2.1/test"><p>blocked</p>');
    else {res.statusCode=404;res.end('missing');}
  });
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  t.after(()=>new Promise(resolve=>server.close(resolve)));
  const origin='http://127.0.0.1:'+server.address().port;
  const exec=(path,actions=[],timeout_ms=15000)=>run({timeout_ms,actions:[{kind:'navigate',url:origin+path},...actions]},origin,chromium);
  await t.test('controlled input, DOM and PNG',async()=>{
    const r=await exec('/fixture',[{kind:'fill',selector:'#field',text:'synthetic'},
      {kind:'click',selector:'#button'},{kind:'inspect'},{kind:'screenshot'}]);
    assert.equal(r.status,'ok',JSON.stringify(r.status==='error'?r:{}));
    assert.match(r.observations[3].text,/synthetic/);
    const a=r.observations[4], data=Buffer.from(a.base64,'base64');
    assert.equal(data.length,a.bytes);
    assert.equal(createHash('sha256').update(data).digest('hex'),a.sha256);
    assert.equal(data.subarray(0,8).toString('hex'),'89504e470d0a1a0a');
    assert.equal(data.readUInt32BE(16),800);assert.equal(data.readUInt32BE(20),600);
    // Parse chunks and decompress IDAT: screenshot is not only a PNG header.
    let pos=8,ended=false;const chunks=[];
    while(pos+12<=data.length){
      const n=data.readUInt32BE(pos), type=data.toString('ascii',pos+4,pos+8);
      assert.ok(pos+12+n<=data.length);
      if(type==='IDAT')chunks.push(data.subarray(pos+8,pos+8+n));
      pos+=12+n;
      if(type==='IEND'){assert.equal(n,0);ended=true;break;}
    }
    assert.ok(ended);assert.equal(pos,data.length);
    assert.ok(inflateSync(Buffer.concat(chunks),{maxOutputLength:800*600*4+600}).length>0);
  });
  await t.test('new profile does not inherit localStorage',async()=>{
    const r=await exec('/fixture',[{kind:'inspect'}]);
    assert.equal(r.status,'ok');assert.match(r.observations[1].text,/fresh/);
    assert.doesNotMatch(r.observations[1].text,/stored/);
  });
  await t.test('DOM byte cap',async()=>{
    const r=await exec('/large',[{kind:'inspect'}]);
    assert.equal(r.status,'ok');assert.equal(r.observations[1].truncated,true);
    assert.ok(Buffer.byteLength(r.observations[1].text)<=LIMIT.dom);
  });
  await t.test('navigation errors and forbidden destinations',async()=>{
    assert.equal((await exec('/missing')).status,'error');
    assert.equal((await exec('/redirect')).code,'forbidden');
    assert.equal((await exec('/resource')).code,'forbidden');
    assert.equal((await run({timeout_ms:1000,actions:[{kind:'navigate',url:'file:///tmp/x'}]},origin,chromium)).code,'forbidden');
  });
  await t.test('invalid selector and timeout',async()=>{
    assert.equal((await exec('/fixture',[{kind:'click',selector:'['}])).status,'error');
    const r=await exec('/fixture',[{kind:'click',selector:'#absent'}],5000);
    assert.equal(r.code,'timed_out');
  });
});
