// One job per process, fixture-only. Invoke only under reviewed D06 containment.
import { createHash } from 'node:crypto';
import { inflateSync, crc32 } from 'node:zlib';
import { pathToFileURL } from 'node:url';

export const LIMIT = Object.freeze({ input: 65536, reply: 3*1024*1024,
  png: 1024*1024, dom: 16384, steps: 16, timeout: 15000 });
const bytes = s => Buffer.byteLength(s, 'utf8');
class Failure extends Error {
  constructor(code) { super(code); this.code = code; }
}
const fail = code => { throw new Failure(code); };
const exact = (o, keys) => o !== null && typeof o === 'object' &&
  !Array.isArray(o) && Object.keys(o).length === keys.length &&
  keys.every(k => Object.hasOwn(o,k));

export function fixtureOrigin(value) {
  if (typeof value !== 'string' || /\s/.test(value) || !/^http:\/\/127\.0\.0\.1:[1-9][0-9]{3,4}$/.test(value)) fail('forbidden');
  const port = Number(value.split(':').at(-1));
  if (port < 1024 || port > 65535) fail('forbidden');
  return value;
}
export function permits(origin, url) {
  if (typeof url !== 'string' || bytes(url) > 2048 || !url.startsWith(origin)) return false;
  const path = url.slice(origin.length);
  return path.startsWith('/') && !/[^A-Za-z0-9/_.~-]/.test(path) && !path.includes('//') &&
    !path.split('/').some(s => s === '.' || s === '..');
}
const selectorOK = s => typeof s === 'string' && bytes(s) > 0 &&
  bytes(s) <= 512 && !s.includes('\0');

export function validate(job, origin) {
  if (!exact(job,['timeout_ms','actions']) || !Number.isInteger(job.timeout_ms) ||
      job.timeout_ms < 1 || job.timeout_ms > LIMIT.timeout ||
      !Array.isArray(job.actions) || !job.actions.length ||
      job.actions.length > LIMIT.steps || job.actions[0]?.kind !== 'navigate') fail('invalid_request');
  let shots = 0;
  for (const a of job.actions) {
    switch(a?.kind) {
      case 'navigate':
        if (!exact(a,['kind','url'])) fail('invalid_request');
        if (!permits(origin,a.url)) fail('forbidden');
        break;
      case 'inspect':
      case 'screenshot':
        if (!exact(a,['kind'])) fail('invalid_request');
        if (a.kind === 'screenshot' && ++shots > 2) fail('quota_exceeded');
        break;
      case 'click':
      case 'fill':
        if (!exact(a,a.kind === 'fill' ? ['kind','selector','text'] : ['kind','selector']) ||
            !selectorOK(a.selector)) fail('invalid_request');
        if (a.kind === 'fill' && (typeof a.text !== 'string' ||
            bytes(a.text) > 4096 || a.text.includes('\0'))) fail('quota_exceeded');
        break;
      default: fail('invalid_request');
    }
  }
}

export function artifact(buf) {
  if (!Buffer.isBuffer(buf) || buf.length > LIMIT.png) fail('quota_exceeded');
  if (buf.length < 33 || buf.subarray(0,8).toString('hex') !== '89504e470d0a1a0a' ||
      buf.readUInt32BE(8) !== 13 || buf.toString('ascii',12,16) !== 'IHDR' ||
      buf.readUInt32BE(16) !== 800 || buf.readUInt32BE(20) !== 600) fail('internal');
  // Only non-interlaced 8-bit RGB/RGBA Chromium screenshots.
  const color=buf[25];
  if(buf[24]!==8 || ![2,6].includes(color) || buf[26]!==0 || buf[27]!==0 || buf[28]!==0) fail('internal');
  const parts=[]; let pos=8, ended=false, seenIDAT=false;
  while(pos+12<=buf.length) {
    const n=buf.readUInt32BE(pos), kind=buf.toString('ascii',pos+4,pos+8);
    if(n>buf.length-pos-12) fail('internal');
    if(crc32(buf.subarray(pos+4,pos+8+n))!==buf.readUInt32BE(pos+8+n)) fail('internal');
    if(kind==='IHDR') {if(pos!==8 || n!==13) fail('internal');}
    else if(kind==='IDAT') {parts.push(buf.subarray(pos+8,pos+8+n));seenIDAT=true;}
    else if(kind==='IEND') {if(n!==0 || !seenIDAT || pos+12!==buf.length) fail('internal');ended=true;break;}
    else if(seenIDAT || !['sRGB','gAMA','cHRM','pHYs'].includes(kind)) fail('internal');
    pos+=12+n;
  }
  if(!ended) fail('internal');
  const stride=800*(color===2?3:4)+1, size=stride*600;
  let decoded;
  try {decoded=inflateSync(Buffer.concat(parts),{maxOutputLength:size});}
  catch {fail('internal');}
  if(decoded.length!==size) fail('internal');
  for(let i=0;i<size;i+=stride) if(decoded[i]>4) fail('internal');
  return {kind:'png', base64:buf.toString('base64'), sha256:createHash('sha256').update(buf).digest('hex'),
    bytes:buf.length,width:800,height:600};
}

// Fixed page function. Never evaluate caller-provided JavaScript or return
// HTML/attributes/cookies. Bound visited nodes as well as UTF-8 output.
function domSnapshot(limit) {
  const root = document.body;
  if (!root) return {kind:'dom',text:'',truncated:false};
  const walk = document.createTreeWalker(root, NodeFilter.SHOW_ALL);
  const encoder = new TextEncoder();
  let text = '', used = 0, count = 0;
  while (walk.nextNode()) {
    if (++count > 4096) return {kind:'dom',text,truncated:true};
    const node = walk.currentNode;
    if (node.nodeType !== Node.TEXT_NODE || node.parentElement?.closest('script,style,template,noscript')) continue;
    const value = node.data;
    // Bound per-node substring before encoding; iterate code points.
    const remaining = limit - used;
    const prefix = value.slice(0, remaining + 1);
    for (const original of prefix) {
      const cp = original.codePointAt(0);
      const ch = cp >= 0xd800 && cp <= 0xdfff ? '\uFFFD' : original;
      const n = encoder.encode(ch).length;
      if (used+n > limit) return {kind:'dom',text,truncated:true};
      text += ch; used += n;
    }
    if (prefix.length < value.length) return {kind:'dom',text,truncated:true};
  }
  return {kind:'dom',text,truncated:false};
}

export async function run(job, origin, chromium) {
  let browser, context, result;
  let denied = false;
  let popup = false;
  let routeError = null;
  try {
    fixtureOrigin(origin);
    validate(job,origin);
    const end = performance.now() + job.timeout_ms;
    const remaining = () => {
      const ms = Math.floor(end-performance.now());
      if (ms <= 0) fail('timed_out');
      return ms;
    };
    // Playwright launch creates a temporary Chromium profile. D06 must
    // provide a private TMPDIR/HOME and mandatory OS-level egress isolation.
    browser = await chromium.launch({headless:true,chromiumSandbox:true,timeout:remaining()});
    context = await browser.newContext({viewport:{width:800,height:600},
      deviceScaleFactor:1,serviceWorkers:'block',acceptDownloads:false,permissions:[]});
    const page = await context.newPage();
    context.on('page', p => { if(p !== page) { popup = true; void p.close().catch(()=>{}); } });
    await context.routeWebSocket('**/*', async ws => { denied = true; await ws.close(); });
    await context.route('**/*', async route => {
      let response;
      try {
        const req = route.request();
        if (!permits(origin,req.url()) || !['GET','HEAD'].includes(req.method())) {
          denied = true; await route.abort(); return;
        }
        // Do not follow redirects: route.continue() alone is not a redirect
        // security boundary. Fixture response bodies require D06 memory caps.
        response = await route.fetch({maxRedirects:0,maxRetries:0,timeout:remaining()});
        if (response.status() >= 300 && response.status() < 400) {
          denied = true; await route.abort(); return;
        }
        await route.fulfill({response});
      } catch (error) {
        routeError = error instanceof Failure ? error.code :
          error?.name === 'TimeoutError' ? 'timed_out' : 'unavailable';
        await route.abort().catch(()=>{});
      } finally {
        if (response) await response.dispose().catch(()=>{});
      }
    });
    const observations = [];
    for (const a of job.actions) {
      const timeout = remaining();
      if (a.kind === 'navigate') {
        const response = await page.goto(a.url,{waitUntil:'load',timeout});
        if (denied) fail('forbidden');
        if (!response || !response.ok() || page.url() !== a.url) fail('unavailable');
        observations.push({kind:'navigated',url:page.url()});
      } else {
        if (!permits(origin,page.url())) fail('forbidden');
        switch(a.kind) {
          case 'inspect': observations.push(await page.evaluate(domSnapshot,LIMIT.dom)); break;
          case 'screenshot':
            observations.push(artifact(await page.screenshot({type:'png',fullPage:false,timeout}))); break;
          case 'click':
            await page.locator('css='+a.selector).click({timeout});
            observations.push({kind:'clicked'}); break;
          case 'fill':
            await page.locator('css='+a.selector).fill(a.text,{timeout});
            observations.push({kind:'filled'}); break;
        }
      }
      if (denied || popup || !permits(origin,page.url())) fail('forbidden');
      if (routeError) fail(routeError);
      remaining();
    }
    result = {status:'ok',observations};
  } catch(error) {
    const code = denied || popup ? 'forbidden' : routeError || (error instanceof Failure ? error.code :
      error?.name === 'TimeoutError' ? 'timed_out' : 'unavailable');
    result = {status:'error',code};
  } finally {
    // No result is successful if cleanup errors. D06 independently verifies
    // the process tree and kills it on a hard timeout or cancellation.
    try { if(context) await context.close(); } catch { result={status:'error',code:'unknown_outcome'}; }
    try { if(browser) await browser.close(); } catch { result={status:'error',code:'unknown_outcome'}; }
  }
  if (denied || popup) {
    if (result.code !== 'unknown_outcome') result={status:'error',code:'forbidden'};
  }
  if (routeError && result.status === 'ok') result={status:'error',code:routeError};
  return result;
}

async function main() {
  let result;
  try {
    const origin = fixtureOrigin(process.env.LLMD_FIXTURE_ORIGIN);
    const chunks = []; let count = 0;
    for await (const chunk of process.stdin) {
      count += chunk.length;
      if (count > LIMIT.input) fail('quota_exceeded');
      chunks.push(chunk);
    }
    const job = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
    validate(job,origin);
    const {chromium} = await import('playwright');
    result = await run(job,origin,chromium);
  } catch(error) {
    result={status:'error',code:error instanceof Failure ? error.code :
      error instanceof SyntaxError || error instanceof TypeError ? 'invalid_request' : 'unavailable'};
  }
  let encoded=JSON.stringify(result);
  if (bytes(encoded)>LIMIT.reply) encoded=JSON.stringify({status:'error',code:'quota_exceeded'});
  process.stdout.write(encoded);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}
