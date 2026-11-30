import {stripTypeScriptTypes} from 'node:module';
import {readFileSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const compat=['base-worker.mjs','native-json.mjs','compat-worker.mjs'];
const cloud=['src/wire.ts','src/queue.ts','src/mcp-tools.ts','src/cloud.ts','src/site.ts'];
const all=[...cloud,'adapter.mjs','initializer.mjs','revocation.mjs',...compat,'worker.mjs'];
const exportsByFile={
'src/wire.ts':['VERSION','MAX_JSON','MAX_ECHO','MAX_OUTPUT','codes','Fault','fail','bytes','unicode','decode','encode','fields','uint','id','bool','choice','dataHex','isTerminal','operation','result','matches','jobRequest','response','routes','capabilities','positive','scoped','scope','request','reply','same','receipt','budget'],
'src/queue.ts':['MAX_RECEIPTS','MAX_JOBS','MAX_EVENTS','MAX_SNAPSHOT_BYTES','RETAINED_LIMITS','COMPLETE_BYTES','RECONCILE_BYTES','FIXTURE_PROFILE','REAL_PROFILE','FIXED_WRITE','empty','MemoryStore','Queue'],
'src/mcp-tools.ts':['mcpTools','terminalCall','storedResult'],
'src/cloud.ts':['FixtureAuth','Cloud'],
'src/site.ts':['deviceDigest','SiteRealFence','RealSite'],
'adapter.mjs':['adapter','fingerprint','config','ownerConfig','primary','authorityValues','authorityGuard','privilegedAllowed','vacant','vacantValues'],
'initializer.mjs':['initialize'],
'revocation.mjs':['revoke'],
'base-worker.mjs':['defaultExport'],
'native-json.mjs':['decodeNative','MAX_JSON'],
'compat-worker.mjs':['createNativeWorker','defaultExport'],
'worker.mjs':['createFullWorker','defaultExport']};
const arg=process.argv[2]||'--full';
if(!['--compat','--full'].includes(arg)||process.argv.length>3)throw Error('usage: node build.mjs [--compat|--full]');
const only=arg==='--compat',files=only?compat:all,entry=only?'compat-worker.mjs':'worker.mjs',output=only?'compat-bundle.mjs':'bundle.mjs';
const hash=v=>createHash('sha256').update(v).digest('hex');
const normalize=(from,p)=>{
  if(!p.startsWith('./')&&!p.startsWith('../'))throw Error('nonlocal import '+p);
  const path=new URL(p,'file:///'+from).pathname.slice(1);
  if(!files.includes(path))throw Error('unexpected runtime import '+path);
  return path;
};
let out='const factories=Object.create(null), cache=Object.create(null);\nfunction requireModule(k){if(cache[k])return cache[k];if(!factories[k])throw Error("unknown module");return cache[k]=factories[k]();}\n';
const hashes={};
for(const f of files){
  let source=readFileSync(new URL(f,import.meta.url),'utf8');hashes[f]=hash(source);
  if(f.endsWith('.ts'))source=stripTypeScriptTypes(source,{mode:'transform'});
  // Pinned site imports d1 types only; Node transform may retain an empty side-effect import.
  source=source.replace(/^import\s+["']\.\/d1\.ts["'];?\s*$/gm,'');
  source=source.replace(/^import\s*\{([^}]+)\}\s*from\s*["']([^"']+)["'];?\s*$/gm,(_,names,path)=>'const {'+names+'}=requireModule('+JSON.stringify(normalize(f,path))+');');
  source=source.replace(/^import\s+(\w+)\s+from\s+["']([^"']+)["'];?\s*$/gm,(_,name,path)=>'const '+name+'=requireModule('+JSON.stringify(normalize(f,path))+').defaultExport;');
  source=source.replace(/^export default /m,'const defaultExport = ').replace(/^export /gm,'');
  if(/^\s*(?:import|export)\s/m.test(source)||/node:crypto/.test(source))throw Error('unsupported module '+f);
  out+='factories['+JSON.stringify(f)+']=()=>{\n'+source+'\nreturn {'+exportsByFile[f].join(',')+'};\n};\n';
}
out+='const worker=requireModule('+JSON.stringify(entry)+').defaultExport;\nexport default worker;\n';
writeFileSync(new URL(output,import.meta.url),out);
writeFileSync(new URL(output+'.manifest.json',import.meta.url),JSON.stringify({node:process.version,entry,inputs:hashes,sha256:hash(out)},null,2)+'\n');
console.log(output,Buffer.byteLength(out),hash(out));
