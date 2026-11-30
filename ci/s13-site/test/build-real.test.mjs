import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
const cwd=fileURLToPath(new URL('../',import.meta.url));
test('exact deterministic full and compatibility ESM bundles',()=>{
 for(const [mode,path] of [['--full','bundle.mjs'],['--compat','compat-bundle.mjs']]){
  execFileSync(process.execPath,['build.mjs',mode],{cwd});
  const a=readFileSync(cwd+path), m=readFileSync(cwd+path+'.manifest.json');
  assert.equal(JSON.parse(m).sha256,createHash('sha256').update(a).digest('hex'));
  execFileSync(process.execPath,['build.mjs',mode],{cwd});
  assert.deepEqual(readFileSync(cwd+path),a);
  assert.deepEqual(readFileSync(cwd+path+'.manifest.json'),m);
  if(mode==='--compat')assert.ok(!a.toString().includes('fixed-real-v1'));
 }
});
