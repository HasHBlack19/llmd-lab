import base from './base-worker.mjs';
import {decodeNative,MAX_JSON} from './native-json.mjs';
const encoder=new TextEncoder();
const baseline=new Set(['ping','server_info','owner_identity_probe','d1_synthetic_probe']);
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const has=(v,k)=>Object.hasOwn(v,k);
const noStore={'cache-control':'no-store'};
const mime=req=>/^application\/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?\s*$/i.test(req.headers.get('content-type')||'');
const reject=(status=404)=>new Response(null,{status,headers:noStore});
function serialize(id,value,status=200){
  const text=JSON.stringify({jsonrpc:'2.0',id,...value});
  if(encoder.encode(text).length>MAX_JSON)throw Error('response quota');
  return new Response(text,{status,headers:{...noStore,'content-type':'application/json; charset=utf-8'}});
}
const error=(id,code,message,status=200)=>serialize(id,{error:{code,message}},status);
const toolError=id=>serialize(id,{result:{content:[{type:'text',text:'Tool execution rejected or unavailable'}],isError:true}});
async function readBounded(req){
  const declared=req.headers.get('content-length');
  if(declared!==null&&(!/^\d+$/.test(declared)||Number(declared)>MAX_JSON))throw Error('size');
  if(!req.body)throw Error('body');
  const reader=req.body.getReader(),out=new Uint8Array(MAX_JSON);
  let len=0;
  try{
    for(;;){
      const {done,value}=await reader.read();if(done)break;
      if(len+value.byteLength>MAX_JSON){void reader.cancel().catch(()=>{});throw Error('size');}
      out.set(value,len);len+=value.byteLength;
    }
  }finally{reader.releaseLock();}
  if(declared!==null&&Number(declared)!==len)throw Error('length mismatch');
  return out.subarray(0,len);
}
function validId(id,token){
  // Signed, canonical safe integer IDs; no rounding, exponent aliases or -0.
  // Empty string is legal. 4096 UTF-8 bytes leaves room for escaped error replies.
  if(typeof id==='string')return encoder.encode(id).length<=4096;
  return typeof id==='number'&&Number.isSafeInteger(id)&&/^(?:0|-?[1-9][0-9]*)$/.test(token);
}
async function callBase(req,env,msg){
  // Delegate only a validated request, not the untrusted metadata/envelope.
  const headers=new Headers(req.headers);
  headers.delete('content-length');headers.delete('content-encoding');
  headers.set('content-type','application/json');
  const response=await base.fetch(new Request(req.url,{method:'POST',headers,body:JSON.stringify(msg)}),env);
  const payload=await response.json();
  if(!object(payload)||!has(payload,'result'))throw Error('baseline response');
  return payload.result;
}
export function createNativeWorker(extension){
  return {async fetch(req,env={}){
    const u=new URL(req.url);
    if(u.pathname==='/'){
      if(req.method!=='GET'||u.search||req.url.includes('?'))return reject();
      return base.fetch(req,env);
    }
    if(u.pathname!=='/mcp'){
      return extension?.device?extension.device(req,env):reject();
    }
    if(u.search||req.url.includes('?'))return reject();
    if(req.method!=='POST')return reject(405);
    if(!mime(req))return reject(415);
    let parsed;
    try{parsed=decodeNative(await readBounded(req));}
    catch{return error(null,-32700,'Parse error',400);}
    const {msg,idToken,argumentsToken}=parsed;
    if(!object(msg)||msg.jsonrpc!=='2.0'||typeof msg.method!=='string'||!msg.method||
       has(msg,'result')||has(msg,'error'))return error(null,-32600,'Invalid request',400);
    // Missing ID is always non-dispatching, even for malformed call/list params.
    if(!has(msg,'id'))return reject(202);
    if(!validId(msg.id,idToken))return error(null,-32600,'Invalid request ID',400);
    const id=msg.id,method=msg.method,params=msg.params;
    const invalid=()=>error(id,-32602,'Invalid params');
    if(has(msg,'params')&&!object(params))return invalid();
    if(params&&has(params,'_meta')&&!object(params._meta))return invalid();
    if(method==='notifications/initialized')return error(id,-32600,'Notification must not have an ID',400);
    if(method==='server/discover'||method==='initialize'||method==='tools/list'){
      // Baseline has no pagination; a continuation cursor cannot be honored.
      if(method==='tools/list'&&params&&has(params,'cursor'))return invalid();
      try{
        const result=await callBase(req,env,{jsonrpc:'2.0',id,method});
        if(method==='tools/list'&&extension)result.tools.push(...await extension.tools(req,env));
        return serialize(id,{result});
      }catch{return error(id,-32603,'Internal error');}
    }
    if(method!=='tools/call')return error(id,-32601,'Method not found');
    if(!params||typeof params.name!=='string'||!params.name||
       Object.keys(params).some(k=>!['name','arguments','_meta'].includes(k)))return invalid();
    const name=params.name,args=has(params,'arguments')?params.arguments:Object.create(null);
    if(!object(args))return invalid();
    if(baseline.has(name)){
      if(Object.keys(args).length)return invalid();
      try{
        const result=await callBase(req,env,{jsonrpc:'2.0',id,method,params:{name,arguments:{}}});
        return serialize(id,{result});
      }catch{return toolError(id);}
    }
    if(!extension||!extension.knows(name))return invalid();
    let strictArgs;
    try{strictArgs=extension.validate(name,args,argumentsToken);}
    catch{return invalid();}
    try{
      const result=await extension.call(req,env,name,strictArgs);
      return serialize(id,{result:{content:[{type:'text',text:JSON.stringify(result)}]}});
    }catch{return toolError(id);}
  }};
}
export default createNativeWorker();
