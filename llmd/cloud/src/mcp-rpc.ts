import {Cloud} from "./cloud.ts";
import {Fault,decode,encode,fields,fail,bytes} from "./wire.ts";
import type {Principal} from "./queue.ts";

const VERSION="2025-06-18";
type RpcId=string|number|null;
type RpcReply={status:number,body:Uint8Array};
function error(id:RpcId,code:number,message:string):RpcReply{
  return {status:200,body:encode({jsonrpc:"2.0",id,error:{code,message}})};
}
const noReply=():RpcReply=>({status:202,body:new Uint8Array()});
function object(v:unknown):Record<string,unknown>{
  if(v===null||typeof v!=="object"||Array.isArray(v))fail();
  return v as Record<string,unknown>;
}
function emptyParams(v:unknown){if(v!==undefined)fields(v);}
export class McpRpc {
  // Local single-operator endpoint. Lifecycle is tied to the authenticated
  // immutable principal object, not a caller-selected actor or session ID.
  private phases=new WeakMap<Principal,"initializing"|"ready">();
  constructor(private readonly cloud:Cloud){}
  async handle(token:string,raw:Uint8Array):Promise<RpcReply>{
    let principal:Principal;
    try{principal=this.cloud.operator(token);}catch(e){
      return {status:e instanceof Fault&&e.code==="forbidden"?403:401,body:encode({error:"unauthorized"})};
    }
    let decoded:unknown;
    try{decoded=decode(raw);}catch{return error(null,-32700,"Parse error");}
    let o:Record<string,unknown>,id:RpcId=null,notification=false;
    try{
      o=object(decoded);
      if(Object.keys(o).some(k=>!["jsonrpc","id","method","params"].includes(k))||o.jsonrpc!=="2.0"||typeof o.method!=="string")fail();
      notification=!Object.hasOwn(o,"id");
      if(!notification){
        const v=o.id;
        if(!((typeof v==="string"&&bytes(v)<=256)||(typeof v==="number"&&Number.isSafeInteger(v)&&v>=0)))fail();
        id=v;
      }
    }catch{return error(null,-32600,"Invalid Request");}
    const ok=(result:unknown):RpcReply=>({status:200,body:encode({jsonrpc:"2.0",id,result})});
    try{
      if(o.method==="initialize"){
        if(notification)return noReply();
        if(this.phases.has(principal))return error(id,-32600,"Already initialized");
        const p=fields(o.params,"protocolVersion","capabilities","clientInfo");
        if(typeof p.protocolVersion!=="string"||bytes(p.protocolVersion)>64)fail();
        object(p.capabilities);
        const ci=object(p.clientInfo);
        if(typeof ci.name!=="string"||typeof ci.version!=="string"||bytes(ci.name)>256||bytes(ci.version)>128)fail();
        this.phases.set(principal,"initializing");
        return ok({protocolVersion:VERSION,capabilities:{tools:{}},serverInfo:{name:"llmd-local",version:"0.1.0"}});
      }
      if(o.method==="notifications/initialized"){
        if(!notification)return error(id,-32600,"Expected notification");
        emptyParams(o.params);
        if(this.phases.get(principal)==="initializing")this.phases.set(principal,"ready");
        return noReply();
      }
      // No effectful notification or batch; every tool invocation has an ID.
      if(notification)return noReply();
      if(this.phases.get(principal)!=="ready")return error(id,-32002,"Not initialized");
      if(o.method==="ping"){emptyParams(o.params);return ok({});}
      if(o.method==="tools/list"){
        emptyParams(o.params);this.cloud.operator(token);
        return ok({tools:this.cloud.tools()});
      }
      if(o.method!=="tools/call")return error(id,-32601,"Method not found");
      const p=fields(o.params,"name","arguments");
      if(typeof p.name!=="string")fail();
      object(p.arguments);
      if(!this.cloud.tools().some(t=>t.name===p.name))return error(id,-32602,"Unknown tool");
      try{
        const result=await this.cloud.mcp(token,encode({name:p.name,args:p.arguments}));
        return ok({content:[{type:"text",text:JSON.stringify(result)}],structuredContent:result});
      }catch(e){
        const code=e instanceof Fault?e.code:"internal";
        return ok({isError:true,content:[{type:"text",text:code}]});
      }
    }catch{return notification?noReply():error(id,-32602,"Invalid params");}
  }
}
