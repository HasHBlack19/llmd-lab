// Adapted from pinned D08 v0.1 reference; synthetic v0.2 subset. No platform imports or execution.
export const VERSION = { major: 0, minor: 2 } as const;
export const MAX_JSON = 65536, MAX_ECHO = 4096, MAX_OUTPUT = 16384;
export const codes = ["invalid_request","unsupported_version","unauthorized","forbidden","conflict","expired","quota_exceeded","unavailable","internal","unknown_outcome","cancelled","timed_out"] as const;
export type Code = typeof codes[number];
export class Fault extends Error {
  readonly code: Code;
  constructor(code: Code) { super(code); this.code = code; }
}
export function fail(code: Code = "invalid_request"): never { throw new Fault(code); }
export type TerminalOperation =
  | {kind:"terminal_open",payload:{profile_id:string,rows:number,cols:number,ttl_ms:number}}
  | {kind:"terminal_open_live",payload:{profile_id:string,rows:number,cols:number}}
  | {kind:"terminal_write",payload:{session_id:string,write_id:string,data:Data}}
  | {kind:"terminal_read",payload:{session_id:string,cursor:number,max_bytes:number}}
  | {kind:"terminal_resize",payload:{session_id:string,rows:number,cols:number}}
  | {kind:"terminal_close",payload:{session_id:string}};
export type Data={encoding:"utf8"|"hex",data:string};
export type TerminalResult =
  | {kind:"terminal_opened",payload:{session_id:string,expires_at:number}}
  | {kind:"terminal_opened_live",payload:{session_id:string,policy_end_at:number|null}}
  | {kind:"terminal_written",payload:{session_id:string,write_id:string,bytes:number}}
  | {kind:"terminal_read",payload:{cursor:number,next_cursor:number,data:Data,eof:boolean}}
  | {kind:"terminal_resized",payload:{session_id:string,rows:number,cols:number}}
  | {kind:"terminal_closed",payload:{session_id:string,state:"running"|"stop_requested"|"stopping"|"stopped_verified"|"unknown"}};
export type Kind = "ping" | "echo" | "system.status" | TerminalOperation["kind"];
export type Operation = TerminalOperation | {kind:"ping"} | {kind:"system.status"} | {kind:"echo",payload:{text:string}};
export type Result = TerminalResult | {kind:"pong"} | {kind:"echo",payload:{text:string}} | {kind:"system.status",payload:{accepting:boolean,active_job_limit:1}};
export type State = "queued"|"leased"|"running"|"succeeded"|"failed"|"cancelled"|"timed_out"|"unknown_outcome";
export type JobRequest = {protocol_version:typeof VERSION,request_id:string,agent_id:string,job_id:string,deadline:number,operation:Operation};
export type Response = {protocol_version:typeof VERSION,request_id:string,agent_id:string,job_id:string,outcome:{status:"success",value:Result}|{status:"error",value:{code:Code}}};
export type Lease = {lease_id:string,fencing_token:number,expires_at:number};
export type Chunk = {seq:number,stream:"stdout"|"stderr",text:string,truncated:boolean};
export type Event = {job_id:string,lease:Lease,seq:number,timestamp:number,body:{kind:"state",payload:State}|{kind:"output",payload:Chunk}|{kind:"cancel_observed"}};
export type CompletionBody = {status:"succeeded",value:Result}|{status:"failed",value:{code:Code}}|{status:"cancelled"|"timed_out"|"unknown_outcome"};
export type Completion = {job_id:string,lease:Lease,timestamp:number,body:CompletionBody};
export type Heartbeat = {capabilities:Kind[],accepting:boolean};
export type Claim = {limit:1};

export const bytes = (s:string):number => new TextEncoder().encode(s).length;
export function unicode(s:string):string {
  for (const c of s) { const n = c.codePointAt(0)!; if (n >= 0xd800 && n <= 0xdfff) fail(); }
  return s;
}
// JSON.parse alone loses duplicate keys and rounds fractional/large numbers.
// All v0.1 numeric fields are unsigned integers, so reject non-integer lexemes.
export function decode(raw:Uint8Array):unknown {
  if (raw.byteLength > MAX_JSON) fail("quota_exceeded");
  let s:string;
  try { s = new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(raw); } catch { return fail(); }
  let i=0;
  const integer=/(?:0|[1-9][0-9]*)/y;
  const ws=()=>{while(i<s.length && /[ \t\r\n]/.test(s[i]!)) i++;};
  function str():string {
    const start=i++;
    while(i<s.length) {
      const c=s[i++];
      if(c==="\\") { i++; continue; }
      if(c==='"') { try { return unicode(JSON.parse(s.slice(start,i))); } catch { return fail(); } }
    }
    return fail();
  }
  function value(depth:number):unknown {
    if(depth>64) fail();
    ws();
    if(s[i]==='"') return str();
    if(s[i]==="{") {
      i++; ws(); const obj:Record<string,unknown>=Object.create(null);
      if(s[i]==="}") {i++; return obj;}
      for(;;) {
        ws(); if(s[i]!=='"') fail(); const k=str();
        if(Object.hasOwn(obj,k)) fail();
        ws(); if(s[i++]!==":") fail(); obj[k]=value(depth+1);
        ws(); const c=s[i++]; if(c==="}") return obj; if(c!==",") fail();
      }
    }
    if(s[i]==="[") {
      i++; ws(); const a:unknown[]=[];
      if(s[i]==="]") {i++; return a;}
      for(;;) {a.push(value(depth+1)); ws(); const c=s[i++]; if(c==="]") return a; if(c!==",") fail();}
    }
    for(const [token,v] of [["true",true],["false",false],["null",null]] as const) {
      if(s.startsWith(token,i)) {i+=token.length; return v;}
    }
    integer.lastIndex=i; const m=integer.exec(s);
    if(!m) fail();
    i+=m[0].length; return uint(Number(m[0]));
  }
  const result=value(0); ws(); if(i!==s.length) fail(); return result;
}
export function encode(value:unknown):Uint8Array {
  const s=JSON.stringify(value); if(s===undefined) fail("internal");
  const raw=new TextEncoder().encode(s); if(raw.length>MAX_JSON) fail("quota_exceeded"); return raw;
}
export function fields(v:unknown, ...keys:string[]):Record<string,unknown> {
  if(v===null || typeof v!=="object" || Array.isArray(v)) fail();
  const o=v as Record<string,unknown>;
  if(Object.keys(o).length!==keys.length || keys.some(k=>!Object.hasOwn(o,k))) fail();
  return o;
}
export function uint(v:unknown,max=Number.MAX_SAFE_INTEGER):number {
  if(typeof v!=="number" || !Number.isSafeInteger(v) || v<0 || v>max || Object.is(v,-0)) fail();
  return v;
}
export function id(v:unknown):string {
  if(typeof v!=="string" || v.length<1 || v.length>64 || /[^a-zA-Z0-9_-]/.test(v)) fail();
  return v;
}
export function bool(v:unknown):boolean { if(typeof v!=="boolean") fail(); return v; }
export function choice<T extends string>(v:unknown,items:readonly T[]):T {
  if(typeof v!=="string" || !items.includes(v as T)) fail(); return v as T;
}
function bounded(v:unknown,max:number):string {
  if(typeof v!=="string") fail(); unicode(v); if(bytes(v)>max) fail("quota_exceeded"); return v;
}
const kinds=["ping","echo","system.status"] as const;
const states=["queued","leased","running","succeeded","failed","cancelled","timed_out","unknown_outcome"] as const;
function version(v:unknown):typeof VERSION {
  const o=fields(v,"major","minor"); const major=uint(o.major,65535),minor=uint(o.minor,65535); if(major!==0||minor!==2) fail("unsupported_version"); return VERSION;
}
export function dataHex(d:Data):string {
  return d.encoding==="hex"?d.data:Array.from(new TextEncoder().encode(d.data),b=>b.toString(16).padStart(2,"0")).join("");
}
function data(v:unknown):Data {
  const p=fields(v,"encoding","data"),encoding=choice(p.encoding,["utf8","hex"] as const);
  const s=bounded(p.data,encoding==="hex"?8192:4096);
  if(encoding==="hex"&&(s.length%2!==0||/[^0-9a-f]/.test(s)))fail();
  return {encoding,data:s};
}
function range(v:unknown,min:number,max:number):number {const n=uint(v,max);if(n<min)fail();return n;}
function dimensions(p:Record<string,unknown>){return {rows:range(p.rows,1,500),cols:range(p.cols,1,500)};}
export function isTerminal(op:Operation):op is TerminalOperation {return op.kind.startsWith("terminal_");}
export function operation(v:unknown):Operation {
  const k=(v as {kind?:unknown}|null)?.kind;
  if(k==="echo") { const o=fields(v,"kind","payload"); return {kind:k,payload:{text:bounded(fields(o.payload,"text").text,MAX_ECHO)}}; }
  if(k==="terminal_open"){const p=fields(fields(v,"kind","payload").payload,"profile_id","rows","cols","ttl_ms");return {kind:k,payload:{profile_id:id(p.profile_id),...dimensions(p),ttl_ms:range(p.ttl_ms,1,300000)}};}
  if(k==="terminal_open_live"){const p=fields(fields(v,"kind","payload").payload,"profile_id","rows","cols");return {kind:k,payload:{profile_id:id(p.profile_id),...dimensions(p)}};}
  if(k==="terminal_write"){const p=fields(fields(v,"kind","payload").payload,"session_id","write_id","data"),d=data(p.data);if(!d.data.length)fail();return {kind:k,payload:{session_id:id(p.session_id),write_id:id(p.write_id),data:d}};}
  if(k==="terminal_read"){const p=fields(fields(v,"kind","payload").payload,"session_id","cursor","max_bytes");return {kind:k,payload:{session_id:id(p.session_id),cursor:uint(p.cursor),max_bytes:range(p.max_bytes,4,4096)}};}
  if(k==="terminal_resize"){const p=fields(fields(v,"kind","payload").payload,"session_id","rows","cols");return {kind:k,payload:{session_id:id(p.session_id),...dimensions(p)}};}
  if(k==="terminal_close"){const p=fields(fields(v,"kind","payload").payload,"session_id");return {kind:k,payload:{session_id:id(p.session_id)}};}
  fields(v,"kind"); return {kind:choice(k,["ping","system.status"] as const)};
}
export function result(v:unknown):Result {
  const k=(v as {kind?:unknown}|null)?.kind;
  if(k==="pong") { fields(v,"kind"); return {kind:k}; }
  const o=fields(v,"kind","payload");
  if(k==="echo") return {kind:k,payload:{text:bounded(fields(o.payload,"text").text,MAX_ECHO)}};
  if(k==="system.status") { const p=fields(o.payload,"accepting","active_job_limit");
    if(uint(p.active_job_limit,65535)!==1) fail();
    return {kind:k,payload:{accepting:bool(p.accepting),active_job_limit:1}}; }
  if(k==="terminal_opened"){const p=fields(o.payload,"session_id","expires_at");return {kind:k,payload:{session_id:id(p.session_id),expires_at:positive(p.expires_at)}};}
  if(k==="terminal_opened_live"){const p=fields(o.payload,"session_id","policy_end_at");return {kind:k,payload:{session_id:id(p.session_id),policy_end_at:p.policy_end_at===null?null:positive(p.policy_end_at)}};}
  if(k==="terminal_written"){const p=fields(o.payload,"session_id","write_id","bytes");return {kind:k,payload:{session_id:id(p.session_id),write_id:id(p.write_id),bytes:uint(p.bytes,4096)}};}
  if(k==="terminal_read"){const p=fields(o.payload,"cursor","next_cursor","data","eof"),cursor=uint(p.cursor),next_cursor=uint(p.next_cursor),d=data(p.data);if(next_cursor-cursor!==dataHex(d).length/2)fail();return {kind:k,payload:{cursor,next_cursor,data:d,eof:bool(p.eof)}};}
  if(k==="terminal_resized"){const p=fields(o.payload,"session_id","rows","cols");return {kind:k,payload:{session_id:id(p.session_id),...dimensions(p)}};}
  if(k==="terminal_closed"){const p=fields(o.payload,"session_id","state");return {kind:k,payload:{session_id:id(p.session_id),state:choice(p.state,["running","stop_requested","stopping","stopped_verified","unknown"] as const)}};}
  return fail();
}
export function matches(op:Operation,r:Result):boolean {
  switch(op.kind){
    case "terminal_open":return r.kind==="terminal_opened";
    case "terminal_open_live":return r.kind==="terminal_opened_live";
    case "terminal_write":return r.kind==="terminal_written"&&r.payload.session_id===op.payload.session_id&&r.payload.write_id===op.payload.write_id&&r.payload.bytes===dataHex(op.payload.data).length/2;
    case "terminal_read":return r.kind==="terminal_read"&&r.payload.cursor===op.payload.cursor&&dataHex(r.payload.data).length/2<=op.payload.max_bytes;
    case "terminal_resize":return r.kind==="terminal_resized"&&same(r.payload,op.payload);
    case "terminal_close":return r.kind==="terminal_closed"&&r.payload.session_id===op.payload.session_id&&r.payload.state==="stopped_verified";
    case "ping":return r.kind==="pong";
    case "echo":return r.kind==="echo"&&op.payload.text===r.payload.text;
    case "system.status":return r.kind==="system.status";
  }
}
export function jobRequest(v:unknown):JobRequest {
  const o=fields(v,"protocol_version","request_id","agent_id","job_id","deadline","operation");
  return {protocol_version:version(o.protocol_version),request_id:id(o.request_id),agent_id:id(o.agent_id),job_id:id(o.job_id),deadline:uint(o.deadline),operation:operation(o.operation)};
}
export function response(v:unknown,req:JobRequest):Response {
  const o=fields(v,"protocol_version","request_id","agent_id","job_id","outcome");
  const p=fields(o.outcome,"status","value");
  const head={protocol_version:version(o.protocol_version),request_id:id(o.request_id),agent_id:id(o.agent_id),job_id:id(o.job_id)};
  if(head.request_id!==req.request_id||head.agent_id!==req.agent_id||head.job_id!==req.job_id) fail("conflict");
  if(p.status==="success") {const r=result(p.value); if(!matches(req.operation,r)) fail("conflict"); return {...head,outcome:{status:"success",value:r}};}
  if(p.status==="error") return {...head,outcome:{status:"error",value:{code:choice(fields(p.value,"code").code,codes)}}};
  return fail();
}
function lease(v:unknown):Lease {
  const o=fields(v,"lease_id","fencing_token","expires_at"); const token=uint(o.fencing_token);
  if(token===0||uint(o.expires_at)===0) fail(); return {lease_id:id(o.lease_id),fencing_token:token,expires_at:uint(o.expires_at)};
}
function event(v:unknown):Event {
  const o=fields(v,"job_id","lease","seq","timestamp","body");
  const head={job_id:id(o.job_id),lease:lease(o.lease),seq:positive(o.seq),timestamp:uint(o.timestamp)};
  const k=(o.body as {kind?:unknown}|null)?.kind;
  if(k==="cancel_observed") {fields(o.body,"kind"); return {...head,body:{kind:k}};}
  const b=fields(o.body,"kind","payload");
  if(k==="state") return {...head,body:{kind:k,payload:choice(b.payload,["running"] as const)}};
  if(k==="output") {const p=fields(b.payload,"seq","stream","text","truncated");
    return {...head,body:{kind:k,payload:{seq:positive(p.seq),stream:choice(p.stream,["stdout","stderr"] as const),text:bounded(p.text,MAX_OUTPUT),truncated:bool(p.truncated)}}};}
  return fail();
}
function completion(v:unknown):Completion {
  const o=fields(v,"job_id","lease","timestamp","body");
  const head={job_id:id(o.job_id),lease:lease(o.lease),timestamp:uint(o.timestamp)};
  const k=(o.body as {status?:unknown}|null)?.status;
  if(k==="succeeded") return {...head,body:{status:k,value:result(fields(o.body,"status","value").value)}};
  if(k==="failed") return {...head,body:{status:k,value:{code:choice(fields(fields(o.body,"status","value").value,"code").code,codes)}}};
  fields(o.body,"status"); return {...head,body:{status:choice(k,["cancelled","timed_out","unknown_outcome"] as const)}};
}

export type Route = "heartbeat"|"claim"|"events"|"complete"|"renew"|"receipt"|"reconcile";
export const routes:readonly Route[]=["heartbeat","claim","events","complete","renew","receipt","reconcile"];
export type MutationRoute=Exclude<Route,"receipt">;
export type Renew={job_id:string,old_lease:Lease,requested_expires_at:number};
export type Reconcile={job_id:string,historical_lease:Lease,outcome:"unknown_outcome",reconciliation_id:string};
export type ReceiptQuery={route:MutationRoute,original_request_id:string,job_id:string|null,lease:Lease|null};
export type DeviceRequest<T=unknown>={protocol_version:typeof VERSION,request_id:string,agent_id:string,deadline:number,payload:T};
export type DeviceResponse<T=unknown>={protocol_version:typeof VERSION,request_id:string,agent_id:string,payload:T};
export type Mutation={route:MutationRoute,payload:unknown};
export type Receipt={original:DeviceRequest<Mutation>,reply:DeviceResponse<Mutation>};
export const capabilities=["ping","echo","system.status","terminal_open","terminal_open_live","terminal_write","terminal_read","terminal_resize","terminal_close","files_list","files_search","files_stat","files_read","files_write","process_start","process_status","process_stop","browser_batch"] as const;
export type Capabilities={capabilities:(typeof capabilities[number])[],accepting:boolean};
export function positive(v:unknown):number{const n=uint(v);if(n===0)fail();return n;}
export function scoped(route:Route):boolean{return ["events","complete","renew","reconcile"].includes(route);}
export function scope(route:MutationRoute,p:unknown):[string|null,Lease|null]{
  if(!scoped(route))return [null,null];
  const x=p as Event|Completion|Renew|Reconcile;
  return [x.job_id,"old_lease" in x?x.old_lease:"historical_lease" in x?x.historical_lease:x.lease];
}
export function request(v:unknown,route:Route):DeviceRequest{
  const o=fields(v,"protocol_version","request_id","agent_id","deadline","payload");
  const head={protocol_version:version(o.protocol_version),request_id:id(o.request_id),agent_id:id(o.agent_id),deadline:uint(o.deadline)};
  let p:unknown;
  switch(route){
    case "heartbeat":{const h=fields(o.payload,"capabilities","accepting");if(!Array.isArray(h.capabilities))fail();const caps=h.capabilities.map(c=>choice(c,capabilities));if(new Set(caps).size!==caps.length)fail();p={capabilities:caps,accepting:bool(h.accepting)};break;}
    case "claim":if(uint(fields(o.payload,"limit").limit,65535)!==1)fail("quota_exceeded");p={limit:1};break;
    case "events":p=event(o.payload);break;
    case "complete":p=completion(o.payload);break;
    case "renew":{const x=fields(o.payload,"job_id","old_lease","requested_expires_at"),l=lease(x.old_lease),n=uint(x.requested_expires_at);if(n<=l.expires_at)fail();p={job_id:id(x.job_id),old_lease:l,requested_expires_at:n};break;}
    case "reconcile":{const x=fields(o.payload,"job_id","historical_lease","outcome","reconciliation_id");p={job_id:id(x.job_id),historical_lease:lease(x.historical_lease),outcome:choice(x.outcome,["unknown_outcome"] as const),reconciliation_id:id(x.reconciliation_id)};break;}
    case "receipt":{const x=fields(o.payload,"route","original_request_id","job_id","lease");const r=choice(x.route,routes);if(r==="receipt")fail();if(!scoped(r)&&(x.job_id!==null||x.lease!==null))fail();p={route:r,original_request_id:id(x.original_request_id),job_id:scoped(r)?id(x.job_id):null,lease:scoped(r)?lease(x.lease):null};break;}
  }
  return {...head,payload:p};
}
export function reply<T>(r:DeviceRequest,payload:T):DeviceResponse<T>{return {protocol_version:VERSION,request_id:r.request_id,agent_id:r.agent_id,payload};}
export function same(a:unknown,b:unknown):boolean{
  if(a===b)return true;
  if(a===null||b===null||typeof a!=="object"||typeof b!=="object")return false;
  if(Array.isArray(a)||Array.isArray(b))return Array.isArray(a)&&Array.isArray(b)&&a.length===b.length&&a.every((v,i)=>same(v,b[i]));
  const x=a as Record<string,unknown>,y=b as Record<string,unknown>;
  return Object.keys(x).length===Object.keys(y).length&&Object.keys(x).every(k=>Object.hasOwn(y,k)&&same(x[k],y[k]));
}
export function receipt(route:MutationRoute,r:DeviceRequest,s:DeviceResponse):Receipt{
  return {original:{...r,payload:{route,payload:r.payload}},reply:{...s,payload:{route,payload:s.payload}}};
}
export function budget(r:DeviceRequest,s:DeviceResponse,rec:Receipt):void{
  encode(s);encode(reply({...r,request_id:"x".repeat(64)},{status:"found",value:rec}));
}
