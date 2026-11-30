import {FIXTURE_PROFILE,REAL_PROFILE,FIXED_WRITE,type Principal,type SnapshotStore} from "./queue.ts";
import {VERSION,fields,id,uint,choice,jobRequest,request,encode,matches,same,fail,type JobRequest,type Completion,type State} from "./wire.ts";

const common=["agent_id","job_id","request_id","deadline"] as const;
const keys={
  terminal_open:["profile_id","rows","cols","ttl_ms"],
  terminal_open_live:["profile_id","rows","cols"],
  terminal_write:["session_id","write_id","data"],
  terminal_read:["session_id","cursor","max_bytes"],
  terminal_resize:["session_id","rows","cols"],
  terminal_close:["session_id"],
} as const;
type TerminalName=keyof typeof keys;
const names=Object.keys(keys) as TerminalName[];
const ident={type:"string",minLength:1,maxLength:64,pattern:"^[a-zA-Z0-9_-]+$"};
const integer=(minimum=0,maximum=Number.MAX_SAFE_INTEGER)=>({type:"integer",minimum,maximum});
const schema=(properties:Record<string,unknown>)=>({type:"object",properties,required:Object.keys(properties),additionalProperties:false});
const props:Record<string,unknown>={
  agent_id:ident,job_id:ident,request_id:ident,deadline:integer(),
  profile_id:{const:FIXTURE_PROFILE},rows:integer(1,500),cols:integer(1,500),ttl_ms:integer(1,300000),
  session_id:ident,write_id:ident,cursor:integer(),max_bytes:integer(4,4096),
  data:{oneOf:[
    schema({encoding:{const:"utf8"},data:{type:"string",minLength:1,maxLength:4096}}),
    schema({encoding:{const:"hex"},data:{type:"string",minLength:2,maxLength:8192,pattern:"^(?:[0-9a-f]{2})+$"}})
  ]},
  text:{type:"string",maxLength:4096}
};
const descriptor=(name:string,description:string,fields:readonly string[])=>({name,description,inputSchema:schema(Object.fromEntries(fields.map(k=>[k,props[k]])))});
export function mcpTools(enabled=false,live=false,real=false){
  const d=[
    descriptor("llmd.ping","Queue synthetic ping",common),
    descriptor("llmd.echo","Queue synthetic echo",[...common,"text"]),
    descriptor("llmd.system.status","Queue device status",common),
    descriptor("llmd.job.status","Read queue status",["agent_id","job_id"]),
    descriptor("llmd.job.cancel","Request cancellation",["agent_id","job_id"]),
  ];
  if(real){
    const exact:Record<string,Record<string,unknown>>={
      terminal_open:{profile_id:{const:REAL_PROFILE},rows:{const:24},cols:{const:80},ttl_ms:{const:30000}},
      terminal_write:{write_id:{const:"write-fixed"},data:schema({encoding:{const:"hex"},data:{const:FIXED_WRITE}})},
      terminal_read:{cursor:{const:0},max_bytes:{const:256}},
      terminal_resize:{rows:{const:30},cols:{const:90}},terminal_close:{}
    };
    return [...names.filter(k=>k!=="terminal_open_live").map(k=>{
      const d=descriptor("llmd."+k,"Queue one reviewed bounded acceptance operation; not execution acknowledgement",[...common,...keys[k]]);
      Object.assign(d.inputSchema.properties,exact[k]);return d;
    }),descriptor("llmd.job.result","Read exact historical completion",["agent_id","job_id"]),...d.filter(t=>t.name==="llmd.job.status"||t.name==="llmd.job.cancel")];
  }
  if(enabled){
    for(const k of names)if(k!=="terminal_open_live"||live)d.push(descriptor("llmd."+k,"Queue fixed-terminal-fixture operation; not execution acknowledgement",[...common,...keys[k]]));
    d.push(descriptor("llmd.job.result","Read stored historical completion; not authorization, receipt delivery or physical stop proof",["agent_id","job_id"]));
  }
  return d;
}
type Call={kind:"result",job_id:string}|{kind:"enqueue",request:JobRequest};
export function terminalCall(name:unknown,args:unknown,p:Principal,enabled:boolean,live:boolean,real=false):Call|null{
  if(typeof name!=="string")return null;
  const k=names.find(x=>name==="llmd."+x);
  if(!k&&name!=="llmd.job.result")return null;
  if(p.role!=="operator"||!enabled||(k==="terminal_open_live"&&!live))fail("forbidden");
  if(!k){
    const a=fields(args,"agent_id","job_id");
    if(id(a.agent_id)!==p.agent)fail("forbidden");
    return {kind:"result",job_id:id(a.job_id)};
  }
  const a=fields(args,...common,...keys[k]);
  if(id(a.agent_id)!==p.agent)fail("forbidden");
  const r=jobRequest({protocol_version:VERSION,agent_id:p.agent,job_id:id(a.job_id),request_id:id(a.request_id),deadline:uint(a.deadline),
    operation:{kind:k,payload:Object.fromEntries(keys[k].map(key=>[key,a[key]]))}});
  if((r.operation.kind==="terminal_open"||r.operation.kind==="terminal_open_live")&&r.operation.payload.profile_id!==(real?REAL_PROFILE:FIXTURE_PROFILE))fail("forbidden");
  return {kind:"enqueue",request:r};
}
const states=["queued","leased","running","succeeded","failed","cancelled","timed_out","unknown_outcome"] as const;
export type StoredResult={agent_id:string,job_id:string,request_id:string,stored_state:State,status:"pending"|"unknown_outcome"|"completed"|"terminal_without_completion",completion:Completion|null};
export async function storedResult(store:SnapshotStore,p:Principal,jid:string,valid:()=>boolean):Promise<StoredResult>{
  if(!valid())fail("unauthorized");
  if(p.role!=="operator")fail("forbidden");
  id(jid);
  const {data}=await store.read(p.agent);
  if(!valid())fail("unauthorized");
  if(data.owner!==p.actor)fail("forbidden");
  const j=data.jobs.find(x=>x.request.job_id===jid);
  if(!j||j.actor!==p.actor||j.request.agent_id!==p.agent)fail("forbidden");
  // Store is a trusted coherent snapshot. Validate the projected data again,
  // never echo arbitrary row fields or expose the snapshot, receipt list or token.
  let out:StoredResult;
  try{
    const r=jobRequest(j.request);
    const state=choice(j.state,states);
    let completion:Completion|null=null;
    if(j.completion!==null){
      const c=request({protocol_version:VERSION,request_id:r.request_id,agent_id:r.agent_id,deadline:r.deadline,payload:j.completion},"complete").payload as Completion;
      if(c.job_id!==r.job_id||!same(c.lease,j.lease)||!j.history.some(l=>same(l,c.lease))||c.body.status!==state||!same(c,j.completion))fail("internal");
      if(c.body.status==="succeeded"&&!matches(r.operation,c.body.value))fail("internal");
      completion=c;
    }else if(state==="succeeded"||state==="failed")fail("internal");
    const status=state==="unknown_outcome"?"unknown_outcome":completion?"completed":
      state==="queued"||state==="leased"||state==="running"?"pending":"terminal_without_completion";
    out={agent_id:r.agent_id,job_id:r.job_id,request_id:r.request_id,stored_state:state,status,completion};
    encode(out); // Same 64 KiB bound as wire; no truncated or fabricated completion.
  }catch{fail("internal");}
  if(!valid())fail("unauthorized");
  return out;
}
