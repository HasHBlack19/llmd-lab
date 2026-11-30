import {Cloud} from "./cloud.ts";
import {mcpTools} from "./mcp-tools.ts";
import {type D1Database} from "./d1.ts";
import {empty,MAX_SNAPSHOT_BYTES,type Principal,type Snapshot,type RealFence} from "./queue.ts";
import {bytes,decode,encode,fail,Fault,fields,id,MAX_JSON,reply,request,routes,uint,VERSION,type Code,type Route,type Capabilities} from "./wire.ts";

export type SiteConfig=Readonly<{agent:string,actor:string,owner:string,epoch:string,operatorGeneration:string,deviceGeneration:string,deviceHash:string}>;
// Each individual authoritative read starts a new first-primary session.
// Never reuse a session for a second read (which could route to a replica).
export type HostedD1=D1Database & {withSession(constraint:"first-primary"):D1Database};
function primary(db:HostedD1):D1Database {
  if(typeof db.withSession!=="function")fail("unavailable");
  const session=db.withSession("first-primary");
  if(!session||typeof session.prepare!=="function")fail("unavailable");
  return session;
}
type Authority={agent_id:string,actor:string,owner_id:string,epoch:string,operator_generation:string,device_generation:string,device_hash:string};
const cols="agent_id,actor,owner_id,epoch,operator_generation,device_generation,device_hash";
const active="operator_generation=bound_operator_generation AND device_generation=bound_device_generation AND operator_enabled=1 AND device_enabled=1";
const guard="profile='fixed-real-v1' AND agent_id=? AND actor=? AND owner_id=? AND epoch=? AND operator_generation=? AND device_generation=? AND bound_operator_generation=? AND bound_device_generation=? AND device_hash=? AND "+active;
const vals=(a:Authority)=>[a.agent_id,a.actor,a.owner_id,a.epoch,a.operator_generation,a.device_generation,a.operator_generation,a.device_generation,a.device_hash];
const fixed=["terminal_open","terminal_write","terminal_read","terminal_resize","terminal_close"];
const supported=[...fixed,"ping","system.status"];
export async function deviceDigest(token:string):Promise<string>{
  // Independently generated >=256-bit base64url secret. Length alone is not proof of entropy.
  if(!/^[A-Za-z0-9_-]{43,128}$/.test(token))fail("unauthorized");
  const hash=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(token));
  return Array.from(new Uint8Array(hash),v=>v.toString(16).padStart(2,"0")).join("");
}
function checked(a:Authority):Authority{
  id(a.agent_id);id(a.actor);id(a.epoch);id(a.operator_generation);id(a.device_generation);
  if(typeof a.owner_id!=="string"||!/^[a-f0-9]{64}$/.test(a.owner_id)||typeof a.device_hash!=="string"||!/^[a-f0-9]{64}$/.test(a.device_hash))fail("internal");
  return Object.freeze({...a});
}
// Request-scoped immutable authority; every read/write is fenced in SQL.
// This binding MUST provide authoritative primary reads and atomic writes.
export class SiteRealFence implements RealFence{
  readonly fixedPrincipal:Readonly<{agent:string,actor:string,epoch:string}>;
  constructor(private db:HostedD1,private a:Authority,private p:Principal){this.a=checked(a);this.fixedPrincipal=Object.freeze({agent:a.agent_id,actor:a.actor,epoch:a.epoch});}
  current(agent:string,role:Principal['role']):string|null{return agent===this.a.agent_id?(role==='operator'?this.a.operator_generation:role==='device'?this.a.device_generation:null):null;}
  generation(p:Principal):string|null{return p===this.p?this.current(p.agent,p.role):null;}
  private validSnapshot(data:Snapshot):boolean{return !!data&&data.siteEpoch===this.a.epoch&&data.owner===this.a.actor&&data.realAuthority?.operator===this.a.operator_generation&&data.realAuthority?.device===this.a.device_generation&&Array.isArray(data.jobs)&&Array.isArray(data.receipts)&&Number.isSafeInteger(data.lastNow)&&Number.isSafeInteger(data.fence)&&data.jobs.every(j=>fixed.includes(j.request.operation.kind))&&(!data.session||(data.session.epoch===this.a.epoch&&data.session.actor===this.a.actor&&data.session.deviceGeneration===this.a.device_generation&&data.session.mode==='bounded'))&&(!data.hb||(data.hb.epoch===this.a.epoch&&data.hb.deviceGeneration===this.a.device_generation));}
  async read(agent:string):Promise<{rev:number,data:Snapshot}>{
    if(agent!==this.a.agent_id)fail("forbidden");
    const row=await primary(this.db).prepare("SELECT s.rev,s.data,s.profile AS snapshot_profile FROM llmd_site_authority a LEFT JOIN llmd_v2_device_state s ON s.agent_id=a.agent_id WHERE "+guard.replace("agent_id=?","a.agent_id=?").replace("profile=","a.profile=")).bind(...vals(this.a)).first<{rev:number|null,data:string|null,snapshot_profile:string|null}>();
    if(!row)fail("unauthorized");
    if(row.rev===null&&row.data===null&&row.snapshot_profile===null)return {rev:0,data:empty()};
    if(row.snapshot_profile!=="fixed-real-v1"||typeof row.data!=="string"||bytes(row.data)>MAX_SNAPSHOT_BYTES)fail("internal");
    const rev=uint(row.rev);if(!rev)fail("internal");
    let data:Snapshot;
    try{data=JSON.parse(row.data);}catch{return fail("internal");}
    if(!this.validSnapshot(data))fail("forbidden");
    return {rev,data};
  }
  async cas(_agent:string,_rev:number,_next:Snapshot):Promise<boolean>{return fail("forbidden");}
  async casFenced(agent:string,rev:number,next:Snapshot,authority:{operator:string,device:string}):Promise<boolean>{
    const bound={...next,siteEpoch:this.a.epoch};
    if(agent!==this.a.agent_id||authority.operator!==this.a.operator_generation||authority.device!==this.a.device_generation||!this.validSnapshot(bound))fail("forbidden");
    const nr=uint(uint(rev)+1),data=JSON.stringify(bound);
    if(bytes(data)>MAX_SNAPSHOT_BYTES)fail("quota_exceeded");
    const exists="EXISTS (SELECT 1 FROM llmd_site_authority WHERE "+guard+")";
    const s=rev===0
      ?this.db.prepare("INSERT INTO llmd_v2_device_state(agent_id,rev,data,profile) SELECT ?,?,?,\'fixed-real-v1\' WHERE "+exists+" ON CONFLICT(agent_id) DO NOTHING").bind(agent,nr,data,...vals(this.a))
      :this.db.prepare("UPDATE llmd_v2_device_state SET rev=?,data=? WHERE agent_id=? AND rev=? AND profile=\'fixed-real-v1\' AND "+exists).bind(nr,data,agent,rev,...vals(this.a));
    // One SQL statement is the linearization point for both generations + revision.
    // Only explicit zero changes may be retried by Queue, still with original authority.
    const r=await s.run();
    if(!r.success||(r.meta?.changes!==0&&r.meta?.changes!==1))fail("unavailable");
    return r.meta.changes===1;
  }
}
const status:Partial<Record<Code,number>>={unauthorized:401,forbidden:403,invalid_request:400,unsupported_version:400,quota_exceeded:413,conflict:409,expired:410,unavailable:503,internal:500};
const json=(body:Uint8Array,status:number)=>new Response(new Uint8Array(body),{status,headers:{"Content-Type":"application/json","Cache-Control":"no-store"}});
async function boundedBody(r:Request):Promise<Uint8Array>{
  const n=r.headers.get("content-length");
  if(n!==null&&(!/^[0-9]+$/.test(n)||Number(n)>MAX_JSON))fail("quota_exceeded");
  if(!r.body)fail();
  const reader=r.body.getReader(),out=new Uint8Array(MAX_JSON);let offset=0;
  try{for(;;){const x=await reader.read();if(x.done)break;if(offset+x.value.byteLength>MAX_JSON){void reader.cancel().catch(()=>{});fail("quota_exceeded");}out.set(x.value,offset);offset+=x.value.byteLength;}}
  finally{reader.releaseLock();}
  if(n!==null&&Number(n)!==offset)fail();
  return out.slice(0,offset);
}
const internalKey="request-principal"; // Internal dispatch key, never an HTTP credential.
export class RealSite{
  private readonly config:SiteConfig;
  private readonly expected:Authority;
  constructor(private db:HostedD1,config:SiteConfig,private clock:()=>number=Date.now){
    this.config=Object.freeze({...config});
    this.expected=checked({agent_id:config.agent,actor:config.actor,owner_id:config.owner,epoch:config.epoch,
      operator_generation:config.operatorGeneration,device_generation:config.deviceGeneration,device_hash:config.deviceHash});
    if(typeof db?.withSession!=="function"||typeof db?.prepare!=="function")fail("unavailable");
  }
  private async authorize(role:Principal["role"],proof:string){
    if(role!=="operator"&&role!=="device")fail("unauthorized");
    if(proof!==(role==="operator"?this.config.owner:this.config.deviceHash))fail("unauthorized");
    const a=await primary(this.db).prepare("SELECT "+cols+" FROM llmd_site_authority WHERE "+guard).bind(...vals(this.expected)).first<Authority>();
    if(!a)fail("unauthorized");
    // All subsequent fences use immutable configured values, never authority learned from a row.
    const p:Principal=Object.freeze({actor:this.config.actor,agent:this.config.agent,role});
    const store=new SiteRealFence(this.db,this.expected,p);
    const cloud=new Cloud(store,{get:k=>k===internalKey?p:undefined,valid:x=>x===p},this.clock,false,false,store);
    return {cloud,store,p};
  }
  // Native trusted callback ONLY: verifiedOwner must come from verified platform
  // identity, never tool arguments, arbitrary headers or a bearer.
  async operatorTools(verifiedOwner:string|null){
    if(!verifiedOwner)fail("unauthorized");
    const {store,p}=await this.authorize("operator",verifiedOwner);
    await store.read(p.agent);
    return mcpTools(true,false,true);
  }
  async operatorCall(verifiedOwner:string|null,name:string,args:unknown):Promise<unknown>{
    if(!verifiedOwner)fail("unauthorized");
    const {cloud,store,p}=await this.authorize("operator",verifiedOwner);
    if(!cloud.tools().some(t=>t.name===name))fail("forbidden");
    return cloud.mcp(internalKey,encode({name,args}));
  }
  async fetch(r:Request):Promise<Response>{
    let raw:Uint8Array|undefined;
    try{
      const url=new URL(r.url);
      if(r.method!=="POST"||url.search||url.hash||!routes.some(route=>url.pathname==="/v2/agent/"+route))fail("forbidden");
      if(!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(r.headers.get("content-type")??""))fail();
      const token=/^Bearer ([A-Za-z0-9_-]{43,128})$/.exec(r.headers.get("authorization")??"")?.[1];
      if(!token)fail("unauthorized");
      const {cloud,p}=await this.authorize("device",await deviceDigest(token));
      raw=await boundedBody(r);
      const route=url.pathname.slice(10) as Route,typed=request(decode(raw),route);
      if(typed.agent_id!==p.agent)fail("forbidden");
      if(route==="heartbeat"&&(typed.payload as Capabilities).capabilities.some(k=>!supported.includes(k)))fail("forbidden");
      const result=await cloud.device(r.method,url.pathname,internalKey,raw);
      return json(result.body,result.status);
    }catch(e){
      const code=e instanceof Fault?e.code:"internal";let body:unknown={code};
      if(raw){try{const x=decode(raw) as {agent_id:unknown,request_id:unknown};body=reply({protocol_version:VERSION,agent_id:id(x.agent_id),request_id:id(x.request_id),deadline:0,payload:null},{code});}catch{/* uncorrelatable */}}
      return json(encode(body),status[code]??500);
    }
  }
}
