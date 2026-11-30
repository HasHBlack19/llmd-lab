
const randomUUID=()=>globalThis.crypto.randomUUID();
import { type JobRequest,type Lease,type State,type Event,type Completion,type Renew,type Reconcile,type ReceiptQuery,type DeviceRequest,type DeviceResponse,type MutationRoute,type Receipt,type Route,type Capabilities, VERSION, fail, uint, id, jobRequest, same, scope, reply, receipt,budget,encode,matches,bytes,isTerminal,dataHex,type Code } from "./wire.ts";
export const MAX_RECEIPTS=2048, MAX_JOBS=256, MAX_EVENTS=64, MAX_SNAPSHOT_BYTES=1536*1024, RESERVE=32, LEASE_MS=30000;
// Bounds on snapshot growth for one first completion and one first reconciliation.
// See README for the proof; these are not wire limits.
// Expanded limits are available only with an explicitly selected retained store.
export const RETAINED_LIMITS={receipts:8192,jobs:2048,bytes:12*1024*1024} as const;
const LEGACY_LIMITS={receipts:MAX_RECEIPTS,jobs:MAX_JOBS,bytes:MAX_SNAPSHOT_BYTES};
type Limits={receipts:number,jobs:number,bytes:number};
export const COMPLETE_BYTES=65536, RECONCILE_BYTES=4096;
export type Principal={actor:string,agent:string,role:"device"|"operator"};
type Job={actor:string,request:JobRequest,state:State,lease:Lease|null,history:Lease[],events:Event[],streams:{stdout:number,stderr:number},completion:Completion|null,cancel:boolean,reconciliations:Reconcile[]};
type Stored={actor:string,rec:Receipt};
// Remote metadata only, never a local SessionGrant or proof of containment.
type SessionCommon={state:"opening"|"receipt_committed"|"unknown"|"fixture_closed",actor:string,epoch:string,deviceGeneration:string,
  openingJob:string,openingLease:Lease,claimedAt:number,id:string|null,closeHeartbeatUsed?:boolean};
type LegacySession=SessionCommon&{ttl:number,expiresAt:number|null};
type Session=SessionCommon&({mode:"bounded",ttl:number,expiresAt:number|null}|{mode:"live",policyEndAt:number|null});
const sessionEnd=(s:Session):number|null=>s.mode==="bounded"?s.expiresAt:s.policyEndAt;
// The only legacy shape was bounded. Never infer live mode from null expiry.
function migrateSession(s:Snapshot):void {
  const raw=s.session as Session|LegacySession|undefined;
  if(!raw)return;
  if(!("mode" in raw)){
    const job=s.jobs.find(j=>j.request.job_id===raw.openingJob);
    if(job?.request.operation.kind!=="terminal_open"||job.request.operation.payload.ttl_ms!==raw.ttl
      ||!Number.isSafeInteger(raw.ttl)||raw.ttl<1||raw.ttl>300000
      ||(raw.expiresAt!==null&&(!Number.isSafeInteger(raw.expiresAt)||raw.expiresAt<=0))
      ||(raw.state==="receipt_committed"&&raw.expiresAt===null))fail("internal");
    s.session={...raw,mode:"bounded"};
  }else if(raw.mode!=="bounded"&&raw.mode!=="live")fail("internal");
}
const opening=(op:JobRequest["operation"]):op is Extract<JobRequest["operation"],{kind:"terminal_open"|"terminal_open_live"}>=>op.kind==="terminal_open"||op.kind==="terminal_open_live";
export const FIXTURE_PROFILE="fixed-terminal-fixture";
export const REAL_PROFILE="personal-shell";
export const FIXED_WRITE="7072696e746620274c4c4d445f25735c6e27204f4b0a";
const fixedKinds=["terminal_open","terminal_write","terminal_read","terminal_resize","terminal_close"] as const;
type Authority={operator:string,device:string};
// Only trusted local construction may supply this seam. Implementations must
// fence both generations inside the same atomic transaction as the snapshot.
export interface RealFence extends SnapshotStore {
  // Optional ONLY for hosted fixed-real authority. Legacy local fence unchanged.
  readonly fixedPrincipal?: Readonly<{agent:string,actor:string,epoch:string}>;
  current(agent:string,role:Principal["role"]):string|null;
  generation(p:Principal):string|null;
  casFenced(agent:string,rev:number,next:Snapshot,authority:Authority):Promise<boolean>;
}
function fixedShape(op:JobRequest["operation"]):boolean {
  switch(op.kind){
    case "terminal_open":return op.payload.profile_id===REAL_PROFILE&&op.payload.rows===24&&op.payload.cols===80&&op.payload.ttl_ms===30000;
    case "terminal_write":return op.payload.write_id==="write-fixed"&&op.payload.data.encoding==="hex"&&op.payload.data.data===FIXED_WRITE;
    case "terminal_read":return op.payload.cursor===0&&op.payload.max_bytes===256;
    case "terminal_resize":return op.payload.rows===30&&op.payload.cols===90;
    case "terminal_close":return true;
    default:return false;
  }
}
function fixedAdmission(s:Snapshot,op:JobRequest["operation"]):boolean{
  return fixedShape(op)&&s.jobs.length<fixedKinds.length&&op.kind===fixedKinds[s.jobs.length]&&s.jobs.every((j,i)=>j.request.operation.kind===fixedKinds[i]&&j.state==="succeeded"&&j.completion?.body.status==="succeeded");
}
const live=(s:Snapshot)=>s.session?.state==="opening"||s.session?.state==="receipt_committed";
const CLOSE_SLOTS=4,CLOSE_BYTES=100*1024,CLOSE_ENQUEUE_BYTES=4096,CLOSE_HEARTBEAT_BYTES=4096;
export type Snapshot={owner:string|null,lastNow:number,fence:number,hb:{at:number,p:Capabilities,epoch:string,deviceGeneration?:string}|null,jobs:Job[],receipts:Stored[],session?:Session,realAuthority?:Authority;siteEpoch?:string};
export const empty=():Snapshot=>({owner:null,lastNow:0,fence:0,hb:null,jobs:[],receipts:[]});
export interface SnapshotStore{readonly retainedCapacity?:true;readonly syntheticEpoch?:string;read(agent:string):Promise<{rev:number,data:Snapshot}>;cas(agent:string,rev:number,next:Snapshot):Promise<boolean>;}
export class MemoryStore implements SnapshotStore{
  private rows=new Map<string,{rev:number,data:Snapshot}>();
  async read(a:string){return structuredClone(this.rows.get(a)??{rev:0,data:empty()});}
  async cas(a:string,rev:number,next:Snapshot){if((this.rows.get(a)?.rev??0)!==rev)return false;this.rows.set(a,{rev:rev+1,data:structuredClone(next)});return true;}
}
const active=(j:Job)=>j.state==="leased"||j.state==="running";
function obligations(s:Snapshot){
  let completions=0,reconciliations=0;
  for(const j of s.jobs){
    if(active(j)){completions++;reconciliations++;}
    else if(j.state==="unknown_outcome"&&j.reconciliations.length===0)reconciliations++;
  }
  const closing=s.jobs.find(j=>active(j)&&j.request.operation.kind==="terminal_close");
  const extra=live(s)?(closing?(closing.state==="leased"?1:0):CLOSE_SLOTS):0;
  const heartbeat=live(s)&&!closing&&!s.session?.closeHeartbeatUsed?1:0;
  // The existing 100 KiB close allowance includes the first enqueue itself.
  // Discharge that portion only while the exact close is durably queued.
  // A close request has four bounded ASCII IDs, a bounded deadline, fixed
  // operation shape and empty job metadata (<4096 bytes including row growth).
  // Claim still retains 96 KiB, exceeding completion/reconciliation + event
  // obligations and the bounded claim receipt. No global quota increase.
  const queuedClose=live(s)&&s.jobs.some(j=>j.state==="queued"&&j.request.operation.kind==="terminal_close");
  const closeBytes=extra===CLOSE_SLOTS?CLOSE_BYTES-(queuedClose?CLOSE_ENQUEUE_BYTES:0):extra*4096;
  return {completions,reconciliations,slots:completions+reconciliations+extra+heartbeat,
    bytes:completions*COMPLETE_BYTES+reconciliations*RECONCILE_BYTES+closeBytes+heartbeat*CLOSE_HEARTBEAT_BYTES};
}
function capacityOf(s:Snapshot,limits:Limits){
  const used=bytes(JSON.stringify(s)), reserved=obligations(s);
  const freeSlots=limits.receipts-s.receipts.length, freeBytes=limits.bytes-used;
  return {jobs:s.jobs.length,job_limit:limits.jobs,receipts:s.receipts.length,receipt_limit:limits.receipts,
    snapshot_bytes:used,snapshot_limit:limits.bytes,reserved_completions:reserved.completions,
    reserved_reconciliations:reserved.reconciliations,reserved_receipts:reserved.slots,reserved_bytes:reserved.bytes,
    unreserved_receipts:Math.max(0,freeSlots-reserved.slots),unreserved_bytes:Math.max(0,freeBytes-reserved.bytes),
    reserve_deficit:freeSlots<reserved.slots||freeBytes<reserved.bytes,
    polling_receipts_remaining:Math.max(0,limits.receipts-RESERVE-s.receipts.length)};
}
export class Queue{
  private readonly epoch:string;
  private readonly generations=new WeakMap<Principal,string>();
  private readonly generationPrincipals=new Map<string,WeakRef<Principal>>();
  private readonly uncertain=new Set<string>();
  private readonly observedNow=new Map<string,number>();
  constructor(private store:SnapshotStore,private clock:()=>number,private valid:(p:Principal)=>boolean,private fixtureTerminal=false,private fixtureLive=false,private real?:RealFence){if(real&&(!fixtureTerminal||fixtureLive||store!==real))fail("internal");if(store.syntheticEpoch!==undefined&&(fixtureTerminal||fixtureLive||real||store.retainedCapacity))fail("internal");this.epoch=real?.fixedPrincipal?id(real.fixedPrincipal.epoch):store.syntheticEpoch===undefined?randomUUID():id(store.syntheticEpoch);}
  private get limits():Limits{return this.store.retainedCapacity===true?RETAINED_LIMITS:LEGACY_LIMITS;}
  private generation(p:Principal):string {
    if(this.real?.fixedPrincipal){const g=this.real.generation(p);if(!g)fail("unauthorized");return id(g);}
    let g=this.generations.get(p);if(!g){
      // Reap revoked/collected fixture generations; an active session retains the
      // immutable generation string in storage, so a missing principal fails closed.
      for(const [k,v] of this.generationPrincipals){const old=v.deref();if(!old||!this.valid(old))this.generationPrincipals.delete(k);}
      g=randomUUID();this.generations.set(p,g);this.generationPrincipals.set(g,new WeakRef(p));
    }return g;
  }
  private currentSession(s:Snapshot,now:number):void {
    const x=s.session;if(!x||!live(s))return;
    const principal=this.generationPrincipals.get(x.deviceGeneration)?.deref();
    const end=sessionEnd(x);
    const fixed=this.real?.fixedPrincipal;
    const generationValid=fixed?x.actor===fixed.actor&&this.real!.current(fixed.agent,"device")===x.deviceGeneration&&!this.uncertain.has(fixed.agent):!!principal&&this.generations.get(principal)===x.deviceGeneration&&this.valid(principal)&&!this.uncertain.has(principal.agent);
    if(!this.fixtureTerminal||(x.mode==="live"&&!this.fixtureLive)||x.epoch!==this.epoch||!generationValid
      ||!s.hb||s.hb.epoch!==this.epoch||s.hb.deviceGeneration!==x.deviceGeneration||!s.hb.p.accepting||now-s.hb.at>=30000
      ||(x.mode==="live"&&!s.hb.p.capabilities.includes("terminal_open_live"))
      ||(x.state==="opening"&&now>=x.openingLease.expires_at)
      ||(x.mode==="bounded"&&x.state==="receipt_committed"&&end===null)
      ||(end!==null&&now>=end))x.state="unknown";
  }
  private allowed(s:Snapshot,op:JobRequest["operation"]):boolean {
    const x=s.session;
    if(x?.state==="unknown"||(this.real&&!fixedShape(op)))return false;
    if(!isTerminal(op))return !live(s)||op.kind==="ping"||op.kind==="system.status";
    if(!this.fixtureTerminal)return false;
    if(opening(op))return !live(s)&&op.payload.profile_id===(this.real?REAL_PROFILE:FIXTURE_PROFILE)&&(op.kind!=="terminal_open_live"||this.fixtureLive);
    return x?.state==="receipt_committed"&&x.id===op.payload.session_id;
  }
  private async transact<T>(p:Principal,fn:(s:Snapshot,now:number)=>{value:T,write:boolean,fault?:Code}):Promise<T>{
    id(p.actor);id(p.agent);
    for(let attempt=0;attempt<8;attempt++){
      if(!this.valid(p))fail("unauthorized");
      const {rev,data}=await this.store.read(p.agent);
      if(!this.valid(p))fail("unauthorized");
      const s=structuredClone(data);
      if(s.siteEpoch!==undefined&&s.siteEpoch!==(this.real?.fixedPrincipal?.epoch??this.store.syntheticEpoch))fail("forbidden");
      if(this.store.syntheticEpoch!==undefined&&(s.session||s.realAuthority||s.jobs.some(j=>isTerminal(j.request.operation))))fail("forbidden");
      migrateSession(s);
      let authority:Authority|undefined;
      if(this.real){
        const fixed=this.real.fixedPrincipal??{actor:"actor-a",agent:"device-a"};
        if(p.actor!==fixed.actor||p.agent!==fixed.agent)fail("forbidden");
        const operator=this.real.current(p.agent,"operator"),device=this.real.current(p.agent,"device");
        if(!operator||!device)fail("unauthorized");
        authority={operator,device};
        if(this.real.generation(p)!==authority[p.role])fail("unauthorized");
        // A one-shot acceptance database cannot acquire new effect authority
        // after a restart or either credential generation changes.
        if(s.realAuthority?!same(s.realAuthority,authority):s.jobs.length!==0||s.receipts.length!==0||s.session!==undefined)fail("unauthorized");
        s.realAuthority=authority;
      }else if(s.realAuthority)fail("forbidden");
      if(s.owner!==null&&s.owner!==p.actor)fail("forbidden");
      const now=uint(this.clock());
      // Fail closed on rollback; no claim under uncertain wall clock.
      if(now<Math.max(s.lastNow,this.observedNow.get(p.agent)??0)){
        this.uncertain.add(p.agent);fail("unavailable");
      }
      // Remember even observations from rejected or read-only requests. A later
      // rollback cannot resurrect an already-expired local fixture session.
      this.observedNow.set(p.agent,now);
      const result=fn(s,now);
      if(!result.write)return result.value;
      s.owner=p.actor;s.lastNow=now;
      // Check the actual proposed row, including owner/time, on every CAS attempt.
      // A claim creates obligations; only a first terminal transition discharges one.
      if(capacityOf(s,this.limits).reserve_deficit)fail("quota_exceeded");
      if(!this.valid(p))fail("unauthorized");
      // A thrown/ambiguous CAS is not retried; subsequent exact retry reads receipt.
      if(await (authority?this.real!.casFenced(p.agent,rev,s,authority):this.store.cas(p.agent,rev,s))){if(result.fault)fail(result.fault);return result.value;}
    }
    return fail("quota_exceeded");
  }
  // Internal operator-only telemetry; no new MCP or device route, no expiry write,
  // no owner assignment, no receipt and no freshness changes.
  async capacity(p:Principal){
    if(p.role!=="operator")fail("forbidden");
    return this.transact(p,s=>({value:capacityOf(s,this.limits),write:false}));
  }
  private expire(s:Snapshot,now:number){
    this.currentSession(s,now);
    for(const j of s.jobs){
      if(j.state==="queued"&&now>=j.request.deadline)j.state="timed_out";
      if(active(j)&&now>=j.lease!.expires_at){j.state="unknown_outcome";if(isTerminal(j.request.operation)&&live(s))s.session!.state="unknown";}
    }
  }
  async enqueue(p:Principal,raw:unknown){
    if(p.role!=="operator")fail("forbidden");
    const req=jobRequest(raw);encode(req);
    if(isTerminal(req.operation)&&!this.fixtureTerminal)fail("forbidden");
    if(req.operation.kind==="terminal_open_live"&&!this.fixtureLive)fail("forbidden");
    if(req.agent_id!==p.agent)fail("forbidden");
    return this.transact(p,(s,now)=>{
      const old=s.jobs.find(j=>j.request.job_id===req.job_id||j.request.request_id===req.request_id);
      if(old){if(!same(old.request,req))fail("conflict");return {value:{job_id:req.job_id},write:false};}
      this.expire(s,now);
      const op=req.operation;
      if(this.real&&!fixedAdmission(s,op))fail("conflict");
      if(isTerminal(op)&&op.kind==="terminal_write"){
        const prior=s.jobs.find(j=>j.request.operation.kind==="terminal_write"&&j.request.operation.payload.session_id===op.payload.session_id&&j.request.operation.payload.write_id===op.payload.write_id);
        if(prior){const p=prior.request.operation;if(p.kind!=="terminal_write"||dataHex(p.payload.data)!==dataHex(op.payload.data))fail("conflict");return {value:{job_id:prior.request.job_id},write:false};}
      }
      if(!this.allowed(s,op))fail("conflict");
      if(isTerminal(op)&&s.jobs.some(j=>(active(j)||j.state==="queued")&&isTerminal(j.request.operation)))fail("conflict");
      if(live(s)&&op.kind!=="terminal_close"&&s.jobs.length>=this.limits.jobs-1)fail("quota_exceeded");
      if(now>=req.deadline)fail("expired");
      if(req.deadline-now>60000||s.jobs.length>=this.limits.jobs||(op.kind!=="terminal_close"&&s.receipts.length>=this.limits.receipts-RESERVE))fail("quota_exceeded");
      this.expire(s,now);
      s.jobs.push({actor:p.actor,request:req,state:"queued",lease:null,history:[],events:[],streams:{stdout:0,stderr:0},completion:null,cancel:false,reconciliations:[]});
      return {value:{job_id:req.job_id},write:true};
    });
  }
  async status(p:Principal,jid:string,cancel=false){
    if(p.role!=="operator")fail("forbidden");id(jid);
    return this.transact(p,(s,now)=>{
      this.expire(s,now);const j=s.jobs.find(j=>j.request.job_id===jid);
      if(!j||j.actor!==p.actor)fail("forbidden");
      if(cancel){if(j.state==="queued")j.state="cancelled";else if(active(j)){j.cancel=true;if(isTerminal(j.request.operation)&&live(s))s.session!.state="unknown";}}
      return {value:{job_id:jid,state:j.state,cancel_requested:j.cancel,receipt_count:s.receipts.length,receipt_limit:this.limits.receipts},write:true};
    });
  }
  async device(p:Principal,route:Route,r:DeviceRequest):Promise<DeviceResponse>{
    if(p.role!=="device"||p.agent!==r.agent_id)fail("forbidden");
    return this.transact<DeviceResponse>(p,(s,now)=>{
      if(route==="receipt"){
        if(now>=r.deadline)fail("expired");
        const q=r.payload as ReceiptQuery;
        const old=s.receipts.find(x=>x.rec.original.request_id===q.original_request_id);
        if(!old)return {value:reply(r,{status:"missing"}),write:false};
        if(old.actor!==p.actor)fail("forbidden");
        const m=old.rec.original.payload;
        if(m.route!==q.route||!same(scope(m.route,m.payload),[q.job_id,q.lease]))fail("conflict");
        const value=reply(r,{status:"found",value:old.rec});encode(value);
        return {value,write:false};
      }
      const old=s.receipts.find(x=>x.rec.original.request_id===r.request_id);
      if(old){
        if(old.actor!==p.actor)fail("forbidden");
        if(!same(old.rec.original,{...r,payload:{route,payload:r.payload}}))fail("conflict");
        return {value:{...old.rec.reply,payload:old.rec.reply.payload.payload},write:false};
      }
      if(now>=r.deadline)fail("expired");
      const admission=route==="heartbeat"||route==="claim";
      this.expire(s,now);
      const closeQueued=s.session?.state==="receipt_committed"&&s.jobs.some(j=>j.state==="queued"&&j.request.operation.kind==="terminal_close");
      const closeClaim=route==="claim"&&closeQueued;
      // One fresh authenticated heartbeat tied to this exact queued close, not
      // a general exemption. Replay returns its existing receipt above.
      const closeHeartbeat=route==="heartbeat"&&closeQueued&&!s.session!.closeHeartbeatUsed
        &&s.session!.deviceGeneration===this.generation(p)&&(r.payload as Capabilities).accepting
        &&(r.payload as Capabilities).capabilities.includes("terminal_close");
      if(s.receipts.length>=this.limits.receipts||(admission&&!closeClaim&&!closeHeartbeat&&s.receipts.length>=this.limits.receipts-RESERVE))fail("quota_exceeded");
      if(closeHeartbeat)s.session!.closeHeartbeatUsed=true;
      // An invalid full-effect report for the exact current terminal attempt quarantines
      // without acknowledging success or recording a successful receipt.
      if(route==="complete"){
        const co=r.payload as Completion,j=s.jobs.find(j=>j.request.job_id===co.job_id&&active(j)&&same(j.lease,co.lease));
        if(j&&isTerminal(j.request.operation)&&s.session?.deviceGeneration!==this.generation(p))fail("conflict");
        if(j&&isTerminal(j.request.operation)&&co.body.status==="succeeded"&&(!this.terminalCompletionOK(s,j,co,p,now))){
          if(live(s))s.session!.state="unknown";j.state="unknown_outcome";
          return {value:reply(r,{code:"conflict"}),write:true,fault:"conflict"};
        }
      }
      const value=reply(r,this.apply(s,p,route,r.payload,now));
      const rec=receipt(route,r,value);
      budget(r,value,rec);s.receipts.push({actor:p.actor,rec});
      // Reserve bytes for terminal operations. A rejected transaction leaves no receipt.
      // The close claim/running event consume their own pre-reserved obligations.
      const closeEvent=route==="events"&&s.jobs.some(j=>j.request.job_id===(r.payload as Event).job_id&&j.request.operation.kind==="terminal_close");
      if(route!=="complete"&&route!=="reconcile"&&!closeClaim&&!closeEvent&&!closeHeartbeat&&bytes(JSON.stringify(s))>this.limits.bytes-65536)fail("quota_exceeded");
      return {value,write:true};
    });
  }
  private terminalCompletionOK(s:Snapshot,j:Job,c:Completion,p:Principal,now:number):boolean {
    const x=s.session,op=j.request.operation;
    if(!x||!live(s)||x.deviceGeneration!==this.generation(p)||x.actor!==p.actor||j.cancel||j.state!=="running"||c.body.status!=="succeeded"||!matches(op,c.body.value))return false;
    const result=c.body.value;
    if(opening(op)){
      if(x.state!=="opening"||x.openingJob!==j.request.job_id||!same(x.openingLease,c.lease)||now>=x.openingLease.expires_at||now>=j.request.deadline)return false;
      if(result.kind!=="terminal_opened"&&result.kind!=="terminal_opened_live")return false;
      const sid=result.payload.session_id;
      if(s.jobs.some(old=>{
        const body=old.completion?.body;
        return body?.status==="succeeded"&&(body.value.kind==="terminal_opened"||body.value.kind==="terminal_opened_live")&&body.value.payload.session_id===sid;
      }))return false;
      if(op.kind==="terminal_open_live"){
        return x.mode==="live"&&result.kind==="terminal_opened_live"&&
          (result.payload.policy_end_at===null||result.payload.policy_end_at>now);
      }
      if(x.mode!=="bounded"||result.kind!=="terminal_opened")return false;
      const t=result.payload.expires_at,issued=t-x.ttl;
      return t>now&&issued>=x.claimedAt&&issued<=now;
    }
    if(this.real&&op.kind==="terminal_read"){
      if(result.kind!=="terminal_read"||result.payload.eof)return false;
      // Exact complete marker, not the printf command echo.
      const raw=Array.from(dataHex(result.payload.data).match(/../g)??[],h=>String.fromCharCode(parseInt(h,16))).join("");
      if(!/(?:^|\n)LLMD_OK\r?\n/.test(raw))return false;
    }
    const end=sessionEnd(x);
    return this.allowed(s,op)&&x.state==="receipt_committed"&&(end===null||now<end);
  }
  private apply(s:Snapshot,p:Principal,route:MutationRoute,payload:unknown,now:number):unknown{
    if(route==="heartbeat"){
      if(live(s)&&s.session!.deviceGeneration!==this.generation(p))s.session!.state="unknown";
      s.hb={at:now,p:payload as Capabilities,epoch:this.epoch,...(this.fixtureTerminal?{deviceGeneration:this.generation(p)}:{})};
      this.currentSession(s,now);
      return {server_time:now,cancel_jobs:s.jobs.filter(j=>active(j)&&j.cancel&&j.actor===p.actor).map(j=>j.request.job_id)};
    }
    if(route==="claim"){
      if(!s.hb||s.hb.epoch!==this.epoch||!s.hb.p.accepting||now-s.hb.at>=30000||s.jobs.some(j=>active(j)||j.state==="unknown_outcome"))return {jobs:[]};
      if(live(s)&&s.session!.deviceGeneration!==this.generation(p)){s.session!.state="unknown";return {jobs:[]};}
      const eligible=s.jobs.filter(j=>j.actor===p.actor&&j.state==="queued"&&s.hb!.p.capabilities.includes(j.request.operation.kind)&&this.allowed(s,j.request.operation)
        &&(!isTerminal(j.request.operation)||(!this.uncertain.has(p.agent)&&s.hb!.deviceGeneration===this.generation(p))));
      const j=eligible.find(j=>j.request.operation.kind==="terminal_close")??eligible[0];
      if(!j)return {jobs:[]};
      // Above the polling ceiling, the sole exception is the reserved close claim.
      if(s.receipts.length>=this.limits.receipts-RESERVE&&j.request.operation.kind!=="terminal_close")return {jobs:[]};
      s.fence=uint(s.fence+1);
      j.lease={lease_id:randomUUID(),fencing_token:s.fence,expires_at:Math.min(uint(now+LEASE_MS),j.request.deadline)};
      j.history=[j.lease];j.state="leased";
      const op=j.request.operation;
      if(opening(op)){
        if(s.jobs.length>=this.limits.jobs)fail("quota_exceeded");
        const common:SessionCommon={state:"opening",actor:p.actor,epoch:this.epoch,deviceGeneration:this.generation(p),openingJob:j.request.job_id,openingLease:j.lease,claimedAt:now,id:null};
        s.session=op.kind==="terminal_open_live"?{...common,mode:"live",policyEndAt:null}:{...common,mode:"bounded",ttl:op.payload.ttl_ms,expiresAt:null};
      }
      if(isTerminal(op)&&!opening(op)){
        if(!s.session||s.session.state!=="receipt_committed")fail("conflict");
        const end=sessionEnd(s.session);
        if(end!==null)j.lease.expires_at=Math.min(j.lease.expires_at,end);
      }
      return {jobs:[{request:j.request,lease:j.lease}]};
    }
    const [jid,old]=scope(route,payload);
    const j=s.jobs.find(j=>j.request.job_id===jid&&j.actor===p.actor);
    if(!j)fail("forbidden");
    if(route==="reconcile"){
      const r=payload as Reconcile;
      if(j.state!=="unknown_outcome"||!j.history.some(l=>same(l,old)))fail("conflict");
      const prev=j.reconciliations.find(x=>x.reconciliation_id===r.reconciliation_id);
      if(prev&&!same(prev,r))fail("conflict");
      if(!prev){if(j.reconciliations.length>=MAX_EVENTS)fail("quota_exceeded");j.reconciliations.push(r);}
      return {job_id:jid,historical_lease:r.historical_lease,reconciliation_id:r.reconciliation_id,accepted:true};
    }
    if(!old||!same(j.lease,old))fail("conflict");
    if(now>=old.expires_at)fail("expired");
    if(route==="events"){
      const e=payload as Event,prev=j.events.find(x=>x.seq===e.seq);
      if(prev){if(!same(prev,e))fail("conflict");return {accepted:true};}
    }
    if(route==="complete"&&j.completion){if(!same(j.completion,payload))fail("conflict");return {accepted:true};}
    if(!active(j))fail("conflict");
    if(isTerminal(j.request.operation)&&route!=="complete"&&(!live(s)||s.session!.deviceGeneration!==this.generation(p)))fail("conflict");
    if(route==="renew"){
      const r=payload as Renew;
      if(j.cancel||isTerminal(j.request.operation))fail("conflict");
      const n=Math.min(r.requested_expires_at,j.request.deadline,uint(now+LEASE_MS));
      if(n<=old.expires_at)fail("conflict");
      if(j.history.length>=MAX_EVENTS)fail("quota_exceeded");
      j.lease={...old,expires_at:n};j.history.push(j.lease);
      return {job_id:jid,old_lease:old,approved_expires_at:n};
    }
    if(route==="events"){
      const e=payload as Event,b=e.body;
      if(e.seq<=(j.events.at(-1)?.seq??0))fail("conflict");
      if(j.events.length>=MAX_EVENTS)fail("quota_exceeded");
      if(b.kind==="state"){if(j.state!=="leased")fail("conflict");j.state="running";}
      else if(b.kind==="output"){const c=b.payload;if(j.state!=="running"||c.seq<=j.streams[c.stream])fail("conflict");j.streams[c.stream]=c.seq;}
      else if(!j.cancel)fail("conflict");
      j.events.push(e);
    }else{
      const c=payload as Completion;
      if(c.body.status==="succeeded"&&(j.state!=="running"||!matches(j.request.operation,c.body.value)))fail("conflict");
      if(isTerminal(j.request.operation)){
        if(c.body.status!=="succeeded"){if(live(s))s.session!.state="unknown";}
        else if(c.body.value.kind==="terminal_opened"||c.body.value.kind==="terminal_opened_live"){
          // Same CAS as exact completion + full receipt. Delivery is not proven here.
          const x=s.session!,v=c.body.value;
          if(x.mode==="bounded"&&v.kind==="terminal_opened")x.expiresAt=v.payload.expires_at;
          else if(x.mode==="live"&&v.kind==="terminal_opened_live")x.policyEndAt=v.payload.policy_end_at;
          else fail("conflict");
          x.id=v.payload.session_id;x.state="receipt_committed";
        }else if(c.body.value.kind==="terminal_closed")s.session!.state="fixture_closed";
      }
      j.state=c.body.status;j.completion=c;
    }
    return {accepted:true};
  }
}
