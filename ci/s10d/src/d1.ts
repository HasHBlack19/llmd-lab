import { randomUUID } from "node:crypto";
import { bytes, fail, id, uint } from "./wire.ts";
import { MAX_SNAPSHOT_BYTES, RETAINED_LIMITS, empty, type Snapshot, type SnapshotStore } from "./queue.ts";

// Narrow, structural D1 seam. No assumption that a private Site exposes it.
interface Statement {
  bind(...values:(string|number)[]):Statement;
  first<T>():Promise<T|null>;
  run():Promise<{success:boolean,meta?:{changes?:number}}>;
}
export interface D1Database { prepare(sql:string):Statement; }
export class D1SnapshotStore implements SnapshotStore {
  constructor(private readonly db:D1Database){}
  async read(agent:string):Promise<{rev:number,data:Snapshot}>{
    const row=await this.db.prepare("SELECT rev, data FROM llmd_v2_device_state WHERE agent_id = ?").bind(id(agent)).first<{rev:number,data:string}>();
    if(!row) return {rev:0,data:empty()};
    if(typeof row.data!=="string"||bytes(row.data)>MAX_SNAPSHOT_BYTES) fail("internal");
    const rev=uint(row.rev); if(rev===0) fail("internal");
    // DB is trusted internal state; this is corruption detection, not untrusted input validation.
    let data:Snapshot;
    try {data=JSON.parse(row.data);} catch {return fail("internal");}
    if(!data||!Array.isArray(data.jobs)||!Array.isArray(data.receipts)||!Number.isSafeInteger(data.lastNow)||!Number.isSafeInteger(data.fence)) fail("internal");
    return {rev,data};
  }
  async cas(agent:string,rev:number,next:Snapshot):Promise<boolean>{
    id(agent);uint(rev);const newRev=uint(rev+1);
    const data=JSON.stringify(next);
    if(bytes(data)>MAX_SNAPSHOT_BYTES) fail("quota_exceeded");
    const result=rev===0
      ?await this.db.prepare("INSERT INTO llmd_v2_device_state(agent_id,rev,data) VALUES(?,?,?) ON CONFLICT(agent_id) DO NOTHING").bind(agent,newRev,data).run()
      :await this.db.prepare("UPDATE llmd_v2_device_state SET rev=?,data=? WHERE agent_id=? AND rev=?").bind(newRev,data,agent,rev).run();
    // No retries on ambiguous provider response. A subsequent correlated request
    // re-reads the authoritative receipt in the same atomic row.
    if(!result.success||!(result.meta?.changes===0||result.meta?.changes===1)) fail("unavailable");
    return result.meta.changes===1;
  }
}

type RunResult={success:boolean,meta?:{changes?:number}};
interface RetainedStatement extends Statement {
  bind(...values:(string|number)[]):RetainedStatement;
  all<T>():Promise<{success:boolean,results:T[]}>;
}
// Only a provider with atomic, serializable batch and a coherent single-statement
// read may implement this seam. Never select it automatically from a D1 binding.
export interface RetainedDatabase extends D1Database {
  prepare(sql:string):RetainedStatement;
  batch(statements:RetainedStatement[]):Promise<RunResult[]>;
}
const MARK="llmd-retained-v1:";
const GROUP=32, PART=32768, MAX_BATCH=128, MAX_PAGES=1024, MAX_ARGUMENT=512*1024;
type PageMap=Map<string,string>;
type Row={rev:number,data:string,page:string|null,body:string|null};
type Head=Omit<Snapshot,"jobs"|"receipts"> & {jobCount:number,receiptCount:number};
function json<T>(raw:string):T {
  try{return JSON.parse(raw) as T;}catch{return fail("internal");}
}
function checked(data:Snapshot,expanded:boolean):Snapshot {
  const lim=expanded?RETAINED_LIMITS:{jobs:256,receipts:2048,bytes:MAX_SNAPSHOT_BYTES};
  if(!data||!Array.isArray(data.jobs)||!Array.isArray(data.receipts)||!Number.isSafeInteger(data.lastNow)||!Number.isSafeInteger(data.fence)
    ||data.jobs.length>lim.jobs||data.receipts.length>lim.receipts||bytes(JSON.stringify(data))>lim.bytes)fail("internal");
  return data;
}
function pagesOf(s:Snapshot):PageMap {
  const {jobs,receipts,...rest}=s;
  const head:Head={...rest,jobCount:jobs.length,receiptCount:receipts.length};
  const pages:PageMap=new Map([["meta",JSON.stringify(head)]]);
  for(const [kind,list] of [["j",jobs],["r",receipts]] as const){
    for(let i=0;i<list.length;i+=GROUP){
      const raw=JSON.stringify(list.slice(i,i+GROUP));
      for(let pos=0,part=0;pos<raw.length;part++){
        let end=Math.min(raw.length,pos+PART);
        // Do not split a Unicode surrogate pair across SQL TEXT values.
        if(end<raw.length&&raw.charCodeAt(end-1)>=0xd800&&raw.charCodeAt(end-1)<=0xdbff)end--;
        pages.set(kind+":"+i/GROUP+":"+part,raw.slice(pos,end));pos=end;
      }
    }
  }
  if(pages.size>MAX_PAGES||[...pages.values()].some(v=>bytes(v)>4*PART))fail("quota_exceeded");
  return pages;
}
function fromPages(pages:PageMap):Snapshot {
  const raw=pages.get("meta");if(raw===undefined)fail("internal");
  const {jobCount,receiptCount,...rest}=json<Head>(raw);
  if(!Number.isSafeInteger(jobCount)||jobCount<0||jobCount>RETAINED_LIMITS.jobs
    ||!Number.isSafeInteger(receiptCount)||receiptCount<0||receiptCount>RETAINED_LIMITS.receipts)fail("internal");
  let seen=1;
  function list<T>(kind:string,count:number):T[]{
    const out:T[]=[];
    for(let i=0;i<count;i+=GROUP){
      let raw="",part=0;
      for(;;part++){const v=pages.get(kind+":"+i/GROUP+":"+part);if(v===undefined)break;raw+=v;seen++;}
      if(!part)fail("internal");
      const group=json<T[]>(raw);
      if(!Array.isArray(group)||group.length!==Math.min(GROUP,count-i))fail("internal");
      out.push(...group);
    }
    return out;
  }
  const jobs=list<Snapshot["jobs"][number]>("j",jobCount),receipts=list<Snapshot["receipts"][number]>("r",receiptCount);
  if(seen!==pages.size)fail("internal");
  return checked({...rest,jobs,receipts},true);
}
export class RetainedD1SnapshotStore implements SnapshotStore {
  readonly retainedCapacity=true as const;
  // One bounded immutable encoding cache; not an authoritative read. Each read
  // still selects the head and pages together, and every CAS fences on the DB.
  private cached?:{agent:string,rev:number,pages:PageMap};
  constructor(private readonly db:RetainedDatabase,offlineConfirmed:true){
    if(offlineConfirmed!==true)fail("unavailable");
  }
  async read(agent:string):Promise<{rev:number,data:Snapshot}>{
    id(agent);
    const result=await this.db.prepare("SELECT s.rev,s.data,p.page,p.body FROM llmd_v2_device_state s LEFT JOIN llmd_v2_retained_pages p ON p.agent_id=s.agent_id WHERE s.agent_id=?").bind(agent).all<Row>();
    if(!result.success||!Array.isArray(result.results))fail("unavailable");
    const rows=result.results;
    if(!rows.length){this.cached={agent,rev:0,pages:new Map()};return {rev:0,data:empty()};}
    const first=rows[0],rev=uint(first.rev);
    if(!rev||typeof first.data!=="string"||rows.length>MAX_PAGES)fail("internal");
    const pages:PageMap=new Map();
    if(!first.data.startsWith(MARK)){
      if(rows.length!==1||first.page!==null||first.body!==null||bytes(first.data)>MAX_SNAPSHOT_BYTES)fail("internal");
      const data=checked(json<Snapshot>(first.data),false);
      this.cached={agent,rev,pages};return {rev,data};
    }
    let size=0;
    for(const row of rows){
      if(row.rev!==rev||row.data!==first.data||typeof row.page!=="string"||typeof row.body!=="string"||pages.has(row.page)||bytes(row.body)>4*PART)fail("internal");
      size+=bytes(row.body);if(size>RETAINED_LIMITS.bytes+4096)fail("internal");
      pages.set(row.page,row.body);
    }
    const data=fromPages(pages);this.cached={agent,rev,pages};return {rev,data};
  }
  async cas(agent:string,rev:number,next:Snapshot):Promise<boolean>{
    id(agent);uint(rev);
    if(next.jobs.length>RETAINED_LIMITS.jobs||next.receipts.length>RETAINED_LIMITS.receipts||bytes(JSON.stringify(next))>RETAINED_LIMITS.bytes)fail("quota_exceeded");
    const newRev=uint(rev+1);
    if(this.cached?.agent!==agent||this.cached.rev!==rev){
      const current=await this.read(agent);if(current.rev!==rev)return false;
    }
    // An interleaved read on the same adapter can replace the cache while awaiting.
    // Never compute a delta against a different agent/revision.
    if(this.cached?.agent!==agent||this.cached.rev!==rev)fail("unavailable");
    const old=this.cached.pages, nextPages=pagesOf(next),marker=MARK+randomUUID();
    const guard="EXISTS (SELECT 1 FROM llmd_v2_device_state WHERE agent_id=? AND rev=? AND data=?)";
    const statements:RetainedStatement[]=[rev===0
      ?this.db.prepare("INSERT INTO llmd_v2_device_state(agent_id,rev,data) VALUES(?,?,?) ON CONFLICT(agent_id) DO NOTHING").bind(agent,newRev,marker)
      :this.db.prepare("UPDATE llmd_v2_device_state SET rev=?,data=? WHERE agent_id=? AND rev=?").bind(newRev,marker,agent,rev)];
    const counts=[1];
    // Pack changed pages into bounded JSON arguments. Otherwise a large valid
    // expiry sweep or a shifted serialization could exceed the statement ceiling
    // even with enough logical reserve for its completion. JSON is internal only.
    function packed(items:Iterable<unknown>,emit:(arg:string,n:number)=>void):void{
      let parts:string[]=[],size=2;
      for(const item of items){
        const raw=JSON.stringify(item),n=bytes(raw);
        if(n+2>MAX_ARGUMENT)fail("quota_exceeded");
        if(size+n+(parts.length?1:0)>MAX_ARGUMENT){emit("["+parts.join(",")+"]",parts.length);parts=[];size=2;}
        size+=n+(parts.length?1:0);parts.push(raw);
      }
      if(parts.length)emit("["+parts.join(",")+"]",parts.length);
    }
    packed([...nextPages].filter(([key,value])=>old.get(key)!==value),(arg,n)=>{
      statements.push(this.db.prepare("INSERT INTO llmd_v2_retained_pages(agent_id,page,body) SELECT ?,json_extract(value,'$[0]'),json_extract(value,'$[1]') FROM json_each(?) WHERE "+guard+" ON CONFLICT(agent_id,page) DO UPDATE SET body=excluded.body").bind(agent,arg,agent,newRev,marker));
      counts.push(n);
    });
    packed([...old.keys()].filter(key=>!nextPages.has(key)),(arg,n)=>{
      statements.push(this.db.prepare("DELETE FROM llmd_v2_retained_pages WHERE agent_id=? AND page IN (SELECT value FROM json_each(?)) AND "+guard).bind(agent,arg,agent,newRev,marker));
      counts.push(n);
    });
    if(statements.length>MAX_BATCH)fail("quota_exceeded");
    // All page changes and the head are committed together, or none are.
    // Unique marker prevents the loser of a same-revision race touching winner pages.
    // A thrown or malformed response is ambiguous: never retry it here.
    const results=await this.db.batch(statements);
    this.cached=undefined;
    if(results.length!==statements.length||results.some((x,i)=>!x.success||(x.meta?.changes!==0&&x.meta?.changes!==counts[i])))fail("unavailable");
    const won=results[0].meta!.changes===1;
    if(results.some((x,i)=>x.meta!.changes!==(won?counts[i]:0)))fail("unavailable");
    return won;
  }
}
