import {DatabaseSync} from "node:sqlite";
import {randomUUID} from "node:crypto";
import {empty,MAX_SNAPSHOT_BYTES,type Principal,type Snapshot,type RealFence} from "./queue.ts";
import {bytes,fail,id,uint} from "./wire.ts";

// Local-only SQLite implementation of the existing snapshot CAS seam.
// Never use this synthetic auth registry on a public listener.
export const OPERATOR_TOKEN="llmd-test-operator-a",DEVICE_TOKEN="llmd-test-a";
export class LocalAuthority implements RealFence{
  private readonly db:DatabaseSync;
  private entries=new Map<string,{principal:Principal,generation:string}>();
  constructor(path:string){
    this.db=new DatabaseSync(path);
    this.db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=2000; CREATE TABLE IF NOT EXISTS llmd_v2_device_state(agent_id TEXT PRIMARY KEY,rev INTEGER NOT NULL,data TEXT NOT NULL); CREATE TABLE IF NOT EXISTS llmd_local_authority(agent_id TEXT NOT NULL,role TEXT NOT NULL,generation TEXT NOT NULL,PRIMARY KEY(agent_id,role));");
  }
  register(role:Principal["role"]){
    const token=role==="operator"?OPERATOR_TOKEN:DEVICE_TOKEN;
    const principal:Principal=Object.freeze({actor:"actor-a",agent:"device-a",role});
    const generation=randomUUID();
    this.db.prepare("INSERT INTO llmd_local_authority(agent_id,role,generation) VALUES(?,?,?) ON CONFLICT(agent_id,role) DO UPDATE SET generation=excluded.generation").run(principal.agent,role,generation);
    this.entries.set(token,{principal,generation});return principal;
  }
  revoke(role:Principal["role"]){
    const token=role==="operator"?OPERATOR_TOKEN:DEVICE_TOKEN;
    const entry=this.entries.get(token);if(!entry)return;
    this.db.prepare("DELETE FROM llmd_local_authority WHERE agent_id=? AND role=? AND generation=?").run(entry.principal.agent,role,entry.generation);
    this.entries.delete(token);
  }
  current(agent:string,role:Principal["role"]):string|null{
    const row=this.db.prepare("SELECT generation FROM llmd_local_authority WHERE agent_id=? AND role=?").get(id(agent),role);
    return typeof row?.generation==="string"?row.generation:null;
  }
  generation(p:Principal):string|null{
    for(const e of this.entries.values())if(e.principal===p)return e.generation;
    return null;
  }
  get(token:string):Principal|undefined{
    const p=this.entries.get(token)?.principal;return p&&this.valid(p)?p:undefined;
  }
  valid(p:Principal):boolean{const g=this.generation(p);return g!==null&&g===this.current(p.agent,p.role);}
  async read(agent:string):Promise<{rev:number,data:Snapshot}>{
    const row=this.db.prepare("SELECT rev,data FROM llmd_v2_device_state WHERE agent_id=?").get(id(agent));
    if(!row)return {rev:0,data:empty()};
    if(typeof row.data!=="string"||bytes(row.data)>MAX_SNAPSHOT_BYTES)fail("internal");
    const rev=uint(row.rev),data=JSON.parse(row.data) as Snapshot;
    if(!rev||!data||!Array.isArray(data.jobs)||!Array.isArray(data.receipts)||!Number.isSafeInteger(data.lastNow)||!Number.isSafeInteger(data.fence))fail("internal");
    return {rev,data};
  }
  async cas(_agent:string,_rev:number,_next:Snapshot):Promise<boolean>{return fail("unavailable");}
  async casFenced(agent:string,rev:number,next:Snapshot,authority:{operator:string,device:string}):Promise<boolean>{
    id(agent);uint(rev);const nr=uint(rev+1),data=JSON.stringify(next);
    if(bytes(data)>MAX_SNAPSHOT_BYTES)fail("quota_exceeded");
    // No await inside the transaction. BEGIN IMMEDIATE serializes with the
    // authority table's revoke/rotation even from another SQLite connection.
    this.db.exec("BEGIN IMMEDIATE");
    try{
      if(this.current(agent,"operator")!==authority.operator||this.current(agent,"device")!==authority.device)fail("unauthorized");
      const change=rev===0?this.db.prepare("INSERT INTO llmd_v2_device_state(agent_id,rev,data) VALUES(?,?,?) ON CONFLICT(agent_id) DO NOTHING").run(agent,nr,data):
        this.db.prepare("UPDATE llmd_v2_device_state SET rev=?,data=? WHERE agent_id=? AND rev=?").run(nr,data,agent,rev);
      this.db.exec("COMMIT");return Number(change.changes)===1;
    }catch(e){try{this.db.exec("ROLLBACK");}catch{/* ambiguous failure; never retry here */}throw e;}
  }
  close(){this.db.close();}
}
