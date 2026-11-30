
import {type Principal,Queue,type SnapshotStore,type RealFence} from "./queue.ts";
import {mcpTools,terminalCall,storedResult} from "./mcp-tools.ts";
import {type Code,type DeviceRequest,VERSION,Fault,decode,encode,fields,id,uint,choice,request,reply,routes,fail} from "./wire.ts";
// Fixture registry: trusted caller registers identities; no caller-supplied principal in JSON.
// Never attach this registry to a public listener or use real credentials.
export class FixtureAuth{
  private entries=new Map<string,Principal>();
  register(token:string,p:Principal){id(p.actor);id(p.agent);this.entries.set(token,Object.freeze({...p}));}
  revoke(token:string){this.entries.delete(token);}
  get(token:string){return this.entries.get(token);}
  valid(p:Principal){return [...this.entries.values()].includes(p);}
}
const statuses:Partial<Record<Code,number>>={invalid_request:400,unsupported_version:400,unauthorized:401,forbidden:403,conflict:409,expired:410,quota_exceeded:413,unavailable:503,internal:500};
export class Cloud{
  readonly queue:Queue;
  constructor(private store:SnapshotStore,private auth:Pick<FixtureAuth,"get"|"valid">,clock:()=>number,private fixtureTerminal=false,private fixtureLive=false,private real?:RealFence){
    if(real&&(fixtureTerminal||fixtureLive||store!==real))fail("internal");
    this.queue=new Queue(store,clock,p=>auth.valid(p),fixtureTerminal||!!real,fixtureLive,real);
  }
  // Trusted offline registration; never advertise terminal tools by default.
  tools(){return mcpTools(this.fixtureTerminal||!!this.real,this.fixtureLive,!!this.real);}
  operator(token:string):Principal{
    const p=this.auth.get(token);if(!p||!this.auth.valid(p))fail("unauthorized");
    if(p.role!=="operator")fail("forbidden");return p;
  }
  async device(method:string,path:string,token:string,raw:Uint8Array):Promise<{status:number,body:Uint8Array}>{
    let parsed:unknown;
    try{
      if(method!=="POST"||!path.startsWith("/v2/agent/"))fail();
      const route=choice(path.slice(10),routes);
      parsed=decode(raw);const p=this.auth.get(token);
      if(!p)fail("unauthorized");
      const r=request(parsed,route);
      const value=await this.queue.device(p,route,r);
      return {status:200,body:encode(value)};
    }catch(e){
      const code=e instanceof Fault?e.code:"internal";
      let body:unknown={code};
      try{const x=parsed as DeviceRequest;body=reply({protocol_version:VERSION,request_id:id(x.request_id),agent_id:id(x.agent_id),deadline:0,payload:null},{code});}catch{/* malformed cannot correlate */}
      return {status:statuses[code]??500,body:encode(body)};
    }
  }
  async mcp(token:string,raw:Uint8Array):Promise<unknown>{
    const p=this.operator(token);
    const o=fields(decode(raw),"name","args");
    const extra=terminalCall(o.name,o.args,p,this.fixtureTerminal||!!this.real,this.fixtureLive,!!this.real);
    if(extra){
      if(extra.kind==="result")return storedResult(this.store,p,extra.job_id,()=>this.auth.get(token)===p);
      return this.queue.enqueue(p,extra.request);
    }
    if(this.real&&o.name!=="llmd.job.status"&&o.name!=="llmd.job.cancel")fail("forbidden");
    const name=choice(o.name,["llmd.ping","llmd.echo","llmd.system.status","llmd.job.status","llmd.job.cancel"] as const);
    if(name==="llmd.job.status"||name==="llmd.job.cancel"){
      const a=fields(o.args,"agent_id","job_id");if(id(a.agent_id)!==p.agent)fail("forbidden");
      return this.queue.status(p,id(a.job_id),name==="llmd.job.cancel");
    }
    const a=fields(o.args,"agent_id","job_id","request_id","deadline",...(name==="llmd.echo"?["text"]:[]));
    return this.queue.enqueue(p,{protocol_version:VERSION,agent_id:id(a.agent_id),job_id:id(a.job_id),request_id:id(a.request_id),deadline:uint(a.deadline),operation:name==="llmd.echo"?{kind:"echo",payload:{text:a.text}}:{kind:name.slice(5)}});
  }
}
