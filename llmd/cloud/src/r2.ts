
import {createHash} from "node:crypto";
import {fail,id,uint} from "./wire.ts";
// Offline-only candidate binding. No issuance of grants and no HTTP artifact route.
export interface R2Bucket{
  put(key:string,data:Uint8Array,options:{onlyIf:{etagDoesNotMatch:string},customMetadata:{sha256:string}}):Promise<object|null>;
  get(key:string):Promise<{size:number,customMetadata?:Record<string,string>,body:ReadableStream<Uint8Array>}|null>;
}
export const hash=(bytes:Uint8Array)=>createHash("sha256").update(bytes).digest("hex");
export class R2Objects{
  constructor(private bucket:R2Bucket){}
  async putFixture(actor:string,agent:string,job:string,fence:number,artifact:string,data:Uint8Array,expected:string){
    const key=[id(actor),id(agent),id(job),String(uint(fence)),id(artifact)].join("/");
    if(fence===0||data.length>1048576||hash(data)!==expected)fail("conflict");
    const result=await this.bucket.put(key,data.slice(),{onlyIf:{etagDoesNotMatch:"*"},customMetadata:{sha256:expected}});
    if(result===null){
      const old=await this.bucket.get(key);
      if(!old||old.size!==data.length||old.customMetadata?.sha256!==expected)fail("conflict");
      const reader=old.body.getReader(),out=new Uint8Array(old.size);let offset=0;
      try{for(;;){const r=await reader.read();if(r.done)break;if(r.value.length>out.length-offset)fail("conflict");out.set(r.value,offset);offset+=r.value.length;}}
      finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
      if(offset!==out.length||hash(out)!==expected)fail("conflict");
    }
    return {size:data.length,sha256:expected};
  }
}
