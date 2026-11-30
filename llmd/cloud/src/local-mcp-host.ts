import {createServer,type Server} from "node:https";
import {readFileSync} from "node:fs";
import {pathToFileURL} from "node:url";
import {Cloud} from "./cloud.ts";
import {LocalAuthority} from "./local-authority.ts";
import {McpRpc} from "./mcp-rpc.ts";
import {MAX_JSON,routes,encode} from "./wire.ts";
import type {IncomingMessage,ServerResponse} from "node:http";

export function localHost(cloud:Cloud,key:Buffer,cert:Buffer):Server{
  const rpc=new McpRpc(cloud);
  const server=createServer({key,cert,minVersion:"TLSv1.2",requestTimeout:5000,headersTimeout:5000,keepAliveTimeout:1000,maxHeaderSize:8192},(req,res)=>{
    void handle(req,res).catch(()=>{if(!res.headersSent){res.writeHead(500,{"content-type":"application/json"});res.end(encode({error:"internal"}));}else res.destroy();});
  });
  async function handle(req:IncomingMessage,res:ServerResponse){
    const reject=(status:number)=>{res.writeHead(status,{"content-type":"application/json","connection":"close"});res.end(encode({error:"rejected"}));};
    const address=server.address();
    if(!address||typeof address==="string"||address.address!=="127.0.0.1"||req.socket.remoteAddress!=="127.0.0.1"){reject(403);return;}
    const host="127.0.0.1:"+address.port;
    if(req.headers.host!==host||(req.headers.origin!==undefined&&req.headers.origin!=="https://"+host)){reject(403);return;}
    if(req.method!=="POST"){reject(405);return;}
    const path=req.url??"";
    if(path!=="/mcp"&&!routes.some(r=>path==="/v2/agent/"+r)){reject(404);return;}
    if(req.headers["content-type"]?.split(";")[0]?.trim().toLowerCase()!=="application/json"){reject(415);return;}
    const headers=req.rawHeaders.filter((_,i)=>i%2===0).filter(k=>k.toLowerCase()==="authorization");
    const auth=req.headers.authorization;
    if(headers.length!==1||typeof auth!=="string"||!/^Bearer [A-Za-z0-9_-]{1,128}$/.test(auth)){reject(401);return;}
    req.setTimeout(5000,()=>req.destroy());
    const chunks:Buffer[]=[];let length=0;
    for await(const raw of req){const chunk=Buffer.from(raw);length+=chunk.length;if(length>MAX_JSON){reject(413);return;}chunks.push(chunk);}
    const body=Buffer.concat(chunks,length),token=auth.slice(7);
    const response=path==="/mcp"?await rpc.handle(token,body):await cloud.device("POST",path,token,body);
    res.writeHead(response.status,response.body.length?{"content-type":"application/json","cache-control":"no-store"}:{"cache-control":"no-store"});res.end(response.body);
  }
  return server;
}
export async function listenLocal(server:Server,port:number):Promise<number>{
  if(!Number.isInteger(port)||port<0||port>65535)throw Error("port");
  await new Promise<void>((resolve,reject)=>{server.once("error",reject);server.listen(port,"127.0.0.1",()=>{server.off("error",reject);resolve();});});
  const addr=server.address();if(!addr||typeof addr==="string")throw Error("listener");return addr.port;
}
export async function shutdown(server:Server):Promise<void>{
  await new Promise<void>((resolve,reject)=>{server.close(e=>e?reject(e):resolve());server.closeAllConnections();});
}
async function main(){
  const [mode,port,cert,key,db,...extra]=process.argv.slice(2);
  if(mode!=="--fixed-real-acceptance"||!port||!cert||!key||!db||extra.length)throw Error("explicit local review required: --fixed-real-acceptance PORT CERT KEY DB");
  const authority=new LocalAuthority(db);authority.register("operator");authority.register("device");
  const cloud=new Cloud(authority,authority,Date.now,false,false,authority);
  const server=localHost(cloud,readFileSync(key),readFileSync(cert));
  const p=await listenLocal(server,Number(port));console.log("LLMD_LOCAL_MCP_PORT="+p);
  let stopping=false;
  const stop=()=>{if(stopping)return;stopping=true;void shutdown(server).then(()=>authority.close()).catch(()=>{process.exitCode=1;});};
  process.once("SIGINT",stop);process.once("SIGTERM",stop);
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)void main().catch(e=>{console.error(e instanceof Error?e.message:"startup failed");process.exitCode=1;});
