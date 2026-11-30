// Native JSON-RPC is not the LLMD ABI. Retain source spans in UTF-16 units.
export const MAX_JSON = 65536;
const fail = () => { throw Error('invalid JSON'); };
const unicode = s => {
  for (const c of s) { const n=c.codePointAt(0); if(n>=0xd800&&n<=0xdfff) fail(); }
  return s;
};
export function decodeNative(raw) {
  if(raw.byteLength>MAX_JSON) fail();
  const source=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw);
  let i=0, idSpan, argsSpan;
  const number=/-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
  const ws=()=>{while(i<source.length&&/[ \t\r\n]/.test(source[i]))i++;};
  function str(){
    const start=i++;
    while(i<source.length){
      const c=source[i++];
      if(c==='\\'){i++;continue;}
      if(c==='"')return unicode(JSON.parse(source.slice(start,i)));
    }
    fail();
  }
  function value(depth,path){
    if(depth>64)fail();
    ws();const start=i;
    const v=read(depth,path);
    if(path.length===1&&path[0]==='id')idSpan=[start,i];
    if(path.length===2&&path[0]==='params'&&path[1]==='arguments')argsSpan=[start,i];
    return v;
  }
  function read(depth,path){
    if(source[i]==='"')return str();
    if(source[i]==='{'){
      i++;ws();const obj=Object.create(null);
      if(source[i]==='}'){i++;return obj;}
      for(;;){
        ws();if(source[i]!=='"')fail();const k=str();
        if(Object.hasOwn(obj,k))fail();
        ws();if(source[i++]!==':')fail();
        obj[k]=value(depth+1,[...path,k]);
        ws();const c=source[i++];if(c==='}')return obj;if(c!==',')fail();
      }
    }
    if(source[i]==='['){
      i++;ws();const a=[];
      if(source[i]===']'){i++;return a;}
      for(;;){
        a.push(value(depth+1,[...path,a.length]));
        ws();const c=source[i++];if(c===']')return a;if(c!==',')fail();
      }
    }
    for(const [t,v] of [['true',true],['false',false],['null',null]]){
      if(source.startsWith(t,i)){i+=t.length;return v;}
    }
    number.lastIndex=i;const m=number.exec(source);if(!m)fail();
    i+=m[0].length;const n=Number(m[0]);if(!Number.isFinite(n))fail();return n;
  }
  const msg=value(0,[]);ws();if(i!==source.length)fail();
  const slice=span=>span===undefined?undefined:source.slice(...span);
  return {msg,idToken:slice(idSpan),argumentsToken:slice(argsSpan)};
}
