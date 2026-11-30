const VERSION = '1.0.0';
const tools = [
  {name:'owner_identity_probe', description:'Return a fingerprint of the authenticated Site identity.', inputSchema:{type:'object', properties:{}, additionalProperties:false}},
  {name:'ping', description:'Returns pong to verify the server is reachable.', inputSchema:{type:'object', properties:{}, additionalProperties:false}},
  {name:'server_info', description:'Returns the server version and current UTC time.', inputSchema:{type:'object', properties:{}, additionalProperties:false}},
  {name:'d1_synthetic_probe', description:'Run a bounded synthetic D1 atomicity and cleanup check.', inputSchema:{type:'object', properties:{}, additionalProperties:false}}
];

async function syntheticProbe(db) {
  if (!db) throw new Error('D1 binding unavailable');
  const id = crypto.randomUUID();
  const run = (sql, ...args) => db.prepare(sql).bind(...args).run();
  const read = () => db.prepare('SELECT rev, generation, active, value FROM s7_probe WHERE id = ?').bind(id).first();
  let created = false;
  let checks = {};
  let failure;
  try {
    created = true;
    await run('INSERT INTO s7_probe (id, rev, generation, active, value) VALUES (?, 0, 1, 1, 0)', id);
    const initial = await read();
    checks.create_read = initial?.rev === 0 && initial?.generation === 1 && initial?.active === 1 && initial?.value === 0;
    const update = () => run('UPDATE s7_probe SET rev = rev + 1, value = value + 1 WHERE id = ? AND rev = 0 AND generation = 1 AND active = 1', id);
    const results = await Promise.all([update(), update()]);
    checks.concurrent_one_winner = results.map(r => r.meta.changes).sort().join(',') === '0,1';
    const after = await read();
    checks.conditional_update = after?.rev === 1 && after?.value === 1;
    const stale = await run('UPDATE s7_probe SET rev = rev + 1, value = value + 1 WHERE id = ? AND rev = 0 AND generation = 1 AND active = 1', id);
    checks.stale_rejected = stale.meta.changes === 0;
    const revoked = await run('UPDATE s7_probe SET generation = 2, active = 0 WHERE id = ? AND generation = 1 AND active = 1', id);
    checks.revoke = revoked.meta.changes === 1;
    const blocked = await run('UPDATE s7_probe SET rev = rev + 1, value = value + 1 WHERE id = ? AND rev = 1 AND generation = 1 AND active = 1', id);
    const final = await read();
    checks.revoked_no_mutation = blocked.meta.changes === 0 && final?.rev === 1 && final?.value === 1 && final?.generation === 2 && final?.active === 0;
  } catch (error) {
    failure = 'probe operation failed';
  } finally {
    if (created) {
      try {
        const deleted = await run('DELETE FROM s7_probe WHERE id = ?', id);
        checks.cleanup = deleted.meta.changes === 1 && (await read()) === null;
      } catch (error) { checks.cleanup = false; }
    }
  }
  return {checks, ok: !failure && Object.values(checks).length === 7 && Object.values(checks).every(Boolean), ...(failure ? {error:failure} : {})};
}
export default {
  async fetch(request, env = {}) {
    const url = new URL(request.url);
    if (url.pathname === '/mcp' && request.method === 'POST') {
      let msg;
      try { msg = await request.json(); } catch { return Response.json({jsonrpc:'2.0',id:null,error:{code:-32700,message:'Parse error'}},{status:400}); }
      const respond = result => Response.json({jsonrpc:'2.0',id:msg.id ?? null,result});
      if (msg.method === 'server/discover') return respond({supportedVersions:['2026-07-28'],capabilities:{tools:{}}});
      if (msg.method === 'initialize') return respond({protocolVersion:'2026-07-28',capabilities:{tools:{}},serverInfo:{name:'LLMD Test',version:VERSION}});
      if (msg.method === 'notifications/initialized') return new Response(null,{status:202});
      if (msg.method === 'tools/list') return respond({tools});
      if (msg.method === 'tools/call') {
        const name = msg.params?.name;
        if (name === 'owner_identity_probe') {
          const args = msg.params?.arguments;
          const id = request.headers.get('oai-authenticated-user-id');
          if (!args || typeof args !== 'object' || Array.isArray(args) || Object.keys(args).length !== 0 || !id || !/^[\x21-\x7e]{1,256}$/.test(id)) return respond({content:[{type:'text',text:'Identity unavailable or invalid arguments'}],isError:true});
          const encoded = new TextEncoder().encode('llmd-owner-identity-v1\0' + id);
          const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', encoded));
          const fingerprint = Array.from(hash, b => b.toString(16).padStart(2, '0')).join('');
          return respond({content:[{type:'text',text:JSON.stringify({authenticated:true,fingerprint})}]});
        }
        if (name === 'ping') return respond({content:[{type:'text',text:'pong'}]});
        if (name === 'server_info') return respond({content:[{type:'text',text:JSON.stringify({version:VERSION,time:new Date().toISOString()})}]});
        if (name === 'd1_synthetic_probe') {
          if (!request.headers.get('oai-authenticated-user-id')) return respond({content:[{type:'text',text:'Authenticated user required'}],isError:true});
          const args = msg.params?.arguments;
          if (!args || typeof args !== 'object' || Array.isArray(args) || Object.keys(args).length !== 0) return respond({content:[{type:'text',text:'Expected empty arguments'}],isError:true});
          try {
            const result = await syntheticProbe(env.DB);
            return respond({content:[{type:'text',text:JSON.stringify(result)}],isError:!result.ok});
          } catch { return respond({content:[{type:'text',text:'D1 probe unavailable'}],isError:true}); }
        }
        return respond({content:[{type:'text',text:'Unknown tool'}],isError:true});
      }
      return Response.json({jsonrpc:'2.0',id:msg.id ?? null,error:{code:-32601,message:'Method not found'}});
    }
    if (url.pathname === '/') return new Response('<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>LLMD Test</title><style>body{font:16px system-ui;background:#101621;color:#eaf1fa;max-width:700px;margin:12vh auto;padding:24px;line-height:1.6}code{background:#253247;padding:3px 7px;border-radius:5px}h1{font-size:2.5rem}</style><h1>LLMD Test</h1><p>Приватный тестовый MCP-сервер.</p><p>Инструменты: <code>ping</code> и <code>server_info</code>.</p></html>',{headers:{'content-type':'text/html; charset=utf-8'}});
    return new Response('Not found',{status:404});
  }
};
