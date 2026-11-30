import {ownerConfig,primary,authorityValues,authorityGuard} from './adapter.mjs';
// Native-only; caller must also enforce empty tool arguments and a valid request ID.
export async function initialize(env,verifiedId){
 const c=await ownerConfig(env,verifiedId,'init');
 if(!c)throw Error('denied');
 const db=env.DB;
 const sql='INSERT INTO llmd_site_authority (agent_id,actor,owner_id,epoch,operator_generation,device_generation,bound_operator_generation,bound_device_generation,device_hash,operator_enabled,device_enabled) SELECT ?,?,?,?,?,?,?,?,?,1,1 WHERE NOT EXISTS (SELECT 1 FROM llmd_site_authority WHERE agent_id=? OR epoch=?) AND NOT EXISTS (SELECT 1 FROM llmd_v2_device_state WHERE agent_id=?)';
 const result=await db.prepare(sql).bind(...authorityValues(c),c.agent,c.epoch,c.agent).run();
 if(result?.success!==true||result.meta?.changes!==1)throw Error('not inserted or ambiguous');
 // Single authoritative statement verifies exact row and absent snapshot together.
 const row=await primary(db).prepare('SELECT 1 AS ok FROM llmd_site_authority WHERE '+authorityGuard+' AND operator_enabled=1 AND device_enabled=1 AND NOT EXISTS (SELECT 1 FROM llmd_v2_device_state WHERE agent_id=?)').bind(...authorityValues(c),c.agent).first();
 if(row?.ok!==1)throw Error('postcondition failed');
 return {inserted:true};
}
