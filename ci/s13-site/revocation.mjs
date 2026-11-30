import {ownerConfig,primary,authorityValues,authorityGuard} from './adapter.mjs';
// Native-only, fixed namespace, never reset or re-enable a prior authority row.
export async function revoke(env,verifiedId){
 const c=await ownerConfig(env,verifiedId,'revoke');
 if(!c)throw Error('denied');
 const db=env.DB, values=authorityValues(c);
 // One statement is the linearization point relative to both snapshot CAS forms.
 const result=await db.prepare('UPDATE llmd_site_authority SET operator_enabled=0,device_enabled=0 WHERE '+authorityGuard+' AND operator_enabled=1 AND device_enabled=1').bind(...values).run();
 if(result?.success!==true||result.meta?.changes!==1)throw Error('not revoked or ambiguous');
 const row=await primary(db).prepare('SELECT 1 AS ok FROM llmd_site_authority WHERE '+authorityGuard+' AND operator_enabled=0 AND device_enabled=0').bind(...values).first();
 if(row?.ok!==1)throw Error('postcondition failed');
 return {revoked:true};
}
