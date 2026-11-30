import test from "node:test";
import assert from "node:assert/strict";
import {MockOperator, fixture, validate, view, putText, safeError, FRESH_MS} from "./model.mjs";
const auth = {authenticated:true,read:true,mutate:true,sameOrigin:true,csrfVerified:true};
test("online offline unknown, stale future disconnected", () => {
  const now = Date.now();
  for (const kind of ["online","offline","unknown"]) {
    const s = validate(fixture(kind,now));
    assert.equal(view(s,true,now).link,kind);
    assert.equal(view(s,false,now).link,"unknown");
    assert.equal(view(s,true,now+FRESH_MS).accepting,null);
    assert.equal(view(s,true,now-1).fresh,false);
  }
});
test("auth scope and CSRF deny before mutation", async () => {
  const api = new MockOperator(fixture("online",Date.now()));
  await assert.rejects(api.status({}),/unauthorized/);
  await assert.rejects(api.status({...auth,read:false}),/forbidden/);
  for (const key of ["authenticated","mutate","sameOrigin","csrfVerified"])
    await assert.rejects(api.request({...auth,[key]:false},"disable"));
  assert.equal((await api.status(auth)).accepting,true);
});
test("disable distinct from active stop; confirmation and correlation", async () => {
  const api = new MockOperator(fixture("online",Date.now()));
  assert.equal((await api.request(auth,"disable")).state,"requested");
  let s = await api.status(auth);
  assert.equal(s.accepting,false);
  assert.equal(s.jobs[0].state,"running");
  assert.equal(s.stop.state,"unknown");
  await assert.rejects(api.request(auth,"stop","job_demo",false),/invalid_request/);
  await assert.rejects(api.request(auth,"stop","other",true),/invalid_request/);
  await api.request(auth,"stop","job_demo",true);
  s = await api.status(auth);
  assert.deepEqual(s.stop,{state:"requested",job_id:"job_demo"});
  assert.equal(s.jobs[0].state,"running");
  await assert.rejects(api.request(auth,"stop","job_demo",true),/conflict/);
  await assert.rejects(api.request(auth,"enable"),/invalid_request/);
});
test("stale and offline mutation rejected",async () => {
  for (const s of [fixture("offline",Date.now()),fixture("online",Date.now()-FRESH_MS)])
    await assert.rejects(new MockOperator(s).request(auth,"disable"),/unavailable/);
});
test("bounds, invalid fields and literal text rendering", () => {
  const s = fixture("online",Date.now());
  const n = {set innerHTML(_) { throw Error("unsafe HTML"); }};
  putText(n,s.jobs[0].output);
  assert.equal(n.textContent,s.jobs[0].output);
  s.jobs[0].output = "😀".repeat(4097);
  assert.throws(()=>validate(s),/invalid_response/);
  s.jobs[0].output = "\u0000".repeat(16384);
  assert.throws(()=>validate(s),/invalid_response/);
  assert.equal(safeError(new Error("secret details")),"unknown_outcome");
});

test("only explicit stop observation can show verified stop", () => {
  const now = Date.now();
  const s = fixture("online",now);
  s.stop = {state:"verified_stopped",job_id:"job_demo"};
  s.jobs[0].state = "cancelled";
  assert.equal(view(validate(s),true,now).stop.state,"verified_stopped");
  assert.equal(view(s,false,now).stop.state,"unknown");
  s.stop.job_id = null;
  assert.throws(()=>validate(s),/invalid_response/);
});
