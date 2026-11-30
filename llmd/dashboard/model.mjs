// Candidate operator contract; no production transport or authentication.
export const MAX_BODY = 65536;
export const MAX_OUTPUT = 16384;
export const FRESH_MS = 15000;
const states = new Set(["queued","leased","running","succeeded","failed","cancelled","timed_out","unknown_outcome"]);
const links = new Set(["online","offline","unknown"]);
const stops = new Set(["unknown","requested","verified_stopped"]);
const id = x => typeof x === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(x);
const int = x => Number.isSafeInteger(x) && x >= 0;
const bytes = x => new TextEncoder().encode(x).length;
const validText = x => typeof x === "string" && bytes(x) <= MAX_OUTPUT;
const actions = new Set(["disable","stop"]);
const auditResults = new Set(["requested","denied","verified"]);
function invalid() { throw new Error("invalid_response"); }
export function validate(s) {
  if (!s || !int(s.observed_at) || !links.has(s.link) ||
      ![true,false,null].includes(s.accepting) || (s.link !== "online" && s.accepting !== null) || !int(s.queued) ||
      !Array.isArray(s.jobs) || s.jobs.length > 32 ||
      !Array.isArray(s.audit) || s.audit.length > 32 ||
      !s.stop || !stops.has(s.stop.state) ||
      (s.stop.state === "unknown" ? s.stop.job_id !== null : !id(s.stop.job_id))) invalid();
  const seen = new Set();
  let outputBytes = 0;
  for (const j of s.jobs) {
    if (!j || !id(j.job_id) || seen.has(j.job_id) || !states.has(j.state) ||
        !validText(j.output) || typeof j.truncated !== "boolean") invalid();
    seen.add(j.job_id);
    outputBytes += bytes(j.output);
  }
  if (outputBytes > MAX_OUTPUT) invalid();
  if (s.stop.state === "verified_stopped" && s.jobs.some(j => j.job_id === s.stop.job_id && ["running","leased"].includes(j.state))) invalid();
  for (const a of s.audit) {
    if (!a || !id(a.event_id) || !id(a.actor_id) || !int(a.timestamp) ||
        !actions.has(a.action) || !auditResults.has(a.result)) invalid();
  }
  if (bytes(JSON.stringify(s)) > MAX_BODY) invalid();
  return s;
}
export function view(snapshot, connected, now) {
  if (!connected || !snapshot || !int(now) || now < snapshot.observed_at ||
      now - snapshot.observed_at >= FRESH_MS) {
    return {link:"unknown", accepting:null, queued:null, jobs:[], audit:[],
      stop:{state:"unknown",job_id:null}, fresh:false};
  }
  return {...snapshot, fresh:true};
}
export function fixture(kind, now) {
  return {observed_at:now, link:kind, accepting:kind === "online" ? true : null,
    queued:2, jobs:[{job_id:"job_demo",state:"running",
      output:"Synthetic output: <img src=x onerror=alert(1)>",truncated:false}],
    audit:[], stop:{state:"unknown",job_id:null}};
}
// Only a synthetic server. Context is injected by a trusted test harness,
// not taken from request JSON. No real authentication claim.
export class MockOperator {
  constructor(snapshot) { this.snapshot = structuredClone(validate(snapshot)); }
  async status(ctx) {
    if (!ctx?.authenticated) throw new Error("unauthorized");
    if (!ctx.read) throw new Error("forbidden");
    return structuredClone(this.snapshot);
  }
  async request(ctx, action, jobId = null, confirmed = false) {
    if (!ctx?.authenticated) throw new Error("unauthorized");
    if (!ctx.mutate || !ctx.sameOrigin || !ctx.csrfVerified) throw new Error("forbidden");
    if (!actions.has(action)) throw new Error("invalid_request");
    if (this.snapshot.link !== "online" || !view(this.snapshot,true,Date.now()).fresh)
      throw new Error("unavailable");
    if (this.snapshot.audit.length >= 32) throw new Error("quota_exceeded");
    if (action === "stop") {
      if (!confirmed || !id(jobId) ||
          !this.snapshot.jobs.some(j => j.job_id === jobId && j.state === "running"))
        throw new Error("invalid_request");
      if (this.snapshot.stop.state !== "unknown") throw new Error("conflict");
      this.snapshot.stop = {state:"requested",job_id:jobId};
    } else {
      if (jobId !== null || confirmed) throw new Error("invalid_request");
      if (this.snapshot.accepting !== true) throw new Error("conflict");
      this.snapshot.accepting = false; // synthetic observation only
    }
    this.snapshot.audit.push({event_id:"event_"+this.snapshot.audit.length,
      actor_id:"fixture_operator",timestamp:Date.now(),action,result:"requested"});
    return {state:"requested",action,job_id:jobId};
  }
}
export const safeError = e => ["unauthorized","forbidden","invalid_request","unavailable",
  "conflict","quota_exceeded"].includes(e?.message) ? e.message : "unknown_outcome";
export function putText(node, value) { node.textContent = String(value); }
