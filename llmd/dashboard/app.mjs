import {MockOperator, fixture, validate, view, putText, safeError, FRESH_MS} from "./model.mjs";
const $ = id => document.getElementById(id);
let api, ctx, snapshot, connected = false, busy = false, blocked = false;
function element(tag, text) {
  const n = document.createElement(tag);
  putText(n, text);
  return n;
}
function render() {
  const s = view(snapshot, connected, Date.now());
  putText($("status"), "Connection: "+s.link+"; accepting new work: "+
    (s.accepting === null ? "unknown" : s.accepting ? "yes" : "no"));
  putText($("queue"), "Last observed queued: "+(s.queued ?? "unknown"));
  putText($("stop"), "Last observed active stop: "+s.stop.state+(s.stop.job_id ? " ("+s.stop.job_id+")" : "")+
    "; no-new-work is not stop evidence.");
  const jobs = $("jobs"), audit = $("audit"), select = $("job");
  const previous = select.value;
  jobs.replaceChildren(); audit.replaceChildren(); select.replaceChildren();
  for (const j of s.jobs) {
    jobs.append(element("h3",j.job_id+" — last observed: "+j.state),element("pre",j.output),
      element("p",j.truncated ? "Output truncated" : "Output excerpt (bounded)"));
    if (j.state === "running") {
      const opt = element("option",j.job_id); opt.value = j.job_id; select.append(opt);
    }
  }
  if ([...select.options].some(o => o.value === previous)) select.value = previous;
  else $("confirm").checked = false;
  for (const a of s.audit) audit.append(element("p",a.timestamp+" "+a.event_id+" "+a.actor_id+
    " "+a.action+" "+a.result));
  const can = !busy && !blocked && s.fresh && s.link === "online";
  $("disable").disabled = !can || s.accepting !== true;
  $("request-stop").disabled = !can || s.stop.state !== "unknown" || !select.value || !$("confirm").checked;
  $("refresh").disabled = busy;
  $("fixture").disabled = busy;
}
async function refresh() {
  if (busy) return;
  busy = true; connected = false; snapshot = null; $("confirm").checked = false;
  render();
  try {
    const kind = $("fixture").value;
    ctx = {authenticated:kind !== "unauthorized",read:true,mutate:true,sameOrigin:true,csrfVerified:true};
    api = new MockOperator(fixture(["online","offline"].includes(kind) ? kind :
      kind === "stale" ? "online" : "unknown", Date.now()-(kind === "stale" ? FRESH_MS : 0)));
    if (kind === "disconnected") throw new Error("unavailable");
    snapshot = validate(await api.status(ctx)); connected = true; blocked = false;
    putText($("message"),"Synthetic fixture loaded");
  } catch (e) { putText($("message"),safeError(e)); }
  finally { busy = false; render(); }
}
async function request(action) {
  if (busy || blocked || (action === "disable" ? $("disable").disabled : $("request-stop").disabled)) return;
  const s = view(snapshot,connected,Date.now());
  if (!s.fresh || s.link !== "online") { render(); return; }
  const jobId = action === "stop" ? $("job").value : null;
  const confirmed = action === "stop" && $("confirm").checked;
  busy = true; $("confirm").checked = false;
  putText($("message"),"Request pending — outcome not verified"); render();
  try {
    const receipt = await api.request(ctx,action,jobId,confirmed);
    if (receipt.state !== "requested" || receipt.action !== action || receipt.job_id !== jobId)
      throw new Error("unknown_outcome");
    snapshot = validate(await api.status(ctx));
    putText($("message"),"Request acknowledged (synthetic); not proof of process stop");
  } catch (e) {
    connected = false; blocked = true;
    putText($("message"),safeError(e)+" — no automatic retry; reconcile before another request");
  } finally { busy = false; render(); }
}
$("refresh").addEventListener("click",refresh);
$("fixture").addEventListener("change",refresh);
$("confirm").addEventListener("change",render);
$("job").addEventListener("change",() => { $("confirm").checked = false; render(); });
$("disable").addEventListener("click",() => request("disable"));
$("request-stop").addEventListener("click",() => request("stop"));
setInterval(render,1000);
render();
