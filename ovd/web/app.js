"use strict";
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let state = { connected: false, platform: null, modules: [] };

// ------------------------------------------------------------------ helpers
async function api(path, body, method) {
  const opts = { method: method || (body === undefined ? "GET" : "POST"), headers: {} };
  if (body !== undefined) { opts.body = JSON.stringify(body); opts.headers["Content-Type"] = "application/json"; }
  const r = await fetch("/api" + path, opts);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(data.detail || r.statusText); e.status = r.status; throw e; }
  return data;
}
function toast(msg, bad) {
  const t = $("#toast"); t.textContent = msg; t.className = "show" + (bad ? " bad" : "");
  clearTimeout(t._h); t._h = setTimeout(() => (t.className = ""), 3500);
}
async function runJob(path, body, progressEl) {
  const { job } = await api(path, body);
  for (;;) {
    await new Promise((r) => setTimeout(r, 400));
    const j = await api("/jobs/" + job);
    if (progressEl) progressEl.textContent = j.progress || "";
    if (j.state === "done") { if (progressEl) progressEl.textContent = ""; return j.result; }
    if (j.state === "error") { if (progressEl) progressEl.textContent = ""; throw new Error(j.error); }
  }
}
function busy(btn, on) { if (btn) btn.disabled = on; }
async function guarded(btn, fn) {
  busy(btn, true);
  try { await fn(); } catch (e) { toast(e.message, true); } finally { busy(btn, false); }
}

// --------------------------------------------------------------------- tabs
$$("#tabs button").forEach((b) => b.addEventListener("click", () => {
  $$("#tabs button").forEach((x) => x.classList.toggle("active", x === b));
  $$(".tab").forEach((t) => t.classList.toggle("active", t.id === "tab-" + b.dataset.tab));
  if (b.dataset.tab !== "live") stopLive();
  if (b.dataset.tab === "service") loadService();
}));

// ------------------------------------------------------------------ connect
function updateBadge() {
  const b = $("#conn-badge");
  b.className = "badge " + (state.connected ? "on" : "off");
  b.textContent = state.connected ? `${state.platform.toUpperCase()} · ${state.adapter}` : "Not connected";
  $$(".mod-select").forEach((sel) => {
    sel.innerHTML = state.modules.map((m) => `<option>${esc(m.name)}</option>`).join("");
  });
}
function backendFields() {
  const b = $("#c-backend").value;
  $("#c-elm").classList.toggle("hidden", b !== "elm327");
  $("#c-j2534").classList.toggle("hidden", b !== "j2534");
}
$("#c-backend").addEventListener("change", backendFields);

async function init() {
  const info = await api("/info");
  $("#c-platform").innerHTML = Object.entries(info.platforms).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join("");
  $("#c-platform").value = "p3";
  $("#c-ports").innerHTML = info.serial_ports.map((p) => `<option value="${esc(p.device)}">${esc(p.description)}</option>`).join("");
  if (info.serial_ports[0]) $("#c-port").value = info.serial_ports[0].device;
  $("#c-dlls").innerHTML = info.j2534_devices.map((d) => `<option value="${esc(d.dll)}">${esc(d.name)}</option>`).join("");
  if (info.j2534_devices[0]) $("#c-dll").value = info.j2534_devices[0].dll;
  backendFields();
  const s = await api("/status");
  Object.assign(state, s.connected ? s : { connected: false, modules: [] });
  updateBadge();
  if (s.connected) renderModules();
}

$("#c-go").addEventListener("click", (e) => guarded(e.target, async () => {
  const body = {
    backend: $("#c-backend").value, platform: $("#c-platform").value, hs_bus: $("#c-hs").value,
    port: $("#c-port").value || null, baudrate: +$("#c-baud").value, dll: $("#c-dll").value || null,
  };
  $("#c-result").innerHTML = '<p class="muted">Connecting…</p>';
  const s = await api("/connect", body);
  Object.assign(state, s);
  updateBadge();
  $("#c-result").innerHTML = `<div class="kv"><span>Adapter</span><span>${esc(s.adapter)}</span></div>
    <div class="kv"><span>VIN (OBD)</span><span>${esc(s.vin || "not reported")}</span></div>
    <p class="hint">Next: Modules → Quick scan.</p>`;
}));
$("#c-stop").addEventListener("click", (e) => guarded(e.target, async () => {
  await api("/disconnect", {});
  state = { connected: false, modules: [] };
  updateBadge(); renderModules(); $("#c-result").innerHTML = "";
}));

// ------------------------------------------------------------------ modules
function renderModules() {
  const box = $("#m-list");
  if (!state.modules.length) { box.innerHTML = '<p class="muted">No modules yet — run a scan.</p>'; return; }
  box.innerHTML = state.modules.map((m) => `
    <div class="card">
      <div class="mod-head"><h3>${esc(m.name)}</h3>
        <span class="pill">${esc(m.bus.toUpperCase())} ${esc(m.address)}</span></div>
      <div class="muted">${esc(m.title)} ${m.verified ? "" : '<span class="pill warn" title="Address not yet confirmed on a real car">unverified</span>'}</div>
      ${Object.entries(m.ident || {}).map(([k, v]) => `<div class="kv"><span>${esc(k)}</span><span>${esc(v)}</span></div>`).join("")}
      ${m.dtc_count != null ? `<div class="kv"><span>Fault codes</span><span>${m.dtc_count}</span></div>` : ""}
      <div class="mod-actions"><button data-dtc="${esc(m.name)}">Read codes</button></div>
    </div>`).join("");
  box.querySelectorAll("[data-dtc]").forEach((b) => b.addEventListener("click", () => guarded(b, async () => {
    const list = await api(`/modules/${encodeURIComponent(b.dataset.dtc)}/dtcs`);
    renderDtcs({ [b.dataset.dtc]: list });
    $('#tabs [data-tab="dtcs"]').click();
  })));
}
async function scan(full, btn) {
  await guarded(btn, async () => {
    const mods = await runJob("/scan", { full }, $("#m-progress"));
    state.modules = mods; updateBadge(); renderModules();
    toast(`${mods.length} module(s) answered`);
  });
}
$("#m-scan").addEventListener("click", (e) => scan(false, e.target));
$("#m-full").addEventListener("click", (e) => scan(true, e.target));

// --------------------------------------------------------------------- DTCs
function renderDtcs(all) {
  const box = $("#d-list");
  const names = Object.keys(all);
  if (!names.length) { box.innerHTML = '<p class="muted">Scan modules first.</p>'; return; }
  box.innerHTML = names.map((name) => {
    const list = all[name];
    let inner;
    if (typeof list === "string") inner = `<p class="err">${esc(list)}</p>`;
    else if (!list.length) inner = '<p class="muted">No fault codes stored.</p>';
    else inner = list.map((d) => `
      <div class="dtc"><span class="code">${esc(d.display)}</span>
        <span>${esc(d.description || "—")}<br><span class="muted mono">raw ${esc(d.raw)}${d.status != null ? " · status 0x" + d.status.toString(16).padStart(2, "0") : ""}</span></span>
        <span>${d.active ? '<span class="pill bad">active</span>' : d.active === false ? '<span class="pill">stored</span>' : ""}
          ${d.mil ? '<span class="pill warn">MIL</span>' : ""}</span></div>`).join("");
    return `<div class="card dtc-group"><div class="mod-head"><h3>${esc(name)}</h3>
      <button class="danger" data-clear="${esc(name)}">Clear ${esc(name)}</button></div>${inner}</div>`;
  }).join("");
  box.querySelectorAll("[data-clear]").forEach((b) => b.addEventListener("click", () => {
    if (!confirm(`Clear all fault codes in ${b.dataset.clear}?`)) return;
    guarded(b, async () => {
      await api(`/modules/${encodeURIComponent(b.dataset.clear)}/clear`, { confirm: true });
      const list = await api(`/modules/${encodeURIComponent(b.dataset.clear)}/dtcs`);
      renderDtcs({ ...all, [b.dataset.clear]: list }); toast("Cleared");
    });
  }));
}
$("#d-read").addEventListener("click", (e) => guarded(e.target, async () => {
  $("#d-progress").textContent = "Reading…";
  try { renderDtcs(await api("/dtcs")); } finally { $("#d-progress").textContent = ""; }
}));
$("#d-clear").addEventListener("click", (e) => {
  if (!confirm("Clear fault codes in every module found by the scan?")) return;
  guarded(e.target, async () => {
    await api("/service/clear_all", { confirm: true });
    renderDtcs(await api("/dtcs")); toast("All modules cleared");
  });
});

// --------------------------------------------------------------------- live
let catalog = [], selected = JSON.parse(localStorageGet("ovd.live") || '["rpm","coolant","boost","voltage","speed","iat"]');
let liveTimer = null, hist = {};
function localStorageGet(k) { try { return localStorage.getItem(k); } catch { return null; } }
function localStorageSet(k, v) { try { localStorage.setItem(k, v); } catch { /* ignore */ } }

async function loadCatalog() {
  if (!catalog.length) catalog = await api("/live/catalog");
  $("#l-picker").innerHTML = `<div class="picker">${catalog.map((c) => `
    <label><input type="checkbox" value="${esc(c.id)}" ${selected.includes(c.id) ? "checked" : ""}>
      ${esc(c.name)} ${c.supported === false ? '<span class="pill">not supported</span>' : ""}
      ${c.source === "volvo" ? '<span class="pill">Volvo</span>' : ""}</label>`).join("")}</div>`;
  $("#l-picker").querySelectorAll("input").forEach((i) => i.addEventListener("change", () => {
    selected = [...$("#l-picker").querySelectorAll("input:checked")].map((x) => x.value);
    localStorageSet("ovd.live", JSON.stringify(selected)); buildGauges();
  }));
  buildGauges();
}
function buildGauges() {
  $("#l-gauges").innerHTML = selected.map((id) => {
    const c = catalog.find((x) => x.id === id) || { name: id, unit: "" };
    return `<div class="card gauge" id="g-${esc(id)}"><div class="muted">${esc(c.name)}</div>
      <div><span class="val">—</span><span class="unit">${esc(c.unit || "")}</span></div>
      <div class="bar"><div></div></div><canvas></canvas><div class="err"></div></div>`;
  }).join("");
}
function drawSpark(canvas, pts, min, max) {
  const w = (canvas.width = canvas.clientWidth * devicePixelRatio), h = (canvas.height = canvas.clientHeight * devicePixelRatio);
  const g = canvas.getContext("2d"); g.clearRect(0, 0, w, h);
  if (pts.length < 2) return;
  g.strokeStyle = getComputedStyle(document.body).getPropertyValue("--accent"); g.lineWidth = 1.5 * devicePixelRatio;
  g.beginPath();
  pts.forEach((v, i) => {
    const x = (i / 59) * w, y = h - ((v - min) / (max - min || 1)) * h;
    i ? g.lineTo(x, Math.max(1, Math.min(h - 1, y))) : g.moveTo(x, y);
  });
  g.stroke();
}
async function liveTick() {
  const t0 = performance.now();
  try {
    const vals = await api("/live", { ids: selected });
    for (const [id, v] of Object.entries(vals)) {
      const el = document.getElementById("g-" + id); if (!el) continue;
      const c = catalog.find((x) => x.id === id) || {};
      if (v.error) { el.querySelector(".err").textContent = v.error; continue; }
      el.querySelector(".err").textContent = "";
      el.querySelector(".val").textContent = v.value;
      const min = c.min ?? 0, max = c.max ?? 100;
      el.querySelector(".bar div").style.width = Math.max(0, Math.min(100, ((v.value - min) / (max - min)) * 100)) + "%";
      (hist[id] ||= []).push(v.value); if (hist[id].length > 60) hist[id].shift();
      drawSpark(el.querySelector("canvas"), hist[id], min, max);
    }
    $("#l-rate").textContent = `${Math.round(performance.now() - t0)} ms / update`;
  } catch (e) { toast(e.message, true); stopLive(); return; }
  if (liveTimer) liveTimer = setTimeout(liveTick, 250);
}
function stopLive() { if (liveTimer) clearTimeout(liveTimer); liveTimer = null; }
$("#l-start").addEventListener("click", (e) => guarded(e.target, async () => {
  await loadCatalog(); stopLive(); hist = {}; liveTimer = 1; liveTick();
}));
$("#l-stop").addEventListener("click", stopLive);
$("#l-pick").addEventListener("click", (e) => guarded(e.target, async () => {
  await loadCatalog(); $("#l-picker").classList.toggle("hidden");
}));

// ------------------------------------------------------------------ service
async function loadService() {
  if (!state.connected) { $("#s-list").innerHTML = '<p class="muted">Connect first.</p>'; return; }
  const list = await api("/service");
  $("#s-list").innerHTML = list.map((f) => `
    <div class="card"><div class="mod-head"><h3>${esc(f.name)}</h3>
      ${f.ready ? '<span class="pill ok">ready</span>' : '<span class="pill warn">needs setup</span>'}</div>
      ${f.module ? `<div class="muted">Module: ${esc(f.module)}</div>` : ""}
      <p class="hint">${esc(f.warning || "")}</p>
      <button data-svc="${esc(f.id)}" ${f.ready ? "" : "disabled"} class="primary">Run</button>
      <div class="muted mono" id="svc-${esc(f.id)}"></div></div>`).join("");
  $("#s-list").querySelectorAll("[data-svc]").forEach((b) => b.addEventListener("click", () => {
    const f = list.find((x) => x.id === b.dataset.svc);
    if (!confirm(`${f.name}\n\n${f.warning || ""}\n\nRun now?`)) return;
    guarded(b, async () => {
      const r = await api(`/service/${f.id}`, { confirm: true });
      document.getElementById("svc-" + f.id).textContent = typeof r.result === "string" ? r.result : JSON.stringify(r.result);
      toast("Done");
    });
  }));
}

// ------------------------------------------------------------------- config
$("#g-vin-read").addEventListener("click", (e) => guarded(e.target, async () => {
  $("#g-vin").textContent = (await api("/vin")).vin || "not reported";
}));
$("#g-scan").addEventListener("click", (e) => guarded(e.target, async () => {
  const rows = await runJob("/did_scan", { module: $("#g-mod").value, start: $("#g-from").value, end: $("#g-to").value }, $("#g-progress"));
  $("#g-table tbody").innerHTML = rows.length
    ? rows.map((r) => `<tr><td>${esc(r.did)}</td><td>${esc(r.hex)}</td><td>${esc(r.ascii)}</td></tr>`).join("")
    : '<tr><td colspan="3" class="muted">No DIDs answered in that range.</td></tr>';
}));

// ------------------------------------------------------------------ console
function logLine(s) { const l = $("#r-log"); l.textContent += s + "\n"; l.scrollTop = l.scrollHeight; }
async function sendRaw(confirmFlag) {
  const module = $("#r-mod").value, request = $("#r-req").value.trim();
  if (!request) return;
  logLine(`> ${module}: ${request.toUpperCase()}`);
  try {
    const r = await api("/raw", { module, request, confirm: confirmFlag });
    logLine(`< ${r.response}`);
  } catch (e) {
    if (e.status === 428 && confirm(`${e.message}\n\nSend ${request} to ${module}?`)) return sendRaw(true);
    logLine(`! ${e.message}`);
  }
}
$("#r-send").addEventListener("click", () => sendRaw(false));
$("#r-req").addEventListener("keydown", (e) => { if (e.key === "Enter") sendRaw(false); });

// ------------------------------------------------------------------ program
function providerFields() {
  $("#p-script-wrap").style.display = $("#p-provider").value === "script" ? "" : "none";
}
$("#p-provider").addEventListener("change", providerFields);
providerFields();

$("#p-unlock").addEventListener("click", (e) => guarded(e.target, async () => {
  const out = $("#p-unlock-out"); out.textContent = "Unlocking…";
  const r = await api("/program/unlock", {
    module: $("#p-mod").value, level: +$("#p-level").value,
    secret: $("#p-secret").value.replace(/\s/g, ""), provider: $("#p-provider").value,
    script_path: $("#p-script").value || null, programming: $("#p-sess").value === "1",
  });
  out.textContent = r.already_unlocked ? `Already unlocked at level ${r.level}.`
    : `Unlocked. seed ${r.seed} → key ${r.key}`;
  toast("Security access granted");
}));

async function configWrite(dry) {
  const did = $("#cw-did").value.trim(), data = $("#cw-data").value.trim();
  if (!did || !data) { toast("DID and value needed", true); return; }
  if (!dry && !confirm(`Write ${data} to DID ${did} on ${$("#cw-mod").value}? This changes the module.`)) return;
  const r = await api("/program/config", { module: $("#cw-mod").value, did, data, dry_run: dry, confirm: !dry });
  $("#cw-out").textContent = `${r.did}: ${r.before} → ${r.after}` +
    (r.written ? `  ✓ written (read-back ${r.readback})` : r.note ? `  (${r.note})` : "");
  if (!dry) toast("Written");
}
$("#cw-read").addEventListener("click", (e) => guarded(e.target, async () => {
  const did = $("#cw-did").value.trim();
  const r = await api("/program/config", { module: $("#cw-mod").value, did, data: "00", dry_run: true });
  $("#cw-out").textContent = `${r.did} current value: ${r.before}`;
}));
$("#cw-plan").addEventListener("click", (e) => guarded(e.target, () => configWrite(true)));
$("#cw-write").addEventListener("click", (e) => guarded(e.target, () => configWrite(false)));

function flashJob() {
  const num = (v) => (v && v.trim() ? parseInt(v, 16) : null);
  const job = {
    module: $("#f-mod").value, file: $("#f-file").value.trim(),
    memory_address: parseInt($("#f-addr").value, 16) || 0,
    address_len: +$("#f-alen").value, size_len: +$("#f-slen").value,
    security_level: +$("#f-level").value,
  };
  if ($("#f-block").value.trim()) job.block_size = parseInt($("#f-block").value, 16);
  const er = num($("#f-erase").value), ck = num($("#f-check").value);
  if (er != null) job.erase_routine = er;
  if (ck != null) job.checksum_routine = ck;
  return job;
}
$("#f-plan").addEventListener("click", (e) => guarded(e.target, async () => {
  const r = await api("/program/flash", { job: flashJob(), dry_run: true, allow_no_verify: $("#f-noverify").checked });
  $("#f-out").textContent = `Plan for ${r.module} (${r.write_size} bytes from ${r.file}):\n  ` + r.steps.join("\n  ");
}));
$("#f-go").addEventListener("click", (e) => guarded(e.target, async () => {
  if (!confirm("Flash the module for real?\n\nDo not interrupt power or the connection. A failed write can brick the module.")) return;
  $("#f-out").textContent = "Flashing…";
  const r = await runJob("/program/flash", { job: flashJob(), dry_run: false, allow_no_verify: $("#f-noverify").checked, confirm: true }, $("#f-progress"));
  $("#f-out").textContent = `Done: ${r.written_bytes} bytes in ${r.blocks} blocks` + (r.verify ? `\nVerify routine: ${r.verify}` : "");
  toast("Flash complete");
}));

init().catch((e) => toast(e.message, true));
