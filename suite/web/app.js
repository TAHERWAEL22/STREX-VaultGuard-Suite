/* STREX × VaultGuard Suite — frontend logic */

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

/* ---------- i18n ---------- */
let lang = new URLSearchParams(location.search).get("lang") || localStorage.getItem("sv_lang") || "ar";

function t(key) {
  return (I18N[lang] && I18N[lang][key]) || I18N.en[key] || key;
}

function refreshFileNames() {
  $$(".file-widget input[type=file]").forEach((input) => {
    const nameEl = document.getElementById(input.id + "-name");
    if (!nameEl) return;
    const has = input.files && input.files.length > 0;
    nameEl.textContent = has ? input.files[0].name : t("file_none");
    nameEl.classList.toggle("muted", !has);
  });
}

function applyLang() {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  $$("[data-i18n]").forEach((el) => {
    const v = t(el.dataset.i18n);
    if (typeof v === "string") el.textContent = v;
  });
  const chip = $("#lang-toggle");
  chip.textContent = lang === "ar" ? "EN" : "ع";
  // the visible text must be part of the accessible name (axe: label-content-name-mismatch)
  chip.setAttribute("aria-label", `${chip.textContent} — ${t("lang_switch")}`);
  localStorage.setItem("sv_lang", lang);
  refreshFileNames();
}

function toggleLang() {
  lang = lang === "ar" ? "en" : "ar";
  applyLang();
  loadDashboard();
}

/* ---------- toasts & results ---------- */
function toast(msg) {
  const el = $("#toast");
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(el._t);
  el._t = setTimeout(() => (el.hidden = true), 5000);
}

function showResult(el, html, kind = "") {
  el.innerHTML = `<div class="result-box ${kind}">${html}</div>`;
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

async function api(path, options = {}) {
  const res = await fetch(path, options);
  let body = null;
  try { body = await res.json(); } catch (e) { /* non-JSON */ }
  if (!res.ok) {
    const detail = body && body.detail ? body.detail : `HTTP ${res.status}`;
    throw new Error(detail);
  }
  return body;
}

/* ---------- router ---------- */
const views = ["dashboard", "crypto", "sign", "ciphers", "password", "sensitive", "ai", "strex", "settings"];

function show(view) {
  views.forEach((v) => { $("#view-" + v).hidden = v !== view; });
  $$(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  $("#main").focus({ preventScroll: true });
  if (view === "dashboard") loadDashboard();
  if (view === "sign") loadKeys();
  if (view === "ai") loadAI();
  if (view === "strex") { loadStrexStatus(); loadStrexSettings(); loadScans(); }
}

/* ---------- dashboard ---------- */
function setDonut(el, numEl, score) {
  const p = Math.max(0, Math.min(100, score));
  el.style.setProperty("--p", p);
  el.style.setProperty("--c", p >= 80 ? "var(--green)" : p >= 50 ? "var(--amber)" : "var(--red)");
  numEl.textContent = p;
}

function fmt(str, vars) {
  return str.replace(/\{(\w+)\}/g, (_, k) => (vars[k] !== undefined ? vars[k] : "{" + k + "}"));
}

function reasonText(p) {
  switch (p.k) {
    case "success_rate": return fmt(t("r_success_rate"), p);
    case "encryption": return t(p.used ? "r_encryption_used" : "r_encryption_none");
    case "signing": return t(p.used ? "r_signing_used" : "r_signing_none");
    case "anomalies": return fmt(t("r_anomalies"), { n: p.count, p: p.penalty });
    case "no_data": return t("r_no_data");
    case "no_activity": return t("r_no_activity");
    default: return "";
  }
}

function feedText(a) {
  if (a.kind === "strex") return `${t("op_scan")} ${a.run} ← ${a.target}`;
  const op = (I18N[lang] && I18N[lang]["op_" + a.op]) || I18N.en["op_" + a.op] || a.op;
  return `${op} ← ${a.file}`;
}

function levelText(level) {
  const k = "level_" + String(level || "").toLowerCase().replace(/\s+/g, "");
  return (I18N[lang] && I18N[lang][k]) || level;
}

async function loadDashboard() {
  try {
    const d = await api("/api/dashboard");
    setDonut($("#score-donut"), $("#score-num"), d.score);
    $("#score-level").textContent = levelText(d.level);
    $("#stat-ops").textContent = d.vault.total_operations;
    $("#stat-failed").textContent = d.vault.failed_operations;
    $("#stat-scans").textContent = d.strex.runs;
    $("#stat-findings").textContent = d.strex.findings;

    const reasons = $("#score-reasons");
    reasons.innerHTML = (d.parts || []).map((p) => `<li>${esc(reasonText(p))}</li>`).join("");

    const sev = d.strex.severity || {};
    const total = Object.values(sev).reduce((a, b) => a + b, 0);
    const bars = $("#severity-bars");
    if (!total) {
      bars.innerHTML = `<p class="empty">${esc(t("empty_severity"))}</p>`;
    } else {
      bars.innerHTML = ["critical", "high", "medium", "low", "info"].map((k) => {
        const n = sev[k] || 0;
        const w = Math.round((n / total) * 100);
        return `<div class="sev-row"><span>${esc(t(k))}</span>
          <div class="sev-track"><div class="sev-fill sev-${k}" style="width:${w}%"></div></div>
          <span>${n}</span></div>`;
      }).join("");
    }

    const feed = $("#activity-feed");
    if (!d.activity.length) {
      feed.innerHTML = `<li class="empty">${esc(t("empty_activity"))}</li>`;
    } else {
      feed.innerHTML = d.activity.map((a) => `
        <li><span class="dot ${a.ok ? "ok" : "bad"}"></span>
        <span class="tag">${a.kind === "strex" ? "STREX" : "VaultGuard"}</span>
        <span>${esc(feedText(a))}</span>
        <time>${esc((a.time || "").replace("T", " ").slice(0, 19))}</time></li>`).join("");
    }
  } catch (e) {
    toast(e.message);
  }
}

/* ---------- crypto ---------- */
let cryptoMode = "encrypt";

$("#crypto-mode").addEventListener("click", (e) => {
  const btn = e.target.closest(".seg-btn");
  if (!btn) return;
  cryptoMode = btn.dataset.mode;
  $$("#crypto-mode .seg-btn").forEach((b) => {
    b.classList.toggle("active", b === btn);
    b.setAttribute("aria-selected", b === btn ? "true" : "false");
  });
});

$("#crypto-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = $("#crypto-result");
  showResult(out, esc(t("working")));
  const fd = new FormData();
  fd.append("file", $("#crypto-file").files[0]);
  fd.append("password", $("#crypto-password").value);
  try {
    const r = await api(`/api/vault/${cryptoMode}`, { method: "POST", body: fd });
    showResult(out, `${esc(t("result_ready"))} <a href="${r.download}">${esc(t("download"))}</a>`, "ok");
  } catch (err) {
    showResult(out, esc(err.message), "err");
  }
});

/* ---------- keys / sign / verify ---------- */
async function loadKeys() {
  try {
    const { keys } = await api("/api/vault/keys");
    const list = $("#keys-list");
    list.innerHTML = keys.length
      ? keys.map((k) => `<li>🔑 ${esc(k)}</li>`).join("")
      : `<li class="empty">${esc(t("no_keys"))}</li>`;
    const opts = keys.map((k) => `<option value="${esc(k)}">${esc(k)}</option>`).join("");
    $("#sign-key").innerHTML = opts;
    $("#verify-key").innerHTML = opts;
  } catch (e) { toast(e.message); }
}

$("#keys-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/vault/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: $("#key-name").value, passphrase: $("#key-pass").value }),
    });
    $("#key-pass").value = "";
    loadKeys();
  } catch (err) { toast(err.message); }
});

$("#sign-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = $("#sign-result");
  showResult(out, esc(t("working")));
  const fd = new FormData();
  fd.append("file", $("#sign-file").files[0]);
  fd.append("key_name", $("#sign-key").value);
  fd.append("passphrase", $("#sign-pass").value);
  try {
    const r = await api("/api/vault/sign", { method: "POST", body: fd });
    showResult(out, `${esc(t("result_ready"))} <a href="${r.download}">${esc(t("download"))}</a>`, "ok");
  } catch (err) { showResult(out, esc(err.message), "err"); }
});

$("#verify-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = $("#verify-result");
  showResult(out, esc(t("working")));
  const fd = new FormData();
  fd.append("file", $("#verify-file").files[0]);
  fd.append("signature", $("#verify-sig").files[0]);
  fd.append("key_name", $("#verify-key").value);
  try {
    const r = await api("/api/vault/verify", { method: "POST", body: fd });
    showResult(out, esc(r.ok ? t("sig_valid") : t("sig_invalid")), r.ok ? "ok" : "err");
  } catch (err) { showResult(out, esc(err.message), "err"); }
});

/* ---------- classical ciphers ---------- */
function syncCipherFields() {
  const kind = $("#cipher-kind").value;
  const action = $("#cipher-action").value;
  $("#shift-field").hidden = kind !== "caesar" || action === "break";
  $("#key-field").hidden = kind !== "vigenere" || action === "break";
}
$("#cipher-kind").addEventListener("change", syncCipherFields);
$("#cipher-action").addEventListener("change", syncCipherFields);

$("#cipher-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = $("#cipher-result");
  showResult(out, esc(t("working")));
  try {
    const r = await api("/api/vault/classical", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        cipher: $("#cipher-kind").value,
        action: $("#cipher-action").value,
        text: $("#cipher-text").value,
        shift: parseInt($("#cipher-shift").value || "3", 10),
        key: $("#cipher-key").value,
      }),
    });
    let html = `<b>${esc(t("result"))}:</b>\n${esc(r.result)}`;
    if (r.recovered_key !== undefined) html += `\n\n<b>${esc(t("recovered_key"))}:</b> ${esc(r.recovered_key)}`;
    if (r.key_length) html += `\n<b>${esc(t("key_length"))}:</b> ${r.key_length}`;
    showResult(out, html, "ok");
  } catch (err) { showResult(out, esc(err.message), "err"); }
});

/* ---------- password lab ---------- */
const PW_COLORS = ["#ff3b5c", "#ff5c7a", "#f5a623", "#3da5ff", "#2ecc71"];

$("#pw-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = $("#pw-result");
  showResult(out, esc(t("working")));
  try {
    const r = await api("/api/vault/password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: $("#pw-input").value }),
    });
    const levels = t("pw_levels");
    const pct = ((r.score + 1) / 5) * 100;
    let html = `<b>${esc(t("pw_score"))}:</b> ${esc(levels[r.score])} (${r.score}/4)
      <div class="pw-meter"><div class="pw-fill" style="width:${pct}%;background:${PW_COLORS[r.score]}"></div></div>
      <b>${esc(t("pw_crack"))}:</b> ${esc(r.crack_time)}`;
    if (r.warning) html += `\n<b>${esc(t("pw_advice"))}:</b> ${esc(r.warning)}`;
    if (r.suggestions && r.suggestions.length) html += `\n${r.suggestions.map(esc).join("\n")}`;
    showResult(out, html, "ok");
  } catch (err) { showResult(out, esc(err.message), "err"); }
});

/* ---------- sensitive scan ---------- */
function renderSensitive(out, r) {
  const keys = Object.keys(r.findings || {});
  if (!keys.length) {
    showResult(out, esc(t("sens_none")) + ` (${esc(t("sens_level"))}: ${esc(r.level)})`, "ok");
    return;
  }
  const rows = keys.map((k) => {
    const [count, weight] = r.findings[k];
    return `<li>${esc(k)} × ${count}</li>`;
  }).join("");
  showResult(out, `<b>${esc(t("sens_level"))}:</b> ${esc(r.level)} (${r.score})\n<b>${esc(t("sens_findings"))}:</b>\n<ul>${rows}</ul>`,
    r.level === "High" ? "err" : "ok");
}

$("#sens-text-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = $("#sens-result");
  showResult(out, esc(t("working")));
  try {
    const r = await api("/api/vault/sensitive-text", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: $("#sens-text").value }),
    });
    renderSensitive(out, r);
  } catch (err) { showResult(out, esc(err.message), "err"); }
});

$("#sens-file-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = $("#sens-result");
  showResult(out, esc(t("working")));
  const fd = new FormData();
  fd.append("file", $("#sens-file").files[0]);
  try {
    const r = await api("/api/vault/sensitive-file", { method: "POST", body: fd });
    renderSensitive(out, r);
  } catch (err) { showResult(out, esc(err.message), "err"); }
});

/* ---------- AI security center ---------- */
async function loadAI() {
  try {
    const s = await api("/api/vault/score");
    setDonut($("#ai-donut"), $("#ai-score-num"), s.score);
    $("#ai-score-level").textContent = levelText(s.level);
  } catch (e) { /* no data yet */ }
  try {
    const r = await api("/api/vault/anomalies");
    const box = $("#ai-anomalies");
    if (!r.anomalous_windows.length) {
      box.innerHTML = `<p class="empty">${esc(t("ai_none"))}</p>`;
    } else {
      box.innerHTML = `<table class="data"><thead><tr>
        <th>${esc(t("ai_window"))}</th><th>${esc(t("ai_ops"))}</th>
        <th>${esc(t("ai_failures"))}</th><th>${esc(t("ai_decrypt_fails"))}</th>
        <th>${esc(t("ai_fail_ratio"))}</th><th>${esc(t("ai_feedback"))}</th></tr></thead><tbody>` +
        r.anomalous_windows.map((w) => `<tr>
          <td dir="ltr">${esc(w.window.replace("T", " ").slice(0, 16))}</td>
          <td>${w.total_ops}</td><td>${w.failures}</td>
          <td>${w.decrypt_fails}</td><td>${w.fail_ratio}</td>
          <td>${w.feedback === "attack" ? esc(t("ai_confirmed")) :
            `<button class="btn ghost fb" data-w="${esc(w.window)}" data-l="false_alarm">${esc(t("ai_false_alarm"))}</button>
             <button class="btn ghost fb" data-w="${esc(w.window)}" data-l="attack">${esc(t("ai_real_attack"))}</button>`}</td></tr>`).join("") +
        "</tbody></table>";
      box.querySelectorAll("button.fb").forEach((b) => b.addEventListener("click", async () => {
        try {
          await api("/api/vault/anomalies/feedback", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ window: b.dataset.w, label: b.dataset.l }),
          });
          toast(t("ai_fb_saved"));
          loadAI();
        } catch (e) { toast(e.message); }
      }));
    }
  } catch (e) { toast(e.message); }
}

$("#ai-refresh").addEventListener("click", loadAI);
$("#ai-simulate").addEventListener("click", async () => {
  try {
    await api("/api/vault/simulate-demo-data", { method: "POST" });
    toast(t("ai_simulated"));
    loadAI();
  } catch (e) { toast(e.message); }
});

/* ---------- STREX ---------- */
async function loadStrexSettings() {
  try {
    const s = await api("/api/strex/settings");
    $("#strex-model-input").value = s.model || "";
    $("#strex-key-input").value = "";
    $("#strex-key-input").placeholder = s.api_key_saved ? t("strex_key_saved_ph") : "";
    $("#strex-key-clear").disabled = !s.api_key_saved;
  } catch (e) { toast(e.message); }
}

async function saveStrexSettings(payload, msgKey) {
  try {
    await api("/api/strex/settings", {
      method: "PUT", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    toast(t(msgKey));
    await loadStrexSettings();
    loadStrexStatus();
  } catch (e) { toast(e.message); }
}

$("#strex-settings-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const payload = { model: $("#strex-model-input").value };
  const k = $("#strex-key-input").value;
  if (k.trim()) payload.api_key = k;
  saveStrexSettings(payload, "strex_settings_saved");
});
$("#strex-key-clear").addEventListener("click", () => saveStrexSettings({ clear_key: true }, "strex_key_cleared"));

async function loadStrexStatus() {
  try {
    const s = await api("/api/strex/status");
    const row = (label, ok, extra) =>
      `<li><span class="${ok ? "yes" : "no"}">${ok ? "✔" : "✖"}</span> ${esc(label)}${extra ? ` — ${esc(extra)}` : ""}</li>`;
    $("#strex-status").innerHTML =
      row(t("strex_installed"), s.installed, s.version || "") +
      row(t("strex_docker"), s.docker_available) +
      row(t("strex_model"), !!(s.model || s.config_file), s.model || "") +
      row(t("strex_key"), s.api_key_set);
    $("#scan-form button[type=submit]").disabled = !s.installed;
  } catch (e) { toast(e.message); }
}

$("#scan-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = $("#scan-result");
  showResult(out, esc(t("working")));
  try {
    await api("/api/strex/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target: $("#scan-target").value,
        instruction: $("#scan-instruction").value || null,
        scan_mode: $("#scan-mode").value,
      }),
    });
    out.innerHTML = "";
    loadScans();
  } catch (err) { showResult(out, esc(err.message), "err"); }
});

function sevChips(sev) {
  return ["critical", "high", "medium", "low", "info"]
    .filter((k) => sev[k])
    .map((k) => `<span class="sev-chip sev-${k}">${esc(t(k))} ${sev[k]}</span>`)
    .join(" ");
}

async function loadScans() {
  try {
    const d = await api("/api/strex/scans");

    const active = $("#active-scans");
    if (!d.active.length) {
      active.innerHTML = `<p class="empty">${esc(t("no_active"))}</p>`;
    } else {
      active.innerHTML = d.active.map((s) => `
        <div class="scan-row">
          <span class="pill ${s.running ? "running" : s.exit_code === 0 ? "done" : "failed"}">
            ${s.running ? esc(t("status_running")) : "exit " + s.exit_code}</span>
          <span class="scan-target" dir="ltr">${esc(s.target)}</span>
          <span class="scan-meta">${esc(s.mode)}</span>
          ${s.running ? `<button class="btn danger" data-stop="${s.scan_id}">${esc(t("stop"))}</button>` : ""}
          <pre class="log">${esc(s.log.slice(-1500))}</pre>
        </div>`).join("");
    }

    const hist = $("#scan-history");
    if (!d.runs.length) {
      hist.innerHTML = `<p class="empty">${esc(t("no_runs"))}</p>`;
    } else {
      hist.innerHTML = d.runs.map((r) => `
        <div class="scan-row">
          <span class="pill ${r.status === "completed" ? "done" : "running"}">${esc(r.status)}</span>
          <span class="scan-target" dir="ltr">${esc(r.target)}</span>
          <span class="scan-meta">${esc((r.started_at || "").replace("T", " ").slice(0, 19))}</span>
          <span>${r.findings} ${esc(t("findings"))}</span>
          ${sevChips(r.severity)}
          <button class="btn" data-run="${esc(r.run_name)}">${esc(t("view"))}</button>
        </div>`).join("");
    }
  } catch (e) { toast(e.message); }
}

document.addEventListener("click", async (e) => {
  const stopBtn = e.target.closest("[data-stop]");
  if (stopBtn) {
    try { await api(`/api/strex/scan/${stopBtn.dataset.stop}/stop`, { method: "POST" }); loadScans(); }
    catch (err) { toast(err.message); }
    return;
  }
  const runBtn = e.target.closest("[data-run]");
  if (runBtn) { loadRunDetail(runBtn.dataset.run); }
});

async function loadRunDetail(name) {
  try {
    const d = await api(`/api/strex/runs/${encodeURIComponent(name)}`);
    const card = $("#run-detail-card");
    card.hidden = false;
    const vulns = d.vulnerabilities || [];
    let html = `<h2 dir="ltr">${esc(d.run_name)}</h2>
      <p class="scan-meta">${esc(t("status_label"))}: ${esc(d.record.status || "?")} ·
      ${esc(t("started"))}: ${esc((d.record.start_time || "").replace("T", " ").slice(0, 19))}</p>
      <h2>${esc(t("vulns"))} (${vulns.length})</h2>`;
    html += vulns.length
      ? vulns.map((v) => `<div class="vuln-item">
          <span class="sev-chip sev-${esc(String(v.severity || "info").toLowerCase())}">${esc(v.severity || "?")}</span>
          <h3>${esc(v.title || "")}</h3>
          <p>${esc((v.description || "").slice(0, 400))}</p></div>`).join("")
      : `<p class="empty">${esc(t("no_vulns"))}</p>`;
    if (d.report_markdown) {
      html += `<h2>${esc(t("report"))}</h2><div class="report-md">${esc(d.report_markdown.slice(0, 6000))}</div>`;
    }
    html += `<h2>${esc(t("agents_title"))}</h2><div id="agent-tabs" class="agent-tabs"></div>
      <pre id="agent-log" class="agent-log" dir="ltr"></pre>`;
    $("#run-detail").innerHTML = html;
    card.scrollIntoView({ behavior: "smooth" });
    startAgentView(name);
  } catch (e) { toast(e.message); }
}

$("#run-back").addEventListener("click", () => { $("#run-detail-card").hidden = true; stopAgentView(); });

/* ---------- per-agent live output ---------- */
let agentTimer = null, agentState = { run: null, agent: null, last: 0 };
function stopAgentView() { if (agentTimer) { clearInterval(agentTimer); agentTimer = null; } }
async function startAgentView(run) {
  stopAgentView();
  agentState = { run, agent: null, last: 0 };
  await refreshAgents();
  agentTimer = setInterval(() => {
    if ($("#run-detail-card").hidden) return stopAgentView();
    refreshAgents();
  }, 4000);
}
async function refreshAgents() {
  const tabs = $("#agent-tabs"), log = $("#agent-log");
  if (!tabs || !log) return stopAgentView();
  try {
    const r = await api(`/api/strex/runs/${encodeURIComponent(agentState.run)}/agents`);
    if (!r.agents.length) { tabs.innerHTML = `<p class="empty">${esc(t("agents_none"))}</p>`; return; }
    if (!agentState.agent || !r.agents.some((a) => a.id === agentState.agent)) {
      agentState.agent = r.agents[0].id; agentState.last = 0; log.textContent = "";
    }
    tabs.innerHTML = r.agents.map((a) => `<button class="btn agent-tab${a.id === agentState.agent ? " primary" : ""}"
      data-agent="${esc(a.id)}" dir="ltr">${esc(a.name)} · ${esc(a.status)}</button>`).join(" ");
    tabs.querySelectorAll("button").forEach((b) => b.addEventListener("click", () => {
      agentState.agent = b.dataset.agent; agentState.last = 0; log.textContent = ""; refreshAgents();
    }));
    const m = await api(`/api/strex/runs/${encodeURIComponent(agentState.run)}/agents/${encodeURIComponent(agentState.agent)}/messages?after=${agentState.last}`);
    if (m.messages.length) {
      const stick = log.scrollTop + log.clientHeight >= log.scrollHeight - 20;
      log.textContent += m.messages.map((x) => `[${x.kind}] ${x.text}`).join("\n\n") + "\n\n";
      agentState.last = m.last_id;
      if (stick) log.scrollTop = log.scrollHeight;
    } else if (!agentState.last && !log.textContent) {
      log.textContent = t("agents_no_output");
    }
  } catch (e) { /* keep last view */ }
}

/* ---------- settings ---------- */
function applyPrefs() {
  document.body.classList.toggle("high-contrast", localStorage.getItem("sv_contrast") === "1");
  document.body.classList.toggle("large-text", localStorage.getItem("sv_font") === "1");
  $("#contrast-toggle").setAttribute("aria-checked", localStorage.getItem("sv_contrast") === "1");
  $("#font-toggle").setAttribute("aria-checked", localStorage.getItem("sv_font") === "1");
  $("#contrast-toggle").textContent = localStorage.getItem("sv_contrast") === "1" ? t("on") : t("off");
  $("#font-toggle").textContent = localStorage.getItem("sv_font") === "1" ? t("on") : t("off");
}

$("#contrast-toggle").addEventListener("click", () => {
  localStorage.setItem("sv_contrast", localStorage.getItem("sv_contrast") === "1" ? "0" : "1");
  applyPrefs();
});
$("#font-toggle").addEventListener("click", () => {
  localStorage.setItem("sv_font", localStorage.getItem("sv_font") === "1" ? "0" : "1");
  applyPrefs();
});

/* ---------- wiring ---------- */
$("#lang-toggle").addEventListener("click", toggleLang);
$("#lang-toggle-2").addEventListener("click", toggleLang);
$$(".file-widget input[type=file]").forEach((input) => {
  input.addEventListener("change", refreshFileNames);
});

$$(".nav-btn").forEach((b) => b.addEventListener("click", () => show(b.dataset.view)));
$$("[data-goto]").forEach((b) => b.addEventListener("click", () => show(b.dataset.goto)));

document.addEventListener("keydown", (e) => {
  if (!e.altKey) return;
  const idx = parseInt(e.key, 10);
  if (idx >= 1 && idx <= views.length) show(views[idx - 1]);
});

/* polling while on the strex view */
setInterval(() => {
  if (!$("#view-strex").hidden) loadScans();
}, 5000);

applyLang();
applyPrefs();
syncCipherFields();
const initialView = location.hash.slice(1);
show(views.includes(initialView) ? initialView : "dashboard");
