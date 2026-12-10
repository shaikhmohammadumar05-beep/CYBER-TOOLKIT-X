/* CYBER TOOLKIT X 2.0.0 - front-end logic.
 * All dynamic text is escaped (CTX.esc) before insertion; no inline scripts (strict CSP). */
"use strict";

const CTX = {
  csrf: document.querySelector('meta[name="csrf"]')?.content || "",

  esc(v) {
    return String(v ?? "").replace(/[&<>"'`]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "`": "&#96;" }[c]));
  },
  $(sel, root = document) { return root.querySelector(sel); },
  $$(sel, root = document) { return Array.from(root.querySelectorAll(sel)); },

  async api(url, { method = "GET", data = null, form = null } = {}) {
    const opt = { method, headers: { "X-CSRF-Token": CTX.csrf }, credentials: "same-origin" };
    if (form) { opt.body = form; }
    else if (data !== null) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(data); }
    let res, json;
    try { res = await fetch(url, opt); } catch (e) { throw new Error("Cannot reach the local CYBER TOOLKIT X server."); }
    try { json = await res.json(); } catch (e) { throw new Error(`Unexpected response (HTTP ${res.status})`); }
    if (!res.ok || json.ok === false) throw new Error(json.error || `HTTP ${res.status}`);
    return json;
  },

  toast(msg, kind = "ok") {
    const host = CTX.$("#toasts");
    const el = document.createElement("div");
    el.className = `toast show ${kind}`;
    el.setAttribute("role", "alert");
    el.innerHTML = `<div class="toast-body d-flex gap-2 align-items-start"><i class="fa-solid ${kind === "ok" ? "fa-circle-check text-success" : "fa-circle-exclamation text-danger"} mt-1"></i><div>${CTX.esc(msg)}</div><button type="button" class="btn-close btn-close-white ms-auto" aria-label="Close"></button></div>`;
    el.querySelector(".btn-close").onclick = () => el.remove();
    host.appendChild(el);
    setTimeout(() => el.remove(), kind === "ok" ? 4500 : 9000);
  },

  sev(s) { return s ? `<span class="sev sev-${CTX.esc(s)}">${CTX.esc(s)}</span>` : "–"; },
  status(s) { return `<span class="status-${CTX.esc(s)}"><i class="fa-solid fa-circle fa-2xs me-1"></i>${CTX.esc(s)}</span>`; },
  date(iso) { if (!iso) return "–"; const d = new Date(iso); return isNaN(d) ? CTX.esc(iso) : CTX.esc(d.toLocaleString()); },
  bytes(n) { n = Number(n || 0); const u = ["B", "KB", "MB", "GB"]; let i = 0; while (n >= 1024 && i < 3) { n /= 1024; i++; } return `${n.toFixed(i ? 1 : 0)} ${u[i]}`; },
  num(n) { return Number(n || 0).toLocaleString(); },

  exportLinks(id, extra = "") {
    return `<div class="btn-group btn-group-sm">
      <a class="btn btn-outline-ctx" href="/scanning-report/${id}" title="View"><i class="fa-solid fa-eye"></i></a>
      <a class="btn btn-outline-ctx" href="/api/reports/${id}/download/pdf" title="PDF"><i class="fa-solid fa-file-pdf"></i></a>
      <a class="btn btn-outline-ctx" href="/api/reports/${id}/download/csv" title="CSV"><i class="fa-solid fa-file-csv"></i></a>
      <a class="btn btn-outline-ctx" href="/api/reports/${id}/download/json" title="JSON"><i class="fa-solid fa-file-code"></i></a>${extra}</div>`;
  },

  findings(list) {
    if (!list || !list.length) return `<div class="empty">No findings.</div>`;
    return list.map(f => `<div class="finding f-${CTX.esc(f.severity)}">
      <div class="d-flex gap-2 align-items-start">${CTX.sev(f.severity)}<div class="title">${CTX.esc(f.title)}</div></div>
      ${f.detail ? `<div class="detail">${CTX.esc(f.detail)}</div>` : ""}
      ${f.evidence ? `<div class="evidence">${CTX.esc(f.evidence)}</div>` : ""}
      ${f.recommendation ? `<div class="rec"><i class="fa-solid fa-wrench me-1"></i>${CTX.esc(f.recommendation)}</div>` : ""}
    </div>`).join("");
  },

  card(title, icon, body, extraHeader = "") {
    return `<div class="card mb-3"><div class="card-header"><i class="fa-solid ${icon}"></i>${CTX.esc(title)}${extraHeader}</div><div class="card-body">${body}</div></div>`;
  },

  kv(rows) {
    return `<div class="kv">${rows.filter(r => r[1] !== undefined && r[1] !== null && r[1] !== "").map(([k, v, raw]) =>
      `<div class="k">${CTX.esc(k)}</div><div class="v">${raw ? v : CTX.esc(v)}</div>`).join("")}</div>`;
  },

  gauge(score, label, cls) {
    return `<div class="risk-gauge"><div class="score c-${CTX.esc(cls)}">${CTX.esc(score)}</div><div class="lbl">${CTX.esc(label)}</div></div>`;
  },

  formObj(form) {
    const o = {};
    CTX.$$("input,select,textarea", form).forEach(el => {
      if (!el.name || el.type === "file") return;
      if (el.type === "checkbox") {
        if (el.name === "cases") { (o.cases = o.cases || []); if (el.checked) o.cases.push(el.value); }
        else o[el.name] = el.checked;
      } else o[el.name] = el.value;
    });
    return o;
  },

  busy(btn, on) {
    if (!btn) return;
    if (on) { btn.dataset.html = btn.innerHTML; btn.disabled = true; btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin me-1"></i>Working…`; }
    else { btn.disabled = false; if (btn.dataset.html) btn.innerHTML = btn.dataset.html; }
  },

  /* Run a background job: shows progress + cancel, resolves with the stored scan report. */
  async runJob(jobId, host) {
    host = host || CTX.$("#jobHost");
    const t0 = Date.now();
    host.innerHTML = `<div class="card mb-3"><div class="card-body">
      <div class="d-flex justify-content-between align-items-center mb-2">
        <div class="small"><i class="fa-solid fa-spinner fa-spin me-1 text-success"></i><span class="jmsg">Queued</span></div>
        <button class="btn btn-sm btn-outline-danger jcancel" type="button"><i class="fa-solid fa-stop me-1"></i>Cancel</button></div>
      <div class="progress"><div class="progress-bar"></div></div>
      <div class="small text-secondary mt-1 mono jtime"></div></div></div>`;
    const bar = CTX.$(".progress-bar", host), msg = CTX.$(".jmsg", host), tm = CTX.$(".jtime", host), cancel = CTX.$(".jcancel", host);
    cancel.onclick = async () => {
      try { await CTX.api(`/api/jobs/${jobId}/cancel`, { method: "POST", data: {} }); msg.textContent = "Cancelling…"; cancel.disabled = true; }
      catch (e) { CTX.toast(e.message, "err"); }
    };
    while (true) {
      await new Promise(r => setTimeout(r, 700));
      let j;
      try { j = (await CTX.api(`/api/jobs/${jobId}`)).job; } catch (e) { msg.textContent = e.message; continue; }
      const pct = Math.round((j.progress || 0) * 100);
      bar.style.width = `${pct}%`; bar.textContent = pct > 6 ? `${pct}%` : "";
      msg.textContent = j.message || j.status;
      tm.textContent = `job ${jobId.slice(0, 8)} · ${j.status} · ${((Date.now() - t0) / 1000).toFixed(1)}s`;
      if (["completed", "cancelled", "failed"].includes(j.status)) {
        host.innerHTML = "";
        if (j.status === "failed") throw new Error(j.error || "Job failed");
        if (!j.scan_id) throw new Error("Job finished without a report");
        const scan = (await CTX.api(`/api/reports/${j.scan_id}`)).scan;
        if (j.status === "cancelled") CTX.toast("Job cancelled — partial results were saved.", "ok");
        CTX.loadHistory();
        return scan;
      }
    }
  },

  async loadHistory() {
    for (const tb of CTX.$$("tbody[data-history]")) {
      try {
        const { scans } = await CTX.api(`/api/history/${tb.dataset.history}`);
        tb.innerHTML = scans.length ? scans.map(s => `<tr>
          <td class="mono">${s.id}</td><td class="text-truncate mono" title="${CTX.esc(s.target)}">${CTX.esc(s.target.slice(0, 48))}</td>
          <td>${CTX.status(s.status)}</td><td>${CTX.sev(s.severity)}</td><td class="small">${CTX.date(s.started_at)}</td>
          <td>${CTX.exportLinks(s.id)}</td></tr>`).join("") : `<tr><td colspan="6" class="empty">No history yet.</td></tr>`;
      } catch (e) { tb.innerHTML = `<tr><td colspan="6" class="empty">${CTX.esc(e.message)}</td></tr>`; }
    }
  },

  /* Generic, module-aware rendering of a stored scan (used by report detail + job results). */
  renderScan(s, opts = {}) {
    const r = s.result || {};
    let html = "";
    if (!opts.noHeader) {
      html += CTX.card(s.report_title, "fa-file-shield", CTX.kv([
        ["Report ID", `CTX-${String(s.id).padStart(6, "0")}`], ["Module", s.module_name], ["Target / subject", s.target],
        ["Status", CTX.status(s.status), true], ["Overall severity", CTX.sev(s.severity), true],
        ["Risk / security score", s.risk_score], ["Started (local)", CTX.date(s.started_at), true],
        ["Duration", s.duration != null ? `${s.duration} s` : ""], ["Tool / sources", s.tool_info],
        ["Summary", s.summary]]) + `<div class="mt-3">${CTX.exportLinks(s.id)}</div>`);
    }
    if (s.ports && s.ports.length) html += CTX.card(`Ports (${s.ports.length})`, "fa-network-wired", CTX.portsTable(s.ports));
    if (s.subdomains && s.subdomains.length) html += CTX.card(`DNS records (${s.subdomains.length})`, "fa-sitemap", CTX.subTable(s.subdomains));
    if (r.vulnerabilities && r.vulnerabilities.length) html += CTX.card("Vulnerabilities", "fa-bug", CTX.vulnTable(r.vulnerabilities));
    html += CTX.card(`Findings (${(s.findings || []).length})`, "fa-list-check", CTX.findings(s.findings));
    if (Array.isArray(r.recommendations) && r.recommendations.length)
      html += CTX.card("Recommendations", "fa-wrench", `<ul class="mb-0">${r.recommendations.map(x => `<li>${CTX.esc(x)}</li>`).join("")}</ul>`);
    const simple = Object.entries(r).filter(([k, v]) => v !== null && typeof v !== "object" && !["recommendations"].includes(k));
    if (simple.length) html += CTX.card("Result data", "fa-table-list", CTX.kv(simple.map(([k, v]) => [k.replace(/_/g, " "), String(v)])));
    if (r.preview && r.preview.length) html += CTX.card("Preview (first lines)", "fa-eye", `<div class="terminal">${CTX.esc(r.preview.join("\n"))}</div>`);
    return html;
  },

  portsTable(ports) {
    return `<div class="table-wrap"><table class="table table-sm table-hover mb-0 table-mono"><thead><tr><th>Port</th><th>State</th><th>Service</th><th>Banner / version</th></tr></thead><tbody>${
      ports.map(p => `<tr><td>${p.port}/${CTX.esc(p.protocol || "tcp")}</td><td class="${p.state === "open" ? "text-success fw-bold" : "text-warning"}">${CTX.esc(p.state)}</td><td>${CTX.esc(p.service)}</td><td class="small">${CTX.esc(p.banner)}</td></tr>`).join("")}</tbody></table></div>`;
  },
  subTable(rows) {
    return `<input class="form-control form-control-sm mb-2" placeholder="Filter results…" data-filter-table>
      <div class="table-wrap"><table class="table table-sm table-hover mb-0 table-mono"><thead><tr><th>Hostname</th><th>Type</th><th>Value</th><th>Source</th><th>HTTP</th><th>HTTPS</th></tr></thead><tbody>${
      rows.map(x => `<tr><td>${CTX.esc(x.hostname)}</td><td>${CTX.esc(x.record_type || x.type)}</td><td class="small">${CTX.esc(x.value)}</td><td class="small">${CTX.esc(x.source)}</td><td>${CTX.esc(x.http_status ?? x.http ?? "")}</td><td>${CTX.esc(x.https_status ?? x.https ?? "")}</td></tr>`).join("")}</tbody></table></div>`;
  },
  vulnTable(v) {
    return `<div class="table-wrap"><table class="table table-sm table-hover mb-0"><thead><tr><th>CVE</th><th>CVSS</th><th>Severity</th><th>Service</th><th>KEV</th><th>Confidence</th><th>Source</th></tr></thead><tbody>${
      v.map(x => `<tr><td class="mono"><span title="${CTX.esc(x.description)}">${CTX.esc(x.cve)}</span></td><td class="mono">${CTX.esc(x.cvss ?? "–")}</td><td>${CTX.sev(x.severity)}</td><td class="small">${CTX.esc(x.service)}${x.port ? ` :${x.port}` : ""}</td>
      <td>${x.kev === true ? '<span class="sev sev-Critical">KEV</span>' : x.kev === false ? "no" : "<span class='text-secondary'>unknown</span>"}</td><td class="small">${CTX.esc(x.confidence)}</td><td class="small">${CTX.esc(x.source)}</td></tr>`).join("")}</tbody></table></div>`;
  },
};

/* filter boxes inside rendered tables */
document.addEventListener("input", e => {
  if (!e.target.matches("[data-filter-table]")) return;
  const q = e.target.value.toLowerCase();
  const tb = e.target.parentElement.querySelector("tbody");
  CTX.$$("tr", tb).forEach(tr => tr.classList.toggle("hidden", q && !tr.textContent.toLowerCase().includes(q)));
});

/* ---------------------------------------------------------------- global chrome */
(function chrome() {
  const sb = CTX.$("#sidebar");
  CTX.$("#sidebarToggle")?.addEventListener("click", () => sb.classList.toggle("open"));
  const input = CTX.$("#globalSearch"), box = CTX.$("#searchResults");
  const links = CTX.$$("[data-module-link]");
  input?.addEventListener("input", () => {
    const q = input.value.trim().toLowerCase();
    if (!q) { box.classList.add("hidden"); return; }
    const hits = links.filter(a => a.dataset.moduleLink.includes(q));
    box.innerHTML = hits.map(a => `<a class="list-group-item list-group-item-action bg-dark text-light" href="${a.getAttribute("href")}">${CTX.esc(a.textContent.trim().replace(/\d+$/, ""))}</a>`).join("")
      + `<a class="list-group-item list-group-item-action bg-dark text-success" href="/scanning-report?q=${encodeURIComponent(input.value.trim())}"><i class="fa-solid fa-magnifying-glass me-1"></i>Search reports for “${CTX.esc(input.value.trim())}”</a>`;
    box.classList.remove("hidden");
  });
  input?.addEventListener("keydown", e => { if (e.key === "Enter") location.href = `/scanning-report?q=${encodeURIComponent(input.value.trim())}`; });
  document.addEventListener("click", e => { if (!e.target.closest(".search")) box?.classList.add("hidden"); });

  async function status() {
    try {
      const s = await CTX.api("/api/stats");
      CTX.$("#jobsText").textContent = `${s.running_jobs} job${s.running_jobs === 1 ? "" : "s"} running`;
      CTX.$("#srvDot").className = "ctx-status-dot on"; CTX.$("#srvText").textContent = `${location.host} · online`;
    } catch (e) { CTX.$("#srvDot").className = "ctx-status-dot warn"; CTX.$("#srvText").textContent = "server unreachable"; }
  }
  CTX.api("/api/status").then(s => {
    CTX.$("#nmapDot").className = `ctx-status-dot ${s.nmap ? "on" : "warn"}`;
    CTX.$("#nmapText").textContent = s.nmap ? s.nmap.replace(/^Nmap version /i, "nmap ").slice(0, 26) : "nmap not installed";
  }).catch(() => {});
  status(); setInterval(status, 10000);
  CTX.loadHistory();
})();

/* ---------------------------------------------------------------- pages */
const PAGES = {};

PAGES.dashboard = async function () {
  let s;
  try { s = await CTX.api("/api/stats"); } catch (e) { CTX.toast(e.message, "err"); return; }
  CTX.$("#stTotal").textContent = CTX.num(s.total_scans);
  CTX.$("#stDone").textContent = CTX.num(s.by_status.completed || 0);
  CTX.$("#stRunning").textContent = CTX.num(s.running_jobs);
  CTX.$("#stCritHigh").textContent = CTX.num((s.severity.Critical || 0) + (s.severity.High || 0));
  const max = Math.max(1, ...Object.values(s.severity));
  const total = Object.values(s.severity).reduce((a, b) => a + b, 0);
  const order = ["Critical", "High", "Medium", "Low", "Informational"];
  CTX.$("#sevSummary").innerHTML = total ? order.map(k => [k, s.severity[k] || 0]).map(([k, v]) => `
    <div class="mb-2"><div class="d-flex justify-content-between small"><span>${CTX.sev(k)}</span><span class="mono">${v}</span></div>
    <div class="sev-bar mt-1"><div class="bg-sev-${k}" data-w="${(v / max) * 100}"></div></div></div>`).join("")
    : `<div class="empty">No findings recorded yet. Run a module to populate this summary.</div>`;
  CTX.$$("#sevSummary [data-w]").forEach(d => { d.style.width = `${d.dataset.w}%`; });
  CTX.$("#recentScans").innerHTML = s.recent.length ? s.recent.map(r => `<tr>
    <td class="mono"><a href="/scanning-report/${r.id}">${r.id}</a></td><td>${CTX.esc(r.module_name)}</td>
    <td class="mono small">${CTX.esc(r.target.slice(0, 40))}</td><td>${CTX.status(r.status)}</td><td>${CTX.sev(r.severity)}</td>
    <td class="small">${CTX.date(r.started_at)}${r.duration != null ? ` · ${r.duration}s` : ""}</td></tr>`).join("")
    : `<tr><td colspan="6" class="empty">No scans yet — pick a module below to get started.</td></tr>`;
  CTX.$("#recentFindings").innerHTML = s.recent_findings.length ? s.recent_findings.map(f => `<tr>
    <td>${CTX.sev(f.severity)}</td><td>${CTX.esc(f.title)}</td><td class="small">${CTX.esc(f.module_name)}</td>
    <td class="mono small">${CTX.esc(f.target.slice(0, 36))}</td><td><a href="/scanning-report/${f.scan_id}">open</a></td></tr>`).join("")
    : `<tr><td colspan="5" class="empty">No significant findings recorded.</td></tr>`;
  const latest = (el, l, emptyMsg) => {
    CTX.$(el).innerHTML = l ? `<div class="d-flex justify-content-between align-items-start mb-2">${CTX.sev(l.severity)}
      ${l.risk_score != null ? `<span class="mono fs-4">${l.risk_score}</span>` : ""}</div>
      <div class="mono small text-break mb-1">${CTX.esc(l.target)}</div><div class="small text-secondary">${CTX.esc(l.summary)}</div>
      <div class="small mt-2">${CTX.date(l.started_at)} · <a href="/scanning-report/${l.id}">view report</a></div>`
      : `<div class="empty">${emptyMsg}</div>`;
  };
  latest("#latestPhish", s.latest_phishing_detection, "No phishing analysis yet.");
  latest("#latestPort", s.latest_port_scanner, "No port scan yet.");
  latest("#latestWeb", s.latest_website_security_checker, "No website assessment yet.");
  CTX.$$("[data-count]").forEach(el => { const n = s.by_module[el.dataset.count] || 0; el.textContent = n ? `${n} record${n === 1 ? "" : "s"}` : "No runs yet"; });
};

PAGES.phishing_detection = function () {
  const f = CTX.$("#phishForm");
  f.addEventListener("submit", async e => {
    e.preventDefault();
    const btn = CTX.$("button[type=submit]", f); CTX.busy(btn, true);
    try {
      const { result: r, scan_id } = await CTX.api("/api/phishing/analyze", { method: "POST", data: CTX.formObj(f) });
      const online = r.online || {};
      let html = CTX.card("Risk assessment", "fa-gauge", `<div class="row align-items-center">
        <div class="col-md-4">${CTX.gauge(r.score, `${r.risk} risk`, r.risk)}</div>
        <div class="col-md-8">${CTX.kv([["URL (text only)", r.url], ["Hostname", r.hostname], ["Registered domain", r.registrable_domain],
          ["Scheme", r.scheme], ["Port", r.port], ["Online checks", online.performed ? "performed" : "not performed (offline analysis)"],
          ["Landing title", online.title], ["HTTPS available", online.https_available === undefined || online.https_available === null ? "" : String(online.https_available)]])}</div></div>
        <div class="small text-secondary mt-2">${CTX.esc(r.scoring_method)}</div><div class="mt-2">${CTX.exportLinks(scan_id)}</div>`);
      if (online.hops && online.hops.length) html += CTX.card("Redirect chain", "fa-route", `<div class="terminal">${CTX.esc(online.hops.map((h, i) => `${i + 1}. [${h.status}] ${h.url}  (${h.ip})`).join("\n"))}</div>`);
      if (online.notes && online.notes.length) html += `<div class="notice mb-3">${online.notes.map(CTX.esc).join("<br>")}</div>`;
      html += CTX.card(`Detection reasons (${r.indicators.length})`, "fa-list-check", CTX.findings(r.indicators.map(i => ({ ...i, detail: `${i.detail} (+${i.weight})` }))));
      html += CTX.card("Recommendations", "fa-wrench", `<ul class="mb-0">${r.recommendations.map(x => `<li>${CTX.esc(x)}</li>`).join("")}</ul>`);
      CTX.$("#phishResult").innerHTML = html;
      CTX.loadHistory();
    } catch (err) { CTX.toast(err.message, "err"); }
    CTX.busy(btn, false);
  });
};

PAGES.email_phishing = function () {
  const f = CTX.$("#emailForm");
  f.addEventListener("submit", async e => {
    e.preventDefault();
    const btn = CTX.$("button[type=submit]", f); CTX.busy(btn, true);
    try {
      const fd = new FormData(f);
      const { result: r, scan_id } = await CTX.api("/api/email/analyze", { method: "POST", form: fd });
      const auth = Object.entries(r.authentication).map(([k, v]) => `<span class="chip ${v === "pass" ? "on" : ""}">${k.toUpperCase()}: ${CTX.esc(v)}</span>`).join("");
      let html = CTX.card("Phishing risk", "fa-gauge", `<div class="row align-items-center"><div class="col-md-4">${CTX.gauge(r.score, `${r.risk} risk`, r.risk)}</div>
        <div class="col-md-8">${CTX.kv([["Subject", r.subject], ["From", r.from], ["Reply-To", r.reply_to], ["Return-Path", r.return_path], ["To", r.to], ["Date", r.date],
          ["Authentication", auth, true]])}</div></div><div class="small text-secondary mt-2">${CTX.esc(r.note)}</div><div class="mt-2">${CTX.exportLinks(scan_id)}</div>`);
      html += CTX.card(`Indicators (${r.indicators.length})`, "fa-list-check", CTX.findings(r.indicators.map(i => ({ ...i, detail: `${i.detail} (+${i.weight})` }))));
      if (r.links.length) html += CTX.card(`Links (${r.links.length}) — not opened`, "fa-link", `<div class="table-wrap"><table class="table table-sm mb-0"><thead><tr><th>Risk</th><th>URL (text)</th><th>Link text</th><th>Reasons</th></tr></thead><tbody>${
        r.links.map(l => `<tr><td>${CTX.sev(l.risk)}</td><td class="mono small text-break">${CTX.esc(l.url)}</td><td class="small">${CTX.esc(l.anchor)}${l.mismatch ? ' <span class="sev sev-High">mismatch</span>' : ""}</td><td class="small">${CTX.esc(l.reasons.join(", "))}</td></tr>`).join("")}</tbody></table></div>`);
      if (r.attachments.length) html += CTX.card(`Attachments (${r.attachments.length}) — metadata only`, "fa-paperclip", `<table class="table table-sm mb-0"><thead><tr><th>Filename</th><th>Type</th><th>Size</th><th>Flags</th></tr></thead><tbody>${
        r.attachments.map(a => `<tr><td class="mono">${CTX.esc(a.filename)}</td><td class="small">${CTX.esc(a.content_type)}</td><td>${CTX.bytes(a.size)}</td><td>${(a.flags || []).map(x => `<span class="sev sev-High">${CTX.esc(x)}</span>`).join(" ")}</td></tr>`).join("")}</tbody></table>`);
      html += CTX.card("Recommendations", "fa-wrench", `<ul class="mb-0">${r.recommendations.map(x => `<li>${CTX.esc(x)}</li>`).join("")}</ul>`);
      html += CTX.card("Sanitised body preview (plain text, not stored)", "fa-align-left", `<div class="terminal">${CTX.esc(r.body_preview || "(empty)")}${r.body_truncated ? "\n…" : ""}</div>`);
      CTX.$("#emailResult").innerHTML = html;
      CTX.loadHistory();
    } catch (err) { CTX.toast(err.message, "err"); }
    CTX.busy(btn, false);
  });
};

PAGES.port_scanner = function () {
  const f = CTX.$("#portForm"), mode = CTX.$("#mode");
  const sync = () => {
    CTX.$("#portsWrap").classList.toggle("hidden", !["range", "custom"].includes(mode.value));
    CTX.$("#fullWarn").classList.toggle("hidden", mode.value !== "full");
    CTX.$("#ports").placeholder = mode.value === "range" ? "1-1024" : "22,80,443,3306,8080";
  };
  mode.addEventListener("change", sync); sync();
  f.addEventListener("submit", async e => {
    e.preventDefault();
    const btn = CTX.$("button[type=submit]", f); CTX.busy(btn, true);
    try {
      const d = CTX.formObj(f);
      const start = await CTX.api("/api/portscan/start", { method: "POST", data: d });
      if (start.warning) CTX.toast(start.warning, "ok");
      CTX.$("#portResult").innerHTML = "";
      const scan = await CTX.runJob(start.job);
      const r = scan.result || {};
      const open = (scan.ports || []).filter(p => p.state === "open");
      let html = CTX.card("Scan summary", "fa-chart-simple", `<div class="row text-center mb-2">
        <div class="col"><div class="mono fs-3 text-success">${r.open_count ?? open.length}</div><div class="small text-secondary">open</div></div>
        <div class="col"><div class="mono fs-3 text-warning">${r.filtered_count ?? 0}</div><div class="small text-secondary">filtered / no response</div></div>
        <div class="col"><div class="mono fs-3">${r.closed_count ?? 0}</div><div class="small text-secondary">closed</div></div>
        <div class="col"><div class="mono fs-3">${r.scan_seconds ?? scan.duration}s</div><div class="small text-secondary">duration</div></div></div>
        ${CTX.kv([["Target", scan.target], ["Engine", scan.tool_info], ["Ports scanned", `${CTX.num(r.ports_scanned)} of ${CTX.num(r.ports_requested)}`], ["Status", scan.status]])}
        ${r.filtered_rows_truncated ? '<div class="notice mt-2">Only the first 500 filtered ports are listed.</div>' : ""}<div class="mt-2">${CTX.exportLinks(scan.id)}</div>`);
      html += CTX.card("Port results", "fa-table", (scan.ports || []).length ? CTX.portsTable(scan.ports) : `<div class="empty">No open or filtered ports.</div>`);
      html += CTX.card("Findings", "fa-list-check", CTX.findings(scan.findings));
      CTX.$("#portResult").innerHTML = html;
    } catch (err) { CTX.toast(err.message, "err"); }
    CTX.busy(btn, false);
  });
};

PAGES.password_strength = function () {
  const f = CTX.$("#pwForm"), pw = CTX.$("#pw");
  const colours = { "Very Weak": "#ff1744", "Weak": "#ff6d00", "Medium": "#ffd600", "Strong": "#00e676", "Very Strong": "#00ff88" };
  const meter = (pct, level) => { const m = CTX.$("#pwMeter"); m.style.width = `${pct}%`; m.style.background = colours[level] || "#555"; };
  CTX.$("#pwToggle").addEventListener("click", () => { pw.type = pw.type === "password" ? "text" : "password"; });
  pw.addEventListener("input", () => { // instant client-side hint only; full analysis happens on submit
    const v = pw.value; let pool = 0;
    if (/[a-z]/.test(v)) pool += 26; if (/[A-Z]/.test(v)) pool += 26; if (/\d/.test(v)) pool += 10; if (/[^A-Za-z0-9]/.test(v)) pool += 33;
    const bits = v.length * Math.log2(pool || 1);
    const lvl = bits < 28 ? "Very Weak" : bits < 40 ? "Weak" : bits < 60 ? "Medium" : bits < 80 ? "Strong" : "Very Strong";
    meter(Math.min(100, bits * 100 / 90), lvl);
    CTX.$("#pwLevel").textContent = v ? `${lvl} (estimate — submit for full analysis)` : "—";
    CTX.$("#pwBits").textContent = v ? `~${bits.toFixed(0)} bits raw` : "";
  });
  f.addEventListener("submit", async e => {
    e.preventDefault();
    if (!pw.value) { CTX.toast("Enter a password", "err"); return; }
    const btn = CTX.$("button[type=submit]", f); CTX.busy(btn, true);
    try {
      const { result: r } = await CTX.api("/api/password/check", { method: "POST",
        data: { password: pw.value, deep: CTX.$("#deep")?.checked || false, record: CTX.$("#record").checked } });
      if (CTX.$("#clearAfter").checked) { pw.value = ""; pw.type = "password"; }
      meter(r.score, r.level);
      CTX.$("#pwLevel").textContent = r.level; CTX.$("#pwBits").textContent = `${r.entropy_bits} bits (adjusted)`;
      const ck = Object.entries(r.checks).map(([k, v]) => `<span class="chip ${v ? "on" : ""}"><i class="fa-solid ${v ? "fa-check" : "fa-xmark"} me-1"></i>${CTX.esc(k)}</span>`).join("");
      const cls = r.level.replace(" ", "");
      let html = CTX.card("Strength", "fa-gauge-high", `<div class="row align-items-center"><div class="col-md-4">${CTX.gauge(r.score, r.level, ["Very Weak", "Weak"].includes(r.level) ? "Critical" : r.level === "Medium" ? "Medium" : cls)}</div>
        <div class="col-md-8">${CTX.kv([["Length", r.length], ["Adjusted entropy", `${r.entropy_bits} bits`], ["Raw charset entropy", `${r.raw_entropy_bits} bits`],
          ["Character classes", ck, true], ["Offline fast-hash attack (10¹⁰/s)", r.crack_time_offline_fast], ["Throttled online attack (100/h)", r.crack_time_online_throttled],
          ["Large dictionary", r.large_dictionary_checked ? "checked" : "not checked"]])}</div></div><div class="small text-secondary mt-2">${CTX.esc(r.note)}</div>`);
      html += CTX.card("Weaknesses detected", "fa-triangle-exclamation", r.issues.length ? `<ul class="mb-0">${r.issues.map(x => `<li>${CTX.esc(x)}</li>`).join("")}</ul>` : `<div class="empty">No common weaknesses detected.</div>`);
      html += CTX.card("Recommendations", "fa-wrench", `<ul class="mb-0">${r.suggestions.map(x => `<li>${CTX.esc(x)}</li>`).join("") || "<li>Looks good. Use a password manager and MFA.</li>"}</ul>`);
      CTX.$("#pwResult").innerHTML = html;
      CTX.loadHistory();
    } catch (err) { CTX.toast(err.message, "err"); }
    CTX.busy(btn, false);
  });
};

PAGES.vulnerability_assessment = function () {
  const rows = CTX.$("#svcRows");
  const addRow = (s = {}) => {
    const div = document.createElement("div");
    div.className = "row g-1 mb-1 svc";
    div.innerHTML = `<div class="col-5"><input class="form-control form-control-sm mono" placeholder="Product (OpenSSH)" data-k="product"></div>
      <div class="col-3"><input class="form-control form-control-sm mono" placeholder="Version" data-k="version"></div>
      <div class="col-2"><input class="form-control form-control-sm mono" placeholder="Port" data-k="port"></div>
      <div class="col-2"><button class="btn btn-sm btn-outline-danger w-100" type="button" aria-label="Remove"><i class="fa-solid fa-xmark"></i></button></div>
      <input type="hidden" data-k="banner">`;
    for (const k of ["product", "version", "port", "banner"]) CTX.$(`[data-k=${k}]`, div).value = s[k] ?? "";
    CTX.$("button", div).onclick = () => div.remove();
    rows.appendChild(div);
  };
  addRow();
  CTX.$("#addSvc").onclick = () => addRow();
  CTX.$("#importScan").onclick = async () => {
    const id = CTX.$("#fromScan").value; if (!id) return;
    try {
      const { services, target } = await CTX.api(`/api/vuln/from-scan/${id}`);
      rows.innerHTML = ""; services.forEach(addRow); if (!services.length) addRow();
      CTX.$("#vTarget").value = target;
      CTX.toast(`Imported ${services.length} open service(s). Fill in missing versions where known.`);
    } catch (e) { CTX.toast(e.message, "err"); }
  };
  CTX.$("#vulnForm").addEventListener("submit", async e => {
    e.preventDefault();
    const btn = CTX.$("button[type=submit]", e.target); CTX.busy(btn, true);
    try {
      const services = CTX.$$(".svc", rows).map(r => Object.fromEntries(CTX.$$("[data-k]", r).map(i => [i.dataset.k, i.value.trim()]))).filter(s => s.product);
      const start = await CTX.api("/api/vuln/assess", { method: "POST", data: { services, target: CTX.$("#vTarget").value, online: CTX.$("#vOnline").checked, authorized: CTX.$("#authorized").checked } });
      CTX.$("#vulnResult").innerHTML = "";
      const scan = await CTX.runJob(start.job);
      const r = scan.result || {};
      let html = CTX.card("Assessment summary", "fa-bug", `${CTX.kv([["Target", scan.target], ["Summary", scan.summary],
        ["Data sources", (r.sources || []).map(s => `${s.name} — retrieved ${s.retrieved}`).join("; ")]])}
        ${(r.notes || []).length ? `<div class="notice mt-2">${r.notes.map(CTX.esc).join("<br>")}</div>` : ""}<div class="mt-2">${CTX.exportLinks(scan.id)}</div>`);
      if ((r.vulnerabilities || []).length) html += CTX.card("Vulnerabilities", "fa-table", CTX.vulnTable(r.vulnerabilities));
      html += CTX.card("Findings, impact & remediation", "fa-list-check", CTX.findings(scan.findings));
      CTX.$("#vulnResult").innerHTML = html;
    } catch (err) { CTX.toast(err.message, "err"); }
    CTX.busy(btn, false);
  });
};

PAGES.sql_injection_detector = function () {
  CTX.$("#sqliForm").addEventListener("submit", async e => {
    e.preventDefault();
    const btn = CTX.$("button[type=submit]", e.target); CTX.busy(btn, true);
    try {
      const start = await CTX.api("/api/sqli/start", { method: "POST", data: { url: CTX.$("#sUrl").value, authorized: CTX.$("#authorized").checked } });
      CTX.$("#sqliResult").innerHTML = "";
      const scan = await CTX.runJob(start.job);
      const r = scan.result || {};
      let html = CTX.card("Assessment summary", "fa-database", `${CTX.kv([["Endpoint", r.url], ["Parameters tested", (r.parameters_tested || []).join(", ") || "none"],
        ["Requests sent", r.requests_sent], ["Result", scan.summary]])}
        ${(r.notes || []).length ? `<div class="notice mt-2">${r.notes.map(CTX.esc).join("<br>")}</div>` : ""}
        <div class="notice mt-2"><i class="fa-solid fa-triangle-exclamation me-1"></i>${CTX.esc(r.disclaimer || "")}</div><div class="mt-2">${CTX.exportLinks(scan.id)}</div>`);
      html += CTX.card("Findings & evidence", "fa-list-check", CTX.findings(scan.findings));
      if ((r.forms || []).length) html += CTX.card("Forms on the page", "fa-rectangle-list", `<ul class="mb-0 small">${r.forms.map(f => `<li><b>${CTX.esc(f.method.toUpperCase())}</b> ${CTX.esc(f.action)} — fields: ${CTX.esc(f.fields.join(", "))}</li>`).join("")}</ul>`);
      html += CTX.card("Request log (status · length · time)", "fa-terminal", `<div class="terminal">${CTX.esc((r.request_log || []).map(l => l.error ? `${l.label}: ERROR ${l.error}` : `${l.label}: HTTP ${l.status} · ${l.length} B · ${l.elapsed}s`).join("\n"))}</div>`);
      html += CTX.card("Remediation guidance", "fa-wrench", `<ul class="mb-0">${(r.recommendations || []).map(x => `<li>${CTX.esc(x)}</li>`).join("")}</ul>`);
      CTX.$("#sqliResult").innerHTML = html;
    } catch (err) { CTX.toast(err.message, "err"); }
    CTX.busy(btn, false);
  });
};

PAGES.website_security_checker = function () {
  CTX.$("#webForm").addEventListener("submit", async e => {
    e.preventDefault();
    const btn = CTX.$("button[type=submit]", e.target); CTX.busy(btn, true);
    try {
      const start = await CTX.api("/api/website/start", { method: "POST", data: { target: CTX.$("#wTarget").value, lab: CTX.$("#wLab").checked, authorized: CTX.$("#authorized").checked } });
      CTX.$("#webResult").innerHTML = "";
      const scan = await CTX.runJob(start.job);
      const r = scan.result || {};
      const cert = r.certificate || {};
      const gcls = r.score >= 80 ? "Informational" : r.score >= 65 ? "Medium" : r.score >= 50 ? "High" : "Critical";
      let html = CTX.card("Security score", "fa-gauge", `<div class="row align-items-center"><div class="col-md-4">${CTX.gauge(`${r.score ?? "–"}`, `grade ${r.grade ?? "-"}`, gcls)}</div>
        <div class="col-md-8">${CTX.kv([["Final URL", r.final_url], ["HTTP status", r.status], ["TLS", r.tls ? `${r.tls.version || "?"} · ${r.tls.cipher || "?"}` : "—"],
          ["Certificate", cert.subject ? `${cert.subject} (issuer ${cert.issuer})` : ""], ["Valid until", cert.not_after ? `${cert.not_after.slice(0, 10)} (${cert.days_remaining} days)` : ""],
          ["HTTP → HTTPS", r.checks?.http_redirects_to_https === undefined ? "" : String(r.checks.http_redirects_to_https)]])}</div></div>
        <div class="small text-secondary mt-2">${CTX.esc(r.scoring_method || "")}<br>${CTX.esc(r.note || "")}</div><div class="mt-2">${CTX.exportLinks(scan.id)}</div>`);
      const sh = r.security_headers || {};
      html += CTX.card("Security headers", "fa-heading", `<table class="table table-sm mb-0"><tbody>${Object.entries(sh).map(([k, v]) =>
        `<tr><td class="mono small">${CTX.esc(k)}</td><td>${v ? '<span class="text-success"><i class="fa-solid fa-check"></i></span>' : '<span class="text-danger"><i class="fa-solid fa-xmark"></i> missing</span>'}</td><td class="mono small text-break">${CTX.esc(v || "")}</td></tr>`).join("")}</tbody></table>`);
      if ((r.cookies || []).length) html += CTX.card("Cookies", "fa-cookie-bite", `<table class="table table-sm mb-0"><thead><tr><th>Name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th></tr></thead><tbody>${
        r.cookies.map(c => `<tr><td class="mono">${CTX.esc(c.name)}</td><td>${c.secure ? "✔" : "✘"}</td><td>${c.httponly ? "✔" : "✘"}</td><td>${CTX.esc(c.samesite || "✘")}</td></tr>`).join("")}</tbody></table>`);
      html += CTX.card("Findings", "fa-list-check", CTX.findings(scan.findings));
      if ((r.redirect_chain || []).length > 1) html += CTX.card("Redirect chain", "fa-route", `<div class="terminal">${CTX.esc(r.redirect_chain.map(h => `[${h.status}] ${h.url}`).join("\n"))}</div>`);
      CTX.$("#webResult").innerHTML = html;
    } catch (err) { CTX.toast(err.message, "err"); }
    CTX.busy(btn, false);
  });
};

PAGES.subdomain_scanner = function () {
  const wl = CTX.$("#dWl");
  wl.addEventListener("change", () => CTX.$("#dCustom").classList.toggle("hidden", wl.value !== "custom"));
  CTX.$("#subForm").addEventListener("submit", async e => {
    e.preventDefault();
    const btn = CTX.$("button[type=submit]", e.target); CTX.busy(btn, true);
    try {
      const start = await CTX.api("/api/subdomain/start", { method: "POST", data: { domain: CTX.$("#dDomain").value, wordlist: wl.value,
        custom: CTX.$("#dCustom").value, ct: CTX.$("#dCt").checked, http: CTX.$("#dHttp").checked, authorized: CTX.$("#authorized").checked } });
      CTX.$("#subResult").innerHTML = "";
      const scan = await CTX.runJob(start.job);
      const r = scan.result || {};
      let html = CTX.card("Discovery summary", "fa-sitemap", `${CTX.kv([["Domain", r.domain], ["Subdomains found", (r.subdomains_found || []).length], ["Candidates tested", r.candidates_tested],
        ["Resolver", r.resolver], ["Wildcard IPs", (r.wildcard_ips || []).join(", ") || "none"]])}
        ${(r.notes || []).length ? `<div class="notice mt-2">${r.notes.map(CTX.esc).join("<br>")}</div>` : ""}<div class="mt-2">${CTX.exportLinks(scan.id)}</div>`);
      html += CTX.card("Records", "fa-table", (scan.subdomains || []).length ? CTX.subTable(scan.subdomains) : `<div class="empty">No records.</div>`);
      html += CTX.card("Findings", "fa-list-check", CTX.findings(scan.findings));
      CTX.$("#subResult").innerHTML = html;
    } catch (err) { CTX.toast(err.message, "err"); }
    CTX.busy(btn, false);
  });
};

PAGES.wordlist_generator = function () {
  const f = CTX.$("#wlForm"), mode = CTX.$("#wlMode"), ptype = CTX.$("#ptype");
  const syncMode = () => {
    CTX.$$(".mode-sec", f).forEach(s => s.classList.toggle("hidden", !s.dataset.mode.split(" ").includes(mode.value)));
    CTX.$$(".psec", f).forEach(s => s.classList.toggle("hidden", ptype.value === "mask" ? s.dataset.p !== "mask" : s.dataset.p === "mask"));
  };
  mode.addEventListener("change", syncMode); ptype.addEventListener("change", syncMode); syncMode();

  const payload = () => {
    const d = CTX.formObj(f);
    d.mode = mode.value;
    if (d.mode === "combination") {
      d.groups = ["#g1", "#g2", "#g3"].map(s => CTX.$(s).value).filter(v => v.trim());
      d.separators = CTX.$("#cseparators").value; d.permute = CTX.$("#permute").checked;
    }
    if (d.mode === "pattern") {
      d.custom_charset = CTX.$("#pcharset").value;
      d.pattern_min = CTX.$("#pmin").value; d.pattern_max = CTX.$("#pmax").value;
    }
    return d;
  };

  CTX.$("#wlEstimate").addEventListener("click", async () => {
    try {
      const d = payload();
      const { estimate } = await CTX.api("/api/wordlist/estimate", { method: "POST", data: d });
      const max = Number(CTX.$("#maxEntries").value);
      CTX.$("#wlEstimateOut").innerHTML = `Estimated candidates: <b>${CTX.num(estimate)}</b>${estimate > max ? ` — output will stop at ${CTX.num(max)} entries` : ""}`;
    } catch (e) { CTX.toast(e.message, "err"); }
  });
  f.addEventListener("submit", async e => {
    e.preventDefault();
    const btn = CTX.$("button[type=submit]", f); CTX.busy(btn, true);
    try {
      const start = await CTX.api("/api/wordlist/generate", { method: "POST", data: payload() });
      CTX.$("#wlResult").innerHTML = "";
      const scan = await CTX.runJob(start.job);
      const r = scan.result || {};
      CTX.$("#wlResult").innerHTML = CTX.card("Generated wordlist", "fa-list-ol", `${CTX.kv([["Name", r.name], ["Mode", r.mode], ["Unique entries", CTX.num(r.entries)],
        ["File size", CTX.bytes(r.size_bytes)], ["Estimated candidates", CTX.num(r.estimate)], ["Truncated at limit", r.truncated ? "yes" : "no"], ["Status", scan.status]])}
        <div class="d-flex gap-2 mt-3">${r.wordlist_id ? `<a class="btn btn-ctx btn-sm" href="/api/wordlist/${r.wordlist_id}/download"><i class="fa-solid fa-download me-1"></i>Download TXT</a>` : ""}${CTX.exportLinks(scan.id)}</div>
        <div class="terminal mt-3">${CTX.esc((r.preview || []).join("\n"))}</div>`);
      loadLists();
    } catch (err) { CTX.toast(err.message, "err"); }
    CTX.busy(btn, false);
  });

  async function loadLists() {
    const q = CTX.$("#wlSearch").value;
    try {
      const { wordlists } = await CTX.api(`/api/wordlist/list?q=${encodeURIComponent(q)}`);
      CTX.$("#wlTable").innerHTML = wordlists.length ? wordlists.map(w => `<tr data-id="${w.id}">
        <td class="fw-semibold">${CTX.esc(w.name)}</td><td><span class="chip">${CTX.esc(w.source)}</span></td><td class="mono">${CTX.num(w.entries)}</td>
        <td class="mono">${CTX.bytes(w.size_bytes)}</td><td class="small">${CTX.date(w.created_at)}</td>
        <td class="text-end"><div class="btn-group btn-group-sm">
          <a class="btn btn-outline-ctx" href="/api/wordlist/${w.id}/download" title="Download TXT"><i class="fa-solid fa-download"></i></a>
          <button class="btn btn-outline-ctx" data-act="rename" title="Rename"><i class="fa-solid fa-pen"></i></button>
          <button class="btn btn-outline-danger" data-act="delete" title="Delete"><i class="fa-solid fa-trash"></i></button></div></td></tr>`).join("")
        : `<tr><td colspan="6" class="empty">No saved wordlists.</td></tr>`;
      const sel = CTX.$("#anSelect");
      const cur = sel.value;
      sel.innerHTML = wordlists.map(w => `<option value="${w.id}">${CTX.esc(w.name)} (${CTX.num(w.entries)})</option>`).join("") || `<option value="">No wordlists yet</option>`;
      if (cur) sel.value = cur;
    } catch (e) { CTX.toast(e.message, "err"); }
  }
  CTX.$("#wlSearch").addEventListener("input", loadLists);
  CTX.$("#wlTable").addEventListener("click", async e => {
    const b = e.target.closest("button[data-act]"); if (!b) return;
    const id = b.closest("tr").dataset.id;
    try {
      if (b.dataset.act === "rename") {
        const name = prompt("New name for this wordlist:"); if (!name) return;
        await CTX.api(`/api/wordlist/${id}/rename`, { method: "POST", data: { name } });
      } else {
        if (!confirm("Delete this wordlist file permanently?")) return;
        await CTX.api(`/api/wordlist/${id}/delete`, { method: "POST", data: {} });
      }
      CTX.toast("Done"); loadLists();
    } catch (err) { CTX.toast(err.message, "err"); }
  });
  CTX.$("#wlUpload").addEventListener("submit", async e => {
    e.preventDefault();
    try { const r = await CTX.api("/api/wordlist/upload", { method: "POST", form: new FormData(e.target) }); CTX.toast(`Uploaded ${r.name} (${CTX.num(r.entries)} lines)`); e.target.reset(); loadLists(); }
    catch (err) { CTX.toast(err.message, "err"); }
  });
  CTX.$("#anRun").addEventListener("click", async () => {
    const id = CTX.$("#anSelect").value; if (!id) return;
    try {
      const start = await CTX.api(`/api/wordlist/${id}/analyze`, { method: "POST", data: {} });
      CTX.$("#anResult").innerHTML = "";
      const scan = await CTX.runJob(start.job, CTX.$("#anJob"));
      const r = scan.result || {};
      const hist = r.length_histogram || {}; const hmax = Math.max(1, ...Object.values(hist));
      const cd = r.char_distribution || {}; const ctot = Object.values(cd).reduce((a, b) => a + b, 0) || 1;
      CTX.$("#anResult").innerHTML = CTX.card(`Analysis: ${r.analysis_of}`, "fa-chart-simple", `${CTX.kv([["Total entries", CTX.num(r.total_entries)], ["Unique entries", CTX.num(r.unique_entries)],
        ["Duplicates", CTX.num(r.duplicate_count)], ["Empty lines", CTX.num(r.empty_lines)], ["Min / max / avg length", `${r.min_length} / ${r.max_length} / ${r.avg_length}`],
        ["Numeric-only", CTX.num(r.numeric_only)], ["Alphabetic-only", CTX.num(r.alphabetic_only)], ["Alphanumeric", CTX.num(r.alphanumeric)],
        ["With special characters", CTX.num(r.with_special)], ["File size", CTX.bytes(r.file_size)]])}
        <div class="mt-3 small text-secondary">Length distribution (1–32+)</div><div class="hist-bar mt-1">${Object.entries(hist).map(([k, v]) => `<div title="len ${k}: ${v}" data-h="${(v / hmax) * 100}"></div>`).join("")}</div>
        <div class="mt-3 small text-secondary">Character distribution</div>${Object.entries(cd).map(([k, v]) => `<span class="chip">${CTX.esc(k)} ${((v / ctot) * 100).toFixed(1)}%</span>`).join("")}
        <div class="mt-2">${CTX.exportLinks(scan.id)}</div>`);
      CTX.$$("#anResult [data-h]").forEach(d => { d.style.height = `${d.dataset.h}%`; });
    } catch (err) { CTX.toast(err.message, "err"); }
  });
  CTX.$("#cleanForm").addEventListener("submit", async e => {
    e.preventDefault();
    const id = CTX.$("#anSelect").value; if (!id) return;
    try {
      const start = await CTX.api(`/api/wordlist/${id}/clean`, { method: "POST", data: CTX.formObj(e.target) });
      const scan = await CTX.runJob(start.job, CTX.$("#anJob"));
      const r = scan.result || {};
      CTX.$("#anResult").innerHTML = CTX.card(`Cleaned → ${r.name}`, "fa-broom", `${CTX.kv([["Input lines", CTX.num(r.input)], ["Output lines", CTX.num(r.output)],
        ["Duplicates removed", CTX.num(r.removed_duplicates)], ["Empty removed", CTX.num(r.removed_empty)], ["Length-filtered", CTX.num(r.removed_length)], ["Type-filtered", CTX.num(r.removed_type)]])}
        <div class="d-flex gap-2 mt-3">${r.wordlist_id ? `<a class="btn btn-ctx btn-sm" href="/api/wordlist/${r.wordlist_id}/download"><i class="fa-solid fa-download me-1"></i>Download cleaned TXT</a>` : ""}${CTX.exportLinks(scan.id)}</div>
        <div class="terminal mt-3">${CTX.esc((r.preview || []).join("\n"))}</div>`);
      loadLists();
    } catch (err) { CTX.toast(err.message, "err"); }
  });

  async function loadPresets() {
    try {
      const { builtin, custom } = await CTX.api("/api/wordlist/presets");
      const sel = CTX.$("#preset"), cur = sel.value;
      sel.innerHTML = Object.entries(builtin).map(([k, p]) => `<option value="${k}">${CTX.esc(p.label)} — ${CTX.esc(p.description)}</option>`).join("")
        + custom.map(p => `<option value="custom:${p.id}">Custom: ${CTX.esc(p.name)}</option>`).join("");
      if (cur) sel.value = cur;
      CTX.$("#presetList").innerHTML = Object.values(builtin).map(p => `<div class="mb-2"><span class="chip on">built-in</span> <b>${CTX.esc(p.label)}</b><div class="small text-secondary">${CTX.esc(p.description)}</div></div>`).join("")
        + (custom.length ? custom.map(p => `<div class="mb-2 d-flex align-items-start gap-2"><span class="chip">custom</span><div class="flex-grow-1"><b>${CTX.esc(p.name)}</b><div class="small text-secondary mono">${CTX.esc(JSON.stringify(p.settings))}</div></div>
          <button class="btn btn-sm btn-outline-danger" data-del="${p.id}" type="button"><i class="fa-solid fa-trash"></i></button></div>`).join("") : `<div class="small text-secondary">No custom presets yet.</div>`);
    } catch (e) { CTX.toast(e.message, "err"); }
  }
  CTX.$("#presetList").addEventListener("click", async e => {
    const b = e.target.closest("[data-del]"); if (!b || !confirm("Delete this preset?")) return;
    try { await CTX.api(`/api/wordlist/presets/${b.dataset.del}/delete`, { method: "POST", data: {} }); loadPresets(); } catch (err) { CTX.toast(err.message, "err"); }
  });
  CTX.$("#presetSave").addEventListener("click", async () => {
    const d = CTX.formObj(f);
    const settings = { cases: d.cases, numbers: d.numbers, specials: d.specials, prefixes: d.prefixes, suffixes: d.suffixes, separators: d.separators, leet: d.leet };
    try { await CTX.api("/api/wordlist/presets", { method: "POST", data: { name: CTX.$("#presetName").value, settings } }); CTX.toast("Preset saved"); loadPresets(); }
    catch (err) { CTX.toast(err.message, "err"); }
  });
  loadLists(); loadPresets();
};

PAGES.scanning_report = function () {
  const f = CTX.$("#repFilter"), params = new URLSearchParams(location.search);
  for (const [k, v] of params) { const el = f.elements[k]; if (el) el.value = v; }
  const selected = new Set();
  async function load() {
    const qs = new URLSearchParams(Object.entries(CTX.formObj(f)).filter(([, v]) => v)).toString();
    history.replaceState(null, "", `?${qs}`);
    CTX.$("#expCsv").href = `/api/reports/export.csv?${qs}`; CTX.$("#expJson").href = `/api/reports/export.json?${qs}`;
    try {
      const { scans } = await CTX.api(`/api/reports?${qs}`);
      selected.clear(); syncDel();
      CTX.$("#repTable").innerHTML = scans.length ? scans.map(s => `<tr>
        <td><input class="form-check-input" type="checkbox" data-sel="${s.id}" aria-label="Select report ${s.id}"></td>
        <td class="mono"><a href="/scanning-report/${s.id}">${s.id}</a></td><td class="small">${CTX.esc(s.module_name)}</td>
        <td class="mono small text-break">${CTX.esc(s.target.slice(0, 60))}</td><td>${CTX.status(s.status)}</td><td>${CTX.sev(s.severity)}</td>
        <td class="mono">${s.finding_count}</td><td class="mono small">${s.duration != null ? s.duration + "s" : "–"}</td><td class="small">${CTX.esc((s.started_at || "").replace("T", " ").slice(0, 19))}</td>
        <td>${CTX.exportLinks(s.id)}</td></tr>`).join("") : `<tr><td colspan="10" class="empty">No reports match these filters.</td></tr>`;
    } catch (e) { CTX.toast(e.message, "err"); }
  }
  const syncDel = () => { CTX.$("#repDelete").disabled = !selected.size; CTX.$("#delCount").textContent = selected.size; };
  CTX.$("#repTable").addEventListener("change", e => {
    const id = e.target.dataset.sel; if (!id) return;
    e.target.checked ? selected.add(+id) : selected.delete(+id); syncDel();
  });
  CTX.$("#selAll").addEventListener("change", e => {
    CTX.$$("[data-sel]").forEach(c => { c.checked = e.target.checked; c.checked ? selected.add(+c.dataset.sel) : selected.delete(+c.dataset.sel); }); syncDel();
  });
  const modal = new bootstrap.Modal(CTX.$("#delModal"));
  CTX.$("#repDelete").addEventListener("click", () => modal.show());
  CTX.$("#delConfirm").addEventListener("click", async () => {
    try { const r = await CTX.api("/api/reports/delete", { method: "POST", data: { ids: [...selected], confirm: true } }); CTX.toast(`Deleted ${r.deleted} report(s)`); modal.hide(); load(); }
    catch (err) { CTX.toast(err.message, "err"); }
  });
  f.addEventListener("submit", e => { e.preventDefault(); load(); });
  CTX.$$("select", f).forEach(s => s.addEventListener("change", load));
  load();
};

PAGES.report_detail = async function () {
  const host = CTX.$("#reportDetail");
  try { const { scan } = await CTX.api(`/api/reports/${host.dataset.scan}`); host.innerHTML = CTX.renderScan(scan); }
  catch (e) { host.innerHTML = `<div class="empty">${CTX.esc(e.message)}</div>`; }
};

document.addEventListener("DOMContentLoaded", () => {
  const page = document.body.dataset.page;
  if (CTX.$("#reportDetail")) PAGES.report_detail();
  else if (PAGES[page]) PAGES[page]();
});
