"use strict";

// ------------------------------------------------------------------ helpers

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function api(path, { method = "GET", body } = {}) {
  const opts = { method, headers: { "X-Don-Patcher": "1" }, credentials: "same-origin" };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch { /* empty body */ }
  if (res.status === 401 && path !== "/api/login") {
    showLogin();
    throw new ApiError(401, "Not logged in");
  }
  if (!res.ok) {
    let msg = data?.detail ?? res.statusText;
    if (Array.isArray(msg)) msg = msg.map(d => `${d.loc?.slice(-1)[0]}: ${d.msg}`).join("; ");
    throw new ApiError(res.status, msg);
  }
  return data;
}

function toast(message, kind = "") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = message;
  $("#toasts").append(el);
  setTimeout(() => el.remove(), kind === "bad" ? 7000 : 4000);
}

function parseTs(ts) { return ts ? new Date(ts.replace(" ", "T") + "Z") : null; }

function ago(ts) {
  const d = parseTs(ts);
  if (!d) return "never";
  const s = Math.max(0, (Date.now() - d.getTime()) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

function fmtTime(ts) { const d = parseTs(ts); return d ? d.toLocaleString() : "—"; }

function fmtUptime(sec) {
  if (sec == null) return "—";
  const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
}

const FAMILY_LABEL = { apt: "apt", dnf: "dnf", zypper: "zypper" };
const MODE_LABEL = { all: "All updates", security: "Security only", packages: "Selected", cve: "CVE fix" };
const REBOOT_LABEL = { never: "No reboot", if_required: "Reboot if required", always: "Always reboot" };

function statusBadge(h) {
  if (h.busy) return `<span class="badge info"><span class="spin"></span> ${{ scan: "Scanning", release_upgrade: "Upgrading release" }[h.busy] ?? "Patching"}</span>`;
  if (h.last_status === "error") return `<span class="badge bad" title="${esc(h.last_error)}">Error</span>`;
  if (!h.last_scan) return `<span class="badge">Not scanned</span>`;
  if (h.release?.status === "eol") return `<span class="badge bad" title="${esc(releaseText(h.release))}">Unsupported release</span>`;
  if (h.security_count > 0) return `<span class="badge bad">Security updates</span>`;
  if (h.pending_count > 0) return `<span class="badge warn">Updates available</span>`;
  if (h.last_warning) return `<span class="badge warn" title="${esc(h.last_warning)}">Warning</span>`;
  return `<span class="badge ok">Up to date</span>`;
}

function releaseText(r) {
  if (!r || r.status === "unknown") return r?.note ?? "No lifecycle data for this release";
  const name = r.cycle + (r.codename ? ` (${r.codename})` : "") + (r.lts ? " LTS" : "");
  const parts = [r.status === "eol" ? `${name} is end of life${r.eol ? " since " + r.eol : ""}`
    : r.eol ? `${name} supported until ${r.eol}` : `${name} supported`];
  if (r.upgrade_to) parts.push(`${r.upgrade_to} available`);
  return parts.join(" · ");
}

function releaseBadge(r) {
  const tip = esc(releaseText(r));
  switch (r?.status) {
    case "eol": return `<span class="badge bad" title="${tip}">EOL${r.upgrade_to ? " → " + esc(r.upgrade_to) : ""}</span>`;
    case "eol_soon": return `<span class="badge warn" title="${tip}">EOL in ${r.days_left}d</span>`;
    case "upgrade": return `<span class="badge info" title="${tip}">${esc(r.upgrade_to)} available</span>`;
    case "current": return `<span class="badge ok" title="${tip}">Latest</span>`;
    default: return `<span class="muted" title="${tip}">—</span>`;
  }
}

function rebootBadge(v) {
  if (v === "yes") return `<span class="badge warn">Required</span>`;
  if (v === "no") return `<span class="muted">No</span>`;
  return `<span class="muted">—</span>`;
}

function jobBadge(status) {
  const cls = { success: "ok", failed: "bad", running: "info", queued: "" }[status] ?? "";
  const spin = status === "running" ? `<span class="spin"></span> ` : "";
  return `<span class="badge ${cls}">${spin}${esc(status)}</span>`;
}

function rebootSelect(id) {
  return `<select id="${id}" title="Reboot behaviour after patching">${
    Object.entries(REBOOT_LABEL).map(([v, l]) => `<option value="${v}"${v === "if_required" ? " selected" : ""}>${l}</option>`).join("")
  }</select>`;
}

// ------------------------------------------------------------------ modal

function openModal(title, html, { narrow = false } = {}) {
  $("#modal-title").textContent = title;
  $("#modal-body").innerHTML = html;
  $(".modal").classList.toggle("narrow", narrow);
  $("#modal").classList.remove("hidden");
}

function closeModal() {
  $("#modal").classList.add("hidden");
  $("#modal-body").innerHTML = "";
  stopJobPoll();
}

function confirmModal(title, message, { confirmLabel = "Confirm", danger = false } = {}) {
  return new Promise(resolve => {
    openModal(title, `
      <p>${message}</p>
      <div class="modal-actions">
        <button class="btn" data-answer="no">Cancel</button>
        <button class="btn ${danger ? "danger solid" : "primary"}" data-answer="yes">${esc(confirmLabel)}</button>
      </div>`, { narrow: true });
    $$("#modal-body [data-answer]").forEach(b => b.addEventListener("click", () => {
      pendingConfirm = null;
      closeModal();
      resolve(b.dataset.answer === "yes");
    }));
    pendingConfirm = resolve;
  });
}
let pendingConfirm = null;

$("#modal-close").addEventListener("click", () => { closeModal(); pendingConfirm?.(false); pendingConfirm = null; });
$("#modal").addEventListener("click", e => {
  if (e.target.id === "modal") { closeModal(); pendingConfirm?.(false); pendingConfirm = null; }
});
document.addEventListener("keydown", e => {
  if (e.key === "Escape" && !$("#modal").classList.contains("hidden")) {
    closeModal(); pendingConfirm?.(false); pendingConfirm = null;
  }
});

// ------------------------------------------------------------------ job log viewer

let jobPollTimer = null;

function stopJobPoll() { clearTimeout(jobPollTimer); jobPollTimer = null; }

async function showJob(jobId) {
  stopJobPoll();
  openModal(`Job #${jobId}`, `<div id="job-meta" class="muted"></div><pre class="log" id="job-log">Loading…</pre>`);
  const tick = async () => {
    let job;
    try { job = await api(`/api/jobs/${jobId}`); } catch (e) { $("#job-log").textContent = e.message; return; }
    if ($("#modal").classList.contains("hidden")) return;
    const kind = jobLabel(job) + (job.kind === "scan" ? "" : ` · ${REBOOT_LABEL[job.reboot] ?? ""}`);
    $("#modal-title").textContent = `Job #${job.id} — ${job.host_name ?? "deleted host"}`;
    $("#job-meta").innerHTML = `${jobBadge(job.status)} ${esc(kind)} · started by ${esc(job.created_by ?? "—")} · ${fmtTime(job.created)}<br><br>`;
    const log = $("#job-log");
    const atBottom = log.scrollTop + log.clientHeight >= log.scrollHeight - 30;
    log.textContent = job.output || (job.status === "queued" ? "Waiting for a free worker…" : "");
    if (atBottom) log.scrollTop = log.scrollHeight;
    if (job.status === "queued" || job.status === "running") jobPollTimer = setTimeout(tick, 1500);
    else refreshView();
  };
  tick();
}

// ------------------------------------------------------------------ login

function showLogin() {
  stopRefresh();
  $("#topbar").classList.add("hidden");
  closeModal();
  $("#app").innerHTML = `
    <div class="login-wrap">
      <form class="panel login" id="login-form">
        <div class="brand"><img src="/static/favicon.svg" alt="" width="26" height="26"> don-patcher</div>
        <label class="field"><span>Username</span><input name="username" autocomplete="username" required autofocus></label>
        <label class="field"><span>Password</span><input name="password" type="password" autocomplete="current-password" required></label>
        <div class="error-text" id="login-error"></div>
        <button class="btn primary block">Sign in</button>
      </form>
    </div>`;
  $("#login-form").addEventListener("submit", async e => {
    e.preventDefault();
    const f = new FormData(e.target);
    try {
      await api("/api/login", { method: "POST", body: { username: f.get("username"), password: f.get("password") } });
      await boot();
    } catch (err) {
      $("#login-error").textContent = err.message;
    }
  });
}

// ------------------------------------------------------------------ dashboard

const state = {
  me: null,
  selectedHosts: new Set(),
  selectedPkgs: new Set(),
  filter: "",
  pkgHostId: null,
};

let refreshTimer = null;
function stopRefresh() { clearInterval(refreshTimer); refreshTimer = null; }
function startRefresh(fn, ms = 5000) { stopRefresh(); refreshTimer = setInterval(fn, ms); }

async function renderDashboard() {
  $("#app").innerHTML = `
    <div class="page-head">
      <h1>Dashboard</h1>
      <div class="spacer"></div>
      <button class="btn" id="scan-all">Scan all</button>
      <button class="btn primary" id="add-host">+ Add host</button>
    </div>
    <div class="cards" id="cards"></div>
    <div class="panel">
      <div class="panel-head">
        <input id="filter" placeholder="Filter hosts…" value="${esc(state.filter)}">
        <div class="spacer"></div>
        <div class="bulkbar" id="bulkbar">
          <span class="muted" id="sel-count"></span>
          ${rebootSelect("bulk-reboot")}
          <button class="btn small" data-bulk="scan">Scan</button>
          <button class="btn small" data-bulk="security">Patch security</button>
          <button class="btn small primary" data-bulk="all">Patch all</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr>
            <th class="check"><input type="checkbox" id="check-all" title="Select all"></th>
            <th>Host</th><th>OS</th><th>Release</th><th>Kernel</th><th>Pending</th><th>Security</th>
            <th>Reboot</th><th>Last scan</th><th>Status</th>
          </tr></thead>
          <tbody id="host-rows"><tr><td colspan="10" class="empty">Loading…</td></tr></tbody>
        </table>
      </div>
    </div>`;

  $("#add-host").addEventListener("click", () => hostForm());
  $("#scan-all").addEventListener("click", async () => {
    const hosts = await api("/api/hosts");
    if (!hosts.length) return toast("No hosts yet");
    await api("/api/bulk", { method: "POST", body: { host_ids: hosts.map(h => h.id), action: "scan" } });
    toast(`Queued scans for ${hosts.length} host(s)`);
    refreshDashboard();
  });
  $("#filter").addEventListener("input", e => { state.filter = e.target.value; refreshDashboard(); });
  $("#check-all").addEventListener("change", e => {
    $$("#host-rows input[data-host]").forEach(cb => {
      cb.checked = e.target.checked;
      e.target.checked ? state.selectedHosts.add(+cb.dataset.host) : state.selectedHosts.delete(+cb.dataset.host);
    });
    updateSelCount();
  });
  $("#host-rows").addEventListener("change", e => {
    if (!e.target.dataset.host) return;
    const id = +e.target.dataset.host;
    e.target.checked ? state.selectedHosts.add(id) : state.selectedHosts.delete(id);
    updateSelCount();
  });
  $$("[data-bulk]").forEach(b => b.addEventListener("click", () => bulkAction(b.dataset.bulk)));

  await refreshDashboard();
  startRefresh(refreshDashboard, 5000);
}

function updateSelCount() {
  const n = state.selectedHosts.size;
  $("#sel-count").textContent = n ? `${n} selected` : "Select hosts for bulk actions";
  $$("[data-bulk]").forEach(b => (b.disabled = n === 0));
}

async function refreshDashboard() {
  const [summary, hosts] = await Promise.all([api("/api/summary"), api("/api/hosts")]);
  if (!$("#host-rows")) return;
  const ids = new Set(hosts.map(h => h.id));
  [...state.selectedHosts].forEach(id => ids.has(id) || state.selectedHosts.delete(id));

  const card = (label, value, cls = "") => `<div class="card ${cls}"><div class="label" title="${label}">${label}</div><div class="value">${value}</div></div>`;
  $("#cards").innerHTML =
    card("Hosts", summary.hosts) +
    card("Up to date", summary.up_to_date, "ok") +
    card("Need updates", summary.needs_updates, summary.needs_updates ? "warn" : "") +
    card("Security updates", summary.security, summary.security ? "bad" : "") +
    card("Reboot required", summary.reboot_required, summary.reboot_required ? "warn" : "") +
    card("Unsupported OS", summary.eol, summary.eol ? "bad" : summary.eol_soon ? "warn" : "") +
    card("Release upgrades", summary.release_upgrades, summary.release_upgrades ? "warn" : "") +
    card("Errors", summary.errors, summary.errors ? "bad" : "");

  const q = state.filter.trim().toLowerCase();
  const shown = hosts.filter(h => !q || [h.name, h.address, h.os_name, h.group_name, h.os_family].some(v => (v ?? "").toLowerCase().includes(q)));
  if (!hosts.length) {
    $("#host-rows").innerHTML = `<tr><td colspan="10" class="empty">No hosts yet. Add one with <b>+ Add host</b> — first copy the SSH key from <a href="#/settings">Settings</a>.</td></tr>`;
  } else if (!shown.length) {
    $("#host-rows").innerHTML = `<tr><td colspan="10" class="empty">No hosts match the filter.</td></tr>`;
  } else {
    let lastGroup = null;
    $("#host-rows").innerHTML = shown.map(h => {
      let groupRow = "";
      if (h.group_name !== lastGroup && hosts.some(x => x.group_name)) {
        lastGroup = h.group_name;
        groupRow = `<tr><td colspan="10" class="muted"><b>${esc(h.group_name || "Ungrouped")}</b></td></tr>`;
      }
      return groupRow + `<tr>
        <td class="check"><input type="checkbox" data-host="${h.id}" ${state.selectedHosts.has(h.id) ? "checked" : ""}></td>
        <td><a href="#/host/${h.id}"><b>${esc(h.name)}</b></a><div class="muted mono">${esc(h.username)}@${esc(h.address)}${h.port !== 22 ? ":" + h.port : ""}</div></td>
        <td>${h.os_name ? esc(h.os_name) + ` <span class="badge">${esc(FAMILY_LABEL[h.os_family] ?? "")}</span>` : '<span class="muted">—</span>'}${h.virt ? ` <span class="badge" title="Virtualisation">${esc(h.virt)}</span>` : ""}</td>
        <td>${releaseBadge(h.release)}</td>
        <td class="mono">${esc(h.kernel || "—")}</td>
        <td>${h.last_scan ? h.pending_count : "—"}</td>
        <td>${h.security_count ? `<span class="badge bad">${h.security_count}</span>` : h.last_scan ? "0" : "—"}</td>
        <td>${rebootBadge(h.reboot_required)}</td>
        <td class="nowrap" title="${esc(fmtTime(h.last_scan))}">${ago(h.last_scan)}</td>
        <td>${statusBadge(h)}</td>
      </tr>`;
    }).join("");
  }
  $("#check-all").checked = shown.length > 0 && shown.every(h => state.selectedHosts.has(h.id));
  updateSelCount();
}

async function bulkAction(kind) {
  const ids = [...state.selectedHosts];
  if (!ids.length) return;
  const reboot = $("#bulk-reboot").value;
  if (kind === "scan") {
    await api("/api/bulk", { method: "POST", body: { host_ids: ids, action: "scan" } });
    toast(`Queued scans for ${ids.length} host(s)`);
  } else {
    const ok = await confirmModal("Apply patches",
      `Apply <b>${kind === "all" ? "all available updates" : "security updates"}</b> to <b>${ids.length}</b> host(s)?<br><br>Reboot: <b>${REBOOT_LABEL[reboot]}</b>.`,
      { confirmLabel: "Patch now", danger: true });
    if (!ok) return;
    const res = await api("/api/bulk", { method: "POST", body: { host_ids: ids, action: "patch", mode: kind, reboot } });
    toast(`Queued patching on ${res.job_ids.length} host(s)` + (res.skipped.length ? `; ${res.skipped.length} skipped (never scanned)` : ""));
  }
  refreshDashboard();
}

// ------------------------------------------------------------------ host form

function hostForm(host = null) {
  const v = host ?? { name: "", address: "", port: 22, username: "root", group_name: "" };
  openModal(host ? `Edit ${host.name}` : "Add host", `
    <form id="host-form">
      <div class="field-row">
        <label class="field"><span>Display name</span><input name="name" required maxlength="100" value="${esc(v.name)}" placeholder="web-01"></label>
        <label class="field"><span>Group (optional)</span><input name="group_name" maxlength="50" value="${esc(v.group_name)}" placeholder="production"></label>
      </div>
      <div class="field-row">
        <label class="field"><span>Address (IP or hostname)</span><input name="address" required value="${esc(v.address)}" placeholder="192.168.1.20"></label>
        <label class="field"><span>SSH port</span><input name="port" type="number" min="1" max="65535" value="${v.port}"></label>
      </div>
      <label class="field"><span>SSH user</span><input name="username" required value="${esc(v.username)}">
        <small class="muted">Use <code>root</code>, or a user with passwordless sudo (see Settings).</small></label>
      <div class="error-text" id="host-error"></div>
      <div class="modal-actions">
        <button type="button" class="btn" id="host-cancel">Cancel</button>
        <button class="btn primary">${host ? "Save" : "Add & scan"}</button>
      </div>
    </form>`, { narrow: true });
  $("#host-cancel").addEventListener("click", closeModal);
  $("#host-form").addEventListener("submit", async e => {
    e.preventDefault();
    const f = new FormData(e.target);
    const body = { name: f.get("name").trim(), address: f.get("address").trim(), port: +f.get("port") || 22,
                   username: f.get("username").trim(), group_name: f.get("group_name").trim() };
    try {
      const saved = await api(host ? `/api/hosts/${host.id}` : "/api/hosts", { method: host ? "PUT" : "POST", body });
      closeModal();
      toast(host ? "Host updated" : `Added ${saved.name}; scanning…`);
      refreshView();
    } catch (err) {
      $("#host-error").textContent = err.message;
    }
  });
}

// ------------------------------------------------------------------ host detail

async function renderHost(id) {
  if (state.pkgHostId !== id) { state.selectedPkgs.clear(); state.pkgHostId = id; }
  $("#app").innerHTML = `<div class="empty">Loading…</div>`;
  await refreshHost(id, true);
  startRefresh(() => refreshHost(id, false), 4000);
}

let lastHostJson = "";

async function refreshHost(id, initial) {
  let h;
  try { h = await api(`/api/hosts/${id}`); }
  catch (e) { if (e.status === 404) { $("#app").innerHTML = `<div class="empty">Host not found. <a href="#/">Back</a></div>`; stopRefresh(); } return; }
  const json = JSON.stringify(h);
  if (!initial && json === lastHostJson) return;
  lastHostJson = json;
  const rebootValue = $("#host-reboot")?.value;

  const names = new Set(h.updates.map(u => u.package));
  [...state.selectedPkgs].forEach(p => names.has(p) || state.selectedPkgs.delete(p));
  const busy = !!h.busy;

  $("#app").innerHTML = `
    <div class="page-head">
      <div>
        <div class="muted"><a href="#/">Dashboard</a> / ${esc(h.group_name || "Ungrouped")}</div>
        <h1>${esc(h.name)} ${statusBadge(h)}</h1>
      </div>
      <div class="spacer"></div>
      <button class="btn" data-act="edit">Edit</button>
      <button class="btn" data-act="forget">Forget host key</button>
      <button class="btn danger" data-act="delete">Delete</button>
    </div>

    ${h.last_status === "error" ? `<div class="alert"><b>Last scan failed:</b> ${esc(h.last_error)}</div>` : ""}
    ${h.release?.status === "eol" ? `<div class="alert bad"><b>Unsupported release:</b> ${esc(releaseText(h.release))}.
      This host no longer receives security updates, so "no pending updates" does not mean it is secure.
      ${h.release.hint ? `<br>${esc(h.release.hint)}` : ""}</div>` : ""}
    ${h.release?.status === "eol_soon" ? `<div class="alert"><b>End of life soon:</b> ${esc(releaseText(h.release))}.
      ${h.release.hint ? esc(h.release.hint) : ""}</div>` : ""}
    ${h.last_warning ? `<div class="alert"><b>Last scan warnings:</b><br><span class="mono">${esc(h.last_warning).replace(/\n/g, "<br>")}</span></div>` : ""}

    <div class="panel">
      <div class="panel-body facts">
        <div><div class="k">Address</div><div class="v mono">${esc(h.username)}@${esc(h.address)}:${h.port}</div></div>
        <div><div class="k">Operating system</div><div class="v">${esc(h.os_name || "—")}</div></div>
        <div><div class="k">Release support</div><div class="v">${releaseBadge(h.release)} ${esc(releaseText(h.release))}</div></div>
        <div><div class="k">Newest release</div><div class="v">${esc(h.release?.newest ?? "—")}${h.release?.newest_lts && h.release.newest_lts !== h.release.newest ? ` <span class="muted">(latest LTS ${esc(h.release.newest_lts)})</span>` : ""}${h.release?.latest_point ? `<div class="muted">Latest point release of ${esc(h.release.cycle)}: ${esc(h.release.latest_point)}</div>` : ""}</div></div>
        <div><div class="k">Package manager</div><div class="v">${esc(h.os_family || "—")}</div></div>
        <div><div class="k">Kernel</div><div class="v mono">${esc(h.kernel || "—")} ${h.arch ? `<span class="muted">(${esc(h.arch)})</span>` : ""}</div>${h.virt === "lxc" ? `<div class="muted">LXC container: this is the Proxmox host's kernel</div>` : h.virt ? `<div class="muted">Virtualisation: ${esc(h.virt)}</div>` : ""}</div>
        <div><div class="k">Uptime (at last scan)</div><div class="v">${fmtUptime(h.uptime_seconds)}</div></div>
        <div><div class="k">Reboot required</div><div class="v">${rebootBadge(h.reboot_required)}</div></div>
        <div><div class="k">Last scan</div><div class="v">${fmtTime(h.last_scan)}</div></div>
        <div><div class="k">Patch schedule</div><div class="v">${h.schedules?.length
          ? h.schedules.map(s => `<a href="#/schedules">${esc(s.name)}</a> <span class="muted">(${s.mode === "all" ? "all updates" : "security"}, next ${fmtTime(s.next_run)})</span>`).join("<br>")
          : `<span class="muted">None</span> · <a href="#/schedules">set one up</a>`}</div></div>
        <div><div class="k">Host key</div><div class="v mono" title="${esc(h.host_key)}">${h.host_key ? esc(h.host_key.split(" ")[0]) + " (pinned)" : "not pinned yet"}</div></div>
      </div>
    </div>

    ${hostCvePanel(h)}
    ${pveGuestPanel(h)}
    ${releaseUpgradePanel(h, busy)}

    <div class="panel">
      <div class="panel-head">
        <h2>Pending updates</h2>
        <span class="badge">${h.updates.length}</span>
        ${h.security_count ? `<span class="badge bad">${h.security_count} security</span>` : ""}
        <div class="spacer"></div>
        <div class="bulkbar">
          ${rebootSelect("host-reboot")}
          <button class="btn small" data-act="scan" ${busy ? "disabled" : ""}>Scan now</button>
          <button class="btn small" data-act="packages" ${busy || !state.selectedPkgs.size ? "disabled" : ""}>Patch selected (${state.selectedPkgs.size})</button>
          <button class="btn small" data-act="security" ${busy || !h.security_count ? "disabled" : ""}>Patch security</button>
          <button class="btn small primary" data-act="all" ${busy || !h.updates.length ? "disabled" : ""}>Patch all</button>
        </div>
      </div>
      <div class="table-wrap">
        ${h.updates.length ? `
        <table>
          <thead><tr>
            <th class="check"><input type="checkbox" id="pkg-all"></th>
            <th>Package</th><th>Installed</th><th>Available</th><th>Repository</th><th>Type</th>
          </tr></thead>
          <tbody>${h.updates.map(u => `<tr>
            <td class="check"><input type="checkbox" data-pkg="${esc(u.package)}" ${state.selectedPkgs.has(u.package) ? "checked" : ""}></td>
            <td><b class="mono">${esc(u.package)}</b>${u.arch ? ` <span class="muted">${esc(u.arch)}</span>` : ""}</td>
            <td class="mono">${esc(u.current_version || "—")}</td>
            <td class="mono">${esc(u.new_version || "—")}</td>
            <td class="muted">${esc(u.repo)}</td>
            <td>${u.security ? `<span class="badge bad">security</span>` : `<span class="badge">${u.kind === "patch" ? "patch" : "update"}</span>`}
                ${u.advisory && u.advisory !== "security" ? `<span class="muted mono">${esc(u.advisory)}</span>` : ""}</td>
          </tr>`).join("")}</tbody>
        </table>` : `<div class="empty">${!h.last_scan ? "Not scanned yet." : h.release?.status === "eol" ? "No pending package updates — but this release is end of life, so none will arrive." : "No pending updates — this host is up to date."}</div>`}
      </div>
    </div>

    <div class="panel">
      <div class="panel-head"><h2>Recent jobs</h2></div>
      <div class="table-wrap">${jobsTable(h.jobs, false)}</div>
    </div>`;

  if (rebootValue) $("#host-reboot").value = rebootValue;
  bindJobLinks();
  $$("#app [data-cve]").forEach(a => a.addEventListener("click", e => { e.preventDefault(); showCve(a.dataset.cve); }));
  $$("#app [data-fix]").forEach(b => b.addEventListener("click", () => fixCve(h.cves.top.find(g => g.key === b.dataset.fix), h.id)));

  $("#pkg-all")?.addEventListener("change", e => {
    $$("[data-pkg]").forEach(cb => { cb.checked = e.target.checked; e.target.checked ? state.selectedPkgs.add(cb.dataset.pkg) : state.selectedPkgs.delete(cb.dataset.pkg); });
    updatePkgButton(busy);
  });
  $$("[data-pkg]").forEach(cb => cb.addEventListener("change", () => {
    cb.checked ? state.selectedPkgs.add(cb.dataset.pkg) : state.selectedPkgs.delete(cb.dataset.pkg);
    updatePkgButton(busy);
  }));
  $$("[data-act]").forEach(b => b.addEventListener("click", () => hostAction(h, b.dataset.act)));
}

const PRODUCT_LABEL = { ubuntu: "Ubuntu", debian: "Debian", fedora: "Fedora", opensuse: "openSUSE Leap" };

function releaseUpgradePanel(h, busy) {
  const plan = h.upgrade_plan;
  if (!plan || (!plan.available && !h.release?.upgrade_to && h.release?.status !== "eol")) return "";
  const body = plan.available ? `
      <p><b>${esc(PRODUCT_LABEL[plan.product] ?? plan.product)} ${esc(plan.current)} → ${esc(plan.target)}</b>
        ${plan.note ? `<br><span class="muted">${esc(plan.note)}</span>` : ""}</p>
      <p class="muted">Major upgrades can break services, change configuration defaults or fail part-way.
        Take a snapshot or backup first${h.virt === "lxc" ? " (for this container, on the Proxmox host: <code>pct snapshot &lt;CTID&gt; pre-upgrade</code>)" : ""}.</p>
      <div class="bulkbar">
        ${plan.product === "fedora" ? `<span class="muted">Fedora applies the upgrade during a reboot.</span>` : `
        <select id="upgrade-reboot" title="Reboot after the upgrade">
          <option value="always" selected>Reboot when finished</option>
          <option value="never">Don't reboot</option>
        </select>`}
        <button class="btn danger solid small" data-act="release-upgrade" ${busy ? "disabled" : ""}>Upgrade to ${esc(plan.target)}…</button>
      </div>`
    : `<p class="muted">${esc(plan.reason)}</p>`;
  return `
    <div class="panel">
      <div class="panel-head"><h2>Release upgrade</h2>${releaseBadge(h.release)}</div>
      <div class="panel-body">${body}</div>
    </div>`;
}

function releaseUpgradeDialog(h) {
  const plan = h.upgrade_plan;
  const reboot = $("#upgrade-reboot")?.value ?? "always";
  openModal(`Upgrade ${h.name} to ${plan.target}`, `
    <form id="upgrade-form">
      <div class="alert bad"><b>At your own risk.</b> This runs a major release upgrade of
        <b>${esc(h.os_name)}</b> to <b>${esc(PRODUCT_LABEL[plan.product] ?? plan.product)} ${esc(plan.target)}</b> unattended,
        keeping existing configuration files where they conflict. It can take a long time and may leave the host
        partly upgraded if something fails. Make sure you have a snapshot or backup.</div>
      <p>Reboot: <b>${plan.product === "fedora" || reboot === "always" ? "yes, when finished" : "no"}</b></p>
      ${h.pve_guest ? `<label class="inline field"><input type="checkbox" name="snapshot" checked>
        Take a Proxmox snapshot of ${guestLabel(h.pve_guest)} on ${esc(h.pve_guest.pve_host_name)} first</label>`
        : `<p class="muted">Not matched to a Proxmox guest, so no automatic snapshot will be taken.</p>`}
      <label class="field"><span>Type <code>${esc(h.name)}</code> to confirm</span>
        <input name="confirm" autocomplete="off" required></label>
      <div class="error-text" id="upgrade-error"></div>
      <div class="modal-actions">
        <button type="button" class="btn" id="upgrade-cancel">Cancel</button>
        <button class="btn danger solid" id="upgrade-go" disabled>Start release upgrade</button>
      </div>
    </form>`, { narrow: true });
  const input = $("#upgrade-form [name=confirm]");
  input.focus();
  input.addEventListener("input", () => ($("#upgrade-go").disabled = input.value.trim() !== h.name));
  $("#upgrade-cancel").addEventListener("click", closeModal);
  $("#upgrade-form").addEventListener("submit", async e => {
    e.preventDefault();
    try {
      const { job_id } = await api(`/api/hosts/${h.id}/release-upgrade`, {
        method: "POST",
        body: { target: plan.target, reboot, confirm: input.value.trim(), snapshot: !!$("#upgrade-form [name=snapshot]")?.checked },
      });
      showJob(job_id);
      refreshHost(h.id, true);
    } catch (err) {
      $("#upgrade-error").textContent = err.message;
    }
  });
}

function updatePkgButton(busy) {
  const b = $('[data-act="packages"]');
  b.textContent = `Patch selected (${state.selectedPkgs.size})`;
  b.disabled = busy || !state.selectedPkgs.size;
}

async function hostAction(h, act) {
  try {
    if (act === "edit") return hostForm(h);
    if (act === "release-upgrade") return releaseUpgradeDialog(h);
    if (act === "pve-manage") return showGuest(h.pve_guest.pve_host_id, h.pve_guest.vmid);
    if (act === "delete") {
      if (!await confirmModal("Delete host", `Remove <b>${esc(h.name)}</b> and its history from don-patcher? Nothing is changed on the host itself.`, { confirmLabel: "Delete", danger: true })) return;
      await api(`/api/hosts/${h.id}`, { method: "DELETE" });
      toast("Host deleted");
      location.hash = "#/";
      return;
    }
    if (act === "forget") {
      if (!await confirmModal("Forget host key", "The next connection will trust and pin whatever key the host presents. Only do this if you know the host was rebuilt or its SSH keys were regenerated.", { confirmLabel: "Forget key", danger: true })) return;
      await api(`/api/hosts/${h.id}/forget-key`, { method: "POST" });
      toast("Host key forgotten");
    } else if (act === "scan") {
      const { job_id } = await api(`/api/hosts/${h.id}/scan`, { method: "POST" });
      showJob(job_id);
    } else {
      const reboot = $("#host-reboot").value;
      const packages = act === "packages" ? [...state.selectedPkgs] : [];
      const what = act === "all" ? `all <b>${h.updates.length}</b> pending updates`
        : act === "security" ? `<b>${h.security_count}</b> security update(s)`
        : `<b>${packages.length}</b> selected item(s)`;
      if (!await confirmModal(`Patch ${h.name}`, `Apply ${what} to <b>${esc(h.name)}</b> (${esc(h.os_name)})?<br><br>Reboot: <b>${REBOOT_LABEL[reboot]}</b>.`, { confirmLabel: "Patch now", danger: true })) return;
      const { job_id } = await api(`/api/hosts/${h.id}/patch`, { method: "POST", body: { mode: act, packages, reboot } });
      state.selectedPkgs.clear();
      showJob(job_id);
    }
    refreshHost(h.id, true);
  } catch (e) {
    toast(e.message, "bad");
  }
}

// ------------------------------------------------------------------ jobs

function jobLabel(j) {
  if (j.kind === "patch" && j.mode === "cve") {
    const p = JSON.parse(j.params || "{}");
    return `${p.auto ? "Auto-fix" : "CVE fix"} · ${p.cve ?? ""}`;
  }
  if (j.kind === "patch") return `Patch · ${MODE_LABEL[j.mode] ?? j.mode}`;
  if (j.kind === "pve") return pveJobLabel(j.params ? JSON.parse(j.params) : { action: j.mode });
  if (j.kind === "release_upgrade") return `Release upgrade → ${j.mode}`;
  return "Scan";
}

function jobsTable(jobs, showHost = true) {
  if (!jobs.length) return `<div class="empty">No jobs yet.</div>`;
  return `<table>
    <thead><tr><th>#</th>${showHost ? "<th>Host</th>" : ""}<th>Type</th><th>Status</th><th>By</th><th>Created</th><th>Finished</th></tr></thead>
    <tbody>${jobs.map(j => `<tr>
      <td><a href="#" data-job="${j.id}">#${j.id}</a></td>
      ${showHost ? `<td>${j.host_id ? `<a href="#/host/${j.host_id}">${esc(j.host_name)}</a>` : '<span class="muted">deleted</span>'}</td>` : ""}
      <td>${esc(jobLabel(j))}</td>
      <td>${jobBadge(j.status)}</td>
      <td class="muted">${esc(j.created_by ?? "—")}</td>
      <td class="nowrap" title="${esc(fmtTime(j.created))}">${ago(j.created)}</td>
      <td class="nowrap">${j.finished ? fmtTime(j.finished) : "—"}</td>
    </tr>`).join("")}</tbody>
  </table>`;
}

function bindJobLinks() {
  $$("[data-job]").forEach(a => a.addEventListener("click", e => { e.preventDefault(); showJob(+a.dataset.job); }));
}

async function renderJobs() {
  $("#app").innerHTML = `
    <div class="page-head"><h1>Jobs</h1><span class="sub">Most recent 200 scans and patch runs</span></div>
    <div class="panel"><div class="table-wrap" id="jobs-table"><div class="empty">Loading…</div></div></div>`;
  const refresh = async () => {
    const jobs = await api("/api/jobs?limit=200");
    if (!$("#jobs-table")) return;
    $("#jobs-table").innerHTML = jobsTable(jobs);
    bindJobLinks();
  };
  await refresh();
  startRefresh(refresh, 5000);
}

// ------------------------------------------------------------------ settings

async function renderSettings() {
  const { public_key } = await api("/api/ssh-key");
  $("#app").innerHTML = `
    <div class="page-head"><h1>Settings</h1></div>
    ${state.me.initial_password_pending ? `<div class="alert">You are still using the generated initial password. Change it below.</div>` : ""}
    <div class="panel">
      <div class="panel-head"><h2>SSH public key</h2><div class="spacer"></div><button class="btn small" id="copy-key">Copy</button></div>
      <div class="panel-body">
        <p>don-patcher connects to hosts over SSH with this key. Add it to <code>~/.ssh/authorized_keys</code> of the SSH user on every host you want to manage:</p>
        <div class="keybox mono" id="pubkey">${esc(public_key)}</div>
        <p>One-liner to run on each managed host (as root):</p>
        <pre class="snippet mono" id="install-snippet"></pre>
        <p>To use a non-root account instead, create it and give it passwordless sudo, e.g. <code>/etc/sudoers.d/don-patcher</code>:</p>
        <pre class="snippet mono">don-patcher ALL=(root) NOPASSWD: ALL</pre>
        <p class="muted">don-patcher pins each host's SSH key on first contact and refuses to connect if it later changes.</p>
      </div>
    </div>
    <div class="panel">
      <div class="panel-head"><h2>Change password</h2></div>
      <div class="panel-body">
        <form id="pw-form" class="narrow-form">
          <label class="field"><span>Current password</span><input type="password" name="current" autocomplete="current-password" required></label>
          <label class="field"><span>New password (min. 10 characters)</span><input type="password" name="new" minlength="10" autocomplete="new-password" required></label>
          <label class="field"><span>Confirm new password</span><input type="password" name="confirm" minlength="10" autocomplete="new-password" required></label>
          <div class="error-text" id="pw-error"></div>
          <button class="btn primary">Change password</button>
        </form>
      </div>
    </div>
    <p class="muted">don-patcher v${esc(state.me.version)}</p>`;

  $("#install-snippet").textContent =
    `mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '${public_key}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys`;
  $("#copy-key").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(public_key); toast("Public key copied"); }
    catch { toast("Copy failed — select the key manually", "bad"); }
  });
  $("#pw-form").addEventListener("submit", async e => {
    e.preventDefault();
    const f = new FormData(e.target);
    if (f.get("new") !== f.get("confirm")) return ($("#pw-error").textContent = "New passwords do not match");
    try {
      await api("/api/password", { method: "POST", body: { current_password: f.get("current"), new_password: f.get("new") } });
      state.me.initial_password_pending = false;
      toast("Password changed");
      renderSettings();
    } catch (err) {
      $("#pw-error").textContent = err.message;
    }
  });
}

// ------------------------------------------------------------------ Proxmox backups

const BACKUP_STATUS = {
  ok: ["ok", "OK"], stale: ["warn", "Stale"], failed: ["bad", "Failed"], verify_failed: ["bad", "Verify failed"],
  never: ["bad", "Never backed up"], template: ["", "Template"], unscheduled: ["", "Not scheduled"],
};

function fmtHours(h) {
  if (h == null) return "—";
  if (h < 1) return `${Math.round(h * 60)}m`;
  return h < 48 ? `${Math.round(h)}h` : `${Math.round(h / 24)}d`;
}

function cadenceText(g) {
  if (g.cadence) return `every ${fmtHours(g.cadence.hours)} · ${g.cadence.schedule ?? ""}`;
  if (g.in_job === false) return "";
  return `stale after ${fmtHours(g.stale_after_hours)} (default)`;
}

function fmtBytes(n) {
  if (n == null) return "—";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(n >= 100 || i === 0 ? 0 : 1)} ${units[i]}`;
}

function fmtEpoch(sec) { return sec ? new Date(sec * 1000).toLocaleString() : "—"; }
function agoEpoch(sec) { return sec ? ago(new Date(sec * 1000).toISOString().slice(0, 19).replace("T", " ")) : "never"; }
function guestLabel(g) { return `${g.type === "lxc" ? "CT" : "VM"} ${g.vmid}`; }

function pveJobLabel(p) {
  const guest = p.vmid != null ? `${p.type === "qemu" ? "VM" : "CT"} ${p.vmid}` : "";
  return {
    backup: `Backup ${guest}`, snapshot: `Snapshot ${guest} · ${p.snapname ?? ""}`,
    delete_snapshot: `Delete snapshot ${guest} · ${p.snapname ?? ""}`, rollback: `Rollback ${guest} · ${p.snapname ?? ""}`,
    delete_backup: `Delete backup ${guest}`,
  }[p.action] ?? `Proxmox ${p.action}`;
}

function backupBadge(g) {
  const [cls, label] = BACKUP_STATUS[g.backup_status] ?? ["", g.backup_status];
  let title;
  if (g.failure) title = `${g.failure.message} (${fmtEpoch(g.failure.time)})`;
  else if (!g.latest_backup) title = "No backups found on any backup storage";
  else if (g.backup_status === "unscheduled") title = "Backups are kept but no enabled job covers this guest, so their age isn't checked";
  else title = `Newest backup is ${fmtHours(g.age_hours)} old; stale after ${fmtHours(g.stale_after_hours)}`
    + (g.cadence ? ` (job runs every ${fmtHours(g.cadence.hours)}, from its ${g.cadence.source})` : " (default threshold)");
  return `<span class="badge ${cls}" title="${esc(title)}">${label}${g.backup_status === "stale" ? ` (${fmtHours(g.age_hours)})` : ""}</span>`;
}

function taskBadge(status) {
  if (status == null) return `<span class="badge info"><span class="spin"></span> running</span>`;
  if (status === "OK") return `<span class="badge ok">OK</span>`;
  if (status.startsWith("WARNINGS")) return `<span class="badge warn">${esc(status)}</span>`;
  return `<span class="badge bad" title="${esc(status)}">Failed</span>`;
}

let backupsData = [];
let lastBackupsJson = "";

async function renderBackups() {
  $("#app").innerHTML = `
    <div class="page-head">
      <h1>Backups</h1><span class="sub" id="bk-sub"></span>
      <div class="spacer"></div>
      <div class="bulkbar" id="bk-hosts"></div>
      <button class="btn" id="bk-refresh">Refresh from Proxmox</button>
    </div>
    <div id="bk-body"><div class="empty">Loading…</div></div>`;
  $("#bk-refresh").addEventListener("click", async () => {
    const entry = currentBackupEntry();
    if (!entry) return;
    const btn = $("#bk-refresh");
    btn.disabled = true;
    btn.innerHTML = `<span class="spin"></span> Refreshing…`;
    try { await api(`/api/backups/${entry.host_id}/refresh`, { method: "POST" }); toast("Backup data refreshed"); }
    catch (e) { toast(e.message, "bad"); }
    btn.disabled = false;
    btn.textContent = "Refresh from Proxmox";
    lastBackupsJson = "";
    refreshBackups();
  });
  lastBackupsJson = "";
  await refreshBackups();
  startRefresh(refreshBackups, 15000);
}

function currentBackupEntry() {
  return backupsData.find(e => e.host_id === state.pveHostId) ?? backupsData[0];
}

async function refreshBackups() {
  const data = await api("/api/backups");
  if (!$("#bk-body")) return;
  backupsData = data;
  const json = JSON.stringify(data);
  if (json === lastBackupsJson) return;
  lastBackupsJson = json;

  if (!data.length) {
    $("#bk-body").innerHTML = `<div class="panel"><div class="empty">
      No Proxmox VE hosts yet. Add your Proxmox node as a host (SSH user <code>root</code>) on the
      <a href="#/">Dashboard</a>; once it has been scanned it is detected automatically and its backups appear here.</div></div>`;
    return;
  }
  const entry = currentBackupEntry();
  state.pveHostId = entry.host_id;
  $("#bk-hosts").innerHTML = data.length > 1 ? data.map(e =>
    `<button class="btn small ${e.host_id === entry.host_id ? "primary" : ""}" data-pve="${e.host_id}">${esc(e.host_name)}</button>`).join("") : "";
  $$("[data-pve]").forEach(b => b.addEventListener("click", () => { state.pveHostId = +b.dataset.pve; lastBackupsJson = ""; refreshBackups(); }));
  $("#bk-sub").textContent = entry.collected
    ? `${entry.host_name} · nodes: ${(entry.nodes ?? []).join(", ")} · updated ${ago(entry.collected)}${entry.refreshing ? " (refreshing…)" : ""}`
    : entry.refreshing ? `${entry.host_name} · collecting…` : entry.host_name;

  const error = entry.error ? `<div class="alert bad"><b>Could not read Proxmox data:</b> ${esc(entry.error)}</div>` : "";
  if (!entry.guests) {
    $("#bk-body").innerHTML = error + `<div class="panel"><div class="empty">${entry.refreshing ? "Collecting data from Proxmox…" : "No data yet — click <b>Refresh from Proxmox</b>."}</div></div>`;
    return;
  }
  const s = entry.summary;
  const card = (label, value, cls = "") => `<div class="card ${cls}"><div class="label" title="${label}">${label}</div><div class="value">${value}</div></div>`;
  const guests = entry.guests;

  $("#bk-body").innerHTML = error + `
    <div class="cards">
      ${card("Guests", s.guests)}
      ${card("Backed up", s.ok, "ok")}
      ${card("Stale", s.stale, s.stale ? "warn" : "")}
      ${card("Failed", s.failed + s.verify_failed, s.failed + s.verify_failed ? "bad" : "")}
      ${card("Never backed up", s.never, s.never ? "bad" : "")}
      ${card("Not in a job", s.unscheduled, s.unscheduled ? "warn" : "")}
      ${card("Snapshots", s.snapshots, s.old_snapshots ? "warn" : "")}
    </div>

    <div class="panel">
      <div class="panel-head"><h2>Guests</h2><span class="badge">${guests.length}</span>
        ${s.old_snapshots ? `<span class="muted">${s.old_snapshots} snapshot(s) older than 7 days</span>` : ""}</div>
      <div class="table-wrap"><table>
        <thead><tr><th>ID</th><th>Guest</th><th>State</th><th>Newest backup</th><th>Backup status</th>
          <th>Schedule</th><th>Backups</th><th>Snapshots</th><th></th></tr></thead>
        <tbody>${guests.map(g => `<tr>
          <td class="mono">${g.vmid}</td>
          <td><a href="#" data-guest="${g.vmid}"><b>${esc(g.name || "(unnamed)")}</b></a>
            <span class="badge">${g.type === "lxc" ? "CT" : "VM"}</span>
            <div class="muted">${esc(g.node)}${g.ips.length ? " · " + esc(g.ips.join(", ")) : ""}</div></td>
          <td>${g.status === "running" ? `<span class="badge ok">running</span>` : `<span class="muted">${esc(g.status)}</span>`}</td>
          <td class="nowrap" title="${esc(fmtEpoch(g.latest_backup?.ctime))}">${g.latest_backup ? agoEpoch(g.latest_backup.ctime) : "—"}
            ${g.latest_backup ? `<div class="muted">${fmtBytes(g.latest_backup.size)} · ${esc(g.latest_backup.storage)}</div>` : ""}</td>
          <td>${backupBadge(g)}</td>
          <td>${g.template ? "" : g.in_job === false ? `<span class="badge warn">Not in a job</span>`
            : `<span class="muted nowrap">${esc(cadenceText(g)) || "Scheduled"}</span>`}</td>
          <td>${g.backup_count}</td>
          <td>${g.snapshots.length ? `<span class="badge info">${g.snapshots.length}</span>` : "0"}</td>
          <td class="nowrap">${g.template ? "" : `<button class="btn small" data-backup-now="${g.vmid}">Back up now</button>`}
            <button class="btn small" data-guest="${g.vmid}">Manage</button></td>
        </tr>`).join("")}</tbody>
      </table></div>
    </div>

    <div class="panel">
      <div class="panel-head"><h2>Backup jobs</h2><span class="badge">${entry.jobs.length}</span></div>
      <div class="table-wrap">${entry.jobs.length ? `<table>
        <thead><tr><th>Schedule</th><th>Next run</th><th>Guests</th><th>Storage</th><th>Mode</th><th>Retention</th><th>Status</th><th>Comment</th></tr></thead>
        <tbody>${entry.jobs.map(j => `<tr>
          <td class="mono">${esc(j.schedule)}</td>
          <td class="nowrap">${j.enabled && j.next_run ? fmtEpoch(j.next_run) : "—"}</td>
          <td>${esc(j.selection)}${j.node ? ` <span class="muted">(node ${esc(j.node)})</span>` : ""}</td>
          <td>${esc(j.storage)}</td><td>${esc(j.mode)}</td>
          <td class="muted">${esc(j.retention)}</td>
          <td>${j.enabled ? `<span class="badge ok">Enabled</span>` : `<span class="badge">Disabled</span>`}</td>
          <td class="muted">${esc(j.comment ?? "")}</td>
        </tr>`).join("")}</tbody></table>` : `<div class="empty">No backup jobs configured in Datacenter → Backup.</div>`}</div>
    </div>

    <div class="panel">
      <div class="panel-head"><h2>Backup storage</h2></div>
      <div class="table-wrap"><table>
        <thead><tr><th>Storage</th><th>Type</th><th>Nodes</th><th>Usage</th><th></th></tr></thead>
        <tbody>${entry.storages.map(st => `<tr>
          <td><b>${esc(st.storage)}</b></td><td>${esc(st.type)}${st.shared ? ` <span class="badge">shared</span>` : ""}</td>
          <td class="muted">${esc(st.nodes.join(", "))}</td>
          <td>${st.total ? `<progress class="meter ${st.used / st.total > 0.9 ? "bad" : st.used / st.total > 0.75 ? "warn" : ""}" value="${st.used}" max="${st.total}"></progress>` : ""}</td>
          <td class="muted nowrap">${st.error ? `<span class="badge bad" title="${esc(st.error)}">error</span>` : st.total ? `${fmtBytes(st.used)} of ${fmtBytes(st.total)} (${Math.round(st.used / st.total * 100)}%)` : ""}</td>
        </tr>`).join("")}</tbody>
      </table></div>
    </div>

    <div class="panel">
      <div class="panel-head"><h2>Recent backup runs</h2></div>
      <div class="table-wrap">${entry.tasks.length ? `<table>
        <thead><tr><th>Started</th><th>Node</th><th>Guests</th><th>Duration</th><th>Result</th><th></th></tr></thead>
        <tbody>${entry.tasks.map(t => `<tr>
          <td class="nowrap">${fmtEpoch(t.starttime)}</td><td>${esc(t.node)}</td>
          <td>${t.vmid ?? (t.covered.length ? `${t.covered.length} guests` : `<span class="muted">job</span>`)}
            ${Object.entries(t.failures).map(([v, m]) => `<div class="muted">${v}: ${esc(m)}</div>`).join("")}</td>
          <td class="nowrap">${t.endtime ? `${Math.max(1, Math.round((t.endtime - t.starttime) / 60))} min` : "—"}</td>
          <td>${taskBadge(t.status)}</td>
          <td><button class="btn small" data-task-log="${esc(t.upid)}">Log</button></td>
        </tr>`).join("")}</tbody></table>` : `<div class="empty">No backup runs found.</div>`}</div>
    </div>`;

  $$("#bk-body [data-guest]").forEach(el => el.addEventListener("click", e => { e.preventDefault(); showGuest(entry.host_id, +el.dataset.guest); }));
  $$("#bk-body [data-backup-now]").forEach(el => el.addEventListener("click", () =>
    backupNowDialog(entry, guests.find(g => g.vmid === +el.dataset.backupNow))));
  $$("#bk-body [data-task-log]").forEach(el => el.addEventListener("click", () => showTaskLog(entry.host_id, el.dataset.taskLog)));
}

async function loadGuest(pveHostId, vmid) {
  backupsData = await api("/api/backups");
  const entry = backupsData.find(e => e.host_id === pveHostId);
  const guest = entry?.guests?.find(g => g.vmid === vmid);
  if (!guest) throw new Error("Guest not found in the Proxmox data; refresh and try again");
  return [entry, guest];
}

async function pveAction(entry, body) {
  const { job_id } = await api(`/api/backups/${entry.host_id}/action`, { method: "POST", body });
  showJob(job_id);
}

async function showGuest(pveHostId, vmid) {
  let entry, g;
  try { [entry, g] = await loadGuest(pveHostId, vmid); } catch (e) { return toast(e.message, "bad"); }
  const stamp = new Date().toISOString().slice(0, 16).replace(/[-:]/g, "").replace("T", "-");
  openModal(`${guestLabel(g)} — ${g.name}`, `
    <div class="muted">${esc(entry.host_name)} · node ${esc(g.node)} · ${esc(g.status)}${g.ips.length ? " · " + esc(g.ips.join(", ")) : ""}</div>
    ${g.failure ? `<div class="alert bad"><b>Last backup failed</b> ${fmtEpoch(g.failure.time)}: ${esc(g.failure.message)}</div>` : ""}
    <h3>Snapshots</h3>
    ${g.snapshots.length ? `<table><thead><tr><th>Name</th><th>Taken</th><th>Description</th><th></th></tr></thead><tbody>
      ${g.snapshots.map(sn => `<tr><td class="mono">${esc(sn.name)}${sn.vmstate ? ` <span class="badge">RAM</span>` : ""}</td>
        <td class="nowrap">${fmtEpoch(sn.snaptime)}</td><td class="muted">${esc(sn.description)}</td>
        <td class="nowrap"><button class="btn small" data-rollback="${esc(sn.name)}">Roll back</button>
          <button class="btn small danger" data-del-snap="${esc(sn.name)}">Delete</button></td></tr>`).join("")}
    </tbody></table>` : `<p class="muted">No snapshots.</p>`}
    <form id="snap-form" class="bulkbar">
      <input name="snapname" value="snap-${stamp}" maxlength="40" required pattern="[A-Za-z][A-Za-z0-9_\\-]{1,39}" title="Start with a letter; letters, digits, - and _ only">
      <input name="description" placeholder="Description (optional)" maxlength="200">
      <button class="btn primary small">Take snapshot</button>
    </form>
    <h3>Backups (${g.backups.length})</h3>
    ${g.backups.length ? `<div class="table-wrap"><table><thead><tr><th>Created</th><th>Storage</th><th>Size</th><th>Verified</th><th>Notes</th><th></th></tr></thead><tbody>
      ${g.backups.map((b, i) => `<tr><td class="nowrap">${fmtEpoch(b.ctime)}</td><td>${esc(b.storage)}</td>
        <td class="nowrap">${fmtBytes(b.size)}</td>
        <td>${b.verification === "ok" ? `<span class="badge ok">ok</span>` : b.verification === "failed" ? `<span class="badge bad">failed</span>` : `<span class="muted">—</span>`}</td>
        <td class="muted">${esc(b.notes ?? "")}${b.protected ? ` <span class="badge info">protected</span>` : ""}</td>
        <td><button class="btn small danger" data-del-backup="${i}" ${b.protected ? "disabled title=\"Protected backups can't be deleted\"" : ""}>Delete</button></td></tr>`).join("")}
    </tbody></table></div>` : `<p class="muted">No backups of this guest on any backup storage.</p>`}
    <div class="modal-actions">${g.template ? "" : `<button class="btn primary" id="guest-backup-now">Back up now…</button>`}</div>`);

  $("#snap-form").addEventListener("submit", async e => {
    e.preventDefault();
    const f = new FormData(e.target);
    try { await pveAction(entry, { action: "snapshot", vmid: g.vmid, snapname: f.get("snapname").trim(), description: f.get("description").trim() }); }
    catch (err) { toast(err.message, "bad"); }
  });
  $$("[data-del-snap]").forEach(b => b.addEventListener("click", async () => {
    if (!await confirmModal("Delete snapshot", `Delete snapshot <b>${esc(b.dataset.delSnap)}</b> of ${guestLabel(g)} (${esc(g.name)})?`, { confirmLabel: "Delete", danger: true })) return;
    try { await pveAction(entry, { action: "delete_snapshot", vmid: g.vmid, snapname: b.dataset.delSnap }); } catch (err) { toast(err.message, "bad"); }
  }));
  $$("[data-rollback]").forEach(b => b.addEventListener("click", () => rollbackDialog(entry, g, b.dataset.rollback)));
  $$("[data-del-backup]").forEach(b => b.addEventListener("click", async () => {
    const bk = g.backups[+b.dataset.delBackup];
    if (!await confirmModal("Delete backup", `Permanently delete the backup of ${guestLabel(g)} from <b>${fmtEpoch(bk.ctime)}</b> on <b>${esc(bk.storage)}</b>?<br><br><span class="mono">${esc(bk.volid)}</span>`, { confirmLabel: "Delete backup", danger: true })) return;
    try { await pveAction(entry, { action: "delete_backup", volid: bk.volid }); } catch (err) { toast(err.message, "bad"); }
  }));
  $("#guest-backup-now")?.addEventListener("click", () => backupNowDialog(entry, g));
}

function rollbackDialog(entry, g, snapname) {
  openModal(`Roll back ${guestLabel(g)}`, `
    <form id="rollback-form">
      <div class="alert bad">Rolling back <b>${esc(g.name)}</b> to <b>${esc(snapname)}</b> discards every change made since
        that snapshot was taken. ${g.type === "lxc" ? "The container is stopped during the rollback." : ""}</div>
      <label class="field"><span>Type the guest ID <code>${g.vmid}</code> to confirm</span><input name="confirm" autocomplete="off" required></label>
      <div class="error-text" id="rollback-error"></div>
      <div class="modal-actions"><button type="button" class="btn" id="rollback-cancel">Cancel</button>
        <button class="btn danger solid" id="rollback-go" disabled>Roll back</button></div>
    </form>`, { narrow: true });
  const input = $("#rollback-form [name=confirm]");
  input.focus();
  input.addEventListener("input", () => ($("#rollback-go").disabled = input.value.trim() !== String(g.vmid)));
  $("#rollback-cancel").addEventListener("click", closeModal);
  $("#rollback-form").addEventListener("submit", async e => {
    e.preventDefault();
    try { await pveAction(entry, { action: "rollback", vmid: g.vmid, snapname, confirm: input.value.trim() }); }
    catch (err) { $("#rollback-error").textContent = err.message; }
  });
}

function backupNowDialog(entry, g) {
  const storages = entry.storages.filter(st => st.shared || st.node === g.node);
  if (!storages.length) return toast(`No backup storage is available on node ${g.node}`, "bad");
  const preferred = entry.jobs.find(j => j.enabled && storages.some(st => st.storage === j.storage))?.storage ?? storages[0].storage;
  openModal(`Back up ${guestLabel(g)} — ${g.name}`, `
    <form id="backup-form">
      <label class="field"><span>Storage</span><select name="storage">${storages.map(st =>
        `<option value="${esc(st.storage)}" ${st.storage === preferred ? "selected" : ""}>${esc(st.storage)} (${esc(st.type)}${st.total ? `, ${fmtBytes(st.avail)} free` : ""})</option>`).join("")}</select></label>
      <label class="field"><span>Mode</span><select name="mode">
        <option value="snapshot" selected>Snapshot (no downtime)</option>
        <option value="suspend">Suspend</option>
        <option value="stop">Stop (most consistent, brief downtime)</option></select></label>
      <div class="modal-actions"><button type="button" class="btn" id="backup-cancel">Cancel</button>
        <button class="btn primary">Start backup</button></div>
    </form>`, { narrow: true });
  $("#backup-cancel").addEventListener("click", closeModal);
  $("#backup-form").addEventListener("submit", async e => {
    e.preventDefault();
    const f = new FormData(e.target);
    try { await pveAction(entry, { action: "backup", vmid: g.vmid, storage: f.get("storage"), mode: f.get("mode") }); }
    catch (err) { toast(err.message, "bad"); }
  });
}

async function showTaskLog(pveHostId, upid) {
  openModal("Backup run log", `<pre class="log" id="task-log">Loading…</pre>`);
  try {
    const { lines } = await api(`/api/backups/${pveHostId}/task-log?upid=${encodeURIComponent(upid)}`);
    $("#task-log").textContent = lines.join("\n") || "(empty)";
  } catch (e) {
    $("#task-log").textContent = e.message;
  }
}

function pveGuestPanel(h) {
  const g = h.pve_guest;
  if (!g) return "";
  return `
    <div class="panel">
      <div class="panel-head"><h2>Proxmox</h2>
        <span class="muted">${guestLabel(g)} on ${esc(g.pve_host_name)} (node ${esc(g.node)})</span>
        <div class="spacer"></div>
        <button class="btn small" data-act="pve-manage">Snapshots &amp; backups</button></div>
      <div class="panel-body">${g.snapshots.length
        ? `Snapshots: ${g.snapshots.map(sn => `<span class="badge info" title="${esc(fmtEpoch(sn.snaptime))}">${esc(sn.name)}</span>`).join(" ")}`
        : `<span class="muted">No snapshots.</span>`}</div>
    </div>`;
}

// ------------------------------------------------------------------ patch schedules

const DAY_NAMES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const BROWSER_TZ = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";

function daysText(days) {
  const key = [...days].sort().join(",");
  return { "0,1,2,3,4,5,6": "Every day", "0,1,2,3,4": "Weekdays", "5,6": "Weekends" }[key]
    ?? days.map(d => DAY_NAMES[d]).join(", ");
}

function scheduleTarget(s) {
  if (s.target_type === "group") return `Group <b>${esc(s.target_value || "Ungrouped")}</b> (${s.host_count})`;
  if (s.target_type === "hosts") return `${s.host_count} selected host${s.host_count === 1 ? "" : "s"}`;
  return `All hosts (${s.host_count})`;
}

function lastRunCell(s) {
  if (s.missed) return `<span class="badge warn" title="don-patcher wasn't running at ${esc(fmtTime(s.missed))}">Missed</span>`;
  if (!s.last_run) return `<span class="muted">Never</span>`;
  const counts = s.last_jobs ?? {};
  const parts = [
    counts.success ? `<span class="badge ok">${counts.success} ok</span>` : "",
    counts.failed ? `<span class="badge bad">${counts.failed} failed</span>` : "",
    counts.running || counts.queued ? `<span class="badge info"><span class="spin"></span> ${(counts.running ?? 0) + (counts.queued ?? 0)} running</span>` : "",
  ].join(" ");
  return `<span class="nowrap" title="${esc(fmtTime(s.last_run))}">${ago(s.last_run)}</span>
    ${s.last_trigger?.startsWith("run now") ? `<span class="muted">(run now)</span>` : ""}<div>${parts}</div>`;
}

let lastSchedulesJson = "";

async function renderSchedules() {
  $("#app").innerHTML = `
    <div class="page-head">
      <div><h1>Patch schedules</h1>
        <div class="sub">Recurring package updates. Release upgrades are never scheduled; start those from a host's page.</div></div>
      <div class="spacer"></div>
      <button class="btn primary" id="new-schedule">+ New schedule</button>
    </div>
    <div class="panel"><div class="table-wrap" id="schedule-table"><div class="empty">Loading…</div></div></div>`;
  $("#new-schedule").addEventListener("click", () => scheduleForm());
  lastSchedulesJson = "";
  await refreshSchedules();
  startRefresh(refreshSchedules, 10000);
}

async function refreshSchedules() {
  const list = await api("/api/schedules");
  if (!$("#schedule-table")) return;
  const json = JSON.stringify(list);
  if (json === lastSchedulesJson) return;
  lastSchedulesJson = json;
  if (!list.length) {
    $("#schedule-table").innerHTML = `<div class="empty">No schedules yet. Create one to keep hosts patched automatically,
      e.g. security updates every night at 03:00.</div>`;
    return;
  }
  $("#schedule-table").innerHTML = `<table>
    <thead><tr><th>Name</th><th>When</th><th>Hosts</th><th>Updates</th><th>Reboot</th><th>Snapshot</th><th>Next run</th><th>Last run</th><th></th></tr></thead>
    <tbody>${list.map(s => `<tr>
      <td><b>${esc(s.name)}</b> ${s.enabled ? "" : `<span class="badge">Paused</span>`}</td>
      <td>${esc(daysText(s.days))} at <b>${esc(s.time)}</b><div class="muted">${esc(s.timezone)}</div></td>
      <td>${scheduleTarget(s)}</td>
      <td>${s.mode === "all" ? "All updates" : "Security only"}</td>
      <td>${esc(REBOOT_LABEL[s.reboot])}</td>
      <td>${s.snapshot ? `Yes <span class="muted">(keep ${s.keep_snapshots})</span>` : `<span class="muted">No</span>`}</td>
      <td class="nowrap">${s.enabled && s.next_run ? fmtTime(s.next_run) : "—"}</td>
      <td>${lastRunCell(s)}</td>
      <td class="nowrap">
        <button class="btn small" data-sched-run="${s.id}">Run now</button>
        <button class="btn small" data-sched-edit="${s.id}">Edit</button>
        <button class="btn small danger" data-sched-del="${s.id}">Delete</button></td>
    </tr>`).join("")}</tbody></table>`;

  const byId = id => list.find(s => s.id === +id);
  $$("[data-sched-edit]").forEach(b => b.addEventListener("click", () => scheduleForm(byId(b.dataset.schedEdit))));
  $$("[data-sched-del]").forEach(b => b.addEventListener("click", async () => {
    const s = byId(b.dataset.schedDel);
    if (!await confirmModal("Delete schedule", `Delete the schedule <b>${esc(s.name)}</b>? Running jobs are not affected.`, { confirmLabel: "Delete", danger: true })) return;
    try { await api(`/api/schedules/${s.id}`, { method: "DELETE" }); toast("Schedule deleted"); lastSchedulesJson = ""; refreshSchedules(); }
    catch (e) { toast(e.message, "bad"); }
  }));
  $$("[data-sched-run]").forEach(b => b.addEventListener("click", async () => {
    const s = byId(b.dataset.schedRun);
    if (!await confirmModal(`Run ${s.name} now`, `Scan and apply <b>${s.mode === "all" ? "all updates" : "security updates"}</b> on
      ${scheduleTarget(s)} now? Reboot: <b>${esc(REBOOT_LABEL[s.reboot])}</b>.`, { confirmLabel: "Run now", danger: true })) return;
    try {
      const { job_ids } = await api(`/api/schedules/${s.id}/run`, { method: "POST" });
      toast(`Queued ${job_ids.length} patch job(s)`);
      lastSchedulesJson = "";
      refreshSchedules();
    } catch (e) { toast(e.message, "bad"); }
  }));
}

async function scheduleForm(s = null) {
  const hosts = await api("/api/hosts");
  const groups = [...new Set(hosts.map(h => h.group_name))].sort();
  const v = s ?? { name: "", enabled: true, days: [0, 1, 2, 3, 4, 5, 6], time: "03:00", timezone: BROWSER_TZ,
                   target_type: "all", target_value: "", mode: "security", reboot: "if_required", snapshot: false, keep_snapshots: 2 };
  const selectedHosts = new Set(v.target_type === "hosts" ? String(v.target_value).split(",").map(Number) : []);
  openModal(s ? `Edit ${s.name}` : "New patch schedule", `
    <form id="sched-form">
      <div class="field-row">
        <label class="field"><span>Name</span><input name="name" required maxlength="100" value="${esc(v.name)}" placeholder="Nightly security updates"></label>
        <label class="field inline"><input type="checkbox" name="enabled" ${v.enabled ? "checked" : ""}> Enabled</label>
      </div>
      <div class="field"><span class="label-text">Days</span>
        <div class="chips">${DAY_NAMES.map((d, i) => `<label class="chip"><input type="checkbox" name="day" value="${i}" ${v.days.includes(i) ? "checked" : ""}>${d}</label>`).join("")}
          <span class="spacer"></span>
          <button type="button" class="btn small ghost" data-days="0,1,2,3,4,5,6">Every day</button>
          <button type="button" class="btn small ghost" data-days="0,1,2,3,4">Weekdays</button>
          <button type="button" class="btn small ghost" data-days="5,6">Weekends</button></div>
      </div>
      <div class="field-row">
        <label class="field"><span>Time</span><input type="time" name="time" required value="${esc(v.time)}"></label>
        <label class="field"><span>Time zone</span><input name="timezone" required list="tz-list" value="${esc(v.timezone)}">
          <datalist id="tz-list">${[...new Set([BROWSER_TZ, "UTC", "Europe/London", "Europe/Dublin", "Europe/Paris", "America/New_York", "America/Los_Angeles"])]
            .map(z => `<option value="${esc(z)}">`).join("")}</datalist></label>
      </div>
      <label class="field"><span>Hosts</span><select name="target_type">
        <option value="all" ${v.target_type === "all" ? "selected" : ""}>All hosts (${hosts.length})</option>
        <option value="group" ${v.target_type === "group" ? "selected" : ""}>A group</option>
        <option value="hosts" ${v.target_type === "hosts" ? "selected" : ""}>Specific hosts</option></select></label>
      <label class="field" id="sched-group"><span>Group</span><select name="group">${groups.map(g =>
        `<option value="${esc(g)}" ${v.target_type === "group" && v.target_value === g ? "selected" : ""}>${esc(g || "Ungrouped")} (${hosts.filter(h => h.group_name === g).length})</option>`).join("")}</select></label>
      <div class="field" id="sched-hosts"><span class="label-text">Hosts</span><div class="checklist">${hosts.map(h =>
        `<label class="inline"><input type="checkbox" name="host" value="${h.id}" ${selectedHosts.has(h.id) ? "checked" : ""}>
          ${esc(h.name)} <span class="muted">${esc(h.group_name)}</span></label>`).join("")}</div></div>
      <div class="field-row">
        <label class="field"><span>Updates</span><select name="mode">
          <option value="security" ${v.mode === "security" ? "selected" : ""}>Security updates only</option>
          <option value="all" ${v.mode === "all" ? "selected" : ""}>All package updates</option></select></label>
        <label class="field"><span>Reboot</span><select name="reboot">${Object.entries(REBOOT_LABEL).map(([k, l]) =>
          `<option value="${k}" ${v.reboot === k ? "selected" : ""}>${l}</option>`).join("")}</select></label>
      </div>
      <p class="muted">Each run scans first and skips hosts with nothing to install. Release upgrades are never applied.
        Proxmox VE nodes and the host running don-patcher are patched but never rebooted by a schedule.</p>
      <div class="field-row">
        <label class="field inline"><input type="checkbox" name="snapshot" ${v.snapshot ? "checked" : ""}>
          Take a Proxmox snapshot before patching (hosts matched to a Proxmox guest)</label>
        <label class="field"><span>Keep automatic snapshots</span><input type="number" name="keep_snapshots" min="1" max="10" value="${v.keep_snapshots}"></label>
      </div>
      <div class="error-text" id="sched-error"></div>
      <div class="modal-actions">
        <button type="button" class="btn" id="sched-cancel">Cancel</button>
        <button class="btn primary">${s ? "Save" : "Create schedule"}</button>
      </div>
    </form>`);

  const form = $("#sched-form");
  const syncTarget = () => {
    const type = form.target_type.value;
    $("#sched-group").classList.toggle("hidden", type !== "group");
    $("#sched-hosts").classList.toggle("hidden", type !== "hosts");
  };
  form.target_type.addEventListener("change", syncTarget);
  syncTarget();
  $$("[data-days]", form).forEach(b => b.addEventListener("click", () => {
    const days = b.dataset.days.split(",");
    $$("input[name=day]", form).forEach(cb => (cb.checked = days.includes(cb.value)));
  }));
  $("#sched-cancel").addEventListener("click", closeModal);
  form.addEventListener("submit", async e => {
    e.preventDefault();
    const type = form.target_type.value;
    const body = {
      name: form.elements.name.value.trim(), enabled: form.enabled.checked,
      days: $$("input[name=day]:checked", form).map(cb => +cb.value),
      time: form.time.value, timezone: form.timezone.value.trim(),
      target_type: type,
      target_value: type === "group" ? form.group.value : type === "hosts" ? $$("input[name=host]:checked", form).map(cb => +cb.value) : "",
      mode: form.mode.value, reboot: form.reboot.value,
      snapshot: form.snapshot.checked, keep_snapshots: +form.keep_snapshots.value || 2,
    };
    try {
      await api(s ? `/api/schedules/${s.id}` : "/api/schedules", { method: s ? "PUT" : "POST", body });
      closeModal();
      toast(s ? "Schedule saved" : "Schedule created");
      lastSchedulesJson = "";
      refreshView();
    } catch (err) {
      $("#sched-error").textContent = err.message;
    }
  });
}

// ------------------------------------------------------------------ vulnerabilities

const SEVERITY_BADGE = { critical: "crit", high: "bad", medium: "warn", low: "info", unknown: "", negligible: "" };
const COVERAGE_LABEL = {
  ok: ["ok", "Checked"], none: ["bad", "No data"], unsupported: ["", "Unsupported"], error: ["bad", "Error"],
};

function sevBadge(sev, score) {
  return `<span class="badge ${SEVERITY_BADGE[sev] ?? ""}">${esc(sev)}${score != null ? ` ${score.toFixed(1)}` : ""}</span>`;
}

function kevBadge(kev) {
  if (!kev) return "";
  return ` <span class="badge crit" title="On CISA's Known Exploited Vulnerabilities list since ${esc(kev.added)}${kev.ransomware ? "; used in ransomware campaigns" : ""}">Exploited${kev.ransomware ? " · ransomware" : ""}</span>`;
}

function cveLink(key) {
  return key.startsWith("CVE-") ? `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(key)}` : `https://osv.dev/vulnerability/${encodeURIComponent(key)}`;
}

function hostList(g, max = 3) {
  const names = [...new Map(g.hosts.map(h => [h.host_id, h.host_name])).values()];
  return names.slice(0, max).map(esc).join(", ") + (names.length > max ? ` <span class="muted">+${names.length - max}</span>` : "");
}

state.cve = { state: "live", min: "low", fixable: false, kev: false, host: "", q: "" };
let lastCvesJson = "";

function renderAutoFix(a) {
  $("#autofix-panel").innerHTML = `
    <div class="panel-head"><h2>Auto-fix exploited CVEs</h2>
      <span class="badge ${a.enabled ? "ok" : ""}">${a.enabled ? "On" : "Off"}</span>
      <span class="muted">When a CVE on CISA's known-exploited list has a fixed package available, it's applied automatically (checked every 5 minutes).</span></div>
    <div class="panel-body">
      <form id="autofix-form" class="bulkbar">
        <label class="inline"><input type="checkbox" name="enabled" ${a.enabled ? "checked" : ""}> Enabled</label>
        <label class="inline">Reboot <select name="reboot">${Object.entries(REBOOT_LABEL).map(([k, l]) =>
          `<option value="${k}" ${a.reboot === k ? "selected" : ""}>${l}</option>`).join("")}</select></label>
        <label class="inline"><input type="checkbox" name="snapshot" ${a.snapshot ? "checked" : ""}> Proxmox snapshot first, keep</label>
        <input type="number" name="keep_snapshots" class="num" min="1" max="10" value="${a.keep_snapshots}" title="Automatic snapshots to keep per guest">
        <button class="btn small primary">Save</button>
      </form>
      <p class="muted small-note wide">Only the affected packages are upgraded. Proxmox nodes and the host don-patcher runs on are never rebooted automatically.
        A fix that doesn't resolve the CVE (for example, the fixed version isn't in the host's repositories yet) is retried after 24 hours.</p>
    </div>`;
  $("#autofix-form").addEventListener("submit", async e => {
    e.preventDefault();
    const form = e.target;
    try {
      const saved = await api("/api/cves/auto-fix", { method: "PUT", body: {
        enabled: form.enabled.checked, reboot: form.reboot.value, snapshot: form.snapshot.checked,
        keep_snapshots: Number(form.keep_snapshots.value) } });
      toast(`Auto-fix ${saved.enabled ? "on" : "off"}${saved.queued ? `; queued fixes for ${plural(saved.queued, "exploited CVE")}` : ""}`);
      renderAutoFix(saved);
    } catch (err) { toast(err.message, "bad"); }
  });
}

async function renderCves(params) {
  if (params.get("host")) state.cve.host = params.get("host");
  const [hosts, autoFix] = await Promise.all([api("/api/hosts"), api("/api/cves/auto-fix")]);
  const f = state.cve;
  $("#app").innerHTML = `
    <div class="page-head">
      <div><h1>Vulnerabilities</h1>
        <div class="sub">Known CVEs in your hosts' installed packages, live and resolved. Data: OSV.dev distro feeds and CISA KEV.</div></div>
      <div class="spacer"></div>
      <button class="btn" id="cve-recheck">Re-check now</button>
    </div>
    <div class="cards" id="cve-cards"></div>
    <div class="panel" id="autofix-panel"></div>
    <div class="panel">
      <div class="panel-head">
        <div class="bulkbar">
          <button class="btn small ${f.state === "live" ? "primary" : ""}" data-cve-state="live">Live</button>
          <button class="btn small ${f.state === "resolved" ? "primary" : ""}" data-cve-state="resolved">Resolved</button>
        </div>
        <select id="cve-min" title="Minimum severity">
          ${[["critical", "Critical only"], ["high", "High and above"], ["medium", "Medium and above"], ["low", "Low and above"], ["negligible", "Everything"]]
            .map(([v, l]) => `<option value="${v}" ${f.min === v ? "selected" : ""}>${l}</option>`).join("")}
        </select>
        <select id="cve-host"><option value="">All hosts</option>${hosts.map(h =>
          `<option value="${h.id}" ${String(h.id) === String(f.host) ? "selected" : ""}>${esc(h.name)}</option>`).join("")}</select>
        <label class="inline"><input type="checkbox" id="cve-fixable" ${f.fixable ? "checked" : ""}> Fix available</label>
        <label class="inline"><input type="checkbox" id="cve-kev" ${f.kev ? "checked" : ""}> Known exploited</label>
        <div class="spacer"></div>
        <input id="cve-q" placeholder="Search CVE, package, host…" value="${esc(f.q)}">
      </div>
      <div class="table-wrap" id="cve-table"><div class="empty">Loading…</div></div>
    </div>
    <div class="panel">
      <div class="panel-head"><h2>Coverage</h2><span class="muted">Which hosts are checked, and against which feed</span></div>
      <div class="table-wrap" id="cve-coverage"></div>
    </div>`;

  const reload = () => { lastCvesJson = ""; refreshCves(); };
  $$("[data-cve-state]").forEach(b => b.addEventListener("click", () => {
    f.state = b.dataset.cveState;
    $$("[data-cve-state]").forEach(x => x.classList.toggle("primary", x === b));
    reload();
  }));
  $("#cve-min").addEventListener("change", e => { f.min = e.target.value; reload(); });
  $("#cve-host").addEventListener("change", e => { f.host = e.target.value; reload(); });
  $("#cve-fixable").addEventListener("change", e => { f.fixable = e.target.checked; reload(); });
  $("#cve-kev").addEventListener("change", e => { f.kev = e.target.checked; reload(); });
  let timer;
  $("#cve-q").addEventListener("input", e => { clearTimeout(timer); timer = setTimeout(() => { f.q = e.target.value; reload(); }, 300); });
  $("#cve-recheck").addEventListener("click", async () => {
    try {
      const { queued } = await api(`/api/cves/assess${f.host ? `?host_id=${f.host}` : ""}`, { method: "POST" });
      toast(queued ? `Re-checking ${queued} host(s) against OSV.dev…` : "No package inventories yet — scan your hosts first");
      setTimeout(reload, 1500);
    } catch (e) { toast(e.message, "bad"); }
  });

  renderAutoFix(autoFix);
  lastCvesJson = "";
  await refreshCves();
  startRefresh(refreshCves, 20000);
}

async function refreshCves() {
  const f = state.cve;
  const qs = new URLSearchParams({ state: f.state, min_severity: f.min, fixable: f.fixable, kev: f.kev, q: f.q, limit: 300 });
  if (f.host) qs.set("host_id", f.host);
  const [summary, list] = await Promise.all([api("/api/cves/summary"), api(`/api/cves?${qs}`)]);
  if (!$("#cve-table")) return;
  const json = JSON.stringify([summary, list]);
  if (json === lastCvesJson) return;
  lastCvesJson = json;

  const card = (label, value, cls = "") => `<div class="card ${cls}"><div class="label" title="${label}">${label}</div><div class="value">${value}</div></div>`;
  $("#cve-cards").innerHTML =
    card("Live CVEs", summary.live, summary.live ? "warn" : "ok") +
    card("Critical", summary.critical, summary.critical ? "bad" : "") +
    card("High", summary.high, summary.high ? "bad" : "") +
    card("Fix available", summary.fixable, summary.fixable ? "warn" : "") +
    card("Known exploited", summary.kev, summary.kev ? "bad" : "") +
    card("Hosts affected", summary.hosts_affected) +
    card("Resolved (30 days)", summary.resolved_30d, "ok");

  const resolved = f.state === "resolved";
  $("#cve-table").innerHTML = !summary.enabled
    ? `<div class="empty">CVE lookups are disabled (DON_PATCHER_CVE_ENABLED=false).</div>`
    : !list.items.length
    ? `<div class="empty">${resolved ? "No resolved vulnerabilities match these filters yet. Patched CVEs move here automatically."
        : summary.coverage.some(c => c.coverage === "ok") ? "No live vulnerabilities match these filters." : "No hosts checked yet — scan your hosts and they'll be checked automatically."}</div>`
    : `<table>
      <thead><tr><th>Severity</th><th>Vulnerability</th><th>Summary</th><th>Package</th><th>Hosts</th><th>Fix</th>
        <th>${resolved ? "Resolved" : "First seen"}</th></tr></thead>
      <tbody>${list.items.map(g => `<tr>
        <td class="nowrap">${sevBadge(g.severity, g.score)}</td>
        <td class="nowrap"><a href="#" data-cve="${esc(g.key)}" class="mono"><b>${esc(g.key)}</b></a>${kevBadge(g.kev)}</td>
        <td class="cve-summary" title="${esc(g.summary)}">${esc(g.summary)}</td>
        <td class="mono">${g.packages.map(esc).join(", ")}</td>
        <td>${hostList(g)}</td>
        <td>${resolved ? `<span class="badge ok">Resolved</span>` : fixCell(g)}</td>
        <td class="nowrap" title="${esc(fmtTime(resolved ? g.resolved : g.first_seen))}">${ago(resolved ? g.resolved : g.first_seen)}</td>
      </tr>`).join("")}</tbody></table>
      <div class="muted table-foot">Showing ${list.items.length} of ${list.total}${!resolved && f.min !== "negligible" && summary.negligible_hidden ? ` · ${summary.negligible_hidden} negligible/unimportant hidden` : ""}</div>`;
  $$("#cve-table [data-cve]").forEach(a => a.addEventListener("click", e => { e.preventDefault(); showCve(a.dataset.cve); }));
  $$("#cve-table [data-fix]").forEach(b => b.addEventListener("click", () => fixCve(list.items.find(g => g.key === b.dataset.fix))));

  $("#cve-coverage").innerHTML = `<table>
    <thead><tr><th>Host</th><th>OS</th><th>Feed</th><th>Packages</th><th>Last checked</th><th>Status</th><th>Live (crit / high / total)</th></tr></thead>
    <tbody>${summary.coverage.map(c => {
      const [cls, label] = c.assessing ? ["info", "Checking…"] : COVERAGE_LABEL[c.coverage] ?? ["", c.collected ? "Pending" : "Not scanned yet"];
      const n = c.counts ?? {};
      return `<tr>
        <td><a href="#/host/${c.id}">${esc(c.name)}</a></td>
        <td>${esc(c.os_name ?? "—")}</td>
        <td class="mono">${esc(c.ecosystem ?? "—")}</td>
        <td>${c.package_count || "—"}</td>
        <td class="nowrap">${c.assessed ? ago(c.assessed) : "—"}</td>
        <td><span class="badge ${cls}">${c.assessing ? `<span class="spin"></span> ` : ""}${label}</span>${c.note ? `<div class="muted small-note">${esc(c.note)}</div>` : ""}</td>
        <td>${c.coverage === "ok" ? `${n.critical ?? 0} / ${n.high ?? 0} / ${n.total ?? 0}` : "—"}</td>
      </tr>`;
    }).join("")}</tbody></table>`;
}

async function showCve(key) {
  openModal(key, `<div class="empty">Loading…</div>`);
  let g;
  try { g = await api(`/api/cves/detail?key=${encodeURIComponent(key)}`); } catch (e) { $("#modal-body").textContent = e.message; return; }
  const rec = g.records.find(r => r.details) ?? g.records[0] ?? {};
  const refs = [...new Set(g.records.flatMap(r => r.refs ?? []))].slice(0, 8);
  $("#modal-body").innerHTML = `
    <div class="bulkbar">${sevBadge(g.severity, g.score)}${kevBadge(g.kev)}
      ${g.vector ? `<span class="muted mono">${esc(g.vector)}</span>` : ""}
      ${g.published ? `<span class="muted">published ${esc(new Date(g.published).toLocaleDateString())}</span>` : ""}</div>
    ${g.kev ? `<div class="alert bad"><b>Actively exploited.</b> CISA added ${esc(g.kev.cve)} to its Known Exploited
      Vulnerabilities catalogue on ${esc(g.kev.added)}${g.kev.ransomware ? " and it is known to be used in ransomware campaigns" : ""}. Patch affected hosts first.</div>` : ""}
    <p>${esc(rec.details || g.summary || "No description available.").replace(/\n/g, "<br>")}</p>
    <div class="bulkbar"><h3>Affected hosts</h3><div class="spacer"></div>
      ${fixable(g).length ? `<button class="btn small primary" id="cve-fix-all">Fix on ${plural(new Set(fixable(g).map(h => h.host_id)).size, "host")}</button>` : ""}</div>
    <div class="table-wrap"><table>
      <thead><tr><th>Host</th><th>Package</th><th>Installed</th><th>Fixed in</th><th>Status</th><th>First seen</th><th>Advisories</th><th></th></tr></thead>
      <tbody>${g.hosts.map(h => `<tr>
        <td><a href="#/host/${h.host_id}">${esc(h.host_name)}</a></td>
        <td class="mono">${esc(h.package)}</td>
        <td class="mono">${esc(h.installed ?? "—")}</td>
        <td class="mono">${h.fixed ? esc(h.fixed) : `<span class="muted">no fix yet</span>`}</td>
        <td>${h.resolved ? `<span class="badge ok" title="${esc(fmtTime(h.resolved))}">Resolved ${ago(h.resolved)}</span>` : `<span class="badge warn">Live</span>`}</td>
        <td class="nowrap">${ago(h.first_seen)}</td>
        <td class="muted">${h.advisories.map(a => `<a href="https://osv.dev/vulnerability/${encodeURIComponent(a)}" target="_blank" rel="noopener noreferrer">${esc(a)}</a>`).join(", ")}</td>
        <td>${h.fixed && !h.resolved ? `<button class="btn small" data-fix-host="${h.host_id}">Fix</button>` : ""}</td>
      </tr>`).join("")}</tbody></table></div>
    <h3>Links</h3>
    <ul class="links">
      ${g.cves.map(c => `<li><a href="${cveLink(c)}" target="_blank" rel="noopener noreferrer">${esc(c)} on NVD</a></li>`).join("")}
      ${refs.map(u => `<li><a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(u)}</a></li>`).join("")}
    </ul>`;
  $("#cve-fix-all")?.addEventListener("click", () => fixCve(g));
  $$("#modal-body [data-fix-host]").forEach(b => b.addEventListener("click", () => fixCve(g, Number(b.dataset.fixHost))));
}

const fixable = (g, hostId = null) => g.hosts.filter(h => h.fixed && !h.resolved && (hostId === null || h.host_id === hostId));
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

function fixCell(g) {
  return g.fix_available
    ? `<span class="nowrap"><span class="badge ok">Fix available</span> <button class="btn small" data-fix="${esc(g.key)}">Fix</button></span>`
    : `<span class="muted nowrap">No fix yet</span>`;
}

// Upgrade just the packages a CVE affects, on one host or every affected host.
function fixCve(g, hostId = null) {
  const targets = g ? fixable(g, hostId) : [];
  if (!targets.length) { toast("No fix is available for this host yet", "bad"); return; }
  const hostCount = new Set(targets.map(h => h.host_id)).size;
  openModal(`Fix ${g.key}`, `
    <p>Upgrade the affected package${targets.length === 1 ? "" : "s"} to the fixed version, then re-scan and re-check the host${hostCount === 1 ? "" : "s"}.</p>
    <div class="table-wrap"><table>
      <thead><tr><th>Host</th><th>Package</th><th>Installed</th><th>Fixed in</th></tr></thead>
      <tbody>${targets.map(h => `<tr><td>${esc(h.host_name)}</td><td class="mono">${esc(h.package)}</td>
        <td class="mono">${esc(h.installed ?? "—")}</td><td class="mono">${esc(h.fixed)}</td></tr>`).join("")}</tbody>
    </table></div>
    <p class="muted">Only these packages are upgraded (on Debian and Ubuntu, every installed package built from them). Other pending updates are left alone.</p>
    <label class="field"><span>Reboot</span>${rebootSelect("fix-reboot")}</label>
    <div class="modal-actions">
      <button class="btn" id="fix-cancel">Cancel</button>
      <button class="btn danger solid" id="fix-go">Apply fix${hostCount > 1 ? ` on ${hostCount} hosts` : ""}</button>
    </div>`);
  $("#fix-cancel").addEventListener("click", closeModal);
  $("#fix-go").addEventListener("click", async () => {
    $("#fix-go").disabled = true;
    try {
      const { jobs } = await api("/api/cves/fix", { method: "POST", body: { key: g.key, host_id: hostId, reboot: $("#fix-reboot").value } });
      closeModal();
      if (jobs.length === 1) showJob(jobs[0].job_id);
      else toast(`Fix for ${g.key} queued on ${plural(jobs.length, "host")}; progress is on the Jobs page`);
    } catch (e) {
      $("#fix-go").disabled = false;
      toast(e.message, "bad");
    }
  });
}

function hostCvePanel(h) {
  const c = h.cves;
  if (!c) return "";
  const inv = c.inventory;
  let body;
  if (!inv) body = `<span class="muted">No package inventory yet; it's collected on the next scan.</span>`;
  else if (c.assessing) body = `<span class="spin"></span> Checking installed packages against OSV.dev…`;
  else if (inv.coverage === "none" || inv.coverage === "unsupported" || inv.coverage === "error")
    body = `<div class="alert ${inv.coverage === "none" ? "bad" : ""}">${esc(inv.note ?? "Not checked.")}</div>`;
  else if (!c.top.length) body = `<span class="badge ok">No known vulnerabilities</span> <span class="muted">(low severity and above, checked ${ago(inv.assessed)})</span>`;
  else body = `<table>
    <thead><tr><th>Severity</th><th>Vulnerability</th><th>Package</th><th>Fix</th><th>Summary</th></tr></thead>
    <tbody>${c.top.map(g => `<tr>
      <td class="nowrap">${sevBadge(g.severity, g.score)}</td>
      <td class="nowrap"><a href="#" data-cve="${esc(g.key)}" class="mono">${esc(g.key)}</a>${kevBadge(g.kev)}</td>
      <td class="mono">${g.packages.map(esc).join(", ")}</td>
      <td>${fixCell(g)}</td>
      <td class="cve-summary">${esc(g.summary)}</td>
    </tr>`).join("")}</tbody></table>`;
  return `
    <div class="panel">
      <div class="panel-head"><h2>Vulnerabilities</h2>
        ${c.total ? `<span class="badge warn">${c.total} live</span>` : ""}
        ${inv?.ecosystem ? `<span class="muted mono">${esc(inv.ecosystem)}</span>` : ""}
        <div class="spacer"></div>
        <a class="btn small" href="#/cves?host=${h.id}">View all</a></div>
      <div class="table-wrap panel-body">${body}</div>
    </div>`;
}

// ------------------------------------------------------------------ routing

function refreshView() {
  const route = location.hash.replace(/^#/, "") || "/";
  if (route === "/") refreshDashboard().catch(() => {});
  else if (route.startsWith("/host/")) refreshHost(+route.split("/")[2], true).catch(() => {});
  else if (route === "/backups") refreshBackups().catch(() => {});
  else if (route === "/schedules") refreshSchedules().catch(() => {});
  else if (route.startsWith("/cves")) refreshCves().catch(() => {});
}

async function router() {
  if (!state.me) return;
  stopRefresh();
  closeModal();
  const route = location.hash.replace(/^#/, "") || "/";
  const section = route.startsWith("/jobs") ? "jobs" : route.startsWith("/settings") ? "settings"
    : route.startsWith("/backups") ? "backups" : route.startsWith("/schedules") ? "schedules"
    : route.startsWith("/cves") ? "cves" : "dashboard";
  $$("[data-nav]").forEach(a => a.classList.toggle("active", a.dataset.nav === section));
  try {
    if (route.startsWith("/host/")) await renderHost(+route.split("/")[2]);
    else if (section === "jobs") await renderJobs();
    else if (section === "backups") await renderBackups();
    else if (section === "schedules") await renderSchedules();
    else if (section === "cves") await renderCves(new URLSearchParams(route.split("?")[1] ?? ""));
    else if (section === "settings") await renderSettings();
    else await renderDashboard();
  } catch (e) {
    if (e.status !== 401) toast(e.message, "bad");
  }
}

async function boot() {
  try {
    state.me = await api("/api/me");
  } catch {
    return;
  }
  $("#topbar").classList.remove("hidden");
  $("#whoami").textContent = state.me.user;
  if (state.me.initial_password_pending && !location.hash.startsWith("#/settings")) {
    toast("You are using the generated initial password — change it in Settings.");
  }
  router();
}

$("#logout").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST" }).catch(() => {});
  state.me = null;
  showLogin();
});
window.addEventListener("hashchange", router);
boot();
