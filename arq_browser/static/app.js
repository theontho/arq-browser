/* Arq Backup Browser & Bloat Analyzer — Frontend */

const state = {
  sets: [],
  system: null,
  currentSetId: null,
  selection: 0, // bumped on every set switch; responses for older selections are dropped
  currentSummary: null,
  currentTab: "overview",
  browser: {
    folderUUID: null,
    snapshots: [],
    record: null,
    snapshotsTotal: 0,
    stack: [], // [{name, treeId}]
    lastItems: [],
    page: { offset: 0, limit: 1000, total: 0 },
    decrypted: false,
  },
  unpackedAudit: null,
  unpackedDepth: "3",
  unpackedFileMode: "total",
  retentionAudit: null,
  remoteData: null,
  remote: null,
  cache: null,
};

/* The session token arrives once, in the startup URL's fragment (never sent to the server
   or served by it). Keep it for this tab only and remove it from the address bar. */
const TOKEN_STORAGE_KEY = "arq-browser-token";

function readSessionToken() {
  const match = /(?:^#|&)token=([^&]+)/.exec(window.location.hash);
  if (match) {
    sessionStorage.setItem(TOKEN_STORAGE_KEY, decodeURIComponent(match[1]));
    history.replaceState(null, "", window.location.pathname + window.location.search);
  }
  return sessionStorage.getItem(TOKEN_STORAGE_KEY);
}

const SESSION_TOKEN = readSessionToken();

function showTokenRequired() {
  sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  $("app-shell").classList.add("hidden");
  $("token-required").classList.remove("hidden");
}
const SNAPSHOT_PAGE = 500;
const BROWSE_PAGE = 1000;

const $ = (id) => document.getElementById(id);

function fmtBytes(b) {
  if (b === null || b === undefined) return "—";
  const neg = b < 0;
  let v = Math.abs(Number(b));
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000;
    i++;
  }
  return `${neg ? "-" : ""}${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(2)} ${units[i]}`;
}

function fmtNum(n) {
  if (n === null || n === undefined) return "—";
  return Number(n).toLocaleString();
}

function fmtDate(ts) {
  if (!ts) return "—";
  const d = new Date(Number(ts) * 1000);
  return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function api(url, opts = {}) {
  const headers = { ...(opts.headers || {}), "X-Arq-Browser-Token": SESSION_TOKEN };
  const res = await fetch(url, { ...opts, headers, credentials: "same-origin" });
  const data = await res.json().catch(() => ({}));
  if (res.status === 403 && data.detail === "Missing session token") {
    showTokenRequired(); // e.g. the server was restarted with a new token
  }
  if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
  return data;
}

/* State-changing calls are JSON POSTs (the server refuses anything else). */
function postJson(url, body = {}) {
  return api(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

/* Largest value of fn(item); a loop, because spreading huge arrays into Math.max overflows. */
function maxOf(items, fn, floor = 0) {
  let best = floor;
  for (const item of items) {
    const v = fn(item);
    if (v > best) best = v;
  }
  return best;
}

function isCurrent(setId, selection) {
  return state.currentSetId === setId && state.selection === selection;
}

/* Start an audit job and poll its stable job ID until it finishes. */
async function runJob(kind, body, el, onDone) {
  const setId = state.currentSetId;
  const selection = state.selection;
  if (!setId) return;
  const progress = (job) => `
    <div class="progress-wrap">
      <div>${esc(job.message)} (${Math.round(job.progress * 100)}%)</div>
      <div class="progress-bar"><div class="progress-fill" style="width:${Math.max(5, job.progress * 100)}%"></div></div>
    </div>`;
  try {
    let job = await postJson(`/api/sets/${encSetId(setId)}/audit/${kind}`, body);
    while (job.status === "running") {
      if (!isCurrent(setId, selection)) return;
      el.innerHTML = progress(job);
      await new Promise((resolve) => setTimeout(resolve, 1000));
      job = await api(`/api/jobs/${encodeURIComponent(job.jobId)}`);
    }
    if (!isCurrent(setId, selection)) return;
    if (job.status === "error") {
      el.innerHTML = `<div class="error-text">${esc(job.error)}</div>`;
    } else {
      onDone(job.result);
    }
  } catch (err) {
    if (isCurrent(setId, selection)) el.innerHTML = `<div class="error-text">${esc(err.message)}</div>`;
  }
}

function encSetId(setId) {
  return setId.split("/").map(encodeURIComponent).join("/");
}

/* ==================== DISCOVERY & SIDEBAR ==================== */

async function loadSets(refresh = false) {
  const data = await api(`/api/sets${refresh ? "?refresh=1" : ""}`);
  state.sets = data.sets;
  state.system = data.system;
  state.remote = data.remote || null;
  state.cache = data.cache || null;
  renderSidebar();

  if (!state.currentSetId && state.sets.length > 0) {
    const firstWithDb = state.sets.find((s) => s.hasDb) || state.sets[0];
    await selectSet(firstWithDb.setId);
  } else if (state.currentSetId) {
    await selectSet(state.currentSetId);
  }
}

function renderSidebar() {
  const el = $("sets-list");
  if (!state.sets.length) {
    el.innerHTML = `<div class="muted pad">No Arq backup caches found. Use "+ Open Custom Path".</div>`;
    return;
  }
  el.innerHTML = state.sets
    .map((s) => {
      const activeCls = s.setId === state.currentSetId ? "active" : "";
      const lockIcon = !s.isEncrypted ? "○" : s.unlocked ? "🔓" : "🔒";
      const statusPill = s.active
        ? `<span class="pill pill-green">Active</span>`
        : s.sourceKind === "custom"
        ? `<span class="pill">Custom</span>`
        : `<span class="pill pill-muted">Stale</span>`;
      const ssd = fmtBytes(s.localSsd.totalBytes);
      return `
        <div class="set-item ${activeCls}" data-set-id="${esc(s.setId)}">
          <div class="set-item-top">
            <span class="set-item-name">${lockIcon} ${esc(s.name)}</span>
            ${statusPill}
          </div>
          <div class="set-item-meta">
            <span>SSD: <strong>${ssd}</strong></span>
            <span>${s.hasDb ? "SQLite DB" : "No DB"}</span>
          </div>
        </div>
      `;
    })
    .join("");

  el.querySelectorAll(".set-item").forEach((node) => {
    node.addEventListener("click", () => selectSet(node.dataset.setId));
  });

  if (state.system) {
    $("system-summary").innerHTML = `
      <div>Logs: <strong>${fmtNum(state.system.logsBackupCount)}</strong> files (${fmtBytes(state.system.logsDirBytes)})</div>
      <div>Legacy Arq 6 app: ${fmtBytes(state.system.legacyArq6AppBytes)}</div>
      ${
        state.cache
          ? `<div title="Audit results are cached here">Audit cache: <code>${esc(state.cache.dir)}</code></div>${
              state.cache.error ? `<div class="error-text">${esc(state.cache.error)}</div>` : ""
            }`
          : ""
      }
    `;
  }
}

/* Forget and blank everything shown for the previous set before loading the next one. */
function clearSetPanels() {
  state.currentSummary = null;
  state.unpackedAudit = null;
  state.retentionAudit = null;
  state.browser = {
    folderUUID: null,
    snapshots: [],
    snapshotsTotal: 0,
    record: null,
    stack: [],
    lastItems: [],
    page: { offset: 0, limit: BROWSE_PAGE, total: 0 },
    decrypted: false,
  };
  for (const id of [
    "overview-kpis", "remote-breakdown", "local-breakdown", "errors-content", "dbstat-content",
    "browser-breadcrumbs", "browser-meta-bar", "browser-tbody", "browser-folder-select",
    "browser-snapshot-select", "retention-folder-select", "unpacked-status", "unpacked-kpis",
    "dirs-depth-table", "ghost-dirs-table", "churn-files-table", "top-files-table",
    "folders-audit-table", "retention-status", "sim-kpis", "retention-chart", "tree-churn-table",
    "snapshots-detail-table", "inspector-content",
  ]) {
    $(id).innerHTML = "";
  }
  $("remote-total-pill").textContent = "";
  $("local-total-pill").textContent = "";
  $("btn-copy-excludes").classList.add("hidden");
  $("btn-refresh-unpacked").classList.add("hidden");
  $("unpacked-results").classList.add("hidden");
  $("retention-results").classList.add("hidden");
  closeFileInspector();
}

async function selectSet(setId) {
  state.currentSetId = setId;
  const selection = ++state.selection;
  clearSetPanels();
  renderSidebar();

  const desc = state.sets.find((s) => s.setId === setId);
  $("set-title").textContent = desc ? desc.name : setId;
  $("set-subtitle").textContent = desc
    ? `${desc.planUUID} • ${desc.storageLocationDesc || desc.dbPath || desc.filesRoot || ""}`
    : "";

  updateLockUI(desc);

  if (!desc || !desc.hasDb) {
    $("overview-kpis").innerHTML = `<div class="card">This backup set has no local <code>backupset.db</code> (stale/legacy cache). Local SSD usage: <strong>${desc ? fmtBytes(desc.localSsd.totalBytes) : "—"}</strong>.</div>`;
    return;
  }

  $("overview-kpis").innerHTML = `<div class="muted">Loading summary from backupset.db...</div>`;
  try {
    const summary = await api(`/api/sets/${encSetId(setId)}/summary`);
    if (!isCurrent(setId, selection)) return;
    state.currentSummary = summary;
    updateLockUI(summary.descriptor);
    renderOverview(summary);
    renderFoldersAudit(summary);
    renderInspector(summary);
    $("dbstat-content").innerHTML = `<span class="muted">Click "Analyze Table Sizes" to measure exact bytes per SQLite table and index (cached after first run).</span>`;
    await initBrowserSelectors(summary);
  } catch (err) {
    if (isCurrent(setId, selection)) {
      $("overview-kpis").innerHTML = `<div class="error-text">Error loading summary: ${esc(err.message)}</div>`;
    }
  }
}

function updateLockUI(desc) {
  if (!desc) return;
  const badge = $("lock-badge");
  const btnUnlock = $("btn-unlock");
  const btnLock = $("btn-lock");
  if (!desc.isEncrypted) {
    badge.className = "badge badge-unlocked";
    badge.textContent = "Unencrypted";
    btnUnlock.classList.add("hidden");
    btnLock.classList.add("hidden");
  } else if (desc.unlocked) {
    badge.className = "badge badge-unlocked";
    badge.textContent = "Unlocked (Full Decrypt Active)";
    btnUnlock.classList.add("hidden");
    btnLock.classList.remove("hidden");
  } else {
    badge.className = "badge badge-locked";
    badge.textContent = "Locked (SQLite Index Mode)";
    btnUnlock.classList.toggle("hidden", !desc.canUnlock);
    btnLock.classList.add("hidden");
  }
  $("btn-decrypt-snap-record").classList.toggle("hidden", !(desc.unlocked || !desc.isEncrypted));
}

/* ==================== OVERVIEW TAB ==================== */

function renderOverview(summary) {
  const desc = summary.descriptor;
  const rs = summary.remoteStorage;
  const li = desc.lastInfo || {};
  const retOutcome = li.lastRetentionOutcome || "unknown";
  const retBad = retOutcome.toLowerCase().includes("skip") || retOutcome.toLowerCase().includes("error");
  const treesSeq = summary.sqlite.sequences.trees || 0;

  $("overview-kpis").innerHTML = `
    <div class="kpi ${desc.localSsd.totalBytes > 5e9 ? "danger" : ""}">
      <div class="kpi-label">Local SSD Cache</div>
      <div class="kpi-value">${fmtBytes(desc.localSsd.totalBytes)}</div>
      <div class="kpi-sub">DB ${fmtBytes(desc.localSsd.dbBytes)} + Treepacks ${fmtBytes(desc.localSsd.treepacksBytes)}</div>
    </div>
    <div class="kpi ${rs.totalBytes > 3e12 ? "warn" : ""}">
      <div class="kpi-label">Remote Backup Size</div>
      <div class="kpi-value">${fmtBytes(rs.totalBytes)}</div>
      <div class="kpi-sub">${fmtNum(rs.unpackedBlobsCount)} unpacked + ${fmtNum(rs.packFilesCount)} packs</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Snapshots / Folders</div>
      <div class="kpi-value">${fmtNum(summary.records.total)} / ${fmtNum(summary.foldersCount)}</div>
      <div class="kpi-sub">${fmtDate(summary.records.firstTs).slice(0, 10)} → ${fmtDate(summary.records.lastTs).slice(0, 10)}</div>
    </div>
    <div class="kpi ${retBad ? "danger" : "good"}">
      <div class="kpi-label">Retention Status</div>
      <div class="kpi-value" style="font-size:15px;margin-top:8px">${esc(retOutcome)}</div>
      <div class="kpi-sub">Last applied: ${li.lastRetentionAppliedDate ? fmtDate(li.lastRetentionAppliedDate).slice(0, 10) : "—"}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Index Scale</div>
      <div class="kpi-value">${fmtNum(treesSeq)}</div>
      <div class="kpi-sub">trees seq • ${fmtNum(summary.sqlite.sequences.names || 0)} names • ${fmtNum(summary.sqlite.sequences.packed_blobs || 0)} packed</div>
    </div>
  `;

  // Remote storage bar + table
  const colors = ["#5b8cff", "#38bdf8", "#a78bfa", "#f5b942", "#3ddc97"];
  $("remote-total-pill").textContent = fmtBytes(rs.totalBytes);
  const segs = rs.breakdown
    .map((b, i) => {
      const pct = rs.totalBytes ? (100 * b.bytes) / rs.totalBytes : 0;
      return `<div class="stacked-seg" style="width:${pct.toFixed(2)}%;background:${colors[i % colors.length]}" title="${esc(b.bucket)}: ${fmtBytes(b.bytes)} (${pct.toFixed(1)}%)"></div>`;
    })
    .join("");

  $("remote-breakdown").innerHTML = `
    <div class="stacked-bar">${segs}</div>
    <table class="data-table">
      <thead><tr><th>Bucket</th><th class="num">Files</th><th class="num">Size</th><th class="num">Share</th></tr></thead>
      <tbody>
        ${rs.breakdown
          .map((b, i) => {
            const pct = rs.totalBytes ? ((100 * b.bytes) / rs.totalBytes).toFixed(1) : "0.0";
            return `<tr>
              <td><span style="display:inline-block;width:9px;height:9px;border-radius:2px;background:${colors[i % colors.length]};margin-right:7px"></span>${esc(b.bucket)}</td>
              <td class="num">${fmtNum(b.files)}</td>
              <td class="num"><strong>${fmtBytes(b.bytes)}</strong></td>
              <td class="num">${pct}%</td>
            </tr>`;
          })
          .join("")}
      </tbody>
    </table>
  `;

  // Local SSD bar + table
  const ssd = desc.localSsd;
  $("local-total-pill").textContent = fmtBytes(ssd.totalBytes);
  const localParts = [
    { name: "backupset.db (SQLite index)", bytes: ssd.dbBytes, color: "#ff5c72" },
    { name: "treepacks/ (cached directory trees)", bytes: ssd.treepacksBytes, color: "#f5b942" },
    { name: "backupfolders/ (cached records)", bytes: ssd.backupfoldersBytes, color: "#38bdf8" },
    { name: "SQLite WAL + SHM", bytes: ssd.walBytes, color: "#a78bfa" },
  ];
  const lsegs = localParts
    .map((p) => {
      const pct = ssd.totalBytes ? (100 * p.bytes) / ssd.totalBytes : 0;
      return `<div class="stacked-seg" style="width:${pct.toFixed(2)}%;background:${p.color}"></div>`;
    })
    .join("");
  $("local-breakdown").innerHTML = `
    <div class="stacked-bar">${lsegs}</div>
    <table class="data-table">
      <thead><tr><th>Component</th><th class="num">Size</th><th class="num">Share</th></tr></thead>
      <tbody>
        ${localParts
          .map((p) => {
            const pct = ssd.totalBytes ? ((100 * p.bytes) / ssd.totalBytes).toFixed(1) : "0.0";
            return `<tr>
              <td><span style="display:inline-block;width:9px;height:9px;border-radius:2px;background:${p.color};margin-right:7px"></span>${esc(p.name)}</td>
              <td class="num"><strong>${fmtBytes(p.bytes)}</strong></td>
              <td class="num">${pct}%</td>
            </tr>`;
          })
          .join("")}
      </tbody>
    </table>
    <div class="muted small" style="margin-top:8px">
      SQLite freelist pages: <strong>${fmtNum(summary.sqlite.freelistCount)}</strong> (${fmtBytes(summary.sqlite.freelistBytes)}) — ${
        summary.sqlite.freelistCount === 0
          ? "0% free space; the DB is genuinely packed with live rows (VACUUM alone won't shrink it until snapshots/folders are pruned)."
          : "Reclaimable via VACUUM / DB rebuild."
      }
    </div>
  `;

  // Active errors from recent logs
  const logs = summary.logs;
  const errEl = $("errors-content");
  const copyBtn = $("btn-copy-excludes");
  if (!logs || !logs.topErrors || logs.topErrors.length === 0) {
    errEl.innerHTML = `<div class="muted">No recent backup errors found in the latest 60 log files for this plan.</div>`;
    copyBtn.classList.add("hidden");
  } else {
    copyBtn.classList.remove("hidden");
    copyBtn.onclick = () => {
      const rules = logs.topErrors.map((e) => e.path).join("\n");
      navigator.clipboard?.writeText(rules);
      copyBtn.textContent = "Copied!";
      setTimeout(() => (copyBtn.textContent = "Copy Exclude Paths"), 1800);
    };
    errEl.innerHTML = `
      <div class="small" style="margin-bottom:10px">
        <span class="pill pill-red">${logs.rescanCount} of ${logs.recentRuns.length} recent runs forced a FULL FOLDER RESCAN</span>
        <span class="muted" style="margin-left:8px">Every run with file errors triggers <code>skippedBackupErrors</code> (blocking retention/pruning) AND forces Arq to rescan every folder on the next run.</span>
      </div>
      <table class="data-table">
        <thead><tr><th>Error Path</th><th class="num">Recent Hits</th><th>Error</th></tr></thead>
        <tbody>
          ${logs.topErrors
            .slice(0, 20)
            .map(
              (e) => `<tr>
                <td class="path-cell">${esc(e.path)}</td>
                <td class="num"><span class="pill pill-red">${e.count}</span></td>
                <td class="muted small">${esc(e.sampleMessage.slice(-80))}</td>
              </tr>`
            )
            .join("")}
        </tbody>
      </table>
    `;
  }
}

/* ==================== DBSTAT ANATOMY ==================== */

async function runDbstat(refresh = false) {
  await runJob("dbstat", { refresh }, $("dbstat-content"), renderDbstat);
}

function renderDbstat(res) {
  const el = $("dbstat-content");
  if (res.unavailable) {
    el.innerHTML = `<span class="muted">${esc(res.unavailable)}</span>`;
    return;
  }
  const total = res.totalBytes || 1;
  el.innerHTML = `
    <div class="muted small" style="margin-bottom:8px">
      Analyzed in ${res.elapsedSec}s • Total DB pages: <strong>${fmtBytes(res.totalBytes)}</strong> • Internal B-tree slack/unused: <strong>${fmtBytes(res.totalUnusedBytes)}</strong> (${((100 * res.totalUnusedBytes) / total).toFixed(1)}%)
    </div>
    <table class="data-table">
      <thead><tr><th>Table (incl. Indexes)</th><th class="num">Total</th><th class="bar-col">Share</th><th class="num">Table Data</th><th class="num">Indexes</th><th class="num">Unused Slack</th></tr></thead>
      <tbody>
        ${res.byTable
          .map((t) => {
            const pct = (100 * t.totalBytes) / total;
            return `<tr>
              <td class="mono"><strong>${esc(t.tableName)}</strong></td>
              <td class="num"><strong>${fmtBytes(t.totalBytes)}</strong></td>
              <td><div class="mini-bar-wrap"><div class="mini-bar" style="width:${pct.toFixed(1)}%"></div></div> <span class="small muted">${pct.toFixed(1)}%</span></td>
              <td class="num">${fmtBytes(t.tableBytes)}</td>
              <td class="num">${fmtBytes(t.indexBytes)}</td>
              <td class="num muted">${fmtBytes(t.unusedBytes)}</td>
            </tr>`;
          })
          .join("")}
      </tbody>
    </table>
  `;
}

/* ==================== FILE BROWSER TAB ==================== */

function folderDisplayLabel(f) {
  const base = f.localPath || f.name || f.folderUUID.slice(0, 12);
  const prev = !f.localPath && f.rootPreview?.length ? ` [${f.rootPreview.slice(0, 3).join(", ")}]` : "";
  return `${base}${prev} — ${f.recordCount} snaps, max ${fmtBytes(f.maxItemSize)}`;
}

async function initBrowserSelectors(summary) {
  const fSel = $("browser-folder-select");
  const rSel = $("retention-folder-select");
  const opts = summary.folders
    .map((f) => `<option value="${esc(f.folderUUID)}">${esc(folderDisplayLabel(f))}</option>`)
    .join("");
  fSel.innerHTML = opts;
  rSel.innerHTML = opts;

  if (summary.folders.length > 0) {
    state.browser.folderUUID = summary.folders[0].folderUUID;
    await loadBrowserSnapshots(summary.folders[0].folderUUID);
  }
}

function snapshotOption(s, i) {
  return `<option value="${i}">${fmtDate(s.dateCreated)} • ${fmtBytes(s.itemSize)} • ${fmtNum(s.containedFilesCount)} files${s.isComplete ? "" : " (incomplete)"}</option>`;
}

function renderSnapshotSelect(selectedIdx) {
  const snaps = state.browser.snapshots;
  const more = state.browser.snapshotsTotal - snaps.length;
  $("browser-snapshot-select").innerHTML =
    snaps.map(snapshotOption).join("") +
    (more > 0 ? `<option value="more">Load ${fmtNum(Math.min(more, SNAPSHOT_PAGE))} more of ${fmtNum(more)} older snapshots…</option>` : "");
  $("browser-snapshot-select").value = String(selectedIdx);
}

/* Snapshots come in pages, newest first; older ones are appended on request. */
async function loadBrowserSnapshots(folderUUID, append = false) {
  const setId = state.currentSetId;
  const selection = state.selection;
  const offset = append ? state.browser.snapshots.length : 0;
  const data = await api(
    `/api/sets/${encSetId(setId)}/snapshots?folder_uuid=${encodeURIComponent(folderUUID)}&offset=${offset}&limit=${SNAPSHOT_PAGE}`
  );
  if (!isCurrent(setId, selection)) return;
  state.browser.snapshots = append ? state.browser.snapshots.concat(data.snapshots) : data.snapshots;
  state.browser.snapshotsTotal = data.total;
  if (append) {
    renderSnapshotSelect(offset);
    await selectBrowserSnapshot(offset);
  } else {
    renderSnapshotSelect(0);
    if (data.snapshots.length > 0) await selectBrowserSnapshot(0);
  }
}

async function selectBrowserSnapshot(idx) {
  const snap = state.browser.snapshots[idx];
  if (!snap || !snap.rootTreeId) return;
  state.browser.record = snap;
  const f = state.currentSummary?.folders.find((x) => x.folderUUID === snap.folderUUID);
  const rootLabel = f?.localPath || "/";
  state.browser.stack = [{ name: rootLabel, treeId: snap.rootTreeId }];
  closeFileInspector();
  await loadTreeView(snap.rootTreeId, false, 0);
}

/* One page of a directory, in name order (largest first within the page). */
async function loadTreeView(treeId, computeSizes = false, offset = 0) {
  const setId = state.currentSetId;
  const selection = state.selection;
  $("browser-tbody").innerHTML = `<tr><td colspan="6" class="muted pad">${computeSizes ? "Walking SQLite subtrees to compute folder stored bytes..." : "Loading directory..."}</td></tr>`;
  renderBreadcrumbs();
  try {
    const data = await api(
      `/api/sets/${encSetId(setId)}/browse?tree_id=${treeId}&compute_sizes=${computeSizes ? 1 : 0}&offset=${offset}&limit=${BROWSE_PAGE}`
    );
    if (!isCurrent(setId, selection)) return;
    state.browser.lastItems = data.items;
    state.browser.decrypted = data.decrypted;
    state.browser.page = { offset: data.offset, limit: data.limit, total: data.total, treeId };
    const last = Math.min(data.offset + data.itemCount, data.total);
    const paged = data.total > data.limit;
    $("browser-meta-bar").innerHTML = `
      <span>tree_id <code>${data.treeId}</code> • ${
        paged ? `entries ${fmtNum(data.offset + 1)}–${fmtNum(last)} of ${fmtNum(data.total)} (name order; filter applies to this page)` : `${fmtNum(data.total)} entries`
      } • loaded in ${data.elapsedSec}s
      ${paged ? `<button class="btn btn-small btn-secondary" id="btn-page-prev" ${data.offset === 0 ? "disabled" : ""}>‹ Prev</button>
        <button class="btn btn-small btn-secondary" id="btn-page-next" ${last >= data.total ? "disabled" : ""}>Next ›</button>` : ""}</span>
      <span>${
        data.decrypted
          ? `<span class="pill pill-green">Decrypted Tree v${data.treeVersion} (exact itemSize)</span>`
          : `<span class="pill pill-muted">SQLite Index (unlock or click "Calc Folder Sizes" for dir sizes)</span>`
      }</span>
    `;
    $("btn-page-prev")?.addEventListener("click", () =>
      loadTreeView(treeId, computeSizes, Math.max(0, data.offset - data.limit))
    );
    $("btn-page-next")?.addEventListener("click", () =>
      loadTreeView(treeId, computeSizes, data.offset + data.limit)
    );
    renderBrowserTable();
  } catch (err) {
    if (isCurrent(setId, selection)) {
      $("browser-tbody").innerHTML = `<tr><td colspan="6" class="error-text pad">${esc(err.message)}</td></tr>`;
    }
  }
}

function renderBreadcrumbs() {
  const el = $("browser-breadcrumbs");
  el.innerHTML = state.browser.stack
    .map((node, i) => {
      const isLast = i === state.browser.stack.length - 1;
      return `${i > 0 ? '<span class="muted">/</span>' : ""}<span class="crumb ${isLast ? "current" : ""}" data-idx="${i}">${esc(node.name)}</span>`;
    })
    .join("");
  el.querySelectorAll(".crumb:not(.current)").forEach((n) => {
    n.addEventListener("click", () => {
      const idx = Number(n.dataset.idx);
      state.browser.stack = state.browser.stack.slice(0, idx + 1);
      closeFileInspector();
      loadTreeView(state.browser.stack[idx].treeId, false);
    });
  });
}

function renderBrowserTable() {
  const filter = ($("browser-filter").value || "").trim().toLowerCase();
  const items = state.browser.lastItems.filter((it) => !filter || it.name.toLowerCase().includes(filter));
  const maxSz = maxOf(items, (it) => (it.itemSize !== null ? it.itemSize : it.storedBytes || 0), 1);

  if (!items.length) {
    $("browser-tbody").innerHTML = `<tr><td colspan="6" class="muted pad">Empty directory or no matches.</td></tr>`;
    return;
  }

  $("browser-tbody").innerHTML = items
    .map((it, idx) => {
      const sz = it.itemSize !== null ? it.itemSize : it.storedBytes;
      const pct = sz !== null ? (100 * sz) / maxSz : 0;
      const icon = it.isDir ? "📁" : "📄";
      const delTag = it.deleted ? ` <span class="pill pill-red">deleted</span>` : "";
      const truncTag = it.truncated ? ` <span class="pill pill-amber">&gt;80k trees</span>` : "";
      const filesCol = it.isDir
        ? it.containedFilesCount !== null
          ? `${fmtNum(it.containedFilesCount)} files`
          : "—"
        : `${fmtNum(it.chunks)} chunks`;
      const modCol = it.mtimeSec ? fmtDate(it.mtimeSec).slice(0, 16) : it.sizeSource;
      return `
        <tr class="clickable" data-idx="${idx}">
          <td class="mono">${icon} ${esc(it.name)}${delTag}${truncTag}</td>
          <td class="num"><strong>${fmtBytes(sz)}</strong></td>
          <td>${sz !== null ? `<div class="mini-bar-wrap"><div class="mini-bar" style="width:${pct.toFixed(1)}%"></div></div>` : ""}</td>
          <td class="num muted">${filesCol}</td>
          <td class="num muted">${it.xattrsBytes ? fmtBytes(it.xattrsBytes) : "—"}</td>
          <td class="muted small">${esc(modCol)}</td>
        </tr>
      `;
    })
    .join("");

  $("browser-tbody").querySelectorAll("tr.clickable").forEach((tr) => {
    tr.addEventListener("click", () => {
      const it = items[Number(tr.dataset.idx)];
      if (it.isDir && it.treeId !== null) {
        state.browser.stack.push({ name: it.name, treeId: it.treeId });
        closeFileInspector();
        loadTreeView(it.treeId, false);
      } else {
        openFileInspector(it.name);
      }
    });
  });
}

async function openFileInspector(filename) {
  const curTree = state.browser.stack[state.browser.stack.length - 1];
  if (!curTree) return;
  const split = document.querySelector(".browser-split");
  const panel = $("file-inspector");
  split.classList.add("with-inspector");
  panel.classList.remove("hidden");
  $("fi-title").textContent = filename;
  $("fi-body").innerHTML = `<div class="muted">Loading blob chunks...</div>`;

  try {
    const d = await api(
      `/api/sets/${encSetId(state.currentSetId)}/file?tree_id=${curTree.treeId}&name=${encodeURIComponent(filename)}`
    );
    const desc = state.currentSummary?.descriptor;
    const unlocked = state.currentSummary?.unlocked || (desc && !desc.isEncrypted);
    const fileQuery = `tree_id=${curTree.treeId}&name=${encodeURIComponent(filename)}`;
    const nodeHtml = d.decryptedNode
      ? `<div class="small" style="margin-bottom:10px">
          <div>Uncompressed size: <strong>${fmtBytes(d.decryptedNode.itemSize)}</strong></div>
          <div>Modified: ${fmtDate(d.decryptedNode.mtimeSec)} • Mode: <code>${d.decryptedNode.macStMode.toString(8)}</code></div>
          <div>Owner: ${esc(d.decryptedNode.username || "—")}:${esc(d.decryptedNode.groupName || "—")} • Sparse: ${d.decryptedNode.isSparse ? "Yes" : "No"}</div>
        </div>`
      : "";

    $("fi-body").innerHTML = `
      ${nodeHtml}
      <div class="small" style="margin-bottom:10px">
        Stored across <strong>${fmtNum(d.chunksCount)}</strong> blob chunks totaling <strong>${fmtBytes(d.storedBytes)}</strong>
      </div>
      <div style="margin-bottom:12px">
        <button id="btn-preview-file" class="btn btn-primary btn-small" ${unlocked ? "" : "disabled"}>
          ${unlocked ? "Decrypt & Preview Content (first 64 KB)" : "Unlock Backup Set to Decrypt & Preview"}
        </button>
        ${unlocked ? `<button id="btn-download-file" class="btn btn-secondary btn-small">Download</button>` : ""}
      </div>
      <div id="fi-preview"></div>
      <h4 style="margin:12px 0 6px;font-size:12px;text-transform:uppercase;color:var(--muted)">Blob Locations</h4>
      <table class="data-table">
        <thead><tr><th>#</th><th>Type</th><th class="num">Offset</th><th class="num">Length</th></tr></thead>
        <tbody>
          ${d.chunks
            .slice(0, 40)
            .map(
              (c) => `<tr>
                <td class="num">${c.blobIndex}</td>
                <td class="small">${c.isLargePack ? "largepack" : c.isPacked ? "pack" : "unpacked"}</td>
                <td class="num mono">${fmtNum(c.offset)}</td>
                <td class="num">${fmtBytes(c.length)}</td>
              </tr>`
            )
            .join("")}
        </tbody>
      </table>
      ${d.chunksCount > 40 ? `<div class="muted small pad">Showing first 40 of ${fmtNum(d.chunksCount)} chunks</div>` : ""}
    `;

    const pBtn = $("btn-preview-file");
    if (pBtn && unlocked) {
      pBtn.addEventListener("click", async () => {
        $("fi-preview").innerHTML = `<div class="muted small">Fetching &amp; decrypting blob...</div>`;
        try {
          const p = await api(
            `/api/sets/${encSetId(state.currentSetId)}/file/preview?${fileQuery}`
          );
          if (p.size === 0) {
            $("fi-preview").innerHTML = `<div class="muted small">Empty file (0 bytes).</div>`;
          } else if (p.isText) {
            $("fi-preview").innerHTML = `<pre class="code-box" style="max-height:260px">${esc(p.text)}</pre>`;
          } else {
            $("fi-preview").innerHTML = `<div class="muted small">Binary file (${fmtBytes(p.bytesRead)} read). First 2 KB hex:</div><pre class="code-box" style="max-height:220px">${esc(p.hex)}</pre>`;
          }
        } catch (err) {
          $("fi-preview").innerHTML = `<div class="error-text">${esc(err.message)}</div>`;
        }
      });
    }
    $("btn-download-file")?.addEventListener("click", async () => {
      try {
        // A browser download cannot send the session token, so the API issues a
        // short-lived single-use URL first.
        const ticket = await postJson(`/api/sets/${encSetId(state.currentSetId)}/file/download-ticket`, {
          treeId: curTree.treeId,
          name: filename,
        });
        const link = document.createElement("a");
        link.href = ticket.url;
        link.download = filename;
        document.body.appendChild(link);
        link.click();
        link.remove();
      } catch (err) {
        $("fi-preview").innerHTML = `<div class="error-text">Download failed: ${esc(err.message)}</div>`;
      }
    });
  } catch (err) {
    $("fi-body").innerHTML = `<div class="error-text">${esc(err.message)}</div>`;
  }
}

function closeFileInspector() {
  document.querySelector(".browser-split").classList.remove("with-inspector");
  $("file-inspector").classList.add("hidden");
}

/* ==================== BLOAT & WASTE DETECTIVE TAB ==================== */

async function runUnpackedAudit(refresh = false) {
  const stEl = $("unpacked-status");
  await runJob("unpacked", { refresh }, stEl, (result) => {
    state.unpackedAudit = result;
    stEl.innerHTML = `<div class="muted small">Completed in ${result.elapsedSec}s (cached for instant reload; "Re-run Fresh" recomputes)</div>`;
    $("btn-refresh-unpacked").classList.remove("hidden");
    renderUnpackedAudit(result);
    renderFoldersAudit(state.currentSummary, result.byFolder);
  });
}

function renderUnpackedAudit(res) {
  const t = res.totals;
  const ghostPct = t.unpackedBlobsBytes ? ((100 * t.historicalOnlyBytes) / t.unpackedBlobsBytes).toFixed(1) : "0";
  $("unpacked-kpis").innerHTML = `
    <div class="kpi">
      <div class="kpi-label">Total Unpacked Blobs</div>
      <div class="kpi-value">${fmtBytes(t.unpackedBlobsBytes)}</div>
      <div class="kpi-sub">${fmtNum(t.unpackedBlobsCount)} blobs across ${fmtNum(t.uniqueFilePaths)} paths</div>
    </div>
    <div class="kpi good">
      <div class="kpi-label">Live (In Latest Snapshot)</div>
      <div class="kpi-value">${fmtBytes(t.liveBytes)}</div>
      <div class="kpi-sub">${fmtNum(t.liveBlobsCount)} blobs currently active</div>
    </div>
    <div class="kpi danger">
      <div class="kpi-label">Historical-Only ("Ghost")</div>
      <div class="kpi-value">${fmtBytes(t.historicalOnlyBytes)}</div>
      <div class="kpi-sub">${ghostPct}% of unpacked storage is NOT in latest snapshot!</div>
    </div>
    <div class="kpi ${t.orphanBytes > 0 ? "warn" : ""}">
      <div class="kpi-label">Orphan Unpacked Blobs</div>
      <div class="kpi-value">${fmtBytes(t.orphanBytes)}</div>
      <div class="kpi-sub">${fmtNum(t.orphanBlobsCount)} blobs with 0 tree refs</div>
    </div>
    <div class="kpi ${t.xattrsBytes > 1e9 ? "warn" : ""}">
      <div class="kpi-label">Large xattrs Bloat</div>
      <div class="kpi-value">${fmtBytes(t.xattrsBytes)}</div>
      <div class="kpi-sub">${fmtNum(t.xattrsBlobsCount)} unpacked /xattrs blobs</div>
    </div>
  `;

  $("unpacked-results").classList.remove("hidden");
  renderDirsByDepth();
  renderGhostDirs(res.topGhostDirs);
  renderChurnFiles(res.topFilesChurn);
  renderTopFiles();
}

function renderDirsByDepth() {
  if (!state.unpackedAudit) return;
  const rows = state.unpackedAudit.dirsByDepth[state.unpackedDepth] || [];
  const maxB = maxOf(rows, (r) => r.totalBytes, 1);
  $("dirs-depth-table").innerHTML = `
    <table class="data-table">
      <thead><tr><th>Directory Path</th><th class="num">Total Unpacked</th><th class="bar-col">Live vs Ghost</th><th class="num">Live</th><th class="num">Ghost / Old</th><th class="num">Blobs</th></tr></thead>
      <tbody>
        ${rows
          .slice(0, 35)
          .map((r) => {
            const liveW = (100 * r.liveBytes) / maxB;
            const ghostW = (100 * r.historicalBytes) / maxB;
            return `<tr>
              <td class="path-cell">${esc(r.path)}</td>
              <td class="num"><strong>${fmtBytes(r.totalBytes)}</strong></td>
              <td><div class="mini-bar-wrap"><div class="mini-bar live" style="width:${liveW.toFixed(1)}%"></div><div class="mini-bar ghost" style="width:${ghostW.toFixed(1)}%"></div></div></td>
              <td class="num" style="color:var(--green)">${fmtBytes(r.liveBytes)}</td>
              <td class="num" style="color:var(--red)">${fmtBytes(r.historicalBytes)}</td>
              <td class="num muted">${fmtNum(r.uniqueBlobs)}</td>
            </tr>`;
          })
          .join("")}
      </tbody>
    </table>
  `;
}

function renderGhostDirs(rows) {
  $("ghost-dirs-table").innerHTML = `
    <table class="data-table">
      <thead><tr><th>Directory</th><th class="num">Ghost Bytes</th><th class="num">Live Now</th></tr></thead>
      <tbody>
        ${rows
          .slice(0, 25)
          .map(
            (r) => `<tr>
              <td class="path-cell">${esc(r.path)}</td>
              <td class="num" style="color:var(--red)"><strong>${fmtBytes(r.historicalBytes)}</strong></td>
              <td class="num muted">${fmtBytes(r.liveBytes)}</td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>
  `;
}

function renderChurnFiles(rows) {
  $("churn-files-table").innerHTML = `
    <table class="data-table">
      <thead><tr><th>File Path</th><th class="num">Old Versions</th><th class="num">Total</th><th class="num">Rev#</th></tr></thead>
      <tbody>
        ${rows
          .slice(0, 25)
          .map(
            (r) => `<tr>
              <td class="path-cell">${esc(r.path)}</td>
              <td class="num" style="color:var(--amber)"><strong>${fmtBytes(r.historicalBytes)}</strong></td>
              <td class="num">${fmtBytes(r.totalBytes)}</td>
              <td class="num muted">${fmtNum(r.treeVersions)}</td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>
  `;
}

function renderTopFiles() {
  if (!state.unpackedAudit) return;
  const rows =
    state.unpackedFileMode === "ghost"
      ? state.unpackedAudit.topFilesGhost
      : state.unpackedAudit.topFilesTotal;
  $("top-files-table").innerHTML = `
    <table class="data-table">
      <thead><tr><th>File Path</th><th class="num">Total Stored</th><th class="num">Live</th><th class="num">Historical / Ghost</th><th class="num">Unique Blobs</th><th class="num">Tree Vers</th></tr></thead>
      <tbody>
        ${rows
          .slice(0, 50)
          .map(
            (r) => `<tr>
              <td class="path-cell">${esc(r.path)}</td>
              <td class="num"><strong>${fmtBytes(r.totalBytes)}</strong></td>
              <td class="num" style="color:var(--green)">${fmtBytes(r.liveBytes)}</td>
              <td class="num" style="color:var(--red)">${fmtBytes(r.historicalBytes)}</td>
              <td class="num muted">${fmtNum(r.uniqueBlobs)}</td>
              <td class="num muted">${fmtNum(r.treeVersions)}</td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>
  `;
}

function renderFoldersAudit(summary, byFolder = null) {
  if (!summary) return;
  $("folders-audit-table").innerHTML = `
    <table class="data-table">
      <thead>
        <tr>
          <th>Backup Folder (Path or Root Preview)</th>
          <th class="num">Snapshots</th>
          <th>Date Range</th>
          <th class="num">Max Snapshot Size</th>
          <th class="num">Max Files</th>
          ${byFolder ? '<th class="num">Unpacked Total</th><th class="num">Unpacked Ghost</th>' : ""}
        </tr>
      </thead>
      <tbody>
        ${summary.folders
          .map((f) => {
            const label = f.localPath
              ? `<strong>${esc(f.localPath)}</strong> <span class="muted small">(${esc(f.name || "")})</span>`
              : `<span class="mono">${esc(f.folderUUID.slice(0, 12))}…</span> <span class="muted small">${esc((f.rootPreview || []).join(", "))}</span>`;
            const bf = byFolder ? byFolder[f.folderUUID] : null;
            return `<tr>
              <td>${label}</td>
              <td class="num">${fmtNum(f.recordCount)}</td>
              <td class="small muted">${fmtDate(f.firstTs).slice(0, 10)} → ${fmtDate(f.lastTs).slice(0, 10)}</td>
              <td class="num"><strong>${fmtBytes(f.maxItemSize)}</strong></td>
              <td class="num muted">${fmtNum(f.maxFiles)}</td>
              ${
                byFolder
                  ? `<td class="num">${bf ? fmtBytes(bf.totalBytes) : "—"}</td><td class="num" style="color:var(--red)">${bf ? fmtBytes(bf.historicalBytes) : "—"}</td>`
                  : ""
              }
            </tr>`;
          })
          .join("")}
      </tbody>
    </table>
  `;
}

/* ==================== RETENTION & TREE BLOAT TAB ==================== */

async function runRetentionAudit(refresh = false) {
  const folderUuid = $("retention-folder-select").value || null;
  const stEl = $("retention-status");
  await runJob("retention", { refresh, folderUuid }, stEl, (result) => {
    state.retentionAudit = result;
    stEl.innerHTML = `<div class="muted small">Completed in ${result.elapsedSec}s • ${fmtNum(result.folderReachableTrees)} reachable trees out of ${fmtNum(result.totalDbTrees)} total DB trees</div>`;
    renderRetentionAudit(result);
  });
}

function renderRetentionAudit(res) {
  $("retention-results").classList.remove("hidden");
  const curve = res.retentionCurve;
  $("retention-summary-pill").textContent = `${curve.length} snapshots • ${fmtBytes(res.folderReachableUnpackedBytes)} unpacked`;
  const others = res.otherFoldersInSet || 0;
  const boundNote = others > 0
    ? `Upper bound: ${others} other backup folder${others === 1 ? "" : "s"} in this set may still reference some of these objects, which would then not be freed.`
    : "Only this folder's snapshots were checked; no other folders were found in this set.";

  const slider = $("sim-slider");
  slider.min = 0;
  slider.max = Math.max(0, curve.length - 1);
  slider.value = Math.max(0, curve.length - 1);

  const updateSim = () => {
    const idx = Number(slider.value);
    const snap = curve[idx];
    if (!snap) return;
    $("sim-cutoff-date").textContent = fmtDate(snap.dateCreated).slice(0, 10);
    $("sim-prune-count").textContent = String(idx);
    const freed = snap.ifPrunedOlderThanThis;
    const pctBytes = res.folderReachableUnpackedBytes
      ? ((100 * freed.unpackedBytesFreed) / res.folderReachableUnpackedBytes).toFixed(1)
      : "0";
    const pctTrees = res.folderReachableTrees
      ? ((100 * freed.treesFreed) / res.folderReachableTrees).toFixed(1)
      : "0";
    $("sim-kpis").innerHTML = `
      <div class="kpi good">
        <div class="kpi-label">Unpacked Bytes No Longer Referenced by This Folder${others > 0 ? " (at most)" : ""}</div>
        <div class="kpi-value">${fmtBytes(freed.unpackedBytesFreed)}</div>
        <div class="kpi-sub">${pctBytes}% of this folder's unpacked blobs</div>
      </div>
      <div class="kpi good">
        <div class="kpi-label">Tree Rows No Longer Referenced by This Folder${others > 0 ? " (at most)" : ""}</div>
        <div class="kpi-value">${fmtNum(freed.treesFreed)}</div>
        <div class="kpi-sub">${pctTrees}% of this folder's reachable trees</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Snapshots Kept</div>
        <div class="kpi-value">${curve.length - idx}</div>
        <div class="kpi-sub">Cutoff snapshot size: ${fmtBytes(snap.itemSize)}</div>
      </div>
      <div class="muted small" style="grid-column:1/-1">${esc(boundNote)}</div>
    `;
  };
  slider.oninput = updateSim;
  updateSim();

  // Simple SVG chart of itemSize + cumulative freed bytes
  if (curve.length > 1) {
    const W = 820, H = 180, P = 24;
    const maxSz = maxOf(curve, (c) => Math.max(c.itemSize, c.ifPrunedOlderThanThis.unpackedBytesFreed), 1);
    const ptsSize = curve
      .map((c, i) => {
        const x = P + (i * (W - 2 * P)) / (curve.length - 1);
        const y = H - P - (c.itemSize / maxSz) * (H - 2 * P);
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
    const ptsFreed = curve
      .map((c, i) => {
        const x = P + (i * (W - 2 * P)) / (curve.length - 1);
        const y = H - P - (c.ifPrunedOlderThanThis.unpackedBytesFreed / maxSz) * (H - 2 * P);
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
    $("retention-chart").innerHTML = `
      <svg viewBox="0 0 ${W} ${H}" style="width:100%;max-height:190px;background:#0f1117;border-radius:8px;border:1px solid var(--border)">
        <polyline fill="none" stroke="#5b8cff" stroke-width="2" points="${ptsSize}" />
        <polyline fill="none" stroke="#3ddc97" stroke-width="2" stroke-dasharray="4,3" points="${ptsFreed}" />
        <text x="${P}" y="15" fill="#5b8cff" font-size="11">■ Snapshot Logical Size (max ${fmtBytes(maxSz)})</text>
        <text x="${P + 260}" y="15" fill="#3ddc97" font-size="11">--- Unpacked Bytes No Longer Referenced if Pruning Older Snapshots</text>
        <text x="${P}" y="${H - 6}" fill="#8b95ad" font-size="10">${fmtDate(curve[0].dateCreated).slice(0, 10)}</text>
        <text x="${W - 88}" y="${H - 6}" fill="#8b95ad" font-size="10">${fmtDate(curve[curve.length - 1].dateCreated).slice(0, 10)}</text>
      </svg>
    `;
  }

  // Top tree-churn dirs
  $("tree-churn-table").innerHTML = `
    <table class="data-table">
      <thead><tr><th>Directory Path</th><th class="num">Depth</th><th class="num">Dir Revisions</th><th class="num">Distinct Subtree Nodes (to depth 4)</th></tr></thead>
      <tbody>
        ${res.topTreeChurnDirs
          .slice(0, 35)
          .map(
            (d) => `<tr>
              <td class="path-cell">${esc(d.path)}</td>
              <td class="num muted">${d.depth}</td>
              <td class="num">${fmtNum(d.dirRevisions)}</td>
              <td class="num"><strong>${fmtNum(d.subtreeTreeNodesToDepth4)}</strong></td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>
  `;

  // Per-snapshot table (newest first)
  $("snapshots-detail-table").innerHTML = `
    <table class="data-table">
      <thead><tr><th>Date</th><th class="num">Logical Size</th><th class="num">Files</th><th class="num">Unique Trees (vs newer)</th><th class="num">Unique Unpacked (vs newer)</th><th class="num">Unreferenced by Folder if Prune Older</th></tr></thead>
      <tbody>
        ${[...curve]
          .reverse()
          .map(
            (s) => `<tr>
              <td class="mono">${fmtDate(s.dateCreated)}</td>
              <td class="num">${fmtBytes(s.itemSize)}</td>
              <td class="num muted">${fmtNum(s.containedFilesCount)}</td>
              <td class="num">${fmtNum(s.newUniqueTreesVsNewer)}</td>
              <td class="num" style="color:var(--amber)">${fmtBytes(s.newUnpackedBytesVsNewer)}</td>
              <td class="num" style="color:var(--green)"><strong>${fmtBytes(s.ifPrunedOlderThanThis.unpackedBytesFreed)}</strong></td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>
  `;
}

/* ==================== REMOTE & LEGACY TAB ==================== */

async function loadRemote(refresh = false) {
  await inspectRemote(refresh);
  renderLocalLegacy();
}

async function inspectRemote(refresh) {
  const remote = state.remote;
  $("remote-label").textContent = remote && remote.configured ? remote.label : "";
  if (!remote || !remote.configured) {
    state.remoteData = { ok: false, configured: false };
    $("remote-content").innerHTML = `<div class="muted">No remote storage is configured. Set <code>[remote]</code> in <code>arq-browser.local.toml</code> (or <code>ARQ_BROWSER_SSH_HOST</code> and <code>ARQ_BROWSER_SSH_ROOT</code>) to inspect it read-only over SSH.</div>`;
    return;
  }
  $("remote-content").innerHTML = `<div class="muted">Inspecting ${esc(remote.label)} over SSH...</div>`;
  try {
    // Viewing shows the last inspection; running SSH is an explicit JSON POST.
    let d = refresh ? null : await api("/api/remote");
    if (!d || d.inspected === false) d = await postJson("/api/remote/refresh");
    state.remoteData = d;
    if (!d.ok) {
      $("remote-content").innerHTML = `<div class="error-text">Could not inspect remote storage: ${esc(d.error)}</div>`;
    } else {
      const df = d.df;
      const dfHtml = df
        ? `<div class="kpi-grid">
            <div class="kpi"><div class="kpi-label">Volume (${esc(df.filesystem)})</div><div class="kpi-value">${fmtBytes(df.totalBytes)}</div><div class="kpi-sub">Mounted at ${esc(df.mount)}</div></div>
            <div class="kpi warn"><div class="kpi-label">Used</div><div class="kpi-value">${fmtBytes(df.usedBytes)}</div><div class="kpi-sub">${esc(df.usePct)} full</div></div>
            <div class="kpi"><div class="kpi-label">Available</div><div class="kpi-value">${fmtBytes(df.availBytes)}</div></div>
            <div class="kpi"><div class="kpi-label">Orphan /temp Files</div><div class="kpi-value">${fmtNum(d.tempFiles)}</div><div class="kpi-sub">${fmtBytes(d.tempBytes)}</div></div>
          </div>`
        : "";
      const activeUUIDs = new Set(state.sets.filter((s) => s.active).map((s) => s.planUUID));
      $("remote-content").innerHTML = `
        ${dfHtml}
        <table class="data-table">
          <thead><tr><th>Backup Set UUID</th><th>Plan Name</th><th>Computer</th><th>Format</th><th class="num">Folders</th><th>Last Modified</th><th>Status</th></tr></thead>
          <tbody>
            ${d.sets
              .map((s) => {
                const isAct = activeUUIDs.has(s.uuid);
                const fmt = s.hasArq5Objects ? "Arq 5 → 7 migrated" : "Arq 7";
                return `<tr>
                  <td class="mono">${esc(s.uuid)}</td>
                  <td><strong>${esc(s.config?.backupName || "—")}</strong></td>
                  <td>${esc(s.config?.computerName || "—")}</td>
                  <td class="small muted">${fmt} (chunker v${s.config?.chunkerVersion ?? "?"})</td>
                  <td class="num">${s.backupFoldersCount}</td>
                  <td class="small muted">${fmtDate(s.mtime).slice(0, 10)}</td>
                  <td>${isAct ? '<span class="pill pill-green">Active on this Mac</span>' : '<span class="pill pill-amber">Legacy / Inactive on this Mac</span>'}</td>
                </tr>`;
              })
              .join("")}
          </tbody>
        </table>
      `;
    }
  } catch (err) {
    $("remote-content").innerHTML = `<div class="error-text">${esc(err.message)}</div>`;
  }
}

function renderLocalLegacy() {
  const stale = state.sets.filter((s) => !s.active && s.sourceKind !== "custom");
  const sys = state.system || {};
  $("legacy-local-content").innerHTML = `
    <table class="data-table">
      <thead><tr><th>Local Item</th><th>Path</th><th class="num">SSD Footprint</th><th>Notes</th></tr></thead>
      <tbody>
        ${stale
          .map(
            (s) => `<tr>
              <td><strong>${esc(s.name)}</strong></td>
              <td class="path-cell">${esc(s.filesRoot || s.dbPath || "")}</td>
              <td class="num">${fmtBytes(s.localSsd.totalBytes)}</td>
              <td class="muted small">Inactive local cache (${esc(s.sourceKind)})</td>
            </tr>`
          )
          .join("")}
        <tr>
          <td><strong>ArqAgent Backup Logs</strong></td>
          <td class="path-cell">${esc((sys.arqAgentDir || "") + "/logs")}</td>
          <td class="num">${fmtBytes(sys.logsDirBytes || 0)}</td>
          <td class="muted small">${fmtNum(sys.logsBackupCount || 0)} individual log files</td>
        </tr>
        <tr>
          <td><strong>Legacy Arq 6 App Data</strong></td>
          <td class="path-cell">~/Library/Application Support/Arq 6</td>
          <td class="num">${fmtBytes(sys.legacyArq6AppBytes || 0)}</td>
          <td class="muted small">Left behind by Arq 6</td>
        </tr>
      </tbody>
    </table>
  `;
}

/* ==================== DECRYPT INSPECTOR TAB ==================== */

function renderInspector(summary) {
  const desc = summary.descriptor;
  const el = $("inspector-content");
  el.innerHTML = `
    <div style="margin-bottom:14px;display:flex;gap:10px;align-items:center">
      ${
        desc.unlocked || !desc.isEncrypted
          ? `<span class="badge badge-unlocked">${desc.isEncrypted ? "Unlocked" : "Unencrypted"}</span>
             <button id="btn-view-plan-json" class="btn btn-primary btn-small">View Decrypted backupplan.json</button>`
          : `<span class="badge badge-locked">Locked</span>
             <span class="muted small">Unlock this backup set with its Arq encryption password to decrypt <code>backupplan.json</code>, all <code>backupfolder.json</code> files, <code>.backuprecord</code> snapshots, and <code>treepacks</code>.</span>`
      }
    </div>
    <h4 style="margin:10px 0 6px;font-size:12px;text-transform:uppercase;color:var(--muted)">backupconfig.json (plaintext)</h4>
    <pre class="code-box" style="max-height:220px;margin-bottom:14px">${esc(JSON.stringify(desc.config, null, 2))}</pre>
    <h4 style="margin:10px 0 6px;font-size:12px;text-transform:uppercase;color:var(--muted)">Backup Folders (${summary.folders.length})</h4>
    <table class="data-table">
      <thead><tr><th>Folder UUID</th><th>Decrypted Local Path</th><th>Name</th><th>Mount</th><th class="num">Snapshots</th></tr></thead>
      <tbody>
        ${summary.folders
          .map(
            (f) => `<tr>
              <td class="mono">${esc(f.folderUUID)}</td>
              <td class="mono">${f.localPath ? esc(f.localPath) : '<span class="muted">Locked</span>'}</td>
              <td>${esc(f.name || "—")}</td>
              <td class="mono muted">${esc(f.localMountPoint || "—")}</td>
              <td class="num">${f.recordCount}</td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>
  `;

  const bpBtn = $("btn-view-plan-json");
  if (bpBtn) {
    bpBtn.addEventListener("click", async () => {
      try {
        const res = await api(`/api/sets/${encSetId(state.currentSetId)}/decrypt/plan`);
        showJsonModal("Decrypted backupplan.json (secrets redacted)", res.plan);
      } catch (err) {
        alert(err.message);
      }
    });
  }
}

function showJsonModal(title, obj) {
  $("json-modal-title").textContent = title;
  $("json-modal-pre").textContent = JSON.stringify(obj, null, 2);
  $("json-modal").classList.remove("hidden");
}

/* ==================== EVENT WIRING ==================== */

document.addEventListener("DOMContentLoaded", () => {
  if (!SESSION_TOKEN) {
    showTokenRequired();
    return;
  }
  // Tabs
  $("tabs").querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.currentTab = btn.dataset.tab;
      $("tabs").querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      $(`panel-${state.currentTab}`).classList.add("active");
      if (state.currentTab === "remote" && !state.remoteData) loadRemote(false);
    });
  });

  $("btn-refresh-sets").addEventListener("click", () => loadSets(true));
  $("btn-run-dbstat").addEventListener("click", () => runDbstat(false));
  $("btn-run-unpacked").addEventListener("click", () => runUnpackedAudit(false));
  $("btn-refresh-unpacked").addEventListener("click", () => runUnpackedAudit(true));
  $("btn-run-retention").addEventListener("click", () => runRetentionAudit(false));
  $("btn-refresh-remote").addEventListener("click", () => loadRemote(true));

  // Depth & file-mode pills
  $("depth-tabs").querySelectorAll(".pill-btn").forEach((b) => {
    b.addEventListener("click", () => {
      state.unpackedDepth = b.dataset.depth;
      $("depth-tabs").querySelectorAll(".pill-btn").forEach((x) => x.classList.toggle("active", x === b));
      renderDirsByDepth();
    });
  });
  $("file-mode-tabs").querySelectorAll(".pill-btn").forEach((b) => {
    b.addEventListener("click", () => {
      state.unpackedFileMode = b.dataset.fmode;
      $("file-mode-tabs").querySelectorAll(".pill-btn").forEach((x) => x.classList.toggle("active", x === b));
      renderTopFiles();
    });
  });

  // Browser controls
  $("browser-folder-select").addEventListener("change", (e) => {
    state.browser.folderUUID = e.target.value;
    loadBrowserSnapshots(e.target.value);
  });
  $("browser-snapshot-select").addEventListener("change", (e) => {
    if (e.target.value === "more") {
      loadBrowserSnapshots(state.browser.folderUUID, true);
    } else {
      selectBrowserSnapshot(Number(e.target.value));
    }
  });
  $("browser-filter").addEventListener("input", renderBrowserTable);
  $("btn-compute-sizes").addEventListener("click", () => {
    const cur = state.browser.stack[state.browser.stack.length - 1];
    if (cur) loadTreeView(cur.treeId, true, state.browser.page.offset);
  });
  $("btn-close-fi").addEventListener("click", closeFileInspector);
  $("btn-decrypt-snap-record").addEventListener("click", async () => {
    const rec = state.browser.record;
    if (!rec) return;
    try {
      const res = await api(
        `/api/sets/${encSetId(state.currentSetId)}/decrypt/record?relative_path=${encodeURIComponent(rec.relativePath)}`
      );
      showJsonModal(`Decrypted .backuprecord (${fmtDate(rec.dateCreated)})`, res.record);
    } catch (err) {
      alert(err.message);
    }
  });

  // Unlock modal
  $("btn-unlock").addEventListener("click", () => {
    const desc = state.sets.find((s) => s.setId === state.currentSetId);
    $("unlock-set-name").textContent = desc ? desc.name : state.currentSetId;
    $("unlock-password").value = "";
    $("unlock-error").classList.add("hidden");
    $("unlock-modal").classList.remove("hidden");
    $("unlock-password").focus();
  });
  const closeUnlock = () => $("unlock-modal").classList.add("hidden");
  $("btn-close-unlock").addEventListener("click", closeUnlock);
  $("btn-cancel-unlock").addEventListener("click", closeUnlock);
  $("unlock-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const pwd = $("unlock-password").value;
    $("btn-submit-unlock").disabled = true;
    $("btn-submit-unlock").textContent = "Deriving key (PBKDF2 200k)...";
    $("unlock-error").classList.add("hidden");
    try {
      await postJson(`/api/sets/${encSetId(state.currentSetId)}/unlock`, { password: pwd });
      $("unlock-password").value = "";
      closeUnlock();
      await loadSets(false);
    } catch (err) {
      $("unlock-error").textContent = err.message;
      $("unlock-error").classList.remove("hidden");
    } finally {
      $("btn-submit-unlock").disabled = false;
      $("btn-submit-unlock").textContent = "Decrypt Keyset";
    }
  });
  $("btn-lock").addEventListener("click", async () => {
    await postJson(`/api/sets/${encSetId(state.currentSetId)}/lock`);
    await loadSets(false);
  });

  // Custom path modal
  $("btn-add-custom").addEventListener("click", () => {
    $("custom-path").value = "";
    $("custom-name").value = "";
    $("custom-error").classList.add("hidden");
    $("custom-modal").classList.remove("hidden");
  });
  const closeCustom = () => $("custom-modal").classList.add("hidden");
  $("btn-close-custom").addEventListener("click", closeCustom);
  $("btn-cancel-custom").addEventListener("click", closeCustom);
  $("custom-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await postJson("/api/sets/custom", {
        path: $("custom-path").value,
        name: $("custom-name").value || null,
      });
      closeCustom();
      await loadSets(false);
      await selectSet(res.set.setId);
    } catch (err) {
      $("custom-error").textContent = err.message;
      $("custom-error").classList.remove("hidden");
    }
  });

  $("btn-close-json").addEventListener("click", () => $("json-modal").classList.add("hidden"));

  loadSets(false);
});
