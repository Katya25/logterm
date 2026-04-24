
const $ = (id) => document.getElementById(id);
const cmdInput = $("cmdInput");
const cmdRun = $("cmdRun");

const pollState = $("pollState");
const uiThreshold = $("uiThreshold");
const soundState = $("soundState");

const btnRefresh = $("btnRefresh");
const btnClearAlerts = $("btnClearAlerts");

const chipAll = $("chipAll");
const chipDanger = $("chipDanger");
const chipEvents = $("chipEvents");

const alertsList = $("alertsList");

const detailsEmpty = $("detailsEmpty");
const details = $("details");

const detailsLabel = $("detailsLabel");
const detailsTs = $("detailsTs");
const detailsSource = $("detailsSource");
const detailsProb = $("detailsProb");
const detailsTopEvent = $("detailsTopEvent");

const detailsSummary = $("detailsSummary");
const detailsEvents = $("detailsEvents");
const detailsExplanation = $("detailsExplanation");
const detailsSources = $("detailsSources");

const detailsEventsBlock = $("detailsEventsBlock");
const detailsExplanationBlock = $("detailsExplanationBlock");
const detailsSourcesBlock = $("detailsSourcesBlock");

const btnPause = $("btnPause");
const btnClearConsole = $("btnClearConsole");
const consoleOut = $("consoleOut");

const beep = $("beep");

const manualSingle = $("manualSingle");
const manualInput = $("manualInput");
const manualRun = $("manualRun");
const manualClose = $("manualClose");
const manualResult = $("manualResult");
const manualBadge = $("manualBadge");
const manualProb = $("manualProb");
const manualThr = $("manualThr");
const manualMode = $("manualMode");
const manualExplain = $("manualExplain");

let state = {
  pollOn: true,
  pollMs: 2000,
  limit: 50,

  soundOn: true,
  threshold: 0.55,

  filter: "all", // all | danger | events | safe

  alerts: [],
  selectedIndex: null,
  selectedKey: null,

  lastSeenKey: null,
  lastBeepAt: 0,
  beepCooldownMs: 2500,
};

function apiPath(path) {
  if (!path) return "/";
  return path.startsWith("/") ? path : "/" + path;
}

function logToConsole(line, level = "info") {
  const ts = new Date().toLocaleTimeString();
  const prefix = level === "err" ? "ERR" : level === "warn" ? "WARN" : "OK";
  const text = `[${ts}] ${prefix} ${line}`;
  const div = document.createElement("div");
  div.textContent = text;
  consoleOut.appendChild(div);
  consoleOut.scrollTop = consoleOut.scrollHeight;
}

function setTopStatus() {
  pollState.textContent = state.pollOn ? "ON" : "OFF";
  uiThreshold.textContent = Number(state.threshold).toFixed(2);
  soundState.textContent = state.soundOn ? "ON" : "OFF";
}

function clamp01(x, fallback = 0.55) {
  let v = parseFloat(x);
  if (Number.isNaN(v)) v = fallback;
  if (v < 0) v = 0;
  if (v > 1) v = 1;
  return v;
}

function safeStr(x) {
  if (x === undefined || x === null) return "";
  return String(x);
}

function hasEvents(a) {
  const ev = a && a.events;
  return Array.isArray(ev) && ev.length > 0;
}

function alertKey(a) {
  const ts = safeStr(a.ts);
  const label = safeStr(a.label);
  const top = safeStr(a.top_event);
  const prob = safeStr(a.prob_danger);
  return `${ts}|${label}|${top}|${prob}`;
}

function formatProb(p) {
  if (p === undefined || p === null) return "-";
  const n = Number(p);
  if (Number.isNaN(n)) return safeStr(p);
  return n.toFixed(4);
}

function badgeClass(label) {
  if (label === "danger") return "badge danger";
  if (label === "safe") return "badge safe";
  return "badge";
}

function showManualSingle() {
  if (!manualSingle) {
    logToConsole("manual UI not found (missing #manualSingle in HTML)", "warn");
    return;
  }
  if (detailsEmpty) detailsEmpty.classList.add("hidden");
  if (details) details.classList.add("hidden");
  manualSingle.classList.remove("hidden");
  if (manualInput) manualInput.focus();
  logToConsole("mode/single_line: ready (paste 1 line, press Run or Enter)", "info");
}

function hideManualSingle() {
  if (!manualSingle) return;
  manualSingle.classList.add("hidden");
  if (manualInput) manualInput.value = "";
  if (manualResult) manualResult.classList.add("hidden");
  if (manualExplain) manualExplain.textContent = "";
  if (manualProb) manualProb.textContent = "-";
  if (manualThr) manualThr.textContent = "-";
  if (manualMode) manualMode.textContent = "single";
  if (manualBadge) {
    manualBadge.className = "badge";
    manualBadge.textContent = "-";
  }
  if (state.selectedIndex !== null && state.alerts[state.selectedIndex]) {
    showDetails(state.alerts[state.selectedIndex]);
  } else {
    showDetailsEmpty();
  }
  logToConsole("closed manual mode", "info");
}

async function manualClassifySingle() {
  if (!manualInput) return;
  const text = (manualInput.value || "").trim();
  if (!text) {
    logToConsole("manual: paste a single log line first", "warn");
    return;
  }
  if (manualRun) {
    manualRun.disabled = true;
    manualRun.textContent = "Running...";
  }
  try {
    const res = await fetch(apiPath("/api/classify"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ log: text, threshold: state.threshold }),
    });
    const raw = await res.text();
    let data;
    try { data = JSON.parse(raw); } catch { throw new Error("manual: response is not JSON"); }
    if (!res.ok) throw new Error(data && data.error ? data.error : "manual: request failed");

    const label = safeStr(data.label) || "safe";
    const p = data.prob_danger;
    const thr = data.threshold ?? state.threshold;
    const expl = safeStr(data.explanation || "");

    if (manualBadge) { manualBadge.className = badgeClass(label); manualBadge.textContent = label.toUpperCase(); }
    if (manualProb) manualProb.textContent = formatProb(p);
    if (manualThr) manualThr.textContent = Number(thr).toFixed(2);
    if (manualMode) manualMode.textContent = "single";
    if (manualExplain) manualExplain.textContent = expl.trim() || "(no explanation)";
    if (manualResult) manualResult.classList.remove("hidden");

    logToConsole(`manual result: ${label} p=${formatProb(p)} thr=${Number(thr).toFixed(2)}`, "info");
  } catch (e) {
    logToConsole(String(e), "err");
  } finally {
    if (manualRun) { manualRun.disabled = false; manualRun.textContent = "Run"; }
  }
}

// Rendering
function renderChips() {
  const chips = { all: chipAll, danger: chipDanger, events: chipEvents };
  Object.entries(chips).forEach(([key, el]) => {
    if (el) el.classList.toggle("active", state.filter === key);
  });
  // safe chip
  const chipSafe = $("chipSafe");
  if (chipSafe) chipSafe.classList.toggle("active", state.filter === "safe");
}

function filterAlerts(arr) {
  if (state.filter === "all") return arr;
  if (state.filter === "danger") return arr.filter((a) => a.label === "danger");
  if (state.filter === "events") return arr.filter((a) => hasEvents(a));
  if (state.filter === "safe") return arr.filter((a) => a.label === "safe");
  return arr;
}

function renderAlertsList() {
  alertsList.innerHTML = "";
  const filtered = filterAlerts(state.alerts);

  if (!filtered.length) {
    const empty = document.createElement("div");
    empty.className = "alerts-empty";
    empty.textContent = "No alerts yet.";
    alertsList.appendChild(empty);
    return;
  }

  filtered.forEach((a) => {
    const row = document.createElement("div");
    const isSafe = a.label === "safe";
    row.className = "alert-row" + (isSafe ? " safe-row" : "");

    const key = alertKey(a);
    row.dataset.key = key;

    const left = document.createElement("div");
    left.className = "alert-left";

    const b = document.createElement("div");
    b.className = badgeClass(a.label);
    b.textContent = (a.label || "alert").toUpperCase();

    const meta = document.createElement("div");
    meta.className = "alert-meta";

    const line1 = document.createElement("div");
    line1.className = "alert-line1";
    line1.textContent = `${safeStr(a.ts).replace("T", " ").replace("Z", " UTC")}`;

    const line2 = document.createElement("div");
    line2.className = "alert-line2";
    const top = safeStr(a.top_event);
    const src = safeStr(a.source);
    const prob = formatProb(a.prob_danger);
    const evTag = hasEvents(a) ? " • events" : "";
    line2.textContent = `${top || "(no top_event)"} • p=${prob}${evTag}${src ? " • " + src : ""}`;

    meta.appendChild(line1);
    meta.appendChild(line2);
    left.appendChild(b);
    left.appendChild(meta);
    row.appendChild(left);

    row.addEventListener("click", () => {
      if (manualSingle && !manualSingle.classList.contains("hidden")) {
        hideManualSingle();
      }
      openAlertByKey(key);
    });

    if (state.selectedKey && state.selectedKey === key) {
      row.classList.add("selected");
    }

    alertsList.appendChild(row);
  });
}

function showDetailsEmpty() {
  if (detailsEmpty) detailsEmpty.classList.remove("hidden");
  if (details) details.classList.add("hidden");
}

function showDetails(a) {
  if (!a) return;
  if (detailsEmpty) detailsEmpty.classList.add("hidden");
  if (details) details.classList.remove("hidden");

  detailsLabel.className = badgeClass(a.label);
  detailsLabel.textContent = (a.label || "alert").toUpperCase();

  detailsTs.textContent = safeStr(a.ts) || "-";
  detailsSource.textContent = safeStr(a.source) || "-";
  detailsProb.textContent = formatProb(a.prob_danger);
  detailsTopEvent.textContent = safeStr(a.top_event) || "-";

  detailsSummary.textContent = safeStr(a.summary) || "";

  if (hasEvents(a)) {
    detailsEventsBlock.classList.remove("hidden");
    const evLines = (a.events || []).map((e, i) => {
      const t = safeStr(e.type || "event");
      const sev = e.severity !== undefined ? ` severity=${Number(e.severity).toFixed(2)}` : "";
      const sum = safeStr(e.summary || "");
      const evd = safeStr(e.evidence || "");
      return `${i + 1}. ${t}${sev}\n${sum}${evd ? "\n" + evd : ""}`.trim();
    });
    detailsEvents.textContent = evLines.join("\n\n");
  } else {
    detailsEventsBlock.classList.add("hidden");
    detailsEvents.textContent = "";
  }

  const expl = safeStr(a.explanation || "");
  if (expl.trim()) {
    detailsExplanationBlock.classList.remove("hidden");
    detailsExplanation.textContent = expl.trim();
  } else {
    detailsExplanationBlock.classList.add("hidden");
    detailsExplanation.textContent = "";
  }

  const srcs = Array.isArray(a.sources) ? a.sources : [];
  if (srcs.length) {
    detailsSourcesBlock.classList.remove("hidden");
    detailsSources.innerHTML = "";
    srcs.slice(0, 12).forEach((s) => {
      const div = document.createElement("div");
      div.className = "src-row";
      const id = safeStr(s.id);
      const score = s.score !== undefined ? Number(s.score).toFixed(4) : "";
      div.textContent = score ? `${id} (score ${score})` : id;
      detailsSources.appendChild(div);
    });
  } else {
    detailsSourcesBlock.classList.add("hidden");
    detailsSources.innerHTML = "";
  }
}

function openAlertByKey(key) {
  const idx = state.alerts.findIndex((a) => alertKey(a) === key);
  if (idx < 0) {
    logToConsole("open: alert not found", "warn");
    return;
  }
  state.selectedKey = key;
  state.selectedIndex = idx;
  renderAlertsList();
  showDetails(state.alerts[idx]);
  logToConsole(`opened alert ${idx}`, "info");
}

// Polling + sound
function tryBeepForNewDanger(newAlerts) {
  if (!state.soundOn) return;
  if (!beep) return;

  const newest = newAlerts && newAlerts[0];
  if (!newest) return;

  const newestKey = alertKey(newest);
  if (state.lastSeenKey === null) { state.lastSeenKey = newestKey; return; }
  if (newestKey === state.lastSeenKey) return;
  state.lastSeenKey = newestKey;

  if (newest.label !== "danger") return;

  const now = Date.now();
  if (now - state.lastBeepAt < state.beepCooldownMs) return;
  state.lastBeepAt = now;

  beep.currentTime = 0;
  const p = beep.play();
  if (p && typeof p.catch === "function") {
    p.catch(() => { logToConsole("Sound blocked by browser. Click anywhere once to enable.", "warn"); });
  }
}

async function fetchAlerts() {
  try {
    const res = await fetch(apiPath(`/api/alerts?limit=${state.limit}`), { method: "GET" });
    const text = await res.text();
    let data;
    try { data = JSON.parse(text); } catch { throw new Error("alerts: response is not JSON"); }
    if (!res.ok) throw new Error(data && data.error ? data.error : "alerts: request failed");

    const arr = Array.isArray(data.alerts) ? data.alerts : [];
    if (state.alerts.length === 0) {
      state.alerts = arr;
    } else {
      const existingKeys = new Set(state.alerts.map(a => alertKey(a)));
      const newOnes = arr.filter(a => !existingKeys.has(alertKey(a)));
      state.alerts = [...newOnes, ...state.alerts];
    }
    if (state.alerts.length > 2000) {
      state.alerts = state.alerts.slice(0, 2000);
    }
    // keep selected alert stable when new alerts arrive
    if (state.selectedKey) {
      const newIdx = state.alerts.findIndex((a) => alertKey(a) === state.selectedKey);
      state.selectedIndex = newIdx >= 0 ? newIdx : null;
      if (newIdx < 0) state.selectedKey = null;
    }
    tryBeepForNewDanger(arr);
    renderAlertsList();

    if (manualSingle && !manualSingle.classList.contains("hidden")) return arr;

    if (state.selectedIndex !== null) {
      const sel = state.alerts[state.selectedIndex];
      if (sel) showDetails(sel);
      else { state.selectedIndex = null; state.selectedKey = null; showDetailsEmpty(); }
    }

    return arr;
  } catch (e) {
    logToConsole(`poll error: ${String(e)}`, "warn");
    return null;
  }
}

let pollTimer = null;

function startPolling() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(() => { if (!state.pollOn) return; fetchAlerts(); }, state.pollMs);
  state.pollOn = true;
  setTopStatus();
  logToConsole("polling ON", "info");
}

function stopPolling() {
  state.pollOn = false;
  setTopStatus();
  logToConsole("polling OFF", "info");
}

// API actions
async function clearAlertsApi() {
  try {
    const res = await fetch(apiPath("/api/alerts/clear"), { method: "POST" });
    const text = await res.text();
    let data = {};
    try { data = JSON.parse(text); } catch { }
    if (!res.ok) throw new Error((data && data.error) ? data.error : "clear failed");
    logToConsole("alerts cleared", "info");
    state.lastSeenKey = null;
    state.selectedIndex = null;
    if (manualSingle && !manualSingle.classList.contains("hidden")) { await fetchAlerts(); return; }
    showDetailsEmpty();
    await fetchAlerts();
  } catch (e) {
    logToConsole(`clear error: ${String(e)}`, "err");
  }
}

// Commands
function printHelp() {
  const lines = [
    "Commands:",
    "  help",
    "  alerts              (refresh alerts feed)",
    "  open N              (open alert by index from current full feed)",
    "  clear alerts",
    "  threshold 0.8       (used in manual classify too)",
    "  sound on|off",
    "  poll on|off",
    "  filter all|danger|safe|events",
    "  mode/single_line    (manual single-line check UI)",
  ];
  lines.forEach((l) => logToConsole(l, "info"));
}

async function runCommand(raw) {
  const cmd = (raw || "").trim();
  if (!cmd) return;
  const lower = cmd.toLowerCase();

  if (lower === "mode/single_line" || lower === "mode/singleline") { showManualSingle(); return; }

  const parts = cmd.split(/\s+/);
  const head = (parts[0] || "").toLowerCase();

  if (head === "help") { printHelp(); return; }
  if (head === "alerts") { await fetchAlerts(); logToConsole("refreshed alerts", "info"); return; }

  if (head === "open") {
    const n = parseInt(parts[1], 10);
    if (Number.isNaN(n) || n < 0 || n >= state.alerts.length) {
      logToConsole(`open: invalid index (0..${Math.max(0, state.alerts.length - 1)})`, "warn");
      return;
    }
    if (manualSingle && !manualSingle.classList.contains("hidden")) hideManualSingle();
    state.selectedIndex = n;
    state.selectedKey = alertKey(state.alerts[n]);
    renderAlertsList();
    showDetails(state.alerts[n]);
    logToConsole(`opened alert ${n}`, "info");
    return;
  }

  if (head === "clear" && (parts[1] || "").toLowerCase() === "alerts") { await clearAlertsApi(); return; }

  if (head === "threshold") {
    state.threshold = clamp01(parts[1], state.threshold);
    setTopStatus();
    logToConsole(`threshold set to ${state.threshold.toFixed(2)}`, "info");
    return;
  }

  if (head === "sound") {
    const v = (parts[1] || "").toLowerCase();
    state.soundOn = (v !== "off");
    setTopStatus();
    logToConsole(`sound ${state.soundOn ? "ON" : "OFF"}`, "info");
    return;
  }

  if (head === "poll") {
    const v = (parts[1] || "").toLowerCase();
    if (v === "off") stopPolling();
    else { state.pollOn = true; setTopStatus(); logToConsole("polling ON", "info"); await fetchAlerts(); }
    return;
  }

  if (head === "filter") {
    const v = (parts[1] || "").toLowerCase();
    if (!["all", "danger", "events", "safe"].includes(v)) {
      logToConsole("filter: use all|danger|safe|events", "warn");
      return;
    }
    state.filter = v;
    renderChips();
    renderAlertsList();
    logToConsole(`filter = ${v}`, "info");
    return;
  }

  logToConsole(`unknown command: ${cmd}`, "warn");
}

// UI wiring
function init() {
  setTopStatus();
  renderChips();
  showDetailsEmpty();

  chipAll.addEventListener("click", () => { state.filter = "all"; renderChips(); renderAlertsList(); logToConsole("filter = all", "info"); });
  chipDanger.addEventListener("click", () => { state.filter = "danger"; renderChips(); renderAlertsList(); logToConsole("filter = danger", "info"); });
  chipEvents.addEventListener("click", () => { state.filter = "events"; renderChips(); renderAlertsList(); logToConsole("filter = events", "info"); });

  // Safe chip
  const chipSafe = $("chipSafe");
  if (chipSafe) {
    chipSafe.addEventListener("click", () => { state.filter = "safe"; renderChips(); renderAlertsList(); logToConsole("filter = safe", "info"); });
  }

  btnRefresh.addEventListener("click", async () => { await fetchAlerts(); logToConsole("manual refresh", "info"); });
  btnClearAlerts.addEventListener("click", async () => { await clearAlertsApi(); });

  btnPause.addEventListener("click", async () => {
    state.pollOn = !state.pollOn;
    setTopStatus();
    btnPause.textContent = state.pollOn ? "Pause polling" : "Resume polling";
    logToConsole(`polling ${state.pollOn ? "ON" : "OFF"}`, "info");
    if (state.pollOn) await fetchAlerts();
  });

  btnClearConsole.addEventListener("click", () => { consoleOut.innerHTML = ""; logToConsole("console cleared", "info"); });

  cmdRun.addEventListener("click", () => { runCommand(cmdInput.value); cmdInput.value = ""; });
  cmdInput.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); runCommand(cmdInput.value); cmdInput.value = ""; } });

  if (manualRun) manualRun.addEventListener("click", async () => { await manualClassifySingle(); });
  if (manualClose) manualClose.addEventListener("click", () => { hideManualSingle(); });
  if (manualInput) {
    manualInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); manualClassifySingle(); }
    });
  }

  fetchAlerts();
  startPolling();
  logToConsole('type "help" for commands', "info");
}

init();