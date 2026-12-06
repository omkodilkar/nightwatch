/**
 * Console shell.
 *
 * Renders server state and nothing else. Every number shown is computed by the
 * engine and shipped over the stream; this file does no arithmetic on facts.
 *
 * Dynamic UI is built with textContent and DOM methods. No innerHTML.
 */

import { createScene } from "./main.js";

const el = (id) => document.getElementById(id);

const dom = {
  modes: el("modes"),
  conn: el("conn"),
  connText: el("connText"),
  mAuto: el("mAuto"),
  mAwaiting: el("mAwaiting"),
  mHeld: el("mHeld"),
  mContain: el("mContain"),
  mAutonomy: el("mAutonomy"),
  mStatus: el("mStatus"),
  modeNote: el("modeNote"),
  policyMatrix: el("policyMatrix"),
  policyPanel: el("policyPanel"),
  btnPolicy: el("btnPolicy"),
  btnPolicyClose: el("btnPolicyClose"),
  analyst: el("analyst"),
  approvalBar: el("approvalBar"),
  apAction: el("apAction"),
  apTier: el("apTier"),
  apHost: el("apHost"),
  apCount: el("apCount"),
  apMore: el("apMore"),
  apApprove: el("apApprove"),
  apDeny: el("apDeny"),
  btnDemo: el("btnDemo"),
  btnTraffic: el("btnTraffic"),
  btnReset: el("btnReset"),
  btnStage: el("btnStage"),
  moreMenu: el("moreMenu"),
  btnReport: el("btnReport"),
  btnReadMore: el("btnReadMore"),
  report: el("report"),
  reportBody: el("reportBody"),
  reportMeta: el("reportMeta"),
  reportExport: el("reportExport"),
  reportPrint: el("reportPrint"),
  reportClose: el("reportClose"),
  alertList: el("alertList"),
  alertTotal: el("alertTotal"),
  rate: el("rate"),
  queueList: el("queueList"),
  queueTabs: el("queueTabs"),
  queueFoot: el("queueFoot"),
  incCount: el("incCount"),
  incRef: el("incRef"),
  detail: el("detail"),
  summaryText: el("summaryText"),
  summarySrc: el("summarySrc"),
  summaryMeta: el("summaryMeta"),
  btnSummary: el("btnSummary"),
  btnSample: el("btnSample"),
  btnImport: el("btnImport"),
  fileImport: el("fileImport"),
  btnSimulate: el("btnSimulate"),
  importErrors: el("importErrors"),
  mapScope: el("mapScope"),
};

const state = {
  fleet: [],
  policy: [],
  modes: [],
  mode: null,
  windowMs: 0,
  alerts: [],
  incidents: new Map(),
  approvals: new Map(),
  queued: [],
  policyKey: null,
  audit: [],
  demo: { running: false },
  traffic: { on: true, paused: false },
  metrics: null,
  status: "NOMINAL",
  connected: false,
  summary: null,
  selectedId: null,
  alertId: null,
  revealSelected: false,
  tab: "action",
  lastManualSelectAt: 0,
  stage: false,
  policyOpen: false,
  openSections: new Set(),
};

let policyReturnFocus = null;

const scene = createScene(el("scene"), {
  onSelectHost(name) {
    const incident = incidentsByRecency().find((i) => i.host === name);
    if (!incident) return;
    selectIncident(incident.id, { reveal: true, manual: true });
  },
});

/* ---------------- helpers ---------------- */

const pad = (n) => String(n).padStart(2, "0");

function clockTime(ts) {
  const d = new Date(ts);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function duration(ms) {
  if (ms == null) return "—";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  return `${(ms / 60_000).toFixed(1)} min`;
}

const SEVERITY_TONE = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
};

const SEVERITY_LABEL = {
  critical: "CRITICAL",
  high: "HIGH",
  medium: "MEDIUM",
  low: "LOW",
};

const STATUS_LABEL = {
  open: "Open",
  awaiting: "Awaiting",
  contained: "Contained",
  deferred: "Deferred",
  denied: "Denied",
};

const OUTCOME_LABEL = {
  engine: "Engine",
  assisted: "Assisted",
  human: "Human",
  deferred: "Deferred",
};

function statusLabel(incident) {
  return STATUS_LABEL[incident.status] ?? incident.status;
}

function outcomeLabel(incident) {
  return incident.outcome ? OUTCOME_LABEL[incident.outcome] ?? incident.outcome : "Open";
}

/** The wire ID is a composite key. The console shows a short, stable reference. */
function displayRef(incident) {
  const suffix = String(incident.id).split("|").pop();
  return `INC-${String(suffix).padStart(4, "0")}`;
}

/** Severity is a 5x9px marker plus a word. Never a filled badge. */
function sevNode(severity, { word = true } = {}) {
  const tone = SEVERITY_TONE[severity] ?? "low";
  const span = document.createElement("span");
  span.className = word ? "sev" : "sev sev-marker";
  span.dataset.sev = tone;
  span.append(document.createElement("i"));
  if (word) span.append(document.createTextNode(SEVERITY_LABEL[tone] ?? severity));
  else span.setAttribute("aria-label", `${SEVERITY_LABEL[tone] ?? severity} severity`);
  return span;
}

function preserveScroll(node, render) {
  const top = node.scrollTop;
  render();
  node.scrollTop = top;
}

/* The lists are rebuilt on every stream event, so keyboard focus has to be
   put back where it was or a Tab stop evaporates once a second. */
function captureFocus() {
  const active = document.activeElement;
  if (!active || active === document.body) return null;
  const scope = active.closest("#alertList, #queueList, #detail");
  if (!scope) return null;
  return {
    scopeId: scope.id,
    id: active.dataset.id ?? null,
    action: active.dataset.action ?? null,
  };
}

function restoreFocus(key) {
  if (!key) return;
  const scope = document.getElementById(key.scopeId);
  if (!scope) return;

  let next = null;
  if (key.action) {
    const selector = key.id
      ? `button[data-action="${key.action}"][data-id="${CSS.escape(key.id)}"]`
      : `button[data-action="${key.action}"]`;
    next = scope.querySelector(selector);
  } else if (key.id) {
    next = scope.querySelector(`button[data-id="${CSS.escape(key.id)}"]`);
  }

  if (next && next !== document.activeElement) next.focus({ preventScroll: true });
}

function withFocusPreserved(render) {
  const key = captureFocus();
  render();
  restoreFocus(key);
}

/* The server keeps open incidents plus the last 40 resolved ones. Mirror that
   here so a long session does not accumulate every incident ever seen. */
function pruneIncidents() {
  const resolved = [...state.incidents.values()].filter(
    (i) => i.resolvedAt && i.id !== state.selectedId
  );
  if (resolved.length <= 40) return;

  resolved.sort((a, b) => a.openedAt - b.openedAt);
  for (const incident of resolved.slice(0, resolved.length - 40)) {
    state.incidents.delete(incident.id);
  }
}

function clear(node) {
  node.replaceChildren();
}

function text(tag, className, content) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (content != null) node.textContent = content;
  return node;
}

/* ---------------- state intake ---------------- */

/* The brief is cached for 20s. When the demo settles, the board has changed
   all at once, so refresh immediately rather than showing pre-demo numbers. */
let demoWasRunning = false;
function noteDemo(demo) {
  if (!demo) return;
  if (demoWasRunning && !demo.running) loadSummary(true);
  demoWasRunning = Boolean(demo.running);
}

/* Resolutions change the claims a brief makes. Refresh at most every 4s so a
   burst of incidents cannot storm the summariser. */
let lastSummaryRefresh = 0;
function refreshSummarySoon() {
  const now = Date.now();
  if (now - lastSummaryRefresh < 4_000) return;
  lastSummaryRefresh = now;
  loadSummary(true);
}

function applySnapshot(snapshot) {
  state.fleet = snapshot.fleet ?? [];
  state.policy = snapshot.policy ?? [];
  state.modes = snapshot.modes ?? [];
  state.mode = snapshot.mode;
  state.windowMs = snapshot.windowMs;
  state.alerts = snapshot.alerts ?? [];
  state.incidents = new Map((snapshot.incidents ?? []).map((i) => [i.id, i]));
  state.approvals = new Map((snapshot.approvals ?? []).map((a) => [a.id, a]));
  state.queued = snapshot.queued ?? [];
  state.audit = snapshot.audit ?? [];
  state.metrics = snapshot.metrics;
  state.status = snapshot.status;
  if (snapshot.demo) state.demo = snapshot.demo;
  if (snapshot.traffic) state.traffic = snapshot.traffic;
  noteDemo(state.demo);

  scene.buildGraph(state.fleet);
  buildModes();
  paint();
}

function applyEvent(name, data) {
  switch (name) {
    case "snapshot":
      applySnapshot(data);
      return;
    case "alert":
      state.alerts.unshift(data.alert);
      if (state.alerts.length > 60) state.alerts.length = 60;
      break;
    case "incident":
      state.incidents.set(data.incident.id, data.incident);
      break;
    case "step": {
      const incident = state.incidents.get(data.incidentId);
      if (incident) {
        incident.steps = incident.steps.map((s) => (s.index === data.step.index ? data.step : s));
      }
      break;
    }
    case "approval":
      if (data.incident) state.incidents.set(data.incident.id, data.incident);
      break;
    case "resolved":
      state.incidents.set(data.incident.id, data.incident);
      refreshSummarySoon();
      break;
    case "mode":
      state.mode = data.mode;
      break;
    case "traffic":
      if (data.traffic) state.traffic = data.traffic;
      break;
    default:
      break;
  }

  if (data.metrics) state.metrics = data.metrics;
  if (data.status) state.status = data.status;
  if (Array.isArray(data.approvals)) {
    state.approvals = new Map(data.approvals.map((a) => [a.id, a]));
  }
  if (Array.isArray(data.queued)) state.queued = data.queued;
  if (Array.isArray(data.audit)) state.audit = data.audit;
  if (data.demo) state.demo = data.demo;
  if (data.traffic) state.traffic = data.traffic;
  noteDemo(state.demo);

  pruneIncidents();
  paint();
}

/* ---------------- derived ---------------- */

function incidentsByRecency() {
  return [...state.incidents.values()].sort((a, b) => b.openedAt - a.openedAt);
}

function selectedIncident() {
  if (state.selectedId && state.incidents.has(state.selectedId)) {
    return state.incidents.get(state.selectedId);
  }
  return incidentsByRecency()[0] ?? null;
}

function incidentForAlert(alert) {
  const list = incidentsByRecency();
  const retained = list.find((i) => (i.evidence ?? []).some((event) => event.id === alert.id));
  if (retained) return retained;
  return list.find((i) => i.host === alert.host && i.rule === alert.rule) ?? null;
}

function approvalFor(incidentId) {
  const holds = [...state.approvals.values(), ...state.queued];
  return (
    holds.find((a) => (a.members ?? []).some((m) => m.incidentId === incidentId)) ?? null
  );
}

function holdIncidentIds() {
  const ids = new Set();
  for (const hold of [...state.approvals.values(), ...state.queued]) {
    for (const member of hold.members ?? []) ids.add(member.incidentId);
  }
  return ids;
}

function selectIncident(id, { reveal = false, manual = false } = {}) {
  state.selectedId = id;
  if (reveal) state.revealSelected = true;
  if (manual) state.lastManualSelectAt = Date.now();
  paint();
}

/** Select the incident behind a pending hold unless the analyst just chose. */
function autoSelectForHold() {
  const approval = topApproval();
  if (!approval) return;
  if (Date.now() - state.lastManualSelectAt < 15_000) return;
  const member = approval.members?.[0];
  if (member && state.incidents.has(member.incidentId)) {
    state.selectedId = member.incidentId;
  }
}

function hostStates() {
  const map = {};
  for (const incident of incidentsByRecency()) {
    const current = map[incident.host];
    if (incident.status === "awaiting" || incident.outcome === "deferred") {
      map[incident.host] = "held";
    } else if (!incident.resolvedAt) {
      map[incident.host] = current === "held" ? "held" : "hit";
    } else if (!current) {
      map[incident.host] = "clear";
    }
  }
  return map;
}

/* ---------------- panels ---------------- */

function renderMetrics() {
  const m = state.metrics;
  if (!m) return;

  dom.mAuto.textContent = String(m.autoContained ?? 0);
  dom.mAwaiting.textContent = String(m.awaiting ?? state.approvals.size ?? 0);
  dom.mAwaiting.dataset.tone = (m.awaiting ?? 0) > 0 ? "attention" : "";
  dom.mHeld.textContent = String(m.deferred ?? 0);
  dom.mHeld.dataset.tone = (m.deferred ?? 0) > 0 ? "attention" : "";
  dom.mContain.textContent = duration(m.timeToContainMs);
  dom.mAutonomy.textContent = m.autonomy == null ? "—" : `${m.autonomy}%`;

  dom.mStatus.textContent = state.status;
  dom.mStatus.dataset.tone =
    state.status === "AWAITING APPROVAL"
      ? "critical"
      : state.status === "NOMINAL"
        ? ""
        : "attention";

  dom.alertTotal.textContent = `${(m.alerts ?? 0).toLocaleString()} analyzed`;
  dom.rate.textContent = `${(m.alertsPerSec ?? 0).toFixed(1)}/s`;
  dom.incCount.textContent = `${state.incidents.size} retained`;
  dom.mapScope.textContent = `${state.fleet.length} nodes · ${Math.round(state.windowMs / 1000)}s window`;

  dom.conn.dataset.state = state.connected ? "live" : "down";
  dom.connText.textContent = state.connected ? "Live" : "Disconnected";

  const on = Boolean(state.traffic?.on);
  const paused = Boolean(state.traffic?.paused);
  dom.btnTraffic.textContent = `Traffic: ${on ? "on" : "off"}`;
  dom.btnTraffic.setAttribute("aria-pressed", String(on));
  dom.btnTraffic.setAttribute("aria-label", `Synthetic alert traffic ${on ? "on" : "off"}`);
  dom.btnTraffic.title = paused
    ? "Synthetic traffic is paused while the demo runs and resumes when it settles"
    : on
      ? "Synthetic alert traffic is on. Click to stop."
      : "Synthetic alert traffic is off. Click to start.";
  dom.btnTraffic.dataset.paused = String(paused);
}

/* ---------------- approval banner ---------------- */

/** Most urgent live hold first; the room should see the closest deadline. */
function topApproval() {
  return [...state.approvals.values()].sort((a, b) => a.expiresAt - b.expiresAt)[0] ?? null;
}

function renderApprovalBar() {
  const approval = topApproval();

  if (!approval) {
    dom.approvalBar.hidden = true;
    return;
  }

  dom.approvalBar.hidden = false;
  dom.apAction.textContent = approval.actionLabel;
  dom.apTier.textContent = approval.tier;
  dom.apTier.dataset.tier = approval.tier;
  dom.apHost.textContent =
    approval.members.length > 1
      ? `${approval.host} + ${approval.members.length - 1} more`
      : approval.host;
  dom.apMore.textContent = [
    state.approvals.size > 1 ? `${state.approvals.size - 1} more waiting` : null,
    state.queued.length ? `${state.queued.length} queued` : null,
  ]
    .filter(Boolean)
    .join(" · ");

  dom.apApprove.dataset.id = approval.id;
  dom.apDeny.dataset.id = approval.id;
  dom.apApprove.setAttribute(
    "aria-label",
    `Approve ${approval.actionLabel} on ${approval.host}`
  );
  dom.apDeny.setAttribute("aria-label", `Deny ${approval.actionLabel} on ${approval.host}`);

  updateCountdown(approval);
}

function updateCountdown(approval = topApproval()) {
  if (!approval) return;
  const left = Math.max(0, Math.ceil((approval.expiresAt - Date.now()) / 1000));
  dom.apCount.textContent = `${left}s`;
  dom.apCount.dataset.urgent = String(left <= 10);
}

/* ---------------- mode + policy ---------------- */

const MODE_NOTE = {
  autonomous: "Safe and disruptive run; destructive waits for you.",
  supervised: "Safe runs; disruptive waits or times out; destructive holds.",
  manual: "Everything waits for you. Nothing runs automatically.",
};

function renderModeNote() {
  const note = MODE_NOTE[state.mode] ?? "";
  dom.modeNote.textContent = note;
  dom.modeNote.title = note;
}

function renderPolicy() {
  if (!state.policy.length) return;

  // Rebuilt only when the matrix itself changes, not on every stream event.
  const key = state.policy
    .map((row) => `${row.tier}:${state.modes.map((m) => row.triggers[m]).join(",")}`)
    .join("|");
  if (key === state.policyKey) return;
  state.policyKey = key;

  clear(dom.policyMatrix);

  const head = document.createElement("div");
  head.className = "mx-row mx-head";
  head.append(text("span", "mx-tier", "tier"));
  for (const mode of state.modes) head.append(text("span", "mx-cell", mode));
  dom.policyMatrix.append(head);

  for (const row of state.policy) {
    const line = document.createElement("div");
    line.className = "mx-row";
    line.dataset.tier = row.tier;

    const tier = text("span", "mx-tier", row.tier);
    tier.dataset.tier = row.tier;
    line.append(tier);

    for (const mode of state.modes) {
      const trigger = row.triggers[mode];
      const cell = text("span", "mx-cell", trigger === "auto" ? "AUTO" : "HOLD");
      cell.dataset.trigger = trigger;
      line.append(cell);
    }

    dom.policyMatrix.append(line);
  }
}

function openPolicy() {
  if (state.policyOpen) return;
  state.policyOpen = true;
  policyReturnFocus = document.activeElement;
  dom.policyPanel.hidden = false;
  dom.btnPolicy.setAttribute("aria-expanded", "true");
  dom.btnPolicyClose.focus({ preventScroll: true });
}

function closePolicy({ restore = true } = {}) {
  if (!state.policyOpen) return;
  state.policyOpen = false;
  dom.policyPanel.hidden = true;
  dom.btnPolicy.setAttribute("aria-expanded", "false");
  if (restore && policyReturnFocus instanceof HTMLElement) {
    policyReturnFocus.focus({ preventScroll: true });
  }
  policyReturnFocus = null;
}

/* ---------------- analyst + demo ---------------- */

function analystName() {
  return dom.analyst.value.trim() || "unnamed analyst";
}

function syncDemo() {
  const running = Boolean(state.demo?.running);
  dom.btnDemo.disabled = running;
  dom.btnDemo.textContent = running ? "Demo running" : "Run demo";
  dom.btnDemo.setAttribute("aria-busy", String(running));
}

function renderAlerts() {
  preserveScroll(dom.alertList, () => {
    const fragment = document.createDocumentFragment();

    for (const alert of state.alerts.slice(0, 60)) {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "alert-row";
      row.dataset.id = alert.id;
      if (state.alertId === alert.id) row.setAttribute("aria-current", "true");
      row.setAttribute(
        "aria-label",
        `${SEVERITY_LABEL[alert.severity] ?? alert.severity} ${alert.label} on ${alert.host}, ${alert.source}`
      );

      const meta = document.createElement("span");
      meta.className = "alert-meta";
      meta.append(
        text("span", "alert-time mono", clockTime(alert.ts)),
        text("span", "alert-host mono", alert.host)
      );

      row.append(sevNode(alert.severity), meta, text("span", "alert-rule", alert.label));
      fragment.append(row);
    }

    clear(dom.alertList);
    dom.alertList.append(fragment);
  });
}

function queueRows() {
  const all = incidentsByRecency();
  if (state.tab === "all") return all;
  if (state.tab === "contained") return all.filter((i) => i.status === "contained");
  const holds = holdIncidentIds();
  return all.filter((i) => !i.resolvedAt || i.status === "awaiting" || holds.has(i.id));
}

function renderQueue() {
  preserveScroll(dom.queueList, () => {
    const fragment = document.createDocumentFragment();
    const selected = selectedIncident();
    const list = queueRows().slice(0, 70);

    for (const incident of list) {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "q-row";
      row.dataset.id = incident.id;
      row.dataset.reviewed = String(Boolean(incident.reviewedAt));
      if (selected?.id === incident.id) row.setAttribute("aria-current", "true");
      row.setAttribute(
        "aria-label",
        `Open ${incident.label} on ${incident.host}, ${statusLabel(incident)}${incident.reviewedAt ? ", reviewed" : ""}`
      );

      const status = text("span", "q-status", statusLabel(incident));
      if (incident.status === "awaiting") status.dataset.tone = "attention";
      if (incident.status === "denied") status.dataset.tone = "critical";

      const body = document.createElement("span");
      body.className = "q-body";
      body.append(
        text("span", "q-title", incident.label),
        text("span", "q-host mono", incident.host)
      );

      const right = document.createElement("span");
      right.className = "q-right";
      if (incident.reviewedAt) {
        const mark = text("span", "q-reviewed", "✓");
        mark.title = `Reviewed ${clockTime(incident.reviewedAt)}`;
        mark.setAttribute("aria-label", "Reviewed");
        right.append(mark);
      }
      right.append(status);

      const sev = sevNode(incident.severity, { word: false });
      sev.classList.add("q-sev");
      row.append(sev, body, right);
      fragment.append(row);
    }

    clear(dom.queueList);
    dom.queueList.append(fragment);
  });

  // A selection made from the map or the alert feed may sit below the fold.
  if (state.revealSelected) {
    state.revealSelected = false;
    dom.queueList.querySelector('[aria-current="true"]')?.scrollIntoView({ block: "nearest" });
  }

  const shown = queueRows().length;
  dom.queueFoot.textContent = `${Math.min(shown, 70)} shown${shown > 70 ? ` · ${shown} matching` : ""}`;
  dom.queueFoot.title = "Visible rows are capped at 70; the full history stays in All.";
}

function renderSummary() {
  const summary = state.summary;
  if (!summary) return;

  dom.summaryText.textContent = summary.text;
  const ai = summary.source === "ai";
  dom.summarySrc.textContent = ai ? "AI" : "Template";
  dom.summarySrc.dataset.tone = ai ? "done" : "template";
  dom.summarySrc.title = summary.reason ?? "";

  dom.summaryMeta.textContent = ai
    ? `${clockTime(summary.generatedAt)} · ${summary.model} · ${summary.latencyMs} ms`
    : `${clockTime(summary.generatedAt)} · ${summary.reason ?? "template"}`;
}

/* ---------------- detail ---------------- */

function detailEmpty() {
  const wrap = document.createElement("div");
  wrap.className = "detail-empty";
  wrap.textContent =
    "Select an incident from the queue, or a node in the network. Evidence and grouping are collapsed until you open them.";
  return wrap;
}

function recordBlock(incident) {
  const list = document.createElement("dl");
  list.className = "record";

  const facts = [
    ["Reference", displayRef(incident), true],
    ["Alerts", String(incident.alertCount), false],
    ["First seen", clockTime(incident.openedAt), false],
    ["Rules", String(incident.distinctRules), false],
    ["Outcome", outcomeLabel(incident), false],
    [
      "Assistance",
      incident.assistance?.length ? incident.assistance.join(", ") : "none",
      false,
    ],
  ];

  for (const [label, value, wide] of facts) {
    const item = document.createElement("div");
    item.className = wide ? "fact fact-wide" : "fact";
    const dd = text("dd", wide ? "wrap" : null, value);
    item.append(text("dt", null, label), dd);
    list.append(item);
  }
  return list;
}

function evidenceTable(incident) {
  const table = document.createElement("div");
  table.className = "ev-table";

  const head = document.createElement("div");
  head.className = "ev-row ev-head";
  for (const label of ["Time", "Event", "Rule", "Source"]) head.append(text("span", null, label));
  table.append(head);

  const rows = incident.evidence ?? [];
  if (!rows.length) {
    table.append(text("div", "ev-row", "No source events retained."));
    return table;
  }

  for (const event of rows) {
    const row = document.createElement("div");
    row.className = "ev-row";
    row.append(
      text("span", null, clockTime(event.ts)),
      text("span", null, event.id),
      text("span", "ev-rule", event.label),
      text("span", "ev-src", event.source)
    );
    table.append(row);
  }
  return table;
}

function entityBlock(incident) {
  const wrap = document.createElement("div");

  const assets = new Set();
  if (incident.host) assets.add(incident.host);
  const sources = new Set();
  for (const event of incident.evidence ?? []) {
    if (event.host) assets.add(event.host);
    if (event.source) sources.add(event.source);
  }

  const rows = [
    ["Assets", [...assets].join(", ") || "—"],
    ["Sources", [...sources].join(", ") || "—"],
  ];

  for (const [key, value] of rows) {
    const row = document.createElement("div");
    row.className = "entity-row";
    row.append(text("span", "entity-key", key), text("span", "entity-vals mono", value));
    wrap.append(row);
  }
  return wrap;
}

function stepsList(incident) {
  const list = document.createElement("ul");
  list.className = "steps";

  for (const step of incident.steps ?? []) {
    const done = step.executedAt != null;
    const held = !done && step.outcome === "hold";
    const item = document.createElement("li");
    item.dataset.state = done ? "done" : held ? "held" : "pending";

    const by = step.approvedBy && step.approvedBy !== "human" ? step.approvedBy : null;
    const stateText = done
      ? by === "timeout-policy"
        ? "timeout policy"
        : by === "mode-switch"
          ? "mode switch"
          : by
            ? `approved · ${by}`
            : duration(step.durationMs)
      : held
        ? "held"
        : step.tier;

    item.append(
      text("span", "step-mark", done ? "✓" : held ? "!" : "·"),
      text("span", "step-label", step.label),
      text("span", "step-state", stateText)
    );
    list.append(item);
  }
  return list;
}

function nextStepsList(incident) {
  const pending = (incident.nextSteps ?? []).filter((s) => s.outcome !== "auto");
  const list = document.createElement("ul");
  list.className = "next-steps";

  if (!pending.length) {
    list.append(text("li", "ns-empty", "No outstanding actions."));
    return list;
  }

  for (const step of pending) {
    const item = document.createElement("li");
    item.append(
      text("span", "ns-label", step.label),
      text("span", "ns-detail", `${step.detail} · ${step.tier}`)
    );
    list.append(item);
  }
  return list;
}

function decisionBlock(approval) {
  const wrap = document.createElement("div");
  wrap.className = "decision";

  const live = approval.active !== false && approval.expiresAt != null;
  const title = document.createElement("div");
  title.className = "decision-title";
  title.append(
    text("span", null, approval.actionLabel),
    text(
      "span",
      "mono",
      live ? `${Math.max(0, Math.ceil((approval.expiresAt - Date.now()) / 1000))}s` : "queued"
    )
  );

  wrap.append(
    title,
    text(
      "p",
      null,
      live
        ? approval.reason
        : "The approval queue is at its limit. This action takes a slot as soon as one frees."
    )
  );

  if (!live) return wrap;

  const actions = document.createElement("div");
  actions.className = "decision-actions";

  const deny = text("button", "btn btn-danger", "Deny");
  deny.type = "button";
  deny.dataset.action = "deny";
  deny.dataset.id = approval.id;

  const approve = text("button", "btn btn-accent", "Approve");
  approve.type = "button";
  approve.dataset.action = "approve";
  approve.dataset.id = approval.id;

  actions.append(deny, approve);
  wrap.append(actions);
  return wrap;
}

function section(title, content) {
  const wrap = document.createElement("div");
  wrap.className = "section";
  wrap.append(text("h3", null, title), content);
  return wrap;
}

function foldSection(incident, name, title, content) {
  const key = `${incident.id}:${name}`;
  const details = document.createElement("details");
  details.className = "section fold";
  details.dataset.fold = key;
  if (state.openSections.has(key)) details.open = true;

  const summary = document.createElement("summary");
  summary.append(text("span", null, title), text("span", "fold-hint", "›"));
  details.append(summary, content);
  return details;
}

function renderDetail() {
  const incident = selectedIncident();

  if (!incident) {
    dom.incRef.textContent = "No selection";
    clear(dom.detail);
    dom.detail.append(detailEmpty());
    return;
  }

  dom.incRef.textContent = displayRef(incident);

  preserveScroll(dom.detail, () => {
    const fragment = document.createDocumentFragment();

    const head = document.createElement("div");
    head.className = "detail-head";

    const kicker = document.createElement("div");
    kicker.className = "detail-kicker";
    const label =
      incident.outcome === "assisted" ? "Contained · assisted" : statusLabel(incident);
    const statusText = text("span", "detail-status", label);
    if (incident.status === "awaiting") statusText.dataset.tone = "attention";
    else if (incident.status === "denied") statusText.dataset.tone = "critical";
    else if (incident.outcome === "deferred") statusText.dataset.tone = "attention";
    kicker.append(sevNode(incident.severity), statusText);

    if (incident.reviewedAt) {
      const reviewed = text("span", "tag", "Reviewed");
      reviewed.title = `Reviewed ${clockTime(incident.reviewedAt)}`;
      kicker.append(reviewed);
    }

    head.append(kicker, text("h1", "detail-title", incident.label));

    const sub = document.createElement("div");
    sub.className = "detail-sub";
    sub.append(
      text("span", "host mono", incident.host),
      text("span", null, "·"),
      text("span", "mono", clockTime(incident.openedAt)),
      text("span", null, "·"),
      text("span", "mono", `${incident.alertCount} alert${incident.alertCount === 1 ? "" : "s"}`)
    );
    head.append(sub);
    fragment.append(head);

    const record = document.createElement("div");
    record.className = "section";
    record.append(recordBlock(incident));
    fragment.append(record);

    fragment.append(
      foldSection(incident, "evidence", "Evidence", evidenceTable(incident)),
      foldSection(
        incident,
        "grouping",
        "Grouping rationale",
        text("p", "prose", incident.rationale ?? "—")
      ),
      section("Affected entities", entityBlock(incident)),
      section("Playbook", stepsList(incident))
    );

    const pending = incident.nextSteps ?? [];
    if (!incident.resolvedAt || pending.length) {
      fragment.append(section("Suggested next steps", nextStepsList(incident)));
    }

    const approval = approvalFor(incident.id);
    if (approval) {
      const live = approval.active !== false && approval.expiresAt != null;
      fragment.append(section(live ? "Pending decision" : "Queued decision", decisionBlock(approval)));
    }

    const foot = document.createElement("div");
    foot.className = "detail-foot";
    foot.append(
      text(
        "span",
        "meta mono",
        incident.reviewedAt ? `Reviewed ${clockTime(incident.reviewedAt)}` : "Not reviewed"
      )
    );

    const reviewBtn = text("button", "btn", incident.reviewedAt ? "Reopen" : "Mark reviewed");
    reviewBtn.type = "button";
    reviewBtn.dataset.action = "review";
    reviewBtn.dataset.id = incident.id;
    reviewBtn.dataset.reviewed = incident.reviewedAt ? "false" : "true";
    foot.append(reviewBtn);
    fragment.append(foot);

    clear(dom.detail);
    dom.detail.append(fragment);
  });
}

/* ---------------- modes ---------------- */

function buildModes() {
  if (dom.modes.children.length === state.modes.length) return;
  clear(dom.modes);
  for (const mode of state.modes) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = mode;
    button.dataset.mode = mode;
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        await fetch("/api/mode", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ mode }),
        });
      } finally {
        button.disabled = false;
      }
    });
    dom.modes.append(button);
  }
}

function syncModes() {
  for (const button of dom.modes.children) {
    const active = button.dataset.mode === state.mode;
    button.setAttribute("aria-pressed", String(active));
    button.title = MODE_NOTE[button.dataset.mode] ?? "";
  }
  renderModeNote();
}

function renderTabs() {
  for (const button of dom.queueTabs.querySelectorAll("[role='tab']")) {
    const selected = button.dataset.tab === state.tab;
    button.setAttribute("aria-selected", String(selected));
    button.tabIndex = selected ? 0 : -1;
  }
}

function paint() {
  withFocusPreserved(() => {
    autoSelectForHold();
    const selected = selectedIncident();
    if (!selected && state.selectedId) state.selectedId = null;
    if (selected && !state.selectedId) state.selectedId = selected.id;

    scene.applyStates(hostStates(), selected?.host ?? null);

    renderMetrics();
    renderAlerts();
    renderTabs();
    renderQueue();
    renderDetail();
    renderApprovalBar();
    renderSummary();
    syncModes();
    renderPolicy();
    syncDemo();
  });
}

/* ---------------- stage mode ---------------- */

function setStage(on) {
  state.stage = Boolean(on);
  document.body.classList.toggle("stage", state.stage);
  dom.btnStage.setAttribute("aria-pressed", String(state.stage));
  dom.btnStage.title = state.stage
    ? "Stage mode on. Press P to return to the console view."
    : "Scale type for the room (P)";
  if (state.stage) closePolicy({ restore: false });
}

/* ---------------- server actions ---------------- */

async function loadSummary(force = false) {
  dom.btnSummary.disabled = true;
  try {
    const response = await fetch(`/api/summary${force ? "?refresh=1" : ""}`);
    if (response.ok) state.summary = await response.json();
  } catch {
    /* keep the previous brief */
  } finally {
    dom.btnSummary.disabled = false;
    renderSummary();
  }
}

function showImportErrors(errors) {
  clear(dom.importErrors);
  if (!errors?.length) {
    dom.importErrors.hidden = true;
    return;
  }

  // A single message that is not tied to one alert is a failure, not a tally.
  const isFailure =
    errors.length === 1 &&
    /^(Invalid JSON|Could not load|Server rejected|Expected an array)/.test(errors[0]);
  const heading = isFailure
    ? "Import failed"
    : `${errors.length} alert${errors.length === 1 ? "" : "s"} rejected`;

  const fragment = document.createDocumentFragment();
  fragment.append(text("strong", null, heading));
  const list = document.createElement("ul");
  for (const error of errors.slice(0, 8)) list.append(text("li", null, error));
  fragment.append(list);

  dom.importErrors.append(fragment);
  dom.importErrors.hidden = false;
}

async function submitAlerts(payload) {
  const response = await fetch("/api/alerts", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });

  const result = await response.json().catch(() => null);

  // An oversized body or a proxy failure answers with something that is not
  // our JSON envelope. Say so instead of failing silently.
  if (!result?.errors && !response.ok) {
    showImportErrors([`Server rejected the import (HTTP ${response.status}).`]);
    return { accepted: 0 };
  }

  showImportErrors(result?.errors ?? []);
  return result ?? { accepted: 0 };
}

async function loadSample() {
  dom.btnSample.disabled = true;
  try {
    const response = await fetch("/sample-alerts.json");
    if (!response.ok) throw new Error("sample unavailable");
    await submitAlerts(await response.json());
    await loadSummary(true);
  } catch (error) {
    showImportErrors([`Could not load sample: ${error.message}`]);
  } finally {
    dom.btnSample.disabled = false;
  }
}

async function importFile(file) {
  try {
    const raw = await file.text();
    const parsed = JSON.parse(raw);
    const payload = Array.isArray(parsed) ? parsed : parsed.alerts;
    if (!Array.isArray(payload)) {
      showImportErrors(['Expected an array of alerts, or an object with an "alerts" array.']);
      return;
    }
    const result = await submitAlerts(payload);
    if (result.accepted) await loadSummary(true);
  } catch (error) {
    showImportErrors([`Invalid JSON: ${error.message}`]);
  }
}

function closeMenu() {
  dom.moreMenu.open = false;
}

/* ---------------- shift report ---------------- */

function reportTable(headers, rows, empty) {
  const table = document.createElement("table");
  table.className = "report-table";

  const head = document.createElement("tr");
  for (const header of headers) head.append(text("th", null, header));
  const thead = document.createElement("thead");
  thead.append(head);
  table.append(thead);

  const tbody = document.createElement("tbody");
  if (!rows.length) {
    const tr = document.createElement("tr");
    const td = text("td", "report-empty", empty);
    td.colSpan = headers.length;
    tr.append(td);
    tbody.append(tr);
  }

  for (const row of rows) {
    const tr = document.createElement("tr");
    for (const cell of row) {
      const td = document.createElement("td");
      if (cell && typeof cell === "object") {
        td.textContent = cell.text;
        if (cell.mono) td.className = "mono";
      } else {
        td.textContent = cell;
      }
      tr.append(td);
    }
    tbody.append(tr);
  }

  table.append(tbody);
  return table;
}

const isHumanDecision = (entry) =>
  entry.actor !== "timeout-policy" && (entry.kind === "approved" || entry.kind === "denied");

function destructiveRuns() {
  return [...state.incidents.values()].reduce(
    (sum, incident) =>
      sum + (incident.steps ?? []).filter((s) => s.tier === "destructive" && s.executedAt).length,
    0
  );
}

function openReport() {
  const m = state.metrics ?? {};
  const outcomes = m.outcomes ?? { engine: 0, assisted: 0, human: 0, deferred: 0 };
  const incidents = [...state.incidents.values()];
  const engine = incidents.filter((i) => i.outcome === "engine");
  const assisted = incidents.filter((i) => i.outcome === "assisted");
  const deferred = incidents.filter((i) => i.outcome === "deferred");
  const decisions = state.audit.filter(isHumanDecision);
  const timeouts = state.audit.filter((e) => e.actor === "timeout-policy");

  dom.reportMeta.textContent = `${new Date().toLocaleString()} · ${state.mode} mode · ${(m.alerts ?? 0).toLocaleString()} alerts · ${m.incidents ?? 0} incidents`;

  clear(dom.reportBody);
  const body = dom.reportBody;

  const summaryHead = document.createElement("h3");
  summaryHead.append(document.createTextNode("Analyst summary"));
  if (state.summary) {
    const badge = text("span", "tag report-badge", state.summary.source === "ai" ? "AI" : "Template");
    badge.dataset.tone = state.summary.source === "ai" ? "done" : "template";
    badge.title = state.summary.reason ?? "";
    summaryHead.append(badge);
  }
  body.append(summaryHead);
  body.append(text("p", null, state.summary?.text ?? "No summary generated yet."));

  body.append(
    text(
      "p",
      "report-outcomes",
      `Engine ${outcomes.engine} · Assisted ${outcomes.assisted} · Human denied ${outcomes.human} · Deferred ${outcomes.deferred} · Autonomy ${m.autonomy == null ? "—" : `${m.autonomy}%`} · Time to contain ${duration(m.timeToContainMs)}`
    )
  );

  body.append(text("h3", null, "What the engine did on its own"));
  body.append(
    reportTable(
      ["Host", "Incident", "Severity", "Steps run", "Contained in"],
      engine.map((i) => [
        i.host,
        i.label,
        i.severity,
        String((i.steps ?? []).filter((s) => s.executedAt).length),
        { text: duration(i.resolvedAt - i.openedAt), mono: true },
      ]),
      "Nothing contained by the engine alone in this window."
    )
  );

  body.append(text("h3", null, `Contained with assistance (${assisted.length})`));
  body.append(
    reportTable(
      ["Host", "Incident", "Assistance", "Steps run", "Contained in"],
      assisted.map((i) => [
        i.host,
        i.label,
        (i.assistance ?? []).join(", ") || "—",
        String((i.steps ?? []).filter((s) => s.executedAt).length),
        { text: duration(i.resolvedAt - i.openedAt), mono: true },
      ]),
      "Nothing needed a human, timeout or mode switch to contain."
    )
  );

  body.append(text("h3", null, `What humans decided (${decisions.length})`));
  body.append(
    reportTable(
      ["Time", "Analyst", "Decision", "Action", "Host"],
      decisions.map((entry) => [
        { text: clockTime(entry.at), mono: true },
        entry.actor,
        entry.kind,
        entry.actionLabel ?? entry.action ?? "—",
        { text: entry.host, mono: true },
      ]),
      "No human decisions recorded."
    )
  );

  body.append(text("h3", null, "Settled by the timeout policy"));
  body.append(
    reportTable(
      ["Time", "Action", "Tier", "Host", "Outcome"],
      timeouts.map((entry) => [
        { text: clockTime(entry.at), mono: true },
        entry.actionLabel ?? entry.action ?? "—",
        entry.tier ?? "—",
        { text: entry.host, mono: true },
        entry.kind === "deferred" ? "deferred, not executed" : "ran under the timeout policy",
      ]),
      "No hold reached its deadline."
    )
  );

  body.append(text("h3", null, `Deferred (${deferred.length})`));
  body.append(
    reportTable(
      ["Host", "Incident", "Rule", "Held action", "Assistance used"],
      deferred.map((i) => [
        i.host,
        i.label,
        i.rule,
        i.steps.find((s) => s.outcome === "hold")?.label ?? "—",
        (i.assistance ?? []).join(", ") || "none",
      ]),
      "Nothing was deferred."
    )
  );

  const foot = document.createElement("div");
  foot.className = "report-foot";
  foot.append(
    text("span", null, `Destructive actions executed: ${destructiveRuns()}`),
    text("span", null, `Queued at close: ${state.queued.length}`),
    text("span", null, `Autonomy ${m.autonomy == null ? "—" : `${m.autonomy}%`}`)
  );
  body.append(foot);

  dom.report.hidden = false;
  dom.reportClose.focus({ preventScroll: true });
}

function closeReport() {
  dom.report.hidden = true;
  dom.btnReport.focus({ preventScroll: true });
}

function reportPayload() {
  return {
    generatedAt: new Date().toISOString(),
    mode: state.mode,
    status: state.status,
    metrics: state.metrics,
    outcomes: state.metrics?.outcomes ?? null,
    summary: state.summary
      ? { source: state.summary.source, text: state.summary.text, model: state.summary.model, reason: state.summary.reason }
      : null,
    audit: state.audit,
    policy: state.policy,
    queued: state.queued,
    incidents: [...state.incidents.values()].map((incident) => ({
      id: incident.id,
      host: incident.host,
      rule: incident.rule,
      label: incident.label,
      severity: incident.severity,
      status: incident.status,
      outcome: incident.outcome,
      containedBy: incident.outcome,
      assistanceUsed: incident.assistanceUsed,
      assistance: incident.assistance,
      openedAt: incident.openedAt,
      resolvedAt: incident.resolvedAt,
      reviewedAt: incident.reviewedAt,
      steps: incident.steps,
    })),
  };
}

function exportReport() {
  const blob = new Blob([JSON.stringify(reportPayload(), null, 2)], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `nightwatch-shift-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.json`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1_000);
}

/* ---------------- wiring ---------------- */

dom.alertList.addEventListener("click", (event) => {
  const row = event.target.closest(".alert-row");
  if (!row) return;
  state.alertId = row.dataset.id;
  const alert = state.alerts.find((a) => a.id === row.dataset.id);
  const incident = alert ? incidentForAlert(alert) : null;
  if (incident) selectIncident(incident.id, { reveal: true, manual: true });
  else paint();
});

dom.queueList.addEventListener("click", (event) => {
  const row = event.target.closest(".q-row");
  if (!row) return;
  selectIncident(row.dataset.id, { manual: true });
});

dom.queueTabs.addEventListener("click", (event) => {
  const tab = event.target.closest("[role='tab']");
  if (!tab) return;
  state.tab = tab.dataset.tab;
  paint();
});

dom.queueTabs.addEventListener("keydown", (event) => {
  if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
  const tabs = [...dom.queueTabs.querySelectorAll("[role='tab']")];
  const index = tabs.indexOf(document.activeElement);
  if (index < 0) return;
  event.preventDefault();
  const next = tabs[(index + (event.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length];
  next.focus();
  state.tab = next.dataset.tab;
  paint();
});

dom.detail.addEventListener(
  "toggle",
  (event) => {
    const details = event.target.closest("details[data-fold]");
    if (!details) return;
    const key = details.dataset.fold;
    if (details.open) state.openSections.add(key);
    else state.openSections.delete(key);
  },
  true
);

async function sendDecision(action, id, button) {
  if (button) button.disabled = true;
  try {
    await fetch(`/api/approvals/${encodeURIComponent(id)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision: action, analyst: analystName() }),
    });
  } finally {
    if (button) button.disabled = false;
    paint();
    // The banner rebuilds around the next hold; keep the same action focused.
    dom.approvalBar.querySelector(`button[data-action="${action}"]`)?.focus({ preventScroll: true });
  }
}

dom.detail.addEventListener("click", async (event) => {
  const button = event.target.closest("button[data-action]");
  if (!button) return;

  const { action, id } = button.dataset;

  if (action === "approve" || action === "deny") {
    await sendDecision(action, id, button);
    return;
  }

  button.disabled = true;
  try {
    if (action === "review") {
      await fetch(`/api/incidents/${encodeURIComponent(id)}/review`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reviewed: button.dataset.reviewed === "true" }),
      });
    }
  } finally {
    button.disabled = false;
    paint();
    // Disabling the button dropped focus to the body; put it back on the
    // rebuilt equivalent so a keyboard flow is not interrupted.
    dom.detail
      .querySelector(`button[data-action="${action}"][data-id="${CSS.escape(id)}"]`)
      ?.focus({ preventScroll: true });
  }
});

dom.btnSummary.addEventListener("click", () => loadSummary(true));
dom.btnReadMore.addEventListener("click", openReport);
dom.btnSample.addEventListener("click", () => {
  closeMenu();
  loadSample();
});
dom.btnImport.addEventListener("click", () => {
  dom.fileImport.click();
});
dom.fileImport.addEventListener("change", () => {
  const file = dom.fileImport.files?.[0];
  if (file) importFile(file);
  dom.fileImport.value = "";
  closeMenu();
});
dom.btnSimulate.addEventListener("click", async () => {
  closeMenu();
  dom.btnSimulate.disabled = true;
  try {
    const response = await fetch("/api/simulate", { method: "POST" });
    const result = await response.json().catch(() => null);
    showImportErrors(response.ok ? [] : [result?.error ?? "could not inject an alert"]);
  } catch (error) {
    showImportErrors([`Could not inject an alert: ${error.message}`]);
  } finally {
    dom.btnSimulate.disabled = false;
  }
});

dom.btnDemo.addEventListener("click", async () => {
  dom.btnDemo.disabled = true;
  try {
    const response = await fetch("/api/demo", { method: "POST" });
    const result = await response.json().catch(() => null);
    if (response.ok) {
      showImportErrors([]);
      await loadSummary(true);
    } else {
      showImportErrors([result?.error ?? "demo already running"]);
    }
  } catch (error) {
    showImportErrors([`Could not start the demo: ${error.message}`]);
  } finally {
    syncDemo();
  }
});

dom.btnTraffic.addEventListener("click", async () => {
  const next = !state.traffic?.on;
  dom.btnTraffic.disabled = true;
  try {
    const response = await fetch("/api/traffic", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ on: next }),
    });
    const result = await response.json().catch(() => null);
    if (!response.ok) showImportErrors([result?.error ?? "could not change traffic"]);
    else showImportErrors([]);
  } catch (error) {
    showImportErrors([`Could not change traffic: ${error.message}`]);
  } finally {
    dom.btnTraffic.disabled = false;
  }
});

dom.btnReset.addEventListener("click", async () => {
  dom.btnReset.disabled = true;
  try {
    const response = await fetch("/api/reset", { method: "POST" });
    if (response.ok) {
      state.selectedId = null;
      state.alertId = null;
      state.lastManualSelectAt = 0;
      state.openSections.clear();
      showImportErrors([]);
      loadSummary(true);
    } else {
      showImportErrors(["Reset failed."]);
    }
  } catch (error) {
    showImportErrors([`Reset failed: ${error.message}`]);
  } finally {
    dom.btnReset.disabled = false;
  }
});

dom.btnStage.addEventListener("click", () => setStage(!state.stage));

dom.btnPolicy.addEventListener("click", () => {
  if (state.policyOpen) closePolicy();
  else openPolicy();
});
dom.btnPolicyClose.addEventListener("click", () => closePolicy());

document.addEventListener("pointerdown", (event) => {
  if (!state.policyOpen) return;
  if (dom.policyPanel.contains(event.target) || dom.btnPolicy.contains(event.target)) return;
  closePolicy({ restore: false });
});

dom.moreMenu.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && dom.moreMenu.open) {
    closeMenu();
    dom.moreMenu.querySelector("summary")?.focus();
  }
});
document.addEventListener("pointerdown", (event) => {
  if (!dom.moreMenu.open) return;
  if (dom.moreMenu.contains(event.target)) return;
  closeMenu();
});

dom.apApprove.dataset.action = "approve";
dom.apDeny.dataset.action = "deny";
dom.approvalBar.addEventListener("click", (event) => {
  const button = event.target.closest("button[data-action]");
  if (!button) return;
  sendDecision(button.dataset.action, button.dataset.id, button);
});

dom.btnReport.addEventListener("click", openReport);
dom.reportClose.addEventListener("click", closeReport);
dom.reportPrint.addEventListener("click", () => window.print());
dom.reportExport.addEventListener("click", exportReport);
dom.report.addEventListener("click", (event) => {
  if (event.target === dom.report) closeReport();
});

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    if (!dom.report.hidden) {
      closeReport();
      return;
    }
    if (state.policyOpen) {
      closePolicy();
      return;
    }
  }

  // Stage shortcut: P, never while typing and never with a modifier held.
  if (event.key.toLowerCase() !== "p" || event.repeat) return;
  if (event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
  const target = event.target;
  if (
    target instanceof HTMLElement &&
    (target.isContentEditable ||
      target.tagName === "INPUT" ||
      target.tagName === "TEXTAREA" ||
      target.tagName === "SELECT")
  ) {
    return;
  }
  event.preventDefault();
  setStage(!state.stage);
});

/* The name is attached to every approve or deny, so it survives a reload. */
try {
  const stored = localStorage.getItem("nightwatch.analyst");
  if (stored) dom.analyst.value = stored;
} catch {
  /* private mode without storage still works, it just does not remember */
}
dom.analyst.addEventListener("change", () => {
  try {
    localStorage.setItem("nightwatch.analyst", dom.analyst.value.trim());
  } catch {
    /* ignore */
  }
});

/* ---------------- stream ---------------- */

function connect() {
  const source = new EventSource("/api/stream");

  source.addEventListener("open", () => {
    state.connected = true;
    renderMetrics();
  });

  source.addEventListener("error", () => {
    state.connected = false;
    renderMetrics();
  });

  for (const name of [
    "snapshot",
    "alert",
    "incident",
    "step",
    "approval",
    "resolved",
    "mode",
    "demo",
    "traffic",
  ]) {
    source.addEventListener(name, (event) => {
      state.connected = true;
      try {
        applyEvent(name, JSON.parse(event.data));
      } catch {
        /* a malformed frame must not take the console down */
      }
    });
  }
}

/* ---------------- tick + boot ---------------- */

function tick() {
  if (state.approvals.size) updateCountdown();
  if (state.demo?.running) syncDemo();

  // Only the pending-decision block has a live countdown, so only then is a
  // rebuild of the detail worth doing.
  if (dom.detail.querySelector(".decision")) withFocusPreserved(renderDetail);
}
setInterval(tick, 1000);

async function boot() {
  try {
    const response = await fetch("/api/state");
    if (response.ok) applySnapshot(await response.json());
  } catch {
    /* the stream sends a snapshot on connect */
  }
  connect();
  loadSummary();
  setInterval(() => loadSummary(), 20_000);
  tick();
}

boot();
