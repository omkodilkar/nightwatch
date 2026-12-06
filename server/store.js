/**
 * State store.
 *
 * The only source of truth in the product. Every HUD number the browser shows
 * is computed here and shipped over the wire; the client does no arithmetic of
 * its own, so nothing on screen can disagree with anything else.
 *
 * A hold is not a deadlock. In supervised mode an unanswered hold on a safe or
 * disruptive action runs under the timeout policy and the playbook continues,
 * so a sleeping analyst still gets containment. A destructive action is never
 * run on timeout — it is deferred, and the report says so.
 *
 * Every terminal incident carries exactly one outcome:
 *   engine   — every step ran without a hold, a human, a timeout or a mode switch
 *   assisted — containment completed with one of those three kinds of help
 *   human    — an analyst denied a held action and that ended the incident
 *   deferred — the incident closed without containment, action still held
 * An incident that was assisted and then deferred counts only as deferred; the
 * assistance is kept on the record for the report.
 */

import { correlate, rank as severityRank, DEFAULT_WINDOW_MS } from "./engine.js";
import { RULES } from "./rules.js";
import { planFor } from "./playbook.js";
import { ACTIONS, decide, policyMatrix, MODES } from "./policy.js";
import { FLEET, HOST_BY_NAME, ATTACKABLE } from "./fleet.js";

const MAX_ALERTS = 400;
const MAX_OPEN_INCIDENTS = 160;
const MAX_RESOLVED = 40;
const MAX_HANDLED = 600;
const MAX_AUDIT = 100;
const MAX_BATCH = 200;
const MAX_HOLDS = 40;
const DEFAULT_APPROVAL_TIMEOUT = 25_000;
const DEFAULT_CRITICAL_TIMEOUT = 10_000;
const DEFAULT_MAX_PENDING = 5;
const SOURCE_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const COUNTER_CEILING = Number.MAX_SAFE_INTEGER - 1;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** A finite positive timeout, or the supplied default. */
function positiveMs(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.round(n) : fallback;
}

function positiveInt(value, fallback, min = 1) {
  const n = Number(value);
  return Number.isFinite(n) && n >= min ? Math.floor(n) : fallback;
}

/** Cumulative counters must never leave the safe integer range. */
function bump(value) {
  return value >= COUNTER_CEILING ? COUNTER_CEILING : value + 1;
}

/** The story the demo plays, in order. Fixed hosts, fixed sources, fixed times. */
const DEFAULT_DEMO_SCRIPT = Object.freeze([
  { at: 0, rule: "ssh_bruteforce", host: "API-01", source: "203.0.113.40" },
  { at: 8_000, rule: "priv_escalation", host: "API-01", source: "203.0.113.40" },
  { at: 20_000, rule: "ransomware", host: "BACKUP-01", source: "192.0.2.77" },
]);

const TIER_WEIGHT = { safe: 1, disruptive: 2, destructive: 3 };
const RESOLUTION = { engine: "contained", assisted: "contained", human: "denied", deferred: "deferred" };
const CRITICAL_RANK = severityRank("critical");

export function createStore(options = {}) {
  const approvalTimeoutMs = positiveMs(
    options.approvalTimeoutMs ?? process.env.NW_APPROVAL_TIMEOUT_MS,
    DEFAULT_APPROVAL_TIMEOUT
  );
  const criticalTimeoutMs = positiveMs(
    options.criticalTimeoutMs ?? process.env.NW_CRITICAL_TIMEOUT_MS,
    DEFAULT_CRITICAL_TIMEOUT
  );
  const maxPending = positiveInt(options.maxPendingApprovals, DEFAULT_MAX_PENDING);
  const maxOpenIncidents = positiveInt(options.maxOpenIncidents, MAX_OPEN_INCIDENTS);
  const maxHolds = Math.max(maxPending, positiveInt(options.maxHolds, MAX_HOLDS));
  // Server time is authoritative. Tests that need window splitting opt in.
  const trustClientTs = Boolean(options.trustClientTs);
  const demoScript =
    Array.isArray(options.demoScript) && options.demoScript.length
      ? options.demoScript
      : DEFAULT_DEMO_SCRIPT;

  const listeners = new Set();

  const state = {
    mode: "supervised",
    windowMs: DEFAULT_WINDOW_MS,
    alerts: [],
    incidents: new Map(),
    approvals: new Map(),
    waiting: [],
    audit: [],
  };

  /**
   * Incidents already answered, oldest first. Correlation is derived from the
   * alert buffer, so pruning a resolved incident would otherwise let the next
   * ingest rebuild it from the same alerts and respond to it a second time.
   */
  const handled = new Map();

  let seq = 0;
  let approvalSeq = 0;
  // Bumped by a board clear. Timers armed before it must not land on the new board.
  let generation = 0;
  const stats = { created: 0, ingested: 0, humanDecisions: 0, expiredDecisions: 0 };

  const demo = {
    running: false,
    startedAt: null,
    cuesFired: 0,
    generation: 0,
    timers: [],
    settleTimer: null,
  };

  let trafficOn = options.traffic !== false;
  let trafficLoop = 0;
  let loopRunning = false;

  /* ---------------- plumbing ---------------- */

  function subscribe(fn) {
    listeners.add(fn);
    return () => listeners.delete(fn);
  }

  function emit(event, data) {
    for (const fn of listeners) {
      try {
        fn(event, data);
      } catch {
        /* a dead SSE client must never stop the engine */
      }
    }
  }

  /* ---------------- derived views ---------------- */

  function isQueued(record) {
    if (!record.pendingApproval) return false;
    const approval = state.approvals.get(record.pendingApproval);
    return !approval || !approval.active;
  }

  function view(record) {
    return {
      id: record.id,
      host: record.host,
      rule: record.rule,
      label: record.label,
      rationale: record.rationale,
      evidence: record.evidence,
      nextSteps: record.steps
        .filter((s) => !s.executedAt)
        .map((s) => ({ action: s.action, label: s.label, detail: s.detail, tier: s.tier, outcome: s.outcome })),
      reviewedAt: record.reviewedAt,
      severity: record.severity,
      baseSeverity: record.baseSeverity,
      escalated: record.escalated,
      distinctRules: record.distinctRules,
      correlatedWith: record.correlatedWith,
      alertCount: record.alertCount,
      status: record.status,
      queued: isQueued(record),
      openedAt: record.openedAt,
      resolvedAt: record.resolvedAt,
      outcome: record.outcome,
      containedBy: record.outcome,
      assistanceUsed: record.assistance.length > 0,
      assistance: [...record.assistance],
      pendingApproval: record.pendingApproval,
      steps: record.steps.map((s) => ({ ...s })),
    };
  }

  /** Approvals a human can act on right now. */
  function pendingLive() {
    return [...state.approvals.values()].filter((a) => a.active && !a.decision);
  }

  function pendingApprovals() {
    return pendingLive().map((a) => ({ ...a, members: a.members.map((m) => ({ ...m })) }));
  }

  function queuedApprovals() {
    return state.waiting.map((a) => ({ ...a, members: a.members.map((m) => ({ ...m })) }));
  }

  function mean(values) {
    if (!values.length) return null;
    return Math.round(values.reduce((sum, v) => sum + v, 0) / values.length);
  }

  function metrics() {
    const now = Date.now();
    const recent = state.alerts.filter((a) => now - a.ts <= 10_000).length;
    const incidents = [...state.incidents.values()];
    const resolved = incidents.filter((i) => i.resolvedAt);

    const outcomes = { engine: 0, assisted: 0, human: 0, deferred: 0 };
    for (const incident of resolved) {
      if (incident.outcome && incident.outcome in outcomes) outcomes[incident.outcome] += 1;
    }
    const settled = outcomes.engine + outcomes.assisted + outcomes.human + outcomes.deferred;

    // Containment time is measured only on incidents the engine closed alone.
    // Assisted, human and deferred incidents deliberately do not move it.
    const engineResolved = resolved.filter((i) => i.outcome === "engine");
    const timeToContainMs = mean(engineResolved.map((i) => i.resolvedAt - i.openedAt));
    const decisionWaitMs = mean(
      [...state.approvals.values()]
        .filter((a) => a.decidedBy && a.decidedBy !== "timeout-policy" && a.settledAt)
        .map((a) => a.settledAt - a.requestedAt)
    );

    return {
      alerts: stats.ingested,
      alertsInBuffer: state.alerts.length,
      alertsPerSec: Math.round((recent / 10) * 10) / 10,
      incidents: stats.created,
      open: incidents.filter((i) => !i.resolvedAt).length,
      highPriority: incidents.filter((i) => severityRank(i.severity) >= 2 && !i.reviewedAt).length,
      reviewed: incidents.filter((i) => Boolean(i.reviewedAt)).length,
      awaiting: pendingLive().length,
      queued: state.waiting.length,
      autoContained: outcomes.engine,
      assisted: outcomes.assisted,
      humanContained: outcomes.human,
      deferred: outcomes.deferred,
      held: outcomes.deferred,
      outcomes,
      settled,
      humanDecisions: stats.humanDecisions,
      expired: stats.expiredDecisions,
      timeToContainMs,
      decisionWaitMs,
      autonomy: settled ? Math.round((outcomes.engine / settled) * 100) : null,
      escalated: incidents.filter((i) => i.escalated).length,
      rules: new Set(state.alerts.map((a) => a.rule)).size,
    };
  }

  /**
   * Fleet status, not queue status. A pending approval is normal background
   * state; it only becomes the headline when a decision is about to time out
   * and actually needs someone. Otherwise the engine is containing.
   */
  const URGENT_MS = 10_000;

  function status() {
    const now = Date.now();
    if (pendingLive().some((a) => a.expiresAt - now <= URGENT_MS)) return "AWAITING APPROVAL";
    if ([...state.incidents.values()].some((i) => !i.resolvedAt)) return "CONTAINING";
    return "NOMINAL";
  }

  function trafficState() {
    return { on: trafficOn, paused: demo.running && trafficOn };
  }

  /** Every event carries the authoritative block, so the client can never drift. */
  function packet() {
    return {
      metrics: metrics(),
      status: status(),
      approvals: pendingApprovals(),
      queued: queuedApprovals(),
      // Tail only: the shift report needs the last few decisions, not the log.
      audit: state.audit.slice(-12).reverse(),
      demo: {
        running: demo.running,
        startedAt: demo.startedAt,
        cues: demoScript.length,
        cuesFired: demo.cuesFired,
        trafficPaused: demo.running && trafficOn,
      },
      traffic: trafficState(),
    };
  }

  /* ---------------- playbook execution ---------------- */

  async function runPlaybook(record) {
    while (record.cursor < record.steps.length) {
      if (record.discarded || record.status !== "open") return;

      const step = record.steps[record.cursor];
      const decision = decide(step.action, state.mode);

      step.outcome = decision.outcome;
      step.reason = decision.reason;

      if (decision.outcome === "auto") {
        step.startedAt = Date.now();
        await sleep(step.tier === "safe" ? 45 : 110);
        if (record.discarded) return;
        // The decision was taken when the step started. A stricter mode set
        // while it runs does not cancel it; the next step reads the new mode.
        step.executedAt = Date.now();
        step.durationMs = step.executedAt - step.startedAt;
        record.cursor += 1;
        emit("step", { incidentId: record.id, step: { ...step }, ...packet() });
        continue;
      }

      // Held. Every mode lands here for destructive actions, with no exception.
      requestHold(record, step, decision);
      return;
    }

    finish(record, "contained");
  }

  /** Execute the step a hold was asking about, then keep going. */
  function advance(record, action, approvedBy, note) {
    if (record.discarded || record.resolvedAt) return false;

    const index = record.steps.findIndex((s, i) => i >= record.cursor && s.action === action);
    if (index < 0) return false;

    record.cursor = index;
    const step = record.steps[index];
    step.outcome = "auto";
    step.reason = note;
    step.startedAt = Date.now();
    step.executedAt = Date.now();
    step.durationMs = 0;
    step.approvedBy = approvedBy;
    record.cursor += 1;
    record.status = "open";
    record.pendingApproval = null;

    if (approvedBy && approvedBy !== "engine") {
      const kind =
        approvedBy === "timeout-policy" || approvedBy === "mode-switch" ? approvedBy : "human";
      if (!record.assistance.includes(kind)) record.assistance.push(kind);
    }

    emit("step", { incidentId: record.id, step: { ...step }, ...packet() });
    void runPlaybook(record);
    return true;
  }

  /** Resolution status is the outcome, not just "closed" — the UI reads it directly. */
  function finish(record, requested = "contained") {
    if (record.resolvedAt) return;

    const outcome =
      requested === "deferred"
        ? "deferred"
        : requested === "human"
          ? "human"
          : record.assistance.length
            ? "assisted"
            : "engine";

    record.outcome = outcome;
    record.containedBy = outcome;
    record.status = RESOLUTION[outcome] ?? "closed";
    record.resolvedAt ??= Date.now();
    for (const approval of state.approvals.values()) {
      if (approval.members.some((m) => m.incidentId === record.id) && !approval.decision) {
        approval.decision = "expired";
        approval.settledAt = Date.now();
        approval.members = approval.members.filter((m) => m.incidentId !== record.id);
      }
    }
    record.pendingApproval = null;
    prune();
    emit("resolved", { incident: view(record), ...packet() });
    maybeFinishDemo();
  }

  /* ---------------- approvals ---------------- */

  const holdWeight = (a) =>
    (TIER_WEIGHT[a.tier] ?? 0) * 10 + severityRank(a.severity) + (a.escalated ? 5 : 0);

  function makeHold(record, step, decision) {
    return {
      id: `P${++approvalSeq}`,
      host: record.host,
      action: step.action,
      actionLabel: step.label,
      detail: step.detail,
      tier: step.tier,
      severity: record.severity,
      escalated: record.escalated,
      reason: decision.reason,
      members: [memberOf(record)],
      active: false,
      critical: false,
      timeoutMs: null,
      requestedAt: null,
      expiresAt: null,
      decision: null,
      decidedBy: null,
      settledAt: null,
      outcome: null,
    };
  }

  const memberOf = (record) => ({
    incidentId: record.id,
    label: record.label,
    host: record.host,
    rule: record.rule,
    severity: record.severity,
  });

  function joinHold(hold, record) {
    if (hold.members.some((m) => m.incidentId === record.id)) return;
    hold.members.push(memberOf(record));
    if (severityRank(record.severity) > severityRank(hold.severity)) hold.severity = record.severity;
    hold.escalated ||= record.escalated;

    record.status = "awaiting";
    record.pendingApproval = hold.id;

    // A hold that now covers a critical incident gets the critical deadline.
    if (hold.active && !hold.critical && severityRank(hold.severity) >= CRITICAL_RANK) {
      hold.critical = true;
      hold.timeoutMs = criticalTimeoutMs;
      hold.expiresAt = hold.requestedAt + criticalTimeoutMs;
    }

    if (hold.active) {
      emit("approval", { approval: { ...hold }, incident: view(record), ...packet() });
    } else {
      emit("incident", { incident: view(record), ...packet() });
    }
  }

  function activate(hold, now) {
    hold.active = true;
    hold.critical = severityRank(hold.severity) >= CRITICAL_RANK;
    hold.timeoutMs = hold.critical ? criticalTimeoutMs : approvalTimeoutMs;
    hold.requestedAt = now;
    hold.expiresAt = now + hold.timeoutMs;
    state.waiting = state.waiting.filter((w) => w.id !== hold.id);
    state.approvals.set(hold.id, hold);

    for (const member of hold.members) {
      const record = state.incidents.get(member.incidentId);
      if (record) {
        record.status = "awaiting";
        record.pendingApproval = hold.id;
      }
    }

    const first = state.incidents.get(hold.members[0]?.incidentId);
    emit("approval", {
      approval: { ...hold },
      incident: first ? view(first) : null,
      ...packet(),
    });
  }

  /** Park a hold without losing it: it keeps its place in the queue. */
  function park(hold) {
    hold.active = false;
    hold.requestedAt = null;
    hold.expiresAt = null;
    state.approvals.delete(hold.id);
    if (!state.waiting.some((w) => w.id === hold.id)) state.waiting.push(hold);

    for (const member of hold.members) {
      const record = state.incidents.get(member.incidentId);
      if (record) record.pendingApproval = hold.id;
    }
  }

  /**
   * Holds never stack without limit, but a critical incident is never deferred
   * for lack of a slot: it either takes the slot from a weaker hold (which goes
   * back to waiting) or waits in line. Nothing is dropped silently.
   */
  function requestHold(record, step, decision) {
    const now = Date.now();

    const twin =
      pendingLive().find((a) => a.host === record.host && a.action === step.action) ??
      state.waiting.find((a) => a.host === record.host && a.action === step.action);

    if (twin) {
      joinHold(twin, record);
      return;
    }

    if (pendingLive().length + state.waiting.length >= maxHolds) {
      deferRecord(record, "approval capacity reached; no hold was queued");
      return;
    }

    const hold = makeHold(record, step, decision);

    if (pendingLive().length < maxPending) {
      activate(hold, now);
      return;
    }

    const weakest = [...pendingLive()].sort(
      (a, b) => holdWeight(a) - holdWeight(b) || a.requestedAt - b.requestedAt
    )[0];

    if (weakest && holdWeight(hold) > holdWeight(weakest)) {
      park(weakest);
      activate(hold, now);
      return;
    }

    park(hold);
    record.status = "awaiting";
    record.pendingApproval = hold.id;
    emit("approval", { approval: { ...hold }, incident: view(record), ...packet() });
  }

  /** A slot freed up: the strongest waiting hold takes it. */
  function promoteWaiting() {
    if (!state.waiting.length) return;
    state.waiting.sort((a, b) => holdWeight(b) - holdWeight(a) || a.id.localeCompare(b.id));
    const now = Date.now();
    while (state.waiting.length && pendingLive().length < maxPending) {
      activate(state.waiting[0], now);
    }
  }

  function settle(approval, decision, actor, note, { logged = true } = {}) {
    approval.decision = decision;
    approval.decidedBy = actor;
    approval.settledAt = Date.now();
    approval.outcome = note ?? null;
    approval.active = false;

    // A destructive hold that expired is logged once, by deferRecord, as a
    // deferral. Logging it here too would claim the action ran.
    if (!logged) return;

    audit({
      at: approval.settledAt,
      actor,
      kind: decision,
      action: approval.action,
      actionLabel: approval.actionLabel,
      host: approval.host,
      tier: approval.tier,
      incidents: approval.members.map((m) => m.incidentId),
    });
  }

  function audit(entry) {
    state.audit.push(entry);
    if (state.audit.length > MAX_AUDIT) state.audit.splice(0, state.audit.length - MAX_AUDIT);
  }

  /**
   * The dead-man's switch.
   *
   * Supervised mode exists so a human can stop a disruptive action, not so an
   * absent human can stop containment forever. When the clock runs out on a
   * safe or disruptive step, the timeout policy takes the decision and the
   * playbook carries on. Destructive steps are still never run.
   */
  function expire(approval) {
    const record0 = state.incidents.get(approval.members[0]?.incidentId);
    const mode = state.mode;
    const deadMan = approval.tier !== "destructive" && mode === "supervised";

    if (!deadMan) {
      stats.expiredDecisions = bump(stats.expiredDecisions);
      settle(approval, "expired", "timeout-policy", "no analyst answered before the deadline", {
        logged: false,
      });
      for (const member of approval.members) {
        const record = state.incidents.get(member.incidentId);
        if (record) deferRecord(record, "no analyst answered before the deadline");
      }
      promoteWaiting();
      return;
    }

    stats.expiredDecisions = bump(stats.expiredDecisions);
    settle(approval, "expired", "timeout-policy", `${approval.tier} action ran under the timeout policy`);
    for (const member of approval.members) {
      const record = state.incidents.get(member.incidentId);
      if (!record) continue;
      if (!advance(record, approval.action, "timeout-policy", "timeout policy: no analyst answered")) {
        deferRecord(record, "no analyst answered before the deadline");
      }
    }
    if (record0) emit("incident", { incident: view(record0), ...packet() });
    promoteWaiting();
  }

  function deferRecord(record, why) {
    if (record.discarded || record.resolvedAt) return;
    const held = record.steps[record.cursor];
    const now = Date.now();
    record.pendingApproval = null;
    record.resolvedAt = now;
    record.status = "deferred";
    record.outcome = "deferred";
    record.containedBy = "deferred";
    audit({
      at: now,
      actor: "timeout-policy",
      kind: "deferred",
      action: held?.action ?? null,
      actionLabel: held?.label ?? null,
      host: record.host,
      tier: held?.tier ?? null,
      incidents: [record.id],
    });
    finish(record, "deferred");
  }

  function expireOverdue() {
    const now = Date.now();
    for (const approval of pendingLive()) {
      if (approval.expiresAt != null && now >= approval.expiresAt) expire(approval);
    }
  }

  // 200ms so the dead-man switch lands close to the countdown the room sees.
  const expiryTimer = setInterval(expireOverdue, 200);
  expiryTimer.unref?.();

  function prune() {
    const resolved = [...state.incidents.values()]
      .filter((i) => i.resolvedAt)
      .sort((a, b) => a.resolvedAt - b.resolvedAt);
    while (resolved.length > MAX_RESOLVED) {
      const oldest = resolved.shift();
      state.incidents.delete(oldest.id);
      for (const [id, approval] of state.approvals) {
        if (approval.members.some((m) => m.incidentId === oldest.id)) state.approvals.delete(id);
      }
      state.waiting = state.waiting.filter(
        (hold) => !hold.members.some((m) => m.incidentId === oldest.id)
      );
    }
    for (const [id, approval] of state.approvals) {
      // A settled approval is history. An active one is never pruned.
      if (approval.decision && Date.now() - (approval.settledAt ?? 0) > 60_000) {
        state.approvals.delete(id);
      }
    }
  }

  /* ---------------- ingest ---------------- */

  function normalizeSource(source, fallback) {
    if (source == null || source === "") return { ok: true, value: fallback };
    const value = String(source).trim();
    if (value.length > 45) return { ok: false, error: `source too long: ${value.slice(0, 20)}…` };
    if (!SOURCE_RE.test(value)) return { ok: false, error: `source is not an address: ${value}` };
    return { ok: true, value };
  }

  function ingest(input) {
    const ruleId = input?.rule;
    const rule = RULES[ruleId];
    if (!rule) return { ok: false, error: `unknown rule: ${ruleId}` };

    const host = input?.host;
    if (!HOST_BY_NAME.has(host)) return { ok: false, error: `unknown host: ${host}` };

    const source = normalizeSource(input.source, "203.0.113.0");
    if (!source.ok) return { ok: false, error: source.error };

    const ts = trustClientTs && Number.isFinite(input.ts) ? input.ts : Date.now();
    const alert = {
      id: `A${seq + 1}`,
      seq: seq + 1,
      rule: ruleId,
      label: rule.label,
      host,
      source: source.value,
      severity: rule.severity,
      ts,
    };

    // Correlate before committing so a full board rejects the alert whole
    // instead of half-registering an incident it cannot hold.
    const incidents = correlate([...state.alerts, alert], { windowMs: state.windowMs });
    const fresh = incidents.filter((i) => !state.incidents.has(i.id) && !handled.has(i.id));
    const openCount = [...state.incidents.values()].filter((i) => !i.resolvedAt).length;
    const holdCount = pendingLive().length + state.waiting.length;

    if (openCount + fresh.length > maxOpenIncidents) {
      return {
        ok: false,
        error: `incident capacity reached (${maxOpenIncidents} open); alert not accepted`,
      };
    }
    if (holdCount + fresh.length > maxHolds) {
      return {
        ok: false,
        error: `approval capacity reached (${maxHolds} holds); alert not accepted`,
      };
    }

    seq += 1;
    stats.ingested = bump(stats.ingested);
    state.alerts.push(alert);
    if (state.alerts.length > MAX_ALERTS) state.alerts.splice(0, state.alerts.length - MAX_ALERTS);

    for (const incident of incidents) {
      const existing = state.incidents.get(incident.id);

      if (existing) {
        // A peer arrived on the same host: refresh the correlation view of an
        // incident that is still in flight so both sides escalate together.
        if (!existing.resolvedAt) syncIncident(existing, incident);
        continue;
      }

      if (handled.has(incident.id)) continue;
      remember(incident.id);
      register(incident, ts);
    }

    emit("alert", { alert, ...packet() });
    return { ok: true, alert };
  }

  function remember(id) {
    handled.set(id, Date.now());
    while (handled.size > MAX_HANDLED) {
      handled.delete(handled.keys().next().value);
    }
  }

  function syncIncident(record, incident) {
    let changed = false;
    const fields = {
      severity: incident.severity,
      baseSeverity: incident.baseSeverity,
      escalated: incident.escalated,
      distinctRules: incident.distinctRules,
      alertCount: incident.alertCount,
    };

    for (const [key, value] of Object.entries(fields)) {
      if (record[key] !== value) {
        record[key] = value;
        changed = true;
      }
    }

    const peerChanged =
      record.correlatedWith.length !== incident.correlatedWith.length ||
      record.correlatedWith.some((id, i) => id !== incident.correlatedWith[i]);
    if (peerChanged) {
      record.correlatedWith = [...incident.correlatedWith];
      changed = true;
    }

    // Escalation buys a containment step the rule did not ask for.
    if (
      incident.escalated &&
      record.status === "open" &&
      record.cursor < record.steps.length &&
      !record.steps.some((s) => s.action === "isolate_host")
    ) {
      const action = ACTIONS.isolate_host;
      record.steps.splice(record.cursor, 0, {
        index: -1,
        action: "isolate_host",
        label: action.label,
        detail: action.detail,
        tier: action.tier,
        outcome: null,
        reason: null,
        startedAt: null,
        executedAt: null,
        durationMs: null,
        approvedBy: null,
      });
      record.steps.forEach((s, i) => {
        s.index = i;
      });
      changed = true;
    }

    if (changed) {
      record.evidence = evidenceFor(incident);
      record.rationale = rationaleFor(incident);
      emit("incident", { incident: view(record), ...packet() });
    }
  }

  function evidenceFor(incident) {
    const ids = new Set(incident.alertIds ?? []);
    return state.alerts
      .filter((a) => ids.has(a.id))
      .slice(-8)
      .map((a) => ({ id: a.id, ts: a.ts, rule: a.rule, label: a.label, host: a.host, source: a.source }));
  }

  function rationaleFor(incident) {
    const windowSec = Math.round(state.windowMs / 1000);
    if (incident.escalated) {
      return `Escalated: ${incident.distinctRules} distinct rules fired on ${incident.host} inside the ${windowSec}s window.`;
    }
    const label = incident.label ?? RULES[incident.rule]?.label ?? incident.rule;
    return `Grouped ${incident.alertCount} alert${incident.alertCount === 1 ? "" : "s"} for ${label} on ${incident.host} inside the ${windowSec}s window.`;
  }

  function reviewIncident(id, reviewed = true) {
    const record = state.incidents.get(id);
    if (!record) return { ok: false, error: "unknown incident" };
    record.reviewedAt = reviewed ? Date.now() : null;
    emit("incident", { incident: view(record), ...packet() });
    return { ok: true, reviewedAt: record.reviewedAt };
  }

  function register(incident, openedAt) {
    const record = {
      ...incident,
      correlatedWith: [...incident.correlatedWith],
      label: RULES[incident.rule].label,
      evidence: evidenceFor(incident),
      rationale: rationaleFor(incident),
      reviewedAt: null,
      status: "open",
      queued: false,
      openedAt: incident.firstTs ?? openedAt,
      resolvedAt: null,
      outcome: null,
      containedBy: null,
      assistance: [],
      pendingApproval: null,
      steps: planFor(incident.rule),
      cursor: 0,
      discarded: false,
    };

    state.incidents.set(record.id, record);
    stats.created = bump(stats.created);
    emit("incident", { incident: view(record), ...packet() });
    void runPlaybook(record);
  }

  /* ---------------- human decisions ---------------- */

  function respondApproval(approvalId, decision, analyst) {
    const approval = state.approvals.get(approvalId);
    if (!approval) {
      const queued = state.waiting.find((a) => a.id === approvalId);
      return queued
        ? { ok: false, error: "approval is still queued behind a free slot" }
        : { ok: false, error: "unknown approval" };
    }
    if (approval.decision) return { ok: false, error: `approval already ${approval.decision}` };
    if (!approval.active) return { ok: false, error: "approval is still queued behind a free slot" };

    const actor = String(analyst ?? "").trim().slice(0, 40) || "unnamed analyst";
    const approved = decision === "approve";
    stats.humanDecisions = bump(stats.humanDecisions);
    settle(approval, approved ? "approved" : "denied", actor, approved ? "approved by human" : "denied by human");

    for (const member of approval.members) {
      const record = state.incidents.get(member.incidentId);
      if (!record) continue;

      if (!approved) {
        finish(record, "human");
        continue;
      }

      if (!advance(record, approval.action, actor, `approved by ${actor}`)) {
        record.pendingApproval = null;
      }
    }

    promoteWaiting();
    return { ok: true, decision: approved ? "approved" : "denied", analyst: actor };
  }

  /* ---------------- controls ---------------- */

  /**
   * Release every hold the new mode would run on its own. Destructive holds are
   * never eligible, queued holds are released too, and a stricter mode simply
   * leaves holds where they are. Steps already running are untouched.
   */
  function releaseEligibleHolds(mode) {
    const eligible = [...state.approvals.values(), ...state.waiting].filter(
      (hold) =>
        !hold.decision &&
        hold.tier !== "destructive" &&
        decide(hold.action, mode).outcome === "auto"
    );

    const now = Date.now();
    for (const hold of eligible) {
      hold.decision = "released";
      hold.decidedBy = "mode-switch";
      hold.settledAt = now;
      hold.outcome = `${hold.tier} action released by the new mode`;
      hold.active = false;
      state.approvals.delete(hold.id);
      state.waiting = state.waiting.filter((w) => w.id !== hold.id);

      audit({
        at: now,
        actor: "mode-switch",
        kind: "released",
        action: hold.action,
        actionLabel: hold.actionLabel,
        host: hold.host,
        tier: hold.tier,
        incidents: hold.members.map((m) => m.incidentId),
      });

      for (const member of hold.members) {
        const record = state.incidents.get(member.incidentId);
        if (!record || record.resolvedAt) continue;
        record.pendingApproval = null;
        if (!advance(record, hold.action, "mode-switch", "released by mode change")) {
          record.status = "open";
          void runPlaybook(record);
        }
      }
    }

    return eligible.length;
  }

  function setMode(mode) {
    if (!MODES.includes(mode)) return { ok: false, error: `unknown mode: ${mode}` };
    state.mode = mode;
    const released = releaseEligibleHolds(mode);
    promoteWaiting();
    emit("mode", { mode, ...packet() });
    return { ok: true, mode, released };
  }

  function clearBoard() {
    generation += 1;
    endDemo();
    for (const record of state.incidents.values()) record.discarded = true;
    state.alerts = [];
    state.incidents.clear();
    state.approvals.clear();
    state.waiting = [];
    state.audit = [];
    handled.clear();
    seq = 0;
    approvalSeq = 0;
    stats.created = 0;
    stats.ingested = 0;
    stats.humanDecisions = 0;
    stats.expiredDecisions = 0;
    state.mode = "supervised";
  }

  /** Clear the board. Traffic keeps its current on/off setting. */
  function reset() {
    clearBoard();
    emit("snapshot", snapshot());
    return { ok: true, mode: state.mode, traffic: trafficOn };
  }

  function endDemo() {
    demo.generation += 1;
    for (const timer of demo.timers) clearTimeout(timer);
    demo.timers = [];
    if (demo.settleTimer) {
      clearInterval(demo.settleTimer);
      demo.settleTimer = null;
    }
    demo.running = false;
    demo.startedAt = null;
    demo.cuesFired = 0;
  }

  function stopDemo() {
    const wasRunning = demo.running;
    endDemo();
    if (wasRunning) emit("demo", { ...packet() });
    return { ok: true, running: false };
  }

  /** Ends only once every scripted incident has reached a terminal outcome. */
  function maybeFinishDemo() {
    if (!demo.running) return;
    if (demo.cuesFired < demoScript.length) return;

    for (const cue of demoScript) {
      const incident = [...state.incidents.values()].find(
        (i) => i.rule === cue.rule && i.host === cue.host
      );
      if (!incident || !incident.resolvedAt) return;
    }

    endDemo();
    emit("demo", { ...packet() });
  }

  /** Plays the same story, in the same order, every time. */
  function startDemo() {
    if (demo.running) return { ok: false, error: "demo already running" };

    clearBoard();
    demo.generation += 1;
    const runGeneration = demo.generation;
    demo.running = true;
    demo.startedAt = Date.now();
    demo.cuesFired = 0;
    demo.timers = [];

    emit("snapshot", snapshot());

    for (const cue of demoScript) {
      demo.timers.push(
        setTimeout(() => {
          if (!demo.running || runGeneration !== demo.generation) return;
          demo.cuesFired += 1;
          ingest({ rule: cue.rule, host: cue.host, source: cue.source });
          emit("demo", { ...packet() });
          maybeFinishDemo();
        }, Math.max(0, Number(cue.at) || 0))
      );
    }

    // A hold can settle without a fresh ingest (approval, timeout, mode
    // switch); poll so the demo still ends exactly when the board is quiet.
    demo.settleTimer = setInterval(maybeFinishDemo, 250);
    demo.settleTimer.unref?.();

    return { ok: true, cues: demoScript.length, duration: "until every scripted incident settles" };
  }

  /* ---------------- snapshot ---------------- */

  function snapshot() {
    const incidents = [...state.incidents.values()]
      .sort((a, b) => b.openedAt - a.openedAt)
      .map(view);

    const trace = incidents[0]
      ? { incidentId: incidents[0].id, steps: incidents[0].steps }
      : { incidentId: null, steps: [] };

    return {
      fleet: FLEET,
      policy: policyMatrix(),
      modes: MODES,
      mode: state.mode,
      windowMs: state.windowMs,
      alerts: state.alerts.slice(-60).reverse(),
      incidents,
      approvals: pendingApprovals(),
      queued: queuedApprovals(),
      trace,
      ...packet(),
      audit: state.audit.slice(-40).reverse(),
      approvalTimeoutMs,
      criticalTimeoutMs,
      maxPendingApprovals: maxPending,
      limits: {
        openIncidents: maxOpenIncidents,
        resolvedIncidents: MAX_RESOLVED,
        holds: maxHolds,
        queueRows: 70,
      },
      serverTime: Date.now(),
    };
  }

  /* ---------------- facts for the analyst summary ---------------- */

  function digest() {
    const byHost = new Map();
    for (const alert of state.alerts) {
      const entry =
        byHost.get(alert.host) ??
        { host: alert.host, alerts: 0, rules: new Set(), severity: "low" };
      entry.alerts += 1;
      entry.rules.add(alert.rule);
      if (severityRank(alert.severity) > severityRank(entry.severity)) entry.severity = alert.severity;
      byHost.set(alert.host, entry);
    }

    const hosts = [...byHost.values()]
      .sort((a, b) => b.alerts - a.alerts)
      .slice(0, 4)
      .map((h) => ({ host: h.host, alerts: h.alerts, rules: [...h.rules], severity: h.severity }));

    const incidents = [...state.incidents.values()]
      .sort((a, b) => b.openedAt - a.openedAt)
      .slice(0, 12)
      .map((i) => ({
        label: i.label,
        host: i.host,
        severity: i.severity,
        status: i.status,
        escalated: i.escalated,
        outcome: i.outcome,
        containedBy: i.outcome,
        assistanceUsed: i.assistance.length > 0,
        assistance: [...i.assistance],
        alertCount: i.alertCount,
      }));

    return {
      generatedAt: Date.now(),
      mode: state.mode,
      windowMs: state.windowMs,
      status: status(),
      metrics: metrics(),
      hosts,
      incidents,
    };
  }

  /* ---------------- synthetic traffic ---------------- */

  let seed = 20261206;
  const rnd = () => {
    seed = (seed * 1664525 + 1013904223) % 4294967296;
    return seed / 4294967296;
  };
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];

  const RULE_IDS = Object.keys(RULES);

  /**
   * Rules whose whole plan is safe actions resolve on their own even in
   * supervised mode. Weighting these keeps the board moving: the flood is real,
   * the engine contains most of it, and the holds that do appear are the ones
   * that actually deserve a human.
   */
  const SELF_CONTAINED = RULE_IDS.filter((id) =>
    RULES[id].actions.every((a) => !["isolate_host", "force_logout", "revoke_token"].includes(a) &&
      !["kill_process_tree", "wipe_state", "rebuild_host"].includes(a))
  );

  function pickRule() {
    return rnd() < 0.6 ? pick(SELF_CONTAINED) : pick(RULE_IDS);
  }

  function spoofSource() {
    return `203.0.113.${8 + Math.floor(rnd() * 180)}`;
  }

  /** One on-demand campaign, so the demo has a button instead of a timer. */
  function simulate() {
    if (demo.running) return { ok: false, error: "traffic is paused while the demo runs" };
    campaign();
    return { ok: true, host: state.alerts.at(-1)?.host ?? null };
  }

  function campaign() {
    // The scripted demo owns the board while it plays: random traffic would
    // make the story different every time.
    if (demo.running || !trafficOn) return;

    const host = pick(ATTACKABLE);
    const first = pickRule();
    const armed = generation;
    ingest({ rule: first, host, source: spoofSource() });

    // Second distinct rule on the same host: this is what escalation looks like.
    if (rnd() < 0.55) {
      const second = pick(RULE_IDS.filter((r) => r !== first));
      setTimeout(() => {
        if (armed !== generation || demo.running || !trafficOn) return;
        ingest({ rule: second, host, source: spoofSource() });
      }, 900 + rnd() * 1800);
    }

    // Background noise on unrelated hosts.
    if (rnd() < 0.45) {
      setTimeout(() => {
        if (armed !== generation || demo.running || !trafficOn) return;
        const other = pick(ATTACKABLE);
        ingest({ rule: pickRule(), host: other, source: spoofSource() });
      }, 400 + rnd() * 1200);
    }
  }

  async function loop() {
    if (loopRunning) return;
    loopRunning = true;
    const token = ++trafficLoop;
    while (loopRunning && trafficOn && token === trafficLoop) {
      await sleep(4000 + rnd() * 3000);
      if (!loopRunning || !trafficOn || token !== trafficLoop) break;
      campaign();
    }
    if (token === trafficLoop) loopRunning = false;
  }

  /** Start the generator. Idempotent. */
  function startTraffic() {
    trafficOn = true;
    void loop();
    return { ok: true, on: true };
  }

  /** Stop the generator. Idempotent; a sleep already in flight just exits. */
  function stopTraffic() {
    trafficOn = false;
    trafficLoop += 1;
    loopRunning = false;
    return { ok: true, on: false };
  }

  function setTraffic(on) {
    if (typeof on !== "boolean") return { ok: false, error: "traffic must be a boolean" };
    if (on) startTraffic();
    else stopTraffic();
    emit("traffic", { ...packet() });
    return { ok: true, on: trafficOn };
  }

  function stop() {
    loopRunning = false;
    trafficLoop += 1;
    clearInterval(expiryTimer);
    endDemo();
  }

  return {
    subscribe,
    ingest,
    respondApproval,
    reviewIncident,
    setMode,
    reset,
    startDemo,
    stopDemo,
    setTraffic,
    start: startTraffic,
    stop,
    snapshot,
    digest,
    simulate,
    metrics,
    status,
    maxBatch: MAX_BATCH,
    approvalTimeoutMs,
    criticalTimeoutMs,
    get mode() {
      return state.mode;
    },
    get traffic() {
      return trafficState();
    },
  };
}
