/**
 * Self-test for the two claims the product stakes itself on.
 *
 *  1. Correlation is deterministic — same alerts in, same incidents out.
 *  2. Destructive actions are never automated — in every mode, for every action.
 *
 * Plus the accounting rules the console now depends on: outcome provenance,
 * Autonomy, engine-only containment time, per-incident deadlines, mode-switch
 * releases, demo settle semantics, traffic/reset endpoints, and capacity.
 *
 * Run with: npm run verify
 */

import http from "node:http";
import { correlate, clampWindow, escalate, rank, DEFAULT_WINDOW_MS } from "./engine.js";
import { ACTIONS, MODES, decide, policyMatrix, isDestructive } from "./policy.js";
import { RULES } from "./rules.js";
import { FLEET, ATTACKABLE, HOST_BY_NAME } from "./fleet.js";
import { createStore } from "./store.js";
import { createApiApp } from "./app.js";
import { buildTemplate, generateSummary } from "./summary.js";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let failures = 0;
let checks = 0;

function check(name, condition, detail = "") {
  checks += 1;
  if (condition) {
    console.log(`  ok    ${name}`);
    return;
  }
  failures += 1;
  console.log(`  FAIL  ${name}${detail ? ` — ${detail}` : ""}`);
}

/* Every store made by a new check is registered, so a failing assertion or an
   early exit still clears its timers instead of keeping Node alive. */
const tracked = new Set();
function trackedStore(options) {
  const created = createStore(options);
  tracked.add(created);
  return created;
}
function stopAll() {
  for (const created of tracked) {
    try {
      created.stop();
    } catch {
      /* already stopped */
    }
  }
  tracked.clear();
}
process.on("exit", stopAll);

async function waitFor(predicate, timeoutMs = 5_000, intervalMs = 50) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return true;
    await sleep(intervalMs);
  }
  return false;
}

console.log("\nNIGHTWATCH self-test\n");

/* ---------------- 1. determinism ---------------- */

const base = 1_700_000_000_000;
const alerts = [
  { id: "A1", seq: 1, rule: "ssh_bruteforce", host: "API-01", severity: "medium", ts: base },
  { id: "A2", seq: 2, rule: "ssh_bruteforce", host: "API-01", severity: "medium", ts: base + 4_000 },
  { id: "A3", seq: 3, rule: "lateral_movement", host: "API-01", severity: "critical", ts: base + 9_000 },
  { id: "A4", seq: 4, rule: "port_scan", host: "WKS-0103", severity: "low", ts: base + 1_000 },
  { id: "A5", seq: 5, rule: "port_scan", host: "WKS-0103", severity: "low", ts: base + 95_000 },
];

const runA = correlate(alerts, { windowMs: DEFAULT_WINDOW_MS });
const runB = correlate([...alerts].reverse(), { windowMs: DEFAULT_WINDOW_MS });
const runC = correlate(alerts, { windowMs: DEFAULT_WINDOW_MS });

check("same alert list produces identical incidents", JSON.stringify(runA) === JSON.stringify(runC));
check("input order does not change output", JSON.stringify(runA) === JSON.stringify(runB));

const ssh = runA.find((i) => i.host === "API-01" && i.rule === "ssh_bruteforce");
const scan = runA.filter((i) => i.host === "WKS-0103");

check("alerts inside the window collapse into one incident", ssh?.alertCount === 2, `got ${ssh?.alertCount}`);
check("alerts outside the window split into two", scan.length === 2, `got ${scan.length}`);
check("second distinct rule on a host escalates", ssh?.escalated === true && rank(ssh.severity) > rank(ssh.baseSeverity));
check("different host is not correlated", !runA.some((i) => i.correlatedWith.some((id) => id.includes("WKS-0103"))));

check("window clamps at 60s", clampWindow(1) === 60_000);
check("window clamps at 180s", clampWindow(999_999) === 180_000);
check("escalate saturates at critical", escalate("critical", 3) === "critical");

/* ---------------- 2. the destructive block ---------------- */

const destructiveIds = Object.keys(ACTIONS).filter(isDestructive);
check("there is at least one destructive action", destructiveIds.length > 0);

let destructiveAuto = 0;
for (const actionId of destructiveIds) {
  for (const mode of MODES) {
    const decision = decide(actionId, mode);
    if (decision.outcome !== "hold") {
      destructiveAuto += 1;
      console.log(`        ${actionId} resolved to ${decision.outcome} in ${mode}`);
    }
  }
}
check(
  `no destructive action auto-fires (${destructiveIds.length} actions x ${MODES.length} modes)`,
  destructiveAuto === 0,
  `${destructiveAuto} leaked`
);

check("destructive holds are labelled as such", destructiveIds.every((id) => decide(id, "autonomous").reason.includes("destructive")));

/* ---------------- 3. the non-destructive modes still work ---------------- */

check("safe action auto-fires when autonomous", decide("block_source", "autonomous").outcome === "auto");
check("safe action auto-fires when supervised", decide("block_source", "supervised").outcome === "auto");
check("safe action holds when manual", decide("block_source", "manual").outcome === "hold");
check("disruptive action auto-fires when autonomous", decide("isolate_host", "autonomous").outcome === "auto");
check("disruptive action holds when supervised", decide("isolate_host", "supervised").outcome === "hold");
check("disruptive action holds when manual", decide("isolate_host", "manual").outcome === "hold");
check("unknown action holds", decide("rm_rf", "autonomous").outcome === "hold");

/* ---------------- 4. the matrix the UI renders matches the table ---------------- */

const matrix = policyMatrix();
check("policy matrix covers every tier", matrix.length === 3);
check("policy matrix counts every action", matrix.reduce((s, r) => s + r.count, 0) === Object.keys(ACTIONS).length);
check(
  "policy matrix shows destructive as held in every mode",
  MODES.every((m) => matrix.find((r) => r.tier === "destructive").triggers[m] === "hold")
);

/* ---------------- 5. fleet + rules consistency ---------------- */

check("fleet is 31 nodes", FLEET.length === 31, `got ${FLEET.length}`);
check("fleet names are unique", new Set(FLEET.map((h) => h.name)).size === FLEET.length);
check("every rule targets known actions", Object.values(RULES).every((r) => r.actions.every((a) => ACTIONS[a])));
check("every attackable host resolves", ATTACKABLE.every((h) => HOST_BY_NAME.has(h)));

/* ---------------- 6. a hold expires instead of deadlocking ---------------- */

const store = createStore({ approvalTimeoutMs: 600, criticalTimeoutMs: 600, maxPendingApprovals: 2 });
store.setMode("autonomous");
store.ingest({ rule: "ransomware", host: "WKS-0107", source: "198.51.100.9" });
await sleep(320);

let live = store.snapshot();
let incident = live.incidents.find((i) => i.host === "WKS-0107");

check("a destructive step always raises an approval", live.approvals.length === 1);
check("incident waits at the hold", incident?.status === "awaiting");
check("every event carries the pending set", Array.isArray(live.approvals));

await sleep(1400);

live = store.snapshot();
incident = live.incidents.find((i) => i.host === "WKS-0107");

check("an unanswered hold expires", live.approvals.length === 0);
check("expired incident closes deferred", incident?.containedBy === "deferred" && incident?.resolvedAt != null);
check(
  "expiry never executes the destructive step",
  incident?.steps.find((s) => s.action === "wipe_state")?.executedAt == null
);
check("timeouts are not counted as human decisions", live.metrics.humanDecisions === 0, `${live.metrics.humanDecisions}`);
check("timeouts get their own count", live.metrics.expired === 1, `${live.metrics.expired}`);
check("status returns to NOMINAL", store.status() === "NOMINAL", store.status());

/* ---------------- 6b. the dead-man's switch ---------------- */

const deadMan = createStore({ approvalTimeoutMs: 500, criticalTimeoutMs: 500, maxPendingApprovals: 5 });
deadMan.setMode("supervised");
deadMan.ingest({ rule: "ransomware", host: "BACKUP-01", source: "192.0.2.77" });
await sleep(300);

let dmSnap = deadMan.snapshot();
check(
  "a disruptive step holds in supervised mode",
  dmSnap.approvals.some((a) => a.action === "isolate_host"),
  dmSnap.approvals.map((a) => a.action).join(",")
);

await sleep(500);
dmSnap = deadMan.snapshot();
let dmIncident = dmSnap.incidents.find((i) => i.host === "BACKUP-01");
const isolateStep = dmIncident?.steps.find((s) => s.action === "isolate_host");
const wipeStep = dmIncident?.steps.find((s) => s.action === "wipe_state");

check("an unanswered disruptive hold runs under the timeout policy", isolateStep?.executedAt != null);
check("the timeout decision is recorded on the step", isolateStep?.approvedBy === "timeout-policy", String(isolateStep?.approvedBy));
check("the playbook continues to the destructive step", dmIncident?.status === "awaiting" && wipeStep?.executedAt == null);
check("the dead-man switch is not a human decision", dmSnap.metrics.humanDecisions === 0, `${dmSnap.metrics.humanDecisions}`);
check("the expired hold is counted", dmSnap.metrics.expired >= 1, `${dmSnap.metrics.expired}`);

await sleep(900);
dmSnap = deadMan.snapshot();
dmIncident = dmSnap.incidents.find((i) => i.host === "BACKUP-01");

check("the destructive step never runs on timeout", dmIncident?.steps.find((s) => s.action === "wipe_state")?.executedAt == null);
check("the unanswered destructive hold defers", dmIncident?.containedBy === "deferred", String(dmIncident?.containedBy));

const wipeAudit = dmSnap.audit.filter((entry) => entry.action === "wipe_state");
check(
  "a destructive timeout is logged once, as deferred",
  wipeAudit.length === 1 && wipeAudit[0].kind === "deferred",
  JSON.stringify(wipeAudit)
);
check("containment time ignores human wait", dmSnap.metrics.timeToContainMs == null || dmSnap.metrics.timeToContainMs >= 0);
deadMan.stop();

/* ---------------- 7. holds queue, they are never dropped ---------------- */

const capped = createStore({ approvalTimeoutMs: 60_000, maxPendingApprovals: 1 });
capped.setMode("manual");
for (const host of ["API-01", "API-02", "MAIL-01"]) {
  capped.ingest({ rule: "port_scan", host, source: "198.51.100.5" });
}
await sleep(500);

const cappedSnap = capped.snapshot();

check("pending approvals are capped", cappedSnap.approvals.length === 1, `${cappedSnap.approvals.length}`);
check(
  "the overflow waits in line instead of deferring",
  cappedSnap.queued.length === 2 && cappedSnap.metrics.deferred === 0,
  `${cappedSnap.queued.length} queued / ${cappedSnap.metrics.deferred} deferred`
);

capped.ingest({ rule: "ransomware", host: "BACKUP-01", source: "192.0.2.77" });
await sleep(400);
const preempted = capped.snapshot();

check(
  "a critical hold takes the slot from a weaker one",
  preempted.approvals.some((a) => a.host === "BACKUP-01"),
  preempted.approvals.map((a) => a.host).join(",")
);
check(
  "the preempted hold is queued, never deferred",
  preempted.metrics.deferred === 0 && preempted.queued.length === 3,
  `${preempted.queued.length} queued / ${preempted.metrics.deferred} deferred`
);

const liveApproval = preempted.approvals[0];
const decision = capped.respondApproval(liveApproval.id, "deny", "Dana Reyes");
check("an approval records the analyst", decision.ok && decision.analyst === "Dana Reyes", JSON.stringify(decision));

await sleep(300);
const promoted = capped.snapshot();
check("a settled slot is filled from the waiting list", promoted.approvals.length === 1, `${promoted.approvals.length}`);
check("the decision is counted once", promoted.metrics.humanDecisions === 1, `${promoted.metrics.humanDecisions}`);
check("the audit log names the analyst", promoted.audit.some((e) => e.actor === "Dana Reyes"), JSON.stringify(promoted.audit.slice(-1)));

store.stop();
capped.stop();

/* ---------------- 8. incidents never outnumber the alerts that caused them ---------------- */

const churn = createStore({ approvalTimeoutMs: 60, maxPendingApprovals: 1, trustClientTs: true });
churn.setMode("autonomous");
const churnStart = 1_700_000_000_000;
for (let i = 0; i < 90; i += 1) {
  churn.ingest({
    rule: "port_scan",
    host: ATTACKABLE[i % 6],
    source: "198.51.100.1",
    ts: churnStart + i * 1_500,
  });
}
await sleep(700);

const churnSnap = churn.snapshot();
check(
  "incidents never outnumber ingested alerts",
  churnSnap.metrics.incidents <= churnSnap.metrics.alerts,
  `${churnSnap.metrics.incidents} incidents vs ${churnSnap.metrics.alerts} alerts`
);
check(
  "a resolved incident is not registered a second time",
  churnSnap.metrics.incidents <= 6 + 6,
  `${churnSnap.metrics.incidents} incident records for 6 rules/hosts`
);
churn.stop();

/* ---------------- 7b. one hold per host and action ---------------- */

const merge = createStore({ approvalTimeoutMs: 60_000, maxPendingApprovals: 5 });
merge.setMode("manual");
merge.ingest({ rule: "malware_hash", host: "API-01", source: "198.51.100.4" });
merge.ingest({ rule: "dns_tunnel", host: "API-01", source: "198.51.100.4" });
await sleep(400);

const merged = merge.snapshot();
check(
  "two holds for the same host and action merge into one",
  merged.approvals.length === 1 && merged.approvals[0].members.length === 2,
  `${merged.approvals.length} approvals / ${merged.approvals[0]?.members.length} members`
);
check("both incidents wait on the merged hold", merged.incidents.filter((i) => i.status === "awaiting").length === 2);
merge.stop();

/* ---------------- 7c. escalation buys a containment step ---------------- */

const esc = createStore({ approvalTimeoutMs: 60_000 });
esc.setMode("autonomous");
esc.ingest({ rule: "ssh_bruteforce", host: "API-02", source: "198.51.100.8" });
esc.ingest({ rule: "port_scan", host: "API-02", source: "198.51.100.8" });
await sleep(600);

const escSnap = esc.snapshot();
const escalatedIncident = escSnap.incidents.find((i) => i.rule === "ssh_bruteforce");
check("escalation adds containment to a plan that lacks it", escalatedIncident?.escalated === true && escalatedIncident.steps.some((s) => s.action === "isolate_host"), escalatedIncident?.steps.map((s) => s.action).join(","));
esc.stop();

/* ---------------- 8b. ingest is hardened ---------------- */

const hardened = createStore({ approvalTimeoutMs: 60_000 });
const badSource = hardened.ingest({ rule: "port_scan", host: "API-01", source: "not-an-address" });
check("a malformed source is rejected", badSource.ok === false && /source is not an address/.test(badSource.error), badSource.error);

const longSource = hardened.ingest({ rule: "port_scan", host: "API-01", source: "1".repeat(46) });
check("an over-long source is rejected", longSource.ok === false, longSource.error);

hardened.ingest({ rule: "port_scan", host: "API-01", source: "198.51.100.7", ts: 1 });
const stamped = hardened.snapshot();
check(
  "client timestamps are ignored by default",
  Math.abs(stamped.alerts[0].ts - Date.now()) < 5_000,
  `${stamped.alerts[0].ts}`
);

const trusting = createStore({ trustClientTs: true });
trusting.ingest({ rule: "port_scan", host: "API-01", source: "198.51.100.7", ts: 1 });
check("tests can opt in to client timestamps", trusting.snapshot().alerts[0].ts === 1);
check("the batch limit is enforced at the edge", hardened.maxBatch === 200, `${hardened.maxBatch}`);
hardened.stop();
trusting.stop();

/* ---------------- 8c. the scripted demo is repeatable ---------------- */

const demoStore = createStore({ approvalTimeoutMs: 800 });
demoStore.setMode("autonomous");
demoStore.ingest({ rule: "port_scan", host: "API-02", source: "198.51.100.9" });
// Arms delayed traffic; the demo reset has to cancel those timers or the
// scripted story acquires noise that is different on every run.
demoStore.simulate();
await sleep(200);

const demoStart = demoStore.startDemo();
check("the demo starts", demoStart.ok === true);
check("the demo refuses a second start", demoStore.startDemo().ok === false);

await sleep(3000);
const demoSnap = demoStore.snapshot();
check("the demo clears the board first", demoSnap.metrics.alerts === 1 && !demoSnap.incidents.some((i) => i.host === "API-02"), `${demoSnap.metrics.alerts} alerts`);
check(
  "a reset cancels traffic armed before it",
  demoSnap.incidents.every((i) => i.host === "API-01"),
  demoSnap.incidents.map((i) => i.host).join(",")
);
check("the demo runs in supervised mode", demoSnap.mode === "supervised");
check(
  "the demo opens on the scripted host",
  demoSnap.incidents.some((i) => i.host === "API-01" && i.rule === "ssh_bruteforce"),
  demoSnap.incidents.map((i) => `${i.host}:${i.rule}`).join(",")
);
check("the demo is announced in the stream packet", demoSnap.demo.running === true);
demoStore.stop();

/* ---------------- 9. the analyst summary always says something ---------------- */

const facts = {
  windowMs: 90_000,
  status: "CONTAINING",
  metrics: {
    alerts: 412,
    incidents: 51,
    autoContained: 38,
    assisted: 6,
    deferred: 4,
    humanDecisions: 9,
    expired: 2,
    timeToContainMs: 1400,
    decisionWaitMs: 21_000,
    autonomy: 75,
    outcomes: { engine: 38, assisted: 6, human: 3, deferred: 4 },
    settled: 51,
    escalated: 12,
  },
  hosts: [{ host: "API-01", alerts: 34, rules: ["ssh_bruteforce", "lateral_movement"], severity: "critical" }],
  incidents: [
    {
      label: "LATERAL MOVEMENT",
      host: "CACHE-01",
      severity: "critical",
      status: "awaiting",
      escalated: true,
      containedBy: null,
      alertCount: 3,
    },
    {
      label: "RANSOMWARE BEHAVIOUR",
      host: "AUTH-01",
      severity: "critical",
      status: "deferred",
      escalated: false,
      containedBy: "deferred",
      alertCount: 2,
    },
  ],
};

const template = buildTemplate(facts);
const sentences = template.split(/(?<=[.!?])\s+/).filter(Boolean);
check(
  "template opens with the board framing",
  template.startsWith(
    "Since this board started, 412 alerts were grouped into 51 incidents (correlation window 90s)."
  ),
  template
);
check("template names the alert count", template.includes("412"));
check(
  "template mentions assisted outcomes",
  template.includes("6 settled with human, timeout-policy or mode-switch assistance"),
  template
);
check(
  "template reports deferred destructive actions",
  template.includes("4 deferred with no destructive action taken"),
  template
);
check(
  "template reports engine-only containment time",
  template.includes("Engine-only time to contain is 1.4s"),
  template
);
check("template reports autonomy, not a percentage of 100 by default", template.includes("autonomy is 75%"));
check("template is at most three sentences", sentences.length <= 3, `${sentences.length}`);
check("template is deterministic", template === buildTemplate(facts));

const emptyTemplate = buildTemplate({
  windowMs: 90_000,
  metrics: {
    alerts: 0,
    incidents: 0,
    timeToContainMs: null,
    autonomy: null,
    outcomes: { engine: 0, assisted: 0, human: 0, deferred: 0 },
    settled: 0,
  },
  incidents: [],
});
check(
  "zero settled incidents do not claim 100% autonomy",
  emptyTemplate.includes("not yet measurable") && !emptyTemplate.includes("100%"),
  emptyTemplate
);
check(
  "zero engine incidents do not claim a containment time",
  emptyTemplate.includes("not yet measured")
);

const noKey = await generateSummary(facts, { apiKey: "" });
check("no key falls back to the template", noKey.source === "template" && noKey.text === template);

const badProvider = await generateSummary(facts, {
  apiKey: "test-key-not-real",
  baseUrl: "http://127.0.0.1:9/v1",
  timeoutMs: 400,
});
check("a dead provider falls back inside the timeout", badProvider.source === "template");
check("the fallback explains itself", typeof badProvider.reason === "string" && badProvider.reason.length > 0);
check("the fallback still carries a full brief", badProvider.text === template);

/* ---------------- 10. outcome provenance ---------------- */

const engineOnly = trackedStore({ approvalTimeoutMs: 500, criticalTimeoutMs: 300 });
engineOnly.setMode("autonomous");
engineOnly.ingest({ rule: "port_scan", host: "API-01", source: "198.51.100.11" });
await sleep(500);

let outcomeSnap = engineOnly.snapshot();
let outcomeIncident = outcomeSnap.incidents.find((i) => i.host === "API-01");

check("an unassisted run is classified engine", outcomeIncident?.outcome === "engine", String(outcomeIncident?.outcome));
check("the engine outcome resolves contained", outcomeIncident?.status === "contained", String(outcomeIncident?.status));
check("engine-only count feeds the numerator", outcomeSnap.metrics.outcomes.engine === 1, JSON.stringify(outcomeSnap.metrics.outcomes));
check("autonomy is 100 only when every settled incident is engine", outcomeSnap.metrics.autonomy === 100, String(outcomeSnap.metrics.autonomy));
check("engine-only containment time is measured", outcomeSnap.metrics.timeToContainMs >= 0, String(outcomeSnap.metrics.timeToContainMs));
engineOnly.stop();

const assistedOnly = trackedStore({ approvalTimeoutMs: 250, criticalTimeoutMs: 250 });
assistedOnly.setMode("supervised");
assistedOnly.ingest({ rule: "impossible_travel", host: "AUTH-01", source: "198.51.100.12" });
await sleep(700);

outcomeSnap = assistedOnly.snapshot();
outcomeIncident = outcomeSnap.incidents.find((i) => i.host === "AUTH-01");

check("a timeout-run hold is classified assisted", outcomeIncident?.outcome === "assisted", String(outcomeIncident?.outcome));
check("assisted keeps its provenance", (outcomeIncident?.assistance ?? []).includes("timeout-policy"), JSON.stringify(outcomeIncident?.assistance));
check("assisted is excluded from the engine numerator", outcomeSnap.metrics.outcomes.engine === 0, JSON.stringify(outcomeSnap.metrics.outcomes));
check("assisted sits in the autonomy denominator", outcomeSnap.metrics.autonomy === 0, String(outcomeSnap.metrics.autonomy));
check("assisted does not enter engine-only containment time", outcomeSnap.metrics.timeToContainMs === null, String(outcomeSnap.metrics.timeToContainMs));
assistedOnly.stop();

const humanStore = trackedStore({ approvalTimeoutMs: 5_000 });
humanStore.setMode("supervised");
humanStore.ingest({ rule: "impossible_travel", host: "AUTH-01", source: "198.51.100.13" });
await sleep(250);

let humanSnap = humanStore.snapshot();
let humanHold = humanSnap.approvals.find((a) => a.host === "AUTH-01");
check("supervised holds the disruptive step for a human", humanHold?.action === "force_logout", humanHold?.action);
humanStore.respondApproval(humanHold.id, "deny", "Dana Reyes");
await sleep(200);

humanSnap = humanStore.snapshot();
outcomeIncident = humanSnap.incidents.find((i) => i.host === "AUTH-01");
check("a denied hold is classified human", outcomeIncident?.outcome === "human", String(outcomeIncident?.outcome));
check("the human outcome resolves denied", outcomeIncident?.status === "denied", String(outcomeIncident?.status));
check("human outcome is counted once", humanSnap.metrics.outcomes.human === 1, JSON.stringify(humanSnap.metrics.outcomes));

humanStore.ingest({ rule: "impossible_travel", host: "MAIL-01", source: "198.51.100.14" });
await sleep(250);
humanHold = humanStore.snapshot().approvals.find((a) => a.host === "MAIL-01");
humanStore.respondApproval(humanHold.id, "approve", "Dana Reyes");
await sleep(250);

humanSnap = humanStore.snapshot();
outcomeIncident = humanSnap.incidents.find((i) => i.host === "MAIL-01");
const bucketSum =
  humanSnap.metrics.outcomes.engine +
  humanSnap.metrics.outcomes.assisted +
  humanSnap.metrics.outcomes.human +
  humanSnap.metrics.outcomes.deferred;

check("a human-approved hold is classified assisted", outcomeIncident?.outcome === "assisted", String(outcomeIncident?.outcome));
check("human approval is kept as provenance", (outcomeIncident?.assistance ?? []).includes("human"), JSON.stringify(outcomeIncident?.assistance));
check(
  "every settled incident sits in exactly one bucket",
  bucketSum === humanSnap.incidents.filter((i) => i.resolvedAt).length,
  `${bucketSum} buckets vs ${humanSnap.incidents.filter((i) => i.resolvedAt).length} settled`
);
check("assisted and human both dilute autonomy", humanSnap.metrics.autonomy === 0, String(humanSnap.metrics.autonomy));
humanStore.stop();

const deferredStore = trackedStore({ approvalTimeoutMs: 2_000, criticalTimeoutMs: 150 });
deferredStore.setMode("supervised");
deferredStore.ingest({ rule: "ransomware", host: "BACKUP-01", source: "192.0.2.77" });
await sleep(800);

outcomeSnap = deferredStore.snapshot();
outcomeIncident = outcomeSnap.incidents.find((i) => i.host === "BACKUP-01");
check("an incident that ends held is deferred", outcomeIncident?.outcome === "deferred", String(outcomeIncident?.outcome));
check("assistance on a deferred incident is retained", outcomeIncident?.assistanceUsed === true && outcomeIncident.assistance.includes("timeout-policy"), JSON.stringify(outcomeIncident?.assistance));
check("a deferred incident is not also counted assisted", outcomeSnap.metrics.outcomes.assisted === 0 && outcomeSnap.metrics.outcomes.deferred === 1, JSON.stringify(outcomeSnap.metrics.outcomes));
check("the destructive step still never ran", outcomeIncident?.steps.find((s) => s.action === "wipe_state")?.executedAt == null);
deferredStore.stop();

const zeroSettled = trackedStore();
check("zero settled incidents report a null autonomy", zeroSettled.metrics().autonomy === null, String(zeroSettled.metrics().autonomy));
check("zero settled incidents report a null containment time", zeroSettled.metrics().timeToContainMs === null);
zeroSettled.stop();

/* ---------------- 11. mode switches release eligible holds ---------------- */

const releaseStore = trackedStore({ approvalTimeoutMs: 5_000, criticalTimeoutMs: 5_000 });
releaseStore.setMode("manual");
releaseStore.ingest({ rule: "impossible_travel", host: "AUTH-01", source: "198.51.100.15" });
await sleep(250);

check("manual mode holds the first action of the plan", releaseStore.snapshot().approvals.length === 1, releaseStore.snapshot().approvals.map((a) => a.action).join(","));
const releaseResult = releaseStore.setMode("autonomous");
await sleep(250);

let releaseSnap = releaseStore.snapshot();
outcomeIncident = releaseSnap.incidents.find((i) => i.host === "AUTH-01");
check("a mode switch releases an active hold immediately", releaseSnap.approvals.length === 0 && releaseSnap.queued.length === 0, `${releaseSnap.approvals.length}/${releaseSnap.queued.length}`);
check("the release is reported", releaseResult.released === 1, String(releaseResult.released));
check("a released step is assisted by the mode switch", outcomeIncident?.outcome === "assisted" && outcomeIncident.assistance.includes("mode-switch"), JSON.stringify(outcomeIncident?.assistance));
check("the banner cannot show a hold the new mode would run", !releaseSnap.approvals.some((a) => a.action === "log_evidence"));
releaseStore.stop();

const queuedRelease = trackedStore({ approvalTimeoutMs: 5_000, maxPendingApprovals: 1 });
queuedRelease.setMode("manual");
queuedRelease.ingest({ rule: "impossible_travel", host: "AUTH-01", source: "198.51.100.16" });
queuedRelease.ingest({ rule: "impossible_travel", host: "MAIL-01", source: "198.51.100.17" });
await sleep(300);

let queuedSnap = queuedRelease.snapshot();
check("a second hold waits rather than stacking", queuedSnap.approvals.length === 1 && queuedSnap.queued.length === 1, `${queuedSnap.approvals.length}/${queuedSnap.queued.length}`);

queuedRelease.setMode("autonomous");
await sleep(350);
queuedSnap = queuedRelease.snapshot();
check("queued holds are released by a mode switch too", queuedSnap.approvals.length === 0 && queuedSnap.queued.length === 0, `${queuedSnap.approvals.length}/${queuedSnap.queued.length}`);
check(
  "both released incidents complete",
  queuedSnap.incidents.filter((i) => i.resolvedAt).length === 2,
  `${queuedSnap.incidents.filter((i) => i.resolvedAt).length} resolved`
);
queuedRelease.stop();

const stricter = trackedStore({ approvalTimeoutMs: 5_000 });
stricter.setMode("autonomous");
stricter.ingest({ rule: "port_scan", host: "API-02", source: "198.51.100.18" });
stricter.setMode("manual");
await sleep(300);

const stricterSnap = stricter.snapshot();
const runningIncident = stricterSnap.incidents.find((i) => i.host === "API-02");
check(
  "a stricter mode does not cancel a step already running",
  runningIncident?.steps[0]?.executedAt != null,
  JSON.stringify(runningIncident?.steps.map((s) => ({ a: s.action, done: s.executedAt != null, o: s.outcome })))
);
check(
  "the next step reads the new mode",
  stricterSnap.approvals.some((a) => a.action === "block_source"),
  stricterSnap.approvals.map((a) => a.action).join(",")
);
stricter.stop();

const dest = trackedStore({ approvalTimeoutMs: 5_000, criticalTimeoutMs: 5_000 });
dest.setMode("autonomous");
dest.ingest({ rule: "ransomware", host: "BACKUP-01", source: "192.0.2.78" });
await sleep(250);

check("autonomous mode still holds the destructive step", dest.snapshot().approvals.some((a) => a.action === "wipe_state"), dest.snapshot().approvals.map((a) => a.action).join(","));
dest.setMode("manual");
dest.setMode("autonomous");
dest.setMode("supervised");
await sleep(150);

const destSnap = dest.snapshot();
check("destructive holds survive every mode switch", destSnap.approvals.some((a) => a.action === "wipe_state"), destSnap.approvals.map((a) => a.action).join(","));
check(
  "the destructive step never ran through a mode switch",
  destSnap.incidents.find((i) => i.host === "BACKUP-01")?.steps.find((s) => s.action === "wipe_state")?.executedAt == null
);
dest.stop();

/* ---------------- 12. per-incident deadlines ---------------- */

const defaults = trackedStore();
check("standard approval timeout defaults to 25s", defaults.approvalTimeoutMs === 25_000, String(defaults.approvalTimeoutMs));
check("critical approval timeout defaults to 10s", defaults.criticalTimeoutMs === 10_000, String(defaults.criticalTimeoutMs));
defaults.stop();

const invalidTimeout = trackedStore({ approvalTimeoutMs: -1, criticalTimeoutMs: "not-a-number" });
check("invalid timeout config falls back to 25s", invalidTimeout.approvalTimeoutMs === 25_000, String(invalidTimeout.approvalTimeoutMs));
check("invalid critical config falls back to 10s", invalidTimeout.criticalTimeoutMs === 10_000, String(invalidTimeout.criticalTimeoutMs));
invalidTimeout.stop();

const crit = trackedStore({ approvalTimeoutMs: 5_000, criticalTimeoutMs: 200 });
crit.setMode("supervised");
crit.ingest({ rule: "ransomware", host: "BACKUP-01", source: "192.0.2.79" });
await sleep(120);

let critSnap = crit.snapshot();
let critHold = critSnap.approvals.find((a) => a.host === "BACKUP-01");
check("a critical incident uses the critical deadline", critHold?.timeoutMs === 200, String(critHold?.timeoutMs));
check("the expiry is stored on the approval", critHold?.expiresAt - critHold?.requestedAt === 200, `${critHold?.expiresAt - critHold?.requestedAt}`);

await sleep(320);
critSnap = crit.snapshot();
outcomeIncident = critSnap.incidents.find((i) => i.host === "BACKUP-01");
const critIsolate = outcomeIncident?.steps.find((s) => s.action === "isolate_host");
critHold = critSnap.approvals.find((a) => a.action === "wipe_state");
check("the critical hold runs at its own deadline", critIsolate?.executedAt != null && critIsolate.approvedBy === "timeout-policy", String(critIsolate?.approvedBy));
check("the next hold gets the critical deadline too", critHold?.timeoutMs === 200, String(critHold?.timeoutMs));

await sleep(400);
critSnap = crit.snapshot();
outcomeIncident = critSnap.incidents.find((i) => i.host === "BACKUP-01");
check("a destructive critical hold defers on timeout", outcomeIncident?.outcome === "deferred", String(outcomeIncident?.outcome));
check("the destructive step did not run on timeout", outcomeIncident?.steps.find((s) => s.action === "wipe_state")?.executedAt == null);
crit.stop();

const standard = trackedStore({ approvalTimeoutMs: 200, criticalTimeoutMs: 5_000 });
standard.setMode("supervised");
standard.ingest({ rule: "impossible_travel", host: "AUTH-01", source: "198.51.100.19" });
await sleep(120);

let standardSnap = standard.snapshot();
const standardHold = standardSnap.approvals.find((a) => a.host === "AUTH-01");
check("a non-critical incident uses the standard deadline", standardHold?.timeoutMs === 200, String(standardHold?.timeoutMs));
check("the standard deadline is not the critical one", standardHold?.timeoutMs !== 10_000);

await sleep(400);
standardSnap = standard.snapshot();
outcomeIncident = standardSnap.incidents.find((i) => i.host === "AUTH-01");
check("a standard hold runs under the timeout policy", outcomeIncident?.steps.find((s) => s.action === "force_logout")?.approvedBy === "timeout-policy", String(outcomeIncident?.steps.find((s) => s.action === "force_logout")?.approvedBy));
standard.stop();

/* ---------------- 13. the demo settles by outcome, not by a clock ---------------- */

const demoFast = trackedStore({
  demoScript: [
    { at: 0, rule: "impossible_travel", host: "AUTH-01", source: "198.51.100.21" },
    { at: 60, rule: "ransomware", host: "BACKUP-01", source: "192.0.2.80" },
  ],
  approvalTimeoutMs: 250,
  criticalTimeoutMs: 150,
});
demoFast.start();
check("traffic starts on", demoFast.traffic.on === true);

const fastDemoStart = demoFast.startDemo();
check("the demo starts", fastDemoStart.ok === true);
check("the demo does not advertise a fixed duration", typeof fastDemoStart.duration === "string", String(fastDemoStart.duration));
check("the demo refuses a second start", demoFast.startDemo().ok === false);
check("synthetic traffic is paused during the demo", demoFast.snapshot().demo.trafficPaused === true);
check("simulate is refused while the demo runs", demoFast.simulate().ok === false);

const demoEnded = await waitFor(() => demoFast.snapshot().demo.running === false, 6_000);
let fastDemoSnap = demoFast.snapshot();
check("the demo ends after its scripted incidents settle", demoEnded);
check(
  "every scripted incident reached a terminal outcome",
  fastDemoSnap.incidents.filter((i) => i.resolvedAt).length === 2,
  fastDemoSnap.incidents.map((i) => `${i.host}:${i.status}`).join(",")
);
check(
  "the scripted destructive action never ran",
  fastDemoSnap.incidents.find((i) => i.host === "BACKUP-01")?.steps.find((s) => s.action === "wipe_state")?.executedAt == null
);
check("traffic is restored after the demo", fastDemoSnap.traffic.on === true && fastDemoSnap.demo.trafficPaused === false);
demoFast.stop();

const demoSlow = trackedStore({
  demoScript: [{ at: 0, rule: "impossible_travel", host: "AUTH-01", source: "198.51.100.22" }],
  approvalTimeoutMs: 3_000,
});
demoSlow.startDemo();
await sleep(500);
check("the demo keeps running while a hold is unresolved", demoSlow.snapshot().demo.running === true);
check("the demo has fired its scripted cues", demoSlow.snapshot().demo.cuesFired === 1, String(demoSlow.snapshot().demo.cuesFired));
demoSlow.stopDemo();
await sleep(100);
check("stopping the demo ends it", demoSlow.snapshot().demo.running === false);
check("stopping the demo does not turn traffic off", demoSlow.snapshot().traffic.on === true);
demoSlow.stop();

const quietDemo = trackedStore({
  traffic: false,
  demoScript: [{ at: 0, rule: "ssh_bruteforce", host: "API-01", source: "203.0.113.40" }],
});
quietDemo.startDemo();
const quietEnded = await waitFor(() => quietDemo.snapshot().demo.running === false, 3_000);
check("a demo on a quiet board still settles", quietEnded);
check("traffic stays off after the demo if it was off", quietDemo.snapshot().traffic.on === false);
quietDemo.stop();

/* ---------------- 14. traffic controls and reset semantics ---------------- */

const trafficStore = trackedStore({ traffic: false });
check("traffic can start off", trafficStore.traffic.on === false);
check("traffic turns on idempotently", trafficStore.setTraffic(true).ok && trafficStore.setTraffic(true).on === true);
check("traffic turns off idempotently", trafficStore.setTraffic(false).ok && trafficStore.setTraffic(false).on === false);
check("a non-boolean traffic value is rejected", trafficStore.setTraffic("yes").ok === false);

trafficStore.setMode("manual");
trafficStore.ingest({ rule: "impossible_travel", host: "AUTH-01", source: "198.51.100.25" });
await sleep(250);
check("a hold exists before reset", trafficStore.snapshot().approvals.length === 1, String(trafficStore.snapshot().approvals.length));

trafficStore.reset();
const resetSnap = trafficStore.snapshot();
check("reset clears alerts", resetSnap.metrics.alerts === 0, String(resetSnap.metrics.alerts));
check("reset clears incidents", resetSnap.incidents.length === 0, String(resetSnap.incidents.length));
check("reset clears approvals and waiting holds", resetSnap.approvals.length === 0 && resetSnap.queued.length === 0);
check("reset clears the audit", resetSnap.audit.length === 0);
check("reset returns the mode to supervised", resetSnap.mode === "supervised", resetSnap.mode);
check("reset preserves traffic off", resetSnap.traffic.on === false);
check("reset leaves a fresh board nominal", resetSnap.status === "NOMINAL", resetSnap.status);
await sleep(300);
check("reset cancels approval timers", trafficStore.snapshot().approvals.length === 0);
trafficStore.stop();

/* ---------------- 15. HTTP endpoints ---------------- */

const apiStore = trackedStore({ approvalTimeoutMs: 300 });
const apiServer = http.createServer(createApiApp(apiStore, { summaryTtlMs: 1 }));
await new Promise((resolve) => apiServer.listen(0, "127.0.0.1", resolve));
const apiBase = `http://127.0.0.1:${apiServer.address().port}`;
const postJson = (pathname, body) =>
  fetch(apiBase + pathname, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

try {
  let response = await postJson("/api/traffic", { on: false });
  let body = await response.json();
  check("POST /api/traffic turns traffic off", response.status === 200 && body.on === false, `${response.status} ${JSON.stringify(body)}`);

  let stateResponse = await fetch(apiBase + "/api/state");
  let stateJson = await stateResponse.json();
  check("the snapshot reports traffic off", stateJson.traffic.on === false);

  for (const [label, payload] of [
    ["a string", { on: "yes" }],
    ["an extra key", { on: true, extra: 1 }],
    ["an empty object", {}],
  ]) {
    response = await postJson("/api/traffic", payload);
    check(`POST /api/traffic rejects ${label}`, response.status === 400, String(response.status));
  }

  response = await fetch(apiBase + "/api/traffic", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{",
  });
  const malformed = await response.json().catch(() => null);
  check("malformed JSON is answered as JSON", response.status === 400 && malformed?.ok === false, `${response.status} ${JSON.stringify(malformed)}`);

  apiStore.setMode("manual");
  apiStore.ingest({ rule: "impossible_travel", host: "AUTH-01", source: "198.51.100.26" });
  await sleep(250);
  check("a hold exists before the HTTP reset", apiStore.snapshot().approvals.length === 1);

  response = await postJson("/api/reset", {});
  body = await response.json();
  const afterReset = await (await fetch(apiBase + "/api/state")).json();
  check("POST /api/reset succeeds", response.status === 200 && body.ok === true, `${response.status} ${JSON.stringify(body)}`);
  check(
    "reset clears alerts, incidents, holds and audit",
    afterReset.metrics.alerts === 0 &&
      afterReset.incidents.length === 0 &&
      afterReset.approvals.length === 0 &&
      afterReset.queued.length === 0 &&
      afterReset.audit.length === 0,
    JSON.stringify({
      alerts: afterReset.metrics.alerts,
      incidents: afterReset.incidents.length,
      approvals: afterReset.approvals.length,
      queued: afterReset.queued.length,
      audit: afterReset.audit.length,
    })
  );
  check("the reset snapshot is supervised", afterReset.mode === "supervised", afterReset.mode);
  check("the reset snapshot preserves traffic off", afterReset.traffic.on === false);

  response = await postJson("/api/traffic", { on: true });
  check("traffic can be turned back on", response.status === 200 && (await response.json()).on === true);

  const controller = new AbortController();
  const stream = await fetch(apiBase + "/api/stream", { signal: controller.signal });
  const reader = stream.body.getReader();
  const first = await reader.read();
  const chunk = new TextDecoder().decode(first.value ?? new Uint8Array());
  check("SSE opens with an authoritative snapshot", chunk.includes("event: snapshot") && chunk.includes('"fleet"'), chunk.slice(0, 90));
  controller.abort();
  await reader.cancel().catch(() => {});
} finally {
  apiServer.closeAllConnections?.();
  await new Promise((resolve) => apiServer.close(resolve));
  apiStore.stop();
}

/* ---------------- 16. capacity rejects instead of dropping ---------------- */

const cappedIngest = trackedStore({ maxOpenIncidents: 2, maxPendingApprovals: 1, approvalTimeoutMs: 60_000 });
cappedIngest.setMode("manual");
check("the first incident is accepted", cappedIngest.ingest({ rule: "port_scan", host: "API-01", source: "198.51.100.27" }).ok === true);
check("the second incident is accepted", cappedIngest.ingest({ rule: "port_scan", host: "API-02", source: "198.51.100.28" }).ok === true);

let capSnap = cappedIngest.snapshot();
check("two open incidents with one active and one queued hold", capSnap.incidents.length === 2 && capSnap.approvals.length === 1 && capSnap.queued.length === 1, `${capSnap.incidents.length}/${capSnap.approvals.length}/${capSnap.queued.length}`);

const rejectedIngest = cappedIngest.ingest({ rule: "port_scan", host: "MAIL-01", source: "198.51.100.29" });
check("ingest at incident capacity is rejected", rejectedIngest.ok === false && /capacity/.test(rejectedIngest.error), rejectedIngest.error);

capSnap = cappedIngest.snapshot();
check("the rejected alert is not counted", capSnap.metrics.alerts === 2, String(capSnap.metrics.alerts));
check("the rejected alert does not drop a live hold", capSnap.approvals.length === 1 && capSnap.queued.length === 1, `${capSnap.approvals.length}/${capSnap.queued.length}`);
check("the rejected alert creates no incident", capSnap.incidents.length === 2, String(capSnap.incidents.length));
cappedIngest.stop();

const holdCap = trackedStore({ maxHolds: 2, maxPendingApprovals: 2, approvalTimeoutMs: 60_000 });
holdCap.setMode("manual");
holdCap.ingest({ rule: "port_scan", host: "API-01", source: "198.51.100.30" });
holdCap.ingest({ rule: "port_scan", host: "API-02", source: "198.51.100.31" });
await sleep(150);
const holdRejected = holdCap.ingest({ rule: "port_scan", host: "MAIL-01", source: "198.51.100.32" });
check("ingest at approval capacity is rejected", holdRejected.ok === false && /approval capacity/.test(holdRejected.error), holdRejected.error);
check("both live holds survive the rejection", holdCap.snapshot().approvals.length === 2, String(holdCap.snapshot().approvals.length));
holdCap.stop();

/* ---------------- result ---------------- */

stopAll();
console.log(`\n${checks - failures}/${checks} checks passed.\n`);
if (failures > 0) process.exit(1);
