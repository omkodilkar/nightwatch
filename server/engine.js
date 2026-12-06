/**
 * Correlation engine.
 *
 * Pure. No clock, no randomness, no I/O. Give it the same alert list and it
 * returns the same incidents, byte for byte, every run. Timestamps come from
 * the caller so the output is a function of data alone.
 *
 * Grouping:  rule + host, chained inside a sliding window.
 * Escalation: a second distinct rule on the same host inside that window bumps
 *             both incidents one severity step.
 */

const SEVERITIES = Object.freeze(["low", "medium", "high", "critical"]);

export const WINDOW_MIN_MS = 60_000;
export const WINDOW_MAX_MS = 180_000;
export const DEFAULT_WINDOW_MS = 90_000;

export function clampWindow(ms) {
  const n = Number(ms);
  if (!Number.isFinite(n)) return DEFAULT_WINDOW_MS;
  return Math.min(WINDOW_MAX_MS, Math.max(WINDOW_MIN_MS, Math.round(n)));
}

export function rank(severity) {
  const i = SEVERITIES.indexOf(severity);
  return i < 0 ? 0 : i;
}

export function escalate(severity, steps = 1) {
  return SEVERITIES[Math.min(SEVERITIES.length - 1, rank(severity) + steps)];
}

function maxSeverity(severities) {
  return severities.reduce((best, s) => (rank(s) > rank(best) ? s : best), "low");
}

/**
 * @param {Array<{id:string, seq:number, rule:string, host:string, severity:string, ts:number}>} alerts
 * @param {{windowMs?: number}} options
 * @returns {Array<object>} incidents, oldest first
 */
export function correlate(alerts, { windowMs = DEFAULT_WINDOW_MS } = {}) {
  const win = clampWindow(windowMs);

  // Stable ordering: time, then ingestion order. Nothing else can reorder this.
  const ordered = [...alerts].sort((a, b) => a.ts - b.ts || a.seq - b.seq);

  const clusters = [];
  const open = new Map();

  for (const alert of ordered) {
    const key = `${alert.host}|${alert.rule}`;
    const current = open.get(key);

    if (current && alert.ts - current.lastTs <= win) {
      current.alerts.push(alert);
      current.lastTs = alert.ts;
      continue;
    }

    const cluster = {
      key,
      host: alert.host,
      rule: alert.rule,
      alerts: [alert],
      firstTs: alert.ts,
      lastTs: alert.ts,
      firstSeq: alert.seq,
    };
    clusters.push(cluster);
    open.set(key, cluster);
  }

  const incidents = clusters.map((c) => {
    const severity = maxSeverity(c.alerts.map((a) => a.severity));
    return {
      id: `${c.host}|${c.rule}|${c.firstSeq}`,
      host: c.host,
      rule: c.rule,
      firstTs: c.firstTs,
      lastTs: c.lastTs,
      alertCount: c.alerts.length,
      alertIds: c.alerts.map((a) => a.id),
      baseSeverity: severity,
      severity,
      distinctRules: 1,
      escalated: false,
      correlatedWith: [],
    };
  });

  // Cross-rule escalation on the same host inside the window.
  for (const incident of incidents) {
    const peers = incidents.filter(
      (other) =>
        other.host === incident.host &&
        other.id !== incident.id &&
        Math.abs(other.firstTs - incident.firstTs) <= win
    );
    const distinct = new Set([incident.rule, ...peers.map((p) => p.rule)]);

    incident.distinctRules = distinct.size;
    incident.correlatedWith = peers.map((p) => p.id);

    if (distinct.size > 1) {
      incident.escalated = true;
      incident.severity = escalate(incident.baseSeverity, 1);
    }
  }

  return incidents.sort((a, b) => a.firstTs - b.firstTs || a.id.localeCompare(b.id));
}
