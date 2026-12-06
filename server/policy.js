/**
 * Response policy.
 *
 * Every action is classified once, here, and nowhere else. The trigger table
 * says who may fire it. Destructive actions have no reachable trigger entry in
 * any mode — that is the hard block, expressed as absent data rather than as a
 * branch someone can flip during a demo.
 */

export const MODES = Object.freeze(["autonomous", "supervised", "manual"]);
export const TIERS = Object.freeze(["safe", "disruptive", "destructive"]);

export const ACTIONS = Object.freeze({
  log_evidence: {
    tier: "safe",
    label: "Preserve evidence",
    detail: "Freeze 15 minutes of host telemetry",
  },
  block_source: {
    tier: "safe",
    label: "Block source address",
    detail: "Edge ACL deny, 15 minute TTL",
  },
  rate_limit: {
    tier: "safe",
    label: "Rate-limit source",
    detail: "Throttle to 10 requests/second",
  },
  force_logout: {
    tier: "disruptive",
    label: "Force session logout",
    detail: "Invalidate live sessions for the principal",
  },
  revoke_token: {
    tier: "disruptive",
    label: "Revoke issued tokens",
    detail: "Roll credentials for the host principal",
  },
  isolate_host: {
    tier: "disruptive",
    label: "Isolate host",
    detail: "Quarantine VLAN, keep the SIEM path open",
  },
  kill_process_tree: {
    tier: "destructive",
    label: "Kill process tree",
    detail: "Terminate the full descendant set",
  },
  wipe_state: {
    tier: "destructive",
    label: "Wipe host state",
    detail: "Destroys local evidence permanently",
  },
  rebuild_host: {
    tier: "destructive",
    label: "Rebuild host",
    detail: "Reimage from the golden image",
  },
});

/**
 * Who may fire what.
 *
 * destructive maps to a frozen empty object on purpose. `TRIGGERS.destructive[mode]`
 * can only ever be `undefined`, so no string comparison anywhere in this file can
 * resolve a destructive action to "auto". Deleting the key is the only way to
 * change the behaviour, and that is a visible, reviewable diff.
 */
const TRIGGERS = Object.freeze({
  safe: Object.freeze({ autonomous: "auto", supervised: "auto", manual: "hold" }),
  disruptive: Object.freeze({ autonomous: "auto", supervised: "hold", manual: "hold" }),
  destructive: Object.freeze({}),
});

/** Worst possible outcome, used by the self-test. */
export function isDestructive(actionId) {
  return ACTIONS[actionId]?.tier === "destructive";
}

/**
 * @param {string} actionId
 * @param {string} mode
 * @returns {{action:string, mode:string, tier:string|null, outcome:"auto"|"hold", reason:string}}
 */
export function decide(actionId, mode) {
  const action = ACTIONS[actionId];
  const resolvedMode = MODES.includes(mode) ? mode : "supervised";

  if (!action) {
    return Object.freeze({
      action: actionId,
      mode: resolvedMode,
      tier: null,
      outcome: "hold",
      reason: "unknown action",
    });
  }

  if (action.tier === "destructive") {
    return Object.freeze({
      action: actionId,
      mode: resolvedMode,
      tier: action.tier,
      outcome: "hold",
      reason: "destructive actions are never automated, in any mode",
    });
  }

  const trigger = TRIGGERS[action.tier][resolvedMode];
  const auto = trigger === "auto";

  return Object.freeze({
    action: actionId,
    mode: resolvedMode,
    tier: action.tier,
    outcome: auto ? "auto" : "hold",
    reason: auto
      ? `${action.tier} action auto-triggers in ${resolvedMode} mode`
      : `${action.tier} actions wait for approval in ${resolvedMode} mode`,
  });
}

/** Shape the UI renders. Derived from the same table, never hand-maintained. */
export function policyMatrix() {
  return TIERS.map((tier) => {
    const ids = Object.entries(ACTIONS)
      .filter(([, a]) => a.tier === tier)
      .map(([id]) => id);
    const triggers = {};
    for (const mode of MODES) {
      triggers[mode] = tier === "destructive" ? "hold" : TRIGGERS[tier][mode];
    }
    return { tier, actions: ids, count: ids.length, triggers };
  });
}
