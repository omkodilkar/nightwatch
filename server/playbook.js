/**
 * Playbook construction.
 *
 * Turns a rule into an ordered list of steps. Whether each step fires on its own
 * is decided at execution time, not at plan time, so switching run mode mid-incident
 * actually changes what the engine does next.
 */

import { RULES } from "./rules.js";
import { ACTIONS } from "./policy.js";

export function planFor(ruleId) {
  const rule = RULES[ruleId];
  if (!rule) return [];

  return rule.actions.map((actionId, index) => {
    const action = ACTIONS[actionId];
    return {
      index,
      action: actionId,
      label: action.label,
      detail: action.detail,
      tier: action.tier,
      outcome: null,
      reason: null,
      startedAt: null,
      executedAt: null,
      durationMs: null,
      approvedBy: null,
    };
  });
}
