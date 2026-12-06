/**
 * Detection rules.
 *
 * Each rule declares its base severity and the response actions it asks for.
 * Actions are ordered: cheap and reversible first, destructive last. The policy
 * layer decides whether each one fires on its own or waits for a human.
 */

export const RULES = Object.freeze({
  ssh_bruteforce: {
    label: "SSH BRUTE FORCE",
    severity: "medium",
    actions: ["log_evidence", "block_source"],
  },
  port_scan: {
    label: "PORT SCAN",
    severity: "low",
    actions: ["log_evidence", "block_source"],
  },
  malware_hash: {
    label: "MALWARE HASH MATCH",
    severity: "high",
    actions: ["log_evidence", "isolate_host", "kill_process_tree"],
  },
  impossible_travel: {
    label: "IMPOSSIBLE TRAVEL",
    severity: "medium",
    actions: ["log_evidence", "force_logout"],
  },
  priv_escalation: {
    label: "PRIVILEGE ESCALATION",
    severity: "high",
    actions: ["log_evidence", "revoke_token", "kill_process_tree"],
  },
  phishing_click: {
    label: "PHISHING CLICK",
    severity: "medium",
    actions: ["log_evidence", "force_logout", "block_source"],
  },
  lateral_movement: {
    label: "LATERAL MOVEMENT",
    severity: "critical",
    actions: ["log_evidence", "isolate_host", "revoke_token", "kill_process_tree"],
  },
  dns_tunnel: {
    label: "DNS TUNNELING",
    severity: "high",
    actions: ["log_evidence", "block_source", "isolate_host"],
  },
  credential_stuffing: {
    label: "CREDENTIAL STUFFING",
    severity: "medium",
    actions: ["log_evidence", "rate_limit", "block_source"],
  },
  ransomware: {
    label: "RANSOMWARE BEHAVIOUR",
    severity: "critical",
    actions: ["log_evidence", "isolate_host", "wipe_state"],
  },
});

export const RULE_IDS = Object.freeze(Object.keys(RULES));
