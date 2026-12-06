/**
 * The fleet Nightwatch watches.
 *
 * Fixed and shared by both sides of the wire: the engine targets these names,
 * the 3D scene draws these names. One list, no drift.
 */

const DATA_CENTERS = [
  ["DC-01", "10.10.0.10"],
  ["SQL-PROD", "10.10.0.21"],
  ["GW-EDGE", "10.10.0.1"],
];

const SERVERS = [
  ["API-01", "10.10.1.11"],
  ["API-02", "10.10.1.12"],
  ["AUTH-01", "10.10.1.20"],
  ["MAIL-01", "10.10.1.31"],
  ["FILE-01", "10.10.1.40"],
  ["BUILD-01", "10.10.1.51"],
  ["CACHE-01", "10.10.1.60"],
  ["VPN-01", "10.10.1.70"],
  ["SIEM-01", "10.10.1.80"],
  ["BACKUP-01", "10.10.1.90"],
];

const ENDPOINTS = Array.from({ length: 18 }, (_, i) => {
  const n = String(i + 1).padStart(2, "0");
  return [`WKS-01${n}`, `10.20.4.${100 + i}`];
});

export const FLEET = [];

DATA_CENTERS.forEach(([name, ip], i) => {
  FLEET.push({ id: name, name, ip, tier: 0, parent: null, index: i });
});

SERVERS.forEach(([name, ip], i) => {
  FLEET.push({ id: name, name, ip, tier: 1, parent: DATA_CENTERS[i % 3][0], index: i });
});

ENDPOINTS.forEach(([name, ip], i) => {
  FLEET.push({ id: name, name, ip, tier: 2, parent: SERVERS[i % 10][0], index: i });
});

export const HOST_BY_NAME = new Map(FLEET.map((h) => [h.name, h]));

/** Hosts an attacker can land on. Data centres stay out of the blast radius. */
export const ATTACKABLE = FLEET.filter((h) => h.tier > 0).map((h) => h.name);

export const FLEET_SIZE = FLEET.length;
