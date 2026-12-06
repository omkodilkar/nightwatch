# Nightwatch

Security operations console for a 31-node fleet. Alerts stream in, the engine
correlates them into incidents, runs a playbook per incident, and holds anything
destructive for a human. Every number on screen is computed on the server.

**Nightwatch is a simulation.** Alert traffic is generated locally or imported
from a JSON file. Response actions update the console's own state; they do not
call a firewall, EDR, SIEM, identity provider or any other external endpoint.
There are no production SOC integrations, no credentials and no network calls
except the optional summary provider described below. "Contained" means the
simulated playbook completed, not that a real host was isolated.

## Install and run

Node `^20.19.0` or `>=22.12.0`. The Vite version in `package-lock.json` (7.3.8)
does not support Node 18, so Node 18 is not claimed.

```bash
npm install
npm run dev          # http://127.0.0.1:8787, takes the next free port if busy
```

```bash
npm run build        # production bundle into dist/
npm start            # serve dist/ + the API from one process
npm run verify       # self-test, exits non-zero on failure
```

## Deploying the demo to Vercel

This repo includes a Vercel Express entry point (`index.js`) and a build script
that copies the Vite output into `public/`, where Vercel serves static files.
Commit the generated `public/index.html` and `public/assets/` files along with
the source changes so they are present as static CDN assets in the deployment.
The build also generates `vercel-page.js`; the Express route serves that HTML
at `/` because the Express Function handles the root request.
The project settings should use the **Express** framework preset and the repo
root (`./`). `vercel.json` selects `npm run build:vercel`; no environment
variables are required for the demo. The existing local `npm run dev` and
`npm start` commands are unchanged.

**Vercel demo limitation:** the incident store and timers are in memory. Vercel
may reuse a warm Function instance, but it can also pause or scale instances;
data is not durable and separate instances do not share the same board. Treat
the hosted build as a single-session demo. A durable multi-user deployment
needs shared database and event storage. The API is unauthenticated and the
controls can reset or change the simulated board, so share it as a demo only.

After connecting the GitHub repo, push a commit to `main`; Vercel will build the
deployment from that commit. If the Vercel screen still shows **Vite**, change
the framework preset to **Express** before deploying.

The server binds to `127.0.0.1` by default. Its control endpoints are
unauthenticated by design: **do not set `HOST=0.0.0.0` or put this on a shared
network.** Anyone who can reach the port can inject alerts, approve holds, change
modes, toggle traffic or reset the board.

## Controls

| Control | What it does |
| --- | --- |
| **Run demo** | Clears the board, switches to supervised mode, plays three scripted cues, and **ends when the last scripted incident has reached a terminal outcome** (contained, denied or deferred). There is no fixed duration; with the default deadlines it is bounded by the critical timeout on the final hold. Synthetic traffic is paused while the demo runs and resumes afterwards; if traffic was off before the demo, it stays off. Destructive steps never run during the demo. |
| **Policy** | Opens the policy matrix in a popover. Escape closes it and returns focus to the button. |
| **Traffic: on/off** | Starts or stops the synthetic alert generator. Idempotent: setting the state it already has is a no-op. While a demo is running the generator is paused even though the setting stays `on`. |
| **Reset** | Cancels demo and approval timers, clears alerts, incidents, approvals, waiting holds, audit entries, selection state and session counters, returns the response mode to **supervised**, and emits a fresh snapshot. It preserves the current traffic on/off setting and does not turn traffic on if it was off. |
| **Stage** (or `P`) | Scales type by ~1.25× and hides the Policy button, analyst summary and queue footer. `P` does not fire while typing in an input, textarea, select or contenteditable element, or while a modifier key is held. |
| **More** | Analyst name, Load sample, Import JSON, Inject alert. |

The alert feed, incident queue, map selection, response modes, approvals,
review/reopen, Shift report export/print and interactive topology all remain
live during normal traffic.

At 1280×720 the header is three rows: brand/mode/actions, five KPI tiles, and an
approval banner only while a decision is pending. Smaller viewports scroll. The
network map is at least 400px tall in the centre column at those sizes, with the
camera fitted to the fleet bounds on build and on resize.

## Modes

| Mode | safe | disruptive | destructive |
| --- | --- | --- | --- |
| autonomous | auto | auto | hold |
| supervised | auto | hold → runs under the timeout policy | hold → deferred |
| manual | hold | hold | hold |

The policy table is rendered on screen from `server/policy.js`, not maintained by
hand. `TRIGGERS.destructive` is a frozen empty object, so no string comparison can
resolve a destructive action to `auto` — that is the guarantee, expressed as
missing data.

Changing mode re-evaluates every active and queued hold with the same `decide()`
policy. A safe or disruptive hold the new mode would run on its own is released
immediately, marked with **mode-switch** provenance, and the playbook continues.
A stricter mode does not cancel a step that is already running; later steps use
the new mode. Destructive holds stay held in every mode.

**Approval deadlines.** A hold on a critical incident uses
`NW_CRITICAL_TIMEOUT_MS` (default **10000** ms). Every other hold uses
`NW_APPROVAL_TIMEOUT_MS` (default **25000** ms). The chosen timeout and expiry are
stored on the approval; a queued hold does not start its countdown until it is
activated. Invalid values (non-numeric, zero, negative, infinite) fall back to
the defaults. The banner counts down against that approval's own expiry.

**Dead-man's switch.** In supervised mode an unanswered hold on a safe or
disruptive action runs when its deadline passes and the playbook continues. A
destructive action is never run on timeout; the incident closes deferred and the
report says so.

**Waiting list.** Holds queue by weight (tier, severity, escalation) up to
`maxPendingApprovals` (default 5). Critical incidents are never deferred for lack
of a slot — they take the slot from a weaker hold, which goes back to waiting.
Two holds for the same host and action merge into one, so the same action is never
asked twice.

## Outcomes, metrics and report

Every terminal incident is classified into exactly one mutually exclusive bucket:

- **engine** — every step ran automatically, with no hold, human approval,
  timeout-policy execution or mode-switch release.
- **assisted** — containment completed after a human approved a held step, the
  timeout policy ran a held safe/disruptive step, or a mode switch released a
  hold.
- **human** — an analyst denied a held action and that decision ended the
  incident.
- **deferred** — the incident ended without containment because an action
  remained held, including a destructive action timing out.

An incident that used assistance and later ended deferred keeps the assistance on
its record (`assistanceUsed`, `assistance`) but counts **only** as deferred.

**Autonomy** = `engine / (engine + assisted + human + deferred)`. Assisted
incidents are in the denominator, never the numerator. With no settled incidents
the metric is `null` and the console shows `—`, not 100%.

**Time to contain** = mean `openedAt` → `resolvedAt` for **engine** outcomes only.
Assisted, human and deferred incidents do not move it. With no engine-contained
incidents it displays `—`.

The five KPI tiles are Auto-contained, Awaiting you, Held, Time to contain and
Autonomy.

- **Auto-contained** — engine outcomes.
- **Awaiting you** — active approvals that need a decision right now.
- **Held** — terminally deferred incidents. Tooltip: "No destructive action was
  taken." It never counts active approvals.
- A timeout counts in `expired`, never in `humanDecisions`; human decisions are
  approve and deny clicks only.

The Shift report and `/api/report` include the outcome counts, assistance
provenance per incident, engine-only containment time, human decisions, timeout
decisions and deferred incidents. The on-screen analyst summary is clamped to
three lines; **Read more** and **Shift report** open the full text and tables.

## Ingest and API

`POST /api/alerts` takes one alert or an array (max 200). Fields: `rule`, `host`,
`source`. The server stamps time itself; client timestamps are ignored unless the
store is created with `trustClientTs` (the tests do this to exercise the window).
`source` must be an address-shaped string of at most 45 characters. Unknown rules
and hosts are rejected with a per-alert error. At capacity the alert is rejected
whole with a clear error and is not counted; live holds are never dropped.

`POST /api/traffic` accepts exactly `{ "on": true | false }`. Any other payload is
a 400. The change flows to clients through the existing state/SSE packet.

`POST /api/reset` performs the reset described in the Controls table.

Retained state is bounded: alerts, open incidents, resolved history, handled
incident IDs, approvals, waiting holds and audit entries all have hard caps.
Resolved history is pruned only when it is eligible; an active hold is never
pruned. The visible queue is capped at 70 rows, with the remainder available in
the All tab and the report.

Other routes: `/api/state`, `/api/stream` (SSE), `/api/summary`,
`/api/report`, `/api/mode`, `/api/demo`, `/api/simulate`,
`/api/approvals/:id`, `/api/incidents/:id/review`, `/api/health`.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | 8787 | first port tried; walks forward to the next free one |
| `HOST` | 127.0.0.1 | bind address; keep it on loopback |
| `NW_NO_TRAFFIC` | unset | `1` starts with synthetic traffic off |
| `NW_APPROVAL_TIMEOUT_MS` | 25000 | standard hold deadline |
| `NW_CRITICAL_TIMEOUT_MS` | 10000 | hold deadline for critical incidents |
| `NW_SUMMARY_TIMEOUT_MS` | 4000 | AI brief timeout before the template |
| `OPENAI_API_KEY` / `OPENAI_BASE_URL` / `OPENAI_MODEL` | — | optional summariser |

AI is optional, with a deterministic fallback: without a key (or when the provider
is slow or errors) the server ships the template brief and the badge says
`Template`. The report never depends on a paid API. The summary only writes prose;
it makes no response decision.

## Layout

```
server/    engine (pure correlation), policy table, playbooks, store, API, SSE, self-test
src/       hud.js (rendering + wiring), main.js (three.js topology), style.css
public/    sample-alerts.json
```

## Claims, in current wording

- Detection, correlation, policy and simulated containment are deterministic.
- Destructive actions are never automated, timed out, mode-released or run by the
  demo.
- Alert traffic and response actions are simulated; containment is state inside
  the console, not enforcement on a real appliance.
- AI is optional, with a deterministic fallback.
- The demo ends when the scripted incidents settle; no fixed demo length is
  claimed.
