/**
 * HTTP API.
 *
 * Kept separate from the process entry point so the self-test can mount the
 * exact routes the browser talks to on an ephemeral port, with no Vite and no
 * fixed port. Express 5 only; no new dependencies.
 */

import express from "express";
import { generateSummary } from "./summary.js";

export function createApiApp(store, options = {}) {
  const app = options.app ?? express();
  const summaryTtlMs = Number(options.summaryTtlMs ?? 20_000);
  let summaryCache = { at: 0, value: null };

  app.use(express.json({ limit: "128kb" }));

  /* ---------------- state ---------------- */

  app.get("/api/health", (req, res) => {
    res.json({ ok: true, mode: store.mode, uptime: process.uptime() });
  });

  app.get("/api/state", (req, res) => {
    res.set("Cache-Control", "no-store");
    res.json(store.snapshot());
  });

  /* ---------------- ingest ---------------- */

  app.post("/api/alerts", (req, res) => {
    const body = req.body;
    const items = Array.isArray(body) ? body : [body];

    if (items.length > store.maxBatch) {
      return res.status(400).json({
        accepted: 0,
        rejected: items.length,
        errors: [`batch too large: ${items.length} alerts, limit is ${store.maxBatch}`],
        metrics: store.metrics(),
      });
    }

    const results = items.map((item) => store.ingest(item));
    const failed = results.filter((r) => !r.ok);
    res.status(failed.length === results.length ? 400 : 200).json({
      accepted: results.length - failed.length,
      rejected: failed.length,
      errors: failed.map((f) => f.error),
      metrics: store.metrics(),
    });
  });

  /* ---------------- controls ---------------- */

  app.post("/api/mode", (req, res) => {
    const { mode } = req.body ?? {};
    const result = store.setMode(mode);
    res.status(result.ok ? 200 : 400).json(result);
  });

  app.post("/api/traffic", (req, res) => {
    const body = req.body;
    const onlyOn =
      body != null &&
      typeof body === "object" &&
      !Array.isArray(body) &&
      Object.keys(body).length === 1 &&
      typeof body.on === "boolean";

    if (!onlyOn) {
      return res.status(400).json({ ok: false, error: 'body must be exactly {"on": true|false}' });
    }

    const result = store.setTraffic(body.on);
    res.status(result.ok ? 200 : 400).json(result);
  });

  app.post("/api/reset", (req, res) => {
    summaryCache = { at: 0, value: null };
    const result = store.reset();
    res.status(result.ok ? 200 : 500).json(result);
  });

  app.post("/api/demo", (req, res) => {
    const result = store.startDemo();
    res.status(result.ok ? 200 : 409).json(result);
  });

  app.post("/api/simulate", (req, res) => {
    const result = store.simulate();
    res.status(result.ok ? 200 : 409).json(result);
  });

  /* ---------------- summary + report ---------------- */

  app.get("/api/summary", async (req, res) => {
    res.set("Cache-Control", "no-store");
    const force = req.query.refresh === "1";

    if (!force && summaryCache.value && Date.now() - summaryCache.at < summaryTtlMs) {
      return res.json(summaryCache.value);
    }

    const value = await generateSummary(store.digest());
    summaryCache = { at: Date.now(), value };
    res.json(value);
  });

  app.get("/api/report", (req, res) => {
    res.set("Cache-Control", "no-store");
    const snapshot = store.snapshot();
    res.json({
      generatedAt: Date.now(),
      mode: snapshot.mode,
      status: snapshot.status,
      metrics: snapshot.metrics,
      outcomes: snapshot.metrics.outcomes,
      assistance: snapshot.incidents
        .filter((i) => i.assistanceUsed)
        .map((i) => ({ id: i.id, host: i.host, outcome: i.outcome, assistance: i.assistance })),
      policy: snapshot.policy,
      audit: snapshot.audit,
      incidents: snapshot.incidents,
    });
  });

  /* ---------------- decisions ---------------- */

  app.post("/api/incidents/:id/review", (req, res) => {
    const reviewed = req.body?.reviewed !== false;
    const result = store.reviewIncident(req.params.id, reviewed);
    res.status(result.ok ? 200 : 404).json(result);
  });

  app.post("/api/approvals/:id", (req, res) => {
    const { decision, analyst } = req.body ?? {};
    if (decision !== "approve" && decision !== "deny") {
      return res.status(400).json({ ok: false, error: "decision must be 'approve' or 'deny'" });
    }
    const result = store.respondApproval(req.params.id, decision, analyst);
    res.status(result.ok ? 200 : 409).json(result);
  });

  /* ---------------- SSE ---------------- */

  app.get("/api/stream", (req, res) => {
    res.writeHead(200, {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    });
    res.write("retry: 2000\n\n");

    const send = (event, data) => {
      res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    };

    send("snapshot", store.snapshot());
    const unsubscribe = store.subscribe(send);

    const keepalive = setInterval(() => res.write(": keepalive\n\n"), 20_000);

    req.on("close", () => {
      clearInterval(keepalive);
      unsubscribe();
      res.end();
    });
  });

  /* ---------------- errors ---------------- */

  // Malformed JSON is a client error, not an HTML stack trace.
  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    const status = error?.status && error.status >= 400 && error.status < 500 ? error.status : 500;
    res.status(status).json({ ok: false, error: status === 500 ? "server error" : "invalid JSON body" });
  });

  return app;
}
