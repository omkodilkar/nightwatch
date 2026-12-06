/**
 * NIGHTWATCH server.
 *
 * Express 5 owns the API and the SSE stream. In development Vite runs in
 * middleware mode on the same port, so there is one origin, one process, and no
 * proxy to misconfigure at 3 AM.
 */

import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createApiApp } from "./app.js";
import { createStore } from "./store.js";
import { FLEET } from "./fleet.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const prod = process.argv.includes("--prod") || process.env.NODE_ENV === "production";
const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || "127.0.0.1";
const quiet = process.env.NW_NO_TRAFFIC === "1";

const store = createStore({ traffic: !quiet });
const app = createApiApp(store);

/* ---------------- frontend ---------------- */

// Created here so Vite can hang its HMR socket off the same port instead of
// fighting someone else for hardcoded 24678.
const server = http.createServer(app);

if (prod) {
  const { default: express } = await import("express");
  const dist = path.join(ROOT, "dist");
  app.use(express.static(dist, { index: false }));
  app.use((req, res, next) => {
    if (req.method !== "GET" || req.path.startsWith("/api/")) return next();
    res.sendFile(path.join(dist, "index.html"));
  });
} else {
  const { createServer } = await import("vite");
  const vite = await createServer({
    root: ROOT,
    server: { middlewareMode: true, hmr: { server } },
    appType: "spa",
  });
  app.use(vite.middlewares);
}

/* ---------------- boot ---------------- */

function listenOnce(port) {
  return new Promise((resolve, reject) => {
    const onError = (error) => {
      server.removeListener("listening", onListening);
      reject(error);
    };
    const onListening = () => {
      server.removeListener("error", onError);
      resolve(port);
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(port, HOST);
  });
}

// Take the first free port. Somebody else's dev server holding 8787 is a
// Tuesday, not a reason to stop the demo.
let boundPort = null;
for (let offset = 0; offset < 20 && boundPort === null; offset += 1) {
  const candidate = PORT + offset;
  try {
    boundPort = await listenOnce(candidate);
    if (offset > 0) console.log(`  port ${PORT} was taken, using ${candidate}`);
  } catch (error) {
    if (error?.code !== "EADDRINUSE") throw error;
  }
}

if (boundPort === null) {
  console.error(`  no free port in ${PORT}..${PORT + 19}`);
  process.exit(1);
}

console.log(`\n  NIGHTWATCH  ${prod ? "production" : "development"}`);
console.log(`  http://${HOST}:${boundPort}`);
console.log(`  mode: ${store.mode}   fleet: ${FLEET.length} nodes`);
console.log(`  synthetic traffic: ${quiet ? "off" : "on"}`);
console.log(`  bind: ${HOST} (unauthenticated control endpoints; do not expose)\n`);
if (!quiet) store.start();

function shutdown() {
  store.stop();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 2000).unref();
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
