/**
 * Vercel Express entry point.
 *
 * Vercel runs the exported Express app as a Function. This state is kept only
 * in the current warm instance; it is a demo deployment, not durable shared
 * state. See the Vercel section in README.md.
 */
import express from "express";
import { createApiApp } from "./server/app.js";
import { createStore } from "./server/store.js";

const store = createStore();
store.start();

const app = createApiApp(store, { app: express() });
export default app;
