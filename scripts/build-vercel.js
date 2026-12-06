import { build } from "vite";
import { cp, mkdir, rm } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(root, "..", "dist");
const publicDir = path.join(root, "..", "public");

// These paths are reserved for generated Vite output (see .gitignore).
await rm(path.join(publicDir, "index.html"), { force: true });
await rm(path.join(publicDir, "assets"), { recursive: true, force: true });
await build();
await mkdir(publicDir, { recursive: true });
await cp(dist, publicDir, { recursive: true, force: true });
console.log("Vercel static files copied from dist/ to public/.");
