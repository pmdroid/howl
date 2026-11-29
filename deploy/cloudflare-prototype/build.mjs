import { build } from "esbuild";

await build({
  entryPoints: ["web/devices.ts", "web/device-details.ts"],
  outdir: ".build/ui",
  outExtension: { ".js": ".txt" },
  bundle: true,
  format: "esm",
  target: "es2022",
});
const worker = {
  bundle: true,
  format: "esm",
  target: "es2022",
  loader: { ".html": "text", ".css": "text", ".txt": "text" },
};
await build({
  ...worker,
  entryPoints: ["worker.ts"],
  outfile: ".build/worker.mjs",
});
await build({
  ...worker,
  entryPoints: ["postgres-worker.ts"],
  outfile: ".build/postgres-worker.mjs",
  platform: "node",
  conditions: ["workerd"],
  external: ["cloudflare:*"],
  banner: {
    js: 'import { createRequire } from "node:module"; const require = createRequire("file:///postgres-worker.mjs");',
  },
});
await build({
  entryPoints: ["postgres.ts"],
  outfile: ".build/postgres.mjs",
  format: "esm",
  target: "es2022",
});
