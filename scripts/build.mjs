import { cpSync, existsSync, mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SRC = join(ROOT, "src");
const PUBLIC = join(ROOT, "public");
const OUT = join(ROOT, ".cloudflare", "output", "v0");
const WORKER_DIR = join(OUT, "workers", "default");
const BUNDLE_DIR = join(WORKER_DIR, "bundle");
const ASSETS_DIR = join(WORKER_DIR, "assets");

function collectFiles(dir, filterFn, acc = []) {
  if (!existsSync(dir)) return acc;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) collectFiles(full, filterFn, acc);
    else if (entry.isFile() && (!filterFn || filterFn(full))) acc.push(full);
  }
  return acc;
}

if (existsSync(OUT)) rmSync(OUT, { recursive: true, force: true });
mkdirSync(BUNDLE_DIR, { recursive: true });
mkdirSync(ASSETS_DIR, { recursive: true });

const modules = {};
for (const file of collectFiles(SRC, (f) => f.endsWith(".mjs"))) {
  const rel = relative(SRC, file).replaceAll("\\", "/");
  const dest = join(BUNDLE_DIR, rel);
  mkdirSync(dirname(dest), { recursive: true });
  cpSync(file, dest);
  modules[rel] = { type: "esm" };
}

let assetCount = 0;
for (const file of collectFiles(PUBLIC)) {
  const rel = relative(PUBLIC, file).replaceAll("\\", "/");
  const dest = join(ASSETS_DIR, rel);
  mkdirSync(dirname(dest), { recursive: true });
  cpSync(file, dest);
  assetCount += 1;
}

writeFileSync(
  join(OUT, "config.json"),
  JSON.stringify({ buildContext: { isPreview: false } }, null, 2) + "\n"
);

const workerConfig = {
  name: "crusader-offence",
  compatibilityDate: "2026-12-08",
  compatibilityFlags: ["nodejs_compat"],
  triggers: [{ type: "scheduled", schedule: "0 7 * * 1" }],
  assets: {
    htmlHandling: "auto-trailing-slash",
    notFoundHandling: "single-page-application",
    runWorkerFirst: ["/api/*"],
  },
  observability: {
    enabled: true,
    headSamplingRate: 1,
    logs: { enabled: true, headSamplingRate: 1 },
    traces: { enabled: true, headSamplingRate: 0.1 },
  },
  env: {
    ASSETS: { type: "assets" },
    OFFENCE_DB: { type: "d1", id: "112f9efc-e197-4cb1-8369-dc3e8f75a1dc" },
    TI_KV: { type: "kv", id: "f32765b09bf74c3fbeed4563d396dd6c" },
    SOC_SVC: { type: "worker", worker: "crusader-soc" },
    KINGDOM_SVC: { type: "worker", worker: "crusader-kingdom-of-ciber" },
    AUTH_LIMITER: { type: "rate-limit", namespace: "2001", simple: { limit: 10, period: 60 } },
    ENV_MODE: { type: "text", value: "production" },
    REQUIRE_DNS_TXT_OWNERSHIP: { type: "text", value: "false" },
    CF_ACCESS_TEAM_DOMAIN: { type: "text", value: "" },
    CF_ACCESS_AUD: { type: "text", value: "" },
    SUITE_INTERNAL_TOKEN: { type: "secret" },
    DEEPSEEK_API_KEY: { type: "secret" },
    OPERATOR_ACCESS_KEY: { type: "secret" },
    AGENT_IMPORT_TOKEN: { type: "secret" },
    PROBE_HMAC_SECRET: { type: "secret" },
    INTERNAL_BRIDGE_SECRET: { type: "secret" },
    OWNERSHIP_HMAC_SECRET: { type: "secret" },
    TOTP_MFA_SECRET: { type: "secret" },
    SESSION_SIGNING_SECRET: { type: "secret" },
    GITHUB_OAUTH_ALLOWED_USERS: { type: "secret" },
    GITHUB_OAUTH_CLIENT_ID: { type: "secret" },
    GITHUB_OAUTH_CLIENT_SECRET: { type: "secret" },
  },
  manifest: {
    type: "complete",
    mainModule: "index.mjs",
    modules,
  },
};

writeFileSync(join(WORKER_DIR, "worker.config.json"), JSON.stringify(workerConfig, null, 2) + "\n");

console.log(JSON.stringify({ ok: true, outputDir: OUT, moduleCount: Object.keys(modules).length, assetCount }, null, 2));
