/**
 * Crusader Red Probe — Hardened Outbound LAN Sensor (HMAC-SHA256 Signed)
 *
 * Security controls:
 * - Requires HTTPS for remote cloud endpoints (allows http only on 127.0.0.1/localhost)
 * - Signs every request with HMAC-SHA256 + anti-replay timestamp + SHA-256 body digest (PROBE_HMAC_SECRET)
 * - Heartbeats every 60s (instead of 3s) to avoid KV write exhaustion; polls every 6s read-only
 * - Local RFC1918-only guardrail (rejects 127.x and public IPs from remote jobs)
 */
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import os from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { signProbeHeaders } from "../src/auth.mjs";
import { parseIpv4TargetBounds } from "../src/engagements.mjs";
import { detectLocalSubnets, runLiveLocalPortScan } from "./local-server.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function loadDevVars() {
  const vars = {};
  const p = join(ROOT, ".dev.vars");
  if (!existsSync(p)) return vars;
  for (const line of readFileSync(p, "utf8").split(/\r?\n/)) {
    const m = /^([A-Z0-9_]+)=(.*)$/.exec(line.trim());
    if (m) vars[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
  return vars;
}

const devVars = loadDevVars();
const CLOUD_URL = (process.env.OFFENCE_CLOUD_URL || "https://crusader-offence.crusader-ciber.workers.dev").replace(/\/$/, "");
const parsedCloud = new URL(CLOUD_URL);
const isLoopback = parsedCloud.hostname === "127.0.0.1" || parsedCloud.hostname === "localhost";
if (parsedCloud.protocol !== "https:" && !isLoopback) {
  throw new Error(`Guardrail TLS: OFFENCE_CLOUD_URL remoto deve usar https:// ('${CLOUD_URL}' rejeitado).`);
}

const PROBE_SECRET = process.env.PROBE_HMAC_SECRET || devVars.PROBE_HMAC_SECRET || "";
if (!PROBE_SECRET || PROBE_SECRET.length < 16) {
  throw new Error("Defina PROBE_HMAC_SECRET (>= 16 chars) no ambiente ou em .dev.vars antes de iniciar o Red Probe.");
}

const PROBE_ID = (process.env.PROBE_ID || `probe-${os.hostname()}`).replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 40);
const POLL_MS = Math.max(4000, Number(process.env.PROBE_POLL_MS || 8000));
const HEARTBEAT_EVERY_MS = Math.max(120000, Number(process.env.PROBE_HEARTBEAT_MS || 300000));
const ALLOWED_PREFIXES = (process.env.PROBE_ALLOWED_PREFIXES || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

let lastHeartbeatAt = 0;

function detectNmapInstalled() {
  try {
    const res = spawnSync("nmap", ["--version"], { encoding: "utf8", timeout: 2500 });
    return res.status === 0;
  } catch {
    return false;
  }
}
const HAS_NMAP = detectNmapInstalled();

export function isSafeRemoteLanTarget(target, allowedPrefixes = ALLOWED_PREFIXES) {
  const s = String(target || "").trim().replace(/^\[|\]$/g, "");
  // Strictly parse numeric IPv4/IPv6 bounds (rejects leading-zero octal IPv4 like 10.010.0.1!)
  const targetBounds = parseIpv4TargetBounds(s, { minPrefix: 24, minIpv6Prefix: 128 });
  if (!targetBounds) return false;
  if (allowedPrefixes.length > 0) {
    const allowed = allowedPrefixes.some((rawP) => {
      const p = rawP.trim().replace(/^\[|\]$/g, "");
      if (!p) return false;
      // Exact numeric BigInt/Uint32 containment for CIDRs, ranges, single IPv4, and single IPv6/CIDR!
      const allowBounds = parseIpv4TargetBounds(p, { minPrefix: 16, minIpv6Prefix: 48 });
      if (allowBounds) {
        return allowBounds.family === targetBounds.family && targetBounds.start >= allowBounds.start && targetBounds.end <= allowBounds.end;
      }
      if (targetBounds.family === "ipv4" && p.endsWith(".")) {
        return s.startsWith(p);
      }
      return false;
    });
    if (!allowed) return false;
  }
  return true;
}

async function signedFetch(method, pathname, bodyObj = null, query = "") {
  const bodyText = bodyObj !== null ? JSON.stringify(bodyObj) : "";
  const sigHeaders = await signProbeHeaders(PROBE_ID, method, pathname, bodyText, PROBE_SECRET);
  return fetch(`${CLOUD_URL}${pathname}${query}`, {
    method,
    headers: {
      ...(bodyObj !== null ? { "Content-Type": "application/json" } : {}),
      ...sigHeaders,
    },
    ...(bodyObj !== null ? { body: bodyText } : {}),
  });
}

async function maybeHeartbeat(force = false) {
  if (!force && Date.now() - lastHeartbeatAt < HEARTBEAT_EVERY_MS) return;
  const subnets = detectLocalSubnets();
  const res = await signedFetch("POST", "/api/v1/probes/register", {
    probe_id: PROBE_ID,
    hostname: os.hostname(),
    local_ips: subnets.map((s) => `${s.ip} (${s.cidr24})`),
    os: `${os.platform()}-${os.arch()}`,
    has_nmap: HAS_NMAP,
  });
  if (!res.ok) {
    throw new Error(`Heartbeat rejeitado (HTTP ${res.status})`);
  }
  lastHeartbeatAt = Date.now();
}

async function pollOnce() {
  await maybeHeartbeat(false);
  // Use signed POST (with v2 nonce + body hash) instead of mutating queue state over HTTP GET
  const pollRes = await signedFetch("POST", "/api/v1/probes/poll", { probe_id: PROBE_ID });
  if (!pollRes.ok) {
    if (pollRes.status === 401 || pollRes.status === 403) {
      throw new Error(`Autenticação HMAC rejeitada pelo servidor (HTTP ${pollRes.status})`);
    }
    return;
  }
  const { job } = await pollRes.json();
  if (!job) return;

  if (!isSafeRemoteLanTarget(job.target)) {
    const reason = `Alvo '${job.target}' rejeitado localmente pela política RFC1918/allowlist do Red Probe`;
    console.warn(`[PROBE ${PROBE_ID}] Job ${job.job_id} REJEITADO localmente: ${reason}`);
    await signedFetch("POST", `/api/v1/probes/jobs/${encodeURIComponent(job.job_id)}/result`, {
      probe_id: PROBE_ID,
      status: "failed",
      error: reason,
    }).catch(() => {});
    return;
  }

  console.log(`[PROBE ${PROBE_ID}] Executando Job ${job.job_id}: target=${job.target} profile=${job.profile}`);
  let scanOut;
  try {
    scanOut = await runLiveLocalPortScan(job.target, null, { profile: job.profile || "standard" });
  } catch (err) {
    const errMsg = err?.message || "Falha interna no scanner LAN do Red Probe";
    await signedFetch("POST", `/api/v1/probes/jobs/${encodeURIComponent(job.job_id)}/result`, {
      probe_id: PROBE_ID,
      status: "failed",
      error: errMsg,
    }).catch(() => {});
    throw err;
  }
  console.log(`[PROBE ${PROBE_ID}] Concluído em ${scanOut.duration_ms}ms: ${scanOut.hosts.length} host(s) vivos de ${scanOut.ips_probed} IPs.`);

  const submitRes = await signedFetch("POST", `/api/v1/probes/jobs/${encodeURIComponent(job.job_id)}/result`, {
    probe_id: PROBE_ID,
    subnet: `${job.target} (Red Probe: ${os.hostname()})`,
    hosts: scanOut.hosts,
    ips_probed: scanOut.ips_probed,
    duration_ms: scanOut.duration_ms,
    source_format: "cloud_red_probe_live",
  });
  if (!submitRes.ok) {
    throw new Error(`Falha ao enviar resultado do Job ${job.job_id} (HTTP ${submitRes.status})`);
  }
  console.log(`[PROBE ${PROBE_ID}] Relatório assinado enviado com sucesso para ${CLOUD_URL}!`);
}

console.log(`Crusader Red Probe '${PROBE_ID}' (HMAC-SHA256) conectando a ${CLOUD_URL}`);
console.log(`Sub-redes LAN detectadas:`, detectLocalSubnets().map((s) => s.cidr24).join(", ") || "localhost");

let busy = false;
async function tick() {
  if (busy) return;
  busy = true;
  try {
    await pollOnce();
  } catch (err) {
    console.error(`[PROBE ${PROBE_ID}] Erro no ciclo:`, err?.message || err);
  } finally {
    busy = false;
  }
}

tick();
setInterval(tick, POLL_MS);
