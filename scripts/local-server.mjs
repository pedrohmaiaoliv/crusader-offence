import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import { dirname, extname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { assertNoActiveKillSwitchForTarget } from "../src/engagements.mjs";
import { PORT_SERVICE_NAMES, runInternalImport } from "../src/internal-scan.mjs";
import worker from "../src/index.mjs";
import { saveScanHistory } from "../src/pentest.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PUBLIC_DIR = join(ROOT, "public");
const DATA_DIR = join(ROOT, ".local-data");
const KV_FILE = join(DATA_DIR, "kv.json");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".ttf": "font/ttf",
  ".svg": "image/svg+xml",
};

export const PORT_PROFILES = {
  fast: [21, 22, 23, 80, 135, 443, 445, 2375, 3306, 3389, 5432, 6379, 8080, 8788, 8789, 11434, 27017],
  standard: [21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 1433, 2375, 3000, 3306, 3389, 4000, 5000, 5432, 5678, 5900, 6333, 6379, 7860, 8000, 8080, 8188, 8443, 8788, 8789, 9000, 9200, 11434, 27017],
  deep: [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 2375, 2376, 3000, 3306, 3389, 4000, 5000, 5432, 5678, 5900, 6333, 6379, 7860, 8000, 8080, 8188, 8443, 8788, 8789, 9000, 9090, 9200, 11434, 27017],
};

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

function createFileKv() {
  mkdirSync(DATA_DIR, { recursive: true });
  const load = () => {
    try {
      return existsSync(KV_FILE) ? JSON.parse(readFileSync(KV_FILE, "utf8")) : {};
    } catch {
      return {};
    }
  };
  const save = (obj) => writeFileSync(KV_FILE, JSON.stringify(obj, null, 2));
  return {
    async get(key, type = "text") {
      const store = load();
      if (!(key in store)) return null;
      const val = store[key];
      return type === "json" ? (typeof val === "string" ? JSON.parse(val) : val) : typeof val === "string" ? val : JSON.stringify(val);
    },
    async put(key, value) {
      const store = load();
      store[key] = typeof value === "string" ? value : JSON.stringify(value);
      save(store);
    },
  };
}

function createLocalAssets() {
  const pubRoot = resolve(PUBLIC_DIR);
  return {
    async fetch(req) {
      const url = new URL(req.url);
      let rel = url.pathname === "/" ? "index.html" : decodeURIComponent(url.pathname).replace(/^\/+/, "");
      let full = resolve(pubRoot, rel);
      if (full !== pubRoot && !full.startsWith(pubRoot + sep)) {
        return new Response("Forbidden", { status: 403 });
      }
      if (!existsSync(full)) full = join(pubRoot, "index.html");
      const data = readFileSync(full);
      const mime = MIME_TYPES[extname(full).toLowerCase()] || "application/octet-stream";
      return new Response(data, {
        status: 200,
        headers: {
          "Content-Type": mime,
          "X-Frame-Options": "DENY",
          "X-Content-Type-Options": "nosniff",
          "Referrer-Policy": "no-referrer",
          "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
          "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        },
      });
    },
  };
}

export function detectLocalSubnets() {
  const ifaces = os.networkInterfaces();
  const out = [];
  for (const entries of Object.values(ifaces)) {
    for (const info of entries || []) {
      if (info.family === "IPv4" && !info.internal) {
        const parts = info.address.split(".");
        out.push({ family: "ipv4", ip: info.address, cidr24: `${parts[0]}.${parts[1]}.${parts[2]}.0/24` });
      } else if (info.family === "IPv6" && !info.internal && /^(?:fc|fd)/i.test(info.address)) {
        out.push({ family: "ipv6", ip: info.address, cidr24: info.address });
      }
    }
  }
  return out;
}

/**
 * Dual-Stack target expander: IPv4 single/range/CIDR (/24-/32), IPv6 loopback (::1) or explicit ULA host (/128).
 */
export function expandTargetHosts(rawTarget, maxHosts = 254) {
  const s = String(rawTarget || "").trim().replace(/^\[|\]$/g, "");
  if (s === "localhost" || s === "127.0.0.1") return ["127.0.0.1"];
  if (s === "::1") return ["::1"];
  // Explicit private IPv6 ULA single host (never blind /64 sweep)
  if (s.includes(":")) {
    const cleanV6 = s.replace(/\/128$/i, "");
    if (!cleanV6.includes("/") && /^(?:fc|fd)[0-9a-f]{2}:[0-9a-f:]+$/i.test(cleanV6)) {
      return [cleanV6];
    }
    return [];
  }
  const isStrictIpv4Octet = (seg) => /^(0|[1-9]\d{0,2})$/.test(seg) && Number(seg) >= 0 && Number(seg) <= 255;
  const isStrictIpv4 = (ip) => {
    const parts = String(ip || "").split(".");
    return parts.length === 4 && parts.every(isStrictIpv4Octet);
  };
  const rangeM = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})-(\d{1,3})$/.exec(s);
  if (rangeM) {
    const [, o1, o2, o3, startStr, endStr] = rangeM;
    if (![o1, o2, o3, startStr, endStr].every(isStrictIpv4Octet)) return [];
    const prefix = `${o1}.${o2}.${o3}`;
    const start = Math.max(1, Math.min(254, Number(startStr)));
    const end = Math.max(start, Math.min(254, Number(endStr)));
    const out = [];
    for (let i = start; i <= end && out.length < maxHosts; i += 1) out.push(`${prefix}.${i}`);
    return out;
  }
  const cidrM = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(s);
  if (cidrM && Number(cidrM[5]) >= 24 && Number(cidrM[5]) <= 32) {
    const [, o1, o2, o3, o4, bitsStr] = cidrM;
    if (![o1, o2, o3, o4].every(isStrictIpv4Octet)) return [];
    const prefix = `${o1}.${o2}.${o3}`;
    const bits = Number(bitsStr);
    if (bits === 32) return [`${prefix}.${o4}`];
    const hostCount = Math.min(maxHosts, Math.max(1, 2 ** (32 - bits) - 2));
    const baseOct = Number(o4) & (~(2 ** (32 - bits) - 1) & 255);
    const out = [];
    for (let i = 1; i <= hostCount && baseOct + i <= 254; i += 1) {
      out.push(`${prefix}.${baseOct + i}`);
    }
    return out;
  }
  if (isStrictIpv4(s)) return [s];
  return [];
}

/**
 * TCP connect + safe read-only protocol verification (Redis PING, Docker /version, Elastic /, HTTP Title/Server, SSH/FTP banners).
 */
function probeTcpPort(host, port, timeoutMs = 350) {
  return new Promise((resolveProbe) => {
    const sock = new net.Socket();
    let settled = false;
    let connected = false;
    let rawResp = "";

    const finish = (open) => {
      if (settled) return;
      settled = true;
      try { sock.destroy(); } catch {}
      if (!open) return resolveProbe(null);

      let banner = rawResp.replace(/[\r\n]+/g, " ").replace(/[^\x20-\x7e]/g, " ").replace(/\s+/g, " ").trim();
      let httpTitle = null;
      let verifiedVuln = null;

      if (port === 6379 && /^\+PONG/i.test(banner)) {
        verifiedVuln = "REDIS_UNAUTH_PONG";
        banner = "Redis +PONG (SEM AUTENTICAÇÃO!)";
      } else if (port === 2375 && /ApiVersion/i.test(banner)) {
        verifiedVuln = "DOCKER_UNAUTH_API";
        const verM = /"Version"\s*:\s*"([^"]+)"/.exec(banner);
        banner = `Docker Engine ${verM ? verM[1] : "API"} (SEM TLS/AUTH!)`;
      } else if (port === 9200 && /cluster_name/i.test(banner)) {
        verifiedVuln = "ELASTIC_UNAUTH_CLUSTER";
        const clM = /"cluster_name"\s*:\s*"([^"]+)"/.exec(banner);
        banner = `Elasticsearch cluster=${clM ? clM[1] : "exposed"} (SEM AUTH!)`;
      } else if (port === 11434 && /"models"\s*:\s*\[/i.test(banner)) {
        verifiedVuln = "OLLAMA_UNAUTH_API";
        banner = "Ollama LLM /api/tags (SEM AUTENTICAÇÃO!)";
      } else if (port === 6333 && /"collections"\s*:\s*\[/i.test(banner)) {
        verifiedVuln = "QDRANT_UNAUTH_VECTORDB";
        banner = "Qdrant Vector DB /collections (SEM AUTENTICAÇÃO!)";
      } else if ([80, 3000, 4000, 5000, 5678, 7860, 8000, 8080, 8188, 8788, 8789, 9000, 9090].includes(port) && /^HTTP\//i.test(rawResp)) {
        const statusM = /^(HTTP\/[0-9.]+\s+\d{3}[^\r\n]*)/i.exec(rawResp);
        const srvM = /^Server:\s*([^\r\n]+)/im.exec(rawResp);
        const titleM = /<title[^>]*>([^<]{1,90})<\/title>/i.exec(rawResp);
        if (titleM) httpTitle = titleM[1].trim();
        banner = [statusM?.[1], srvM ? `Server: ${srvM[1].trim()}` : null].filter(Boolean).join(" · ");
      }

      resolveProbe({
        port,
        proto: "tcp",
        service: PORT_SERVICE_NAMES[port] || `tcp/${port}`,
        banner: banner.slice(0, 140),
        http_title: httpTitle,
        verified_vuln: verifiedVuln,
      });
    };

    sock.setTimeout(timeoutMs);
    sock.on("connect", () => {
      connected = true;
      try {
        const hostHdr = host.includes(":") ? `[${host}]` : host;
        if (port === 6379) sock.write("PING\r\n");
        else if (port === 2375) sock.write(`GET /version HTTP/1.0\r\nHost: ${hostHdr}\r\n\r\n`);
        else if (port === 9200) sock.write(`GET / HTTP/1.0\r\nHost: ${hostHdr}\r\n\r\n`);
        else if (port === 11434) sock.write(`GET /api/tags HTTP/1.0\r\nHost: ${hostHdr}\r\n\r\n`);
        else if (port === 6333) sock.write(`GET /collections HTTP/1.0\r\nHost: ${hostHdr}\r\n\r\n`);
        else if ([80, 3000, 4000, 5000, 5678, 7860, 8000, 8080, 8188, 8788, 8789, 9000, 9090].includes(port)) {
          sock.write(`GET / HTTP/1.0\r\nHost: ${hostHdr}\r\nUser-Agent: Crusader-Offence/4.0\r\n\r\n`);
        }
      } catch {}
      setTimeout(() => finish(true), Math.max(240, Math.min(450, Math.floor(timeoutMs * 0.8))));
    });
    sock.on("data", (chunk) => {
      rawResp += chunk.toString("utf8");
      if (rawResp.length >= 2048) finish(true);
    });
    sock.on("timeout", () => finish(connected));
    sock.on("error", () => finish(false));
    sock.on("close", () => finish(connected));
    sock.connect(port, host);
  });
}

/**
 * High-speed parallel full /24 subnet scanner (batches of 24 hosts in parallel -> 254 IPs in ~12-20s!).
 */
export async function runLiveLocalPortScan(rawTarget, customPorts = null, opts = {}) {
  const ips = expandTargetHosts(rawTarget, 254);
  if (ips.length === 0) {
    throw new Error("Alvo inválido. Use IP (192.168.15.1), faixa (192.168.15.1-50), /24 (192.168.15.0/24) ou 127.0.0.1.");
  }
  for (const ip of ips) {
    const isPrivateV4 = /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.)/.test(ip);
    const isPrivateV6 = ip === "::1" || /^(?:fc|fd)[0-9a-f]{2}:[0-9a-f:]+$/i.test(ip);
    if (!isPrivateV4 && !isPrivateV6) {
      throw new Error(`Guardrail RoE: Scan TCP local direto permitido apenas para redes privadas RFC1918/ULA/localhost ('${ip}' bloqueado).`);
    }
  }
  const profile = PORT_PROFILES[opts.profile] ? opts.profile : "standard";
  const ports = Array.isArray(customPorts) && customPorts.length
    ? customPorts.map(Number).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535).slice(0, 60)
    : PORT_PROFILES[profile];

  const timeoutMs = Number(opts.timeoutMs) || (ips.length > 32 ? 260 : 420);
  const batchSize = ips.length > 32 ? 24 : 10;
  const startedAt = Date.now();
  const hosts = [];

  for (let i = 0; i < ips.length; i += batchSize) {
    const batch = ips.slice(i, i + batchSize);
    const batchRes = await Promise.all(
      batch.map(async (ip) => {
        const res = await Promise.all(ports.map((p) => probeTcpPort(ip, p, timeoutMs)));
        const openPorts = res.filter(Boolean).sort((a, b) => a.port - b.port);
        if (openPorts.length > 0 || ips.length === 1) {
          return { ip, hostname: ip === "127.0.0.1" ? "localhost" : null, open_ports: openPorts };
        }
        return null;
      })
    );
    for (const h of batchRes) if (h) hosts.push(h);
  }

  return {
    hosts,
    ips_probed: ips.length,
    ports_per_host: ports.length,
    duration_ms: Date.now() - startedAt,
  };
}

export function createLocalOffenceServer(port = Number(process.env.OFFENCE_PORT || 8789)) {
  const devVars = loadDevVars();
  const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB anti-DoS cap
  const rawLocalSocUrl = process.env.LOCAL_SOC_URL || "https://crusader-soc.crusader-ciber.workers.dev";
  const parsedSocUrl = new URL(rawLocalSocUrl);
  if (!["http:", "https:"].includes(parsedSocUrl.protocol)) {
    throw new Error("LOCAL_SOC_URL inválido");
  }
  const env = {
    ASSETS: createLocalAssets(),
    TI_KV: createFileKv(),
    ENV_MODE: "local-demo",
    DEEPSEEK_API_KEY: devVars.DEEPSEEK_API_KEY || process.env.DEEPSEEK_API_KEY || "",
    OPERATOR_ACCESS_KEY: devVars.OPERATOR_ACCESS_KEY || process.env.OPERATOR_ACCESS_KEY || "",
    PROBE_HMAC_SECRET: devVars.PROBE_HMAC_SECRET || process.env.PROBE_HMAC_SECRET || "",
    INTERNAL_BRIDGE_SECRET: devVars.INTERNAL_BRIDGE_SECRET || process.env.INTERNAL_BRIDGE_SECRET || "",
    SOC_SVC: {
      fetch: (req) => {
        const target = new URL(req.url);
        const dest = new URL(target.pathname + target.search, parsedSocUrl.origin);
        return fetch(dest, req);
      },
    },
    KINGDOM_SVC: {
      fetch: (req) => fetch(req),
    },
  };

  const allowedHosts = new Set([`127.0.0.1:${port}`, `localhost:${port}`, "127.0.0.1", "localhost"]);

  const server = http.createServer(async (req, res) => {
    try {
      // Anti-DNS Rebinding: strictly allow loopback Host headers only
      const reqHost = String(req.headers.host || "").toLowerCase();
      if (reqHost && !allowedHosts.has(reqHost)) {
        res.writeHead(403, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: { code: "FORBIDDEN", message: "Host header rejeitado (proteção anti-DNS Rebinding)" } }));
        return;
      }

      // Anti-CSRF on mutating endpoints
      if (req.method !== "GET" && req.method !== "HEAD") {
        const originHdr = String(req.headers.origin || "");
        const fetchSite = String(req.headers["sec-fetch-site"] || "").toLowerCase();
        const allowedOrigins = new Set([`http://127.0.0.1:${port}`, `http://localhost:${port}`]);
        if (originHdr && !allowedOrigins.has(originHdr)) {
          res.writeHead(403, { "Content-Type": "application/json; charset=utf-8" });
          res.end(JSON.stringify({ error: { code: "FORBIDDEN", message: "Cross-origin bloqueado no servidor local" } }));
          return;
        }
        if (fetchSite && !["same-origin", "same-site", "none"].includes(fetchSite)) {
          res.writeHead(403, { "Content-Type": "application/json; charset=utf-8" });
          res.end(JSON.stringify({ error: { code: "FORBIDDEN", message: "Sec-Fetch-Site bloqueado no servidor local" } }));
          return;
        }
      }

      const origin = `http://127.0.0.1:${port}`;
      const fullUrl = new URL(req.url || "/", origin);
      const chunks = [];
      let totalBytes = 0;
      for await (const c of req) {
        totalBytes += c.length;
        if (totalBytes > MAX_BODY_BYTES) {
          res.writeHead(413, { "Content-Type": "application/json; charset=utf-8" });
          res.end(JSON.stringify({ error: { code: "PAYLOAD_TOO_LARGE", message: "Corpo da requisição excede 2 MB" } }));
          return;
        }
        chunks.push(c);
      }
      const bodyBuf = Buffer.concat(chunks);

      // Attach local_mode & detected_subnets ONLY on authenticated /api/v1/me (never unauthenticated /health!)
      if (fullUrl.pathname === "/api/v1/me" && req.method === "GET") {
        const wRes = await worker.fetch(new Request(fullUrl, { method: "GET", headers: req.headers }), env);
        const data = await wRes.json();
        if (data.authenticated) {
          data.local_mode = true;
          data.local_tcp_scanner = true;
          data.detected_subnets = detectLocalSubnets();
        }
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
        res.end(JSON.stringify(data));
        return;
      }

      if (fullUrl.pathname === "/api/v1/internal/live-scan" && req.method === "POST") {
        const meRes = await worker.fetch(new Request(`${origin}/api/v1/me`, { method: "GET", headers: req.headers }), env);
        const me = await meRes.json().catch(() => ({}));
        if (!me.authenticated) {
          res.writeHead(401, { "Content-Type": "application/json; charset=utf-8" });
          res.end(JSON.stringify({ error: { code: "UNAUTHENTICATED", message: "Autenticação obrigatória para scan local" } }));
          return;
        }
        const body = JSON.parse(bodyBuf.toString("utf8") || "{}");
        if (body?.authorized_scope !== true) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: { code: "VALIDATION_ERROR", message: "RoE: marque 'Rede Interna Autorizada' antes de escanear." } }));
          return;
        }
        // Honor active Engagement Kill Switch even in local TCP mode!
        await assertNoActiveKillSwitchForTarget(env, { kind: "cidr", target: String(body.target || "") });
        const scanOut = await runLiveLocalPortScan(body.target, body.ports, {
          profile: body.profile || "standard",
          timeoutMs: body.timeout_ms,
        });
        const report = runInternalImport(
          {
            subnet: `${body.target} (Scan TCP Real Local)`,
            hosts: scanOut.hosts,
            ips_probed: scanOut.ips_probed,
            duration_ms: scanOut.duration_ms,
            source_format: "local_tcp_live_scan",
          },
          { authCtx: { subject_id: me.subject_id || "local-red-team" } }
        );
        await saveScanHistory(env, report);
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(report));
        return;
      }

      const webReq = new Request(fullUrl, {
        method: req.method,
        headers: req.headers,
        ...(req.method !== "GET" && req.method !== "HEAD" && bodyBuf.length ? { body: bodyBuf } : {}),
      });
      const localCtx = { waitUntil(p) { Promise.resolve(p).catch(() => {}); } };
      const webRes = await worker.fetch(webReq, env, localCtx);
      const outHeaders = {};
      webRes.headers.forEach((v, k) => { outHeaders[k] = v; });
      res.writeHead(webRes.status, outHeaders);
      const arr = new Uint8Array(await webRes.arrayBuffer());
      res.end(Buffer.from(arr));
    } catch (err) {
      res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ error: { code: "LOCAL_SCAN_ERROR", message: err?.message || "Erro interno local" } }));
    }
  });

  return server;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.OFFENCE_PORT || 8789);
  const srv = createLocalOffenceServer(port);
  srv.listen(port, "127.0.0.1", () => {
    const subs = detectLocalSubnets().map((s) => s.cidr24).join(", ") || "127.0.0.1";
    console.log(`Crusader Offence LOCAL v4 rodando em http://127.0.0.1:${port} | Sub-redes detectadas: ${subs}`);
  });
}
