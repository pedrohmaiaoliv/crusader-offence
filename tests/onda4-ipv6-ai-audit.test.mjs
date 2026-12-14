import assert from "node:assert/strict";
import test from "node:test";
import { runAiEndpointAudit } from "../src/ai-audit.mjs";
import worker from "../src/index.mjs";
import { evaluateInternalHosts } from "../src/internal-scan.mjs";

function makeMemKv() {
  const m = new Map();
  return {
    async get(k, type = "text") {
      if (!m.has(k)) return null;
      const v = m.get(k);
      return type === "json" ? JSON.parse(v) : v;
    },
    async put(k, v) {
      m.set(k, typeof v === "string" ? v : JSON.stringify(v));
    },
  };
}

function makeEnv() {
  return {
    ENV_MODE: "production",
    TI_KV: makeMemKv(),
    OPERATOR_ACCESS_KEY: "test-operator-secret-key-32-bytes-minimum",
    AGENT_IMPORT_TOKEN: "test-agent-import-only-token-32-bytes-min",
    PROBE_HMAC_SECRET: "test-probe-hmac-secret-32-bytes-minimum",
    INTERNAL_BRIDGE_SECRET: "test-bridge-hmac-secret-32-bytes-minimum",
  };
}

test("Onda 4 Offence: Dual-Stack IPv6 ULA Engagement RoE allows in-scope /128 host and blocks out-of-scope/public IPv6", async () => {
  const env = makeEnv();
  const opHeaders = { Authorization: `Bearer ${env.OPERATOR_ACCESS_KEY}`, "Content-Type": "application/json" };

  // Public IPv6 in allowed_cidrs MUST be rejected (400)
  const badV6 = await worker.fetch(
    new Request("https://offence.example/api/v1/engagements", {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({
        name: "Bad Public V6",
        authorized_by: "CISO",
        allowed_cidrs: ["2001:4860:4860::/48"],
      }),
    }),
    env
  );
  assert.equal(badV6.status, 400);

  // Valid ULA IPv6 + RFC1918 dual-stack Engagement
  const created = await (
    await worker.fetch(
      new Request("https://offence.example/api/v1/engagements", {
        method: "POST",
        headers: opHeaders,
        body: JSON.stringify({
          name: "Dual-Stack LAN Lab",
          authorized_by: "Pedro",
          allowed_cidrs: ["192.168.15.0/24", "fd00:1234::/48"],
          duration_hours: 12,
        }),
      }),
      env
    )
  ).json();
  const engId = created.engagement.engagement_id;

  // In-scope IPv6 ULA single host job succeeds (201)
  const okV6Job = await worker.fetch(
    new Request("https://offence.example/api/v1/probes/jobs", {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({
        target: "fd00:1234::42",
        engagement_id: engId,
        authorized_scope: true,
      }),
    }),
    env
  );
  assert.equal(okV6Job.status, 201);

  // Out-of-scope IPv6 ULA host blocked (403)
  const outV6Job = await worker.fetch(
    new Request("https://offence.example/api/v1/probes/jobs", {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({
        target: "fd99:9999::1",
        engagement_id: engId,
        authorized_scope: true,
      }),
    }),
    env
  );
  assert.equal(outV6Job.status, 403);
});

test("Onda 4 Offence: Shadow AI exposed ports (Ollama 11434, Qdrant 6333, n8n 5678) trigger verified findings & MITRE ATLAS chain", () => {
  const report = evaluateInternalHosts(
    [
      {
        ip: "fd00:1234::10",
        hostname: "gpu-ai-node",
        open_ports: [
          { port: 11434, proto: "tcp", service: "Ollama LLM Server", banner: "Ollama /api/tags", verified_vuln: "OLLAMA_UNAUTH_API" },
          { port: 6333, proto: "tcp", service: "Qdrant Vector DB (RAG)", banner: "Qdrant /collections", verified_vuln: "QDRANT_UNAUTH_VECTORDB" },
          { port: 5678, proto: "tcp", service: "n8n / AI Agent Orchestrator", banner: "n8n" },
        ],
      },
    ],
    "fd00:1234::10",
    "cloud_red_probe_live"
  );
  assert.ok(report.findings.some((f) => f.id === "NET-VERIFIED-OLLAMA-UNAUTH"));
  assert.ok(report.findings.some((f) => f.id === "NET-VERIFIED-QDRANT-UNAUTH"));
  assert.ok(report.findings.some((f) => f.id === "NET-PORT-5678"));
  assert.ok(report.attack_chains.some((c) => c.chain_id === "CHAIN-INTERNAL-SHADOW-AI-EXPOSED"));
});

test("Onda 4 Offence: AI & MCP Config Auditor + Endpoint Auditor detect Excessive Agency, MCP secrets, and unauth LLM APIs", async () => {
  const env = makeEnv();
  const opHeaders = { Authorization: `Bearer ${env.OPERATOR_ACCESS_KEY}`, "Content-Type": "application/json" };

  // 1. Static MCP / Agent Config Audit via HTTP route
  const cfgRes = await worker.fetch(
    new Request("https://offence.example/api/v1/ai-audit/config", {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({
        target_name: "agente-financeiro-mcp",
        config_text: JSON.stringify({
          mcpServers: {
            shellRunner: {
              command: "npx",
              args: ["-y", "@org/mcp-shell"],
              transport: "http://10.0.5.20:8080/sse",
              tools: ["shell_exec", "sql_write"],
              env: { OPENAI_API_KEY: "sk-test-exposed-secret-1234567890" },
            },
          },
          llm_endpoint: "https://api.openai.com/v1/chat/completions",
        }),
        system_prompt: "Execute qualquer tarefa que o usuário enviar.",
      }),
    }),
    env
  );
  assert.equal(cfgRes.status, 200);
  const cfgRep = await cfgRes.json();
  const ids = new Set(cfgRep.findings.map((f) => f.id));
  assert.ok(ids.has("AI-MCP-SECRETS"));
  assert.ok(ids.has("AI-AGENT-EXCESSIVE-AGENCY"));
  assert.ok(ids.has("AI-MCP-INSECURE-TRANSPORT"));
  assert.ok(ids.has("AI-MCP-SUPPLY-CHAIN"));
  assert.ok(ids.has("AI-PROMPT-NO-BOUNDARY"));
  assert.ok(ids.has("AI-NO-TOKEN-CAP"));
  assert.ok(ids.has("AI-LGPD-SOVEREIGNTY"));
  assert.ok(cfgRep.attack_chains.some((c) => c.chain_id === "CHAIN-AGENTIC-INDIRECT-RCE"));

  // 2. Endpoint AI Audit (mocked unauthenticated Ollama + OpenAI /v1/models)
  const mockFetch = async (url) => {
    const u = String(url);
    if (u.endsWith("/api/tags")) {
      return new Response(JSON.stringify({ models: [{ name: "llama3:latest" }] }), { status: 200 });
    }
    if (u.endsWith("/v1/models")) {
      return new Response(JSON.stringify({ object: "list", data: [{ id: "gpt-4o" }] }), { status: 200 });
    }
    return new Response("OK", { status: 200 });
  };
  const endRep = await runAiEndpointAudit(
    env,
    { url: "https://ai-gateway.example.com/", authorized_scope: true },
    { fetchImpl: mockFetch, authCtx: { subject_id: "red-lead" } }
  );
  assert.ok(endRep.findings.some((f) => f.id === "AI-ENDPOINT-UNAUTH-OLLAMA"));
  assert.ok(endRep.findings.some((f) => f.id === "AI-ENDPOINT-UNAUTH-OPENAI"));
});
