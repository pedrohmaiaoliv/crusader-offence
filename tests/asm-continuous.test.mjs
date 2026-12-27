import assert from "node:assert/strict";
import test from "node:test";
import { computeAsmDiff } from "../src/asm-continuous.mjs";

test("ASM-01: Primeiro scan sem baseline marca is_baseline=true e sem regressão falsa", () => {
  const diff = computeAsmDiff(null, {
    subdomains_discovered: ["api.exemplo.com", "app.exemplo.com"],
    findings: [{ id: "RECON-DMARC", severity: "medium", title: "DMARC ausente" }],
  });
  assert.equal(diff.is_baseline, true);
  assert.equal(diff.has_regression, false);
  assert.equal(diff.new_subdomains.length, 2);
});

test("ASM-02: Detecta regressão real ao surgir novo subdomínio ou achado High/Critical", () => {
  const prev = {
    subdomains: ["app.exemplo.com"],
    findings: [{ id: "RECON-DMARC", severity: "medium", title: "DMARC ausente" }],
  };
  const curr = {
    subdomains_discovered: ["app.exemplo.com", "staging-admin.exemplo.com"],
    findings: [
      { id: "RECON-TAKEOVER", severity: "critical", title: "Subdomain Takeover em staging-admin" },
    ],
  };
  const diff = computeAsmDiff(prev, curr);
  assert.equal(diff.is_baseline, false);
  assert.equal(diff.has_regression, true);
  assert.deepEqual(diff.new_subdomains, ["staging-admin.exemplo.com"]);
  assert.equal(diff.new_high_critical.length, 1);
  assert.equal(diff.resolved_findings.length, 1);
});

test("ASM-03: Sem novos subdomínios e sem novos High/Critical não dispara regressão", () => {
  const prev = {
    subdomains: ["app.exemplo.com"],
    findings: [{ id: "RECON-DMARC", severity: "medium", title: "DMARC ausente" }],
  };
  const curr = {
    subdomains_discovered: ["app.exemplo.com"],
    findings: [{ id: "RECON-DMARC", severity: "medium", title: "DMARC ausente" }],
  };
  const diff = computeAsmDiff(prev, curr);
  assert.equal(diff.has_regression, false);
  assert.equal(diff.new_subdomains.length, 0);
  assert.equal(diff.new_findings.length, 0);
});
