/**
 * Local CLI helper to pair Google Authenticator / Authy / Bitwarden with Crusader Offence TOTP MFA.
 * Usage: node scripts/totp-setup.mjs
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildOtpAuthUri, generateTotpCode } from "../src/totp.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const devVarsPath = join(ROOT, ".dev.vars");
let secret = process.env.TOTP_MFA_SECRET || "";
if (!secret && existsSync(devVarsPath)) {
  for (const line of readFileSync(devVarsPath, "utf8").split(/\r?\n/)) {
    const m = /^TOTP_MFA_SECRET=(.+)$/.exec(line.trim());
    if (m) secret = m[1].trim().replace(/^["']|["']$/g, "");
  }
}
if (!secret) {
  console.error("TOTP_MFA_SECRET não encontrada em .dev.vars.");
  process.exit(1);
}
const uri = buildOtpAuthUri({ secret, accountName: "redteam@crusader-offence", issuer: "Crusader Offence" });
const code = await generateTotpCode(secret);
console.log("Crusader Offence — Pareamento 2FA (RFC 6238 TOTP)");
console.log("Chave Base32 (inserção manual no Google Authenticator / Authy):", secret);
console.log("URI otpauth://:", uri);
console.log("Código válido agora (30s):", code);
