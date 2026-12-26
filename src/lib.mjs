export const ERROR_CODES = Object.freeze({
  VALIDATION_ERROR: "VALIDATION_ERROR",
  FORBIDDEN: "FORBIDDEN",
  STEP_UP_REQUIRED: "STEP_UP_REQUIRED",
  UNAUTHENTICATED: "UNAUTHENTICATED",
  NOT_FOUND: "NOT_FOUND",
  UPSTREAM_UNAVAILABLE: "UPSTREAM_UNAVAILABLE",
  INTERNAL_ERROR: "INTERNAL_ERROR",
});

export class AppError extends Error {
  constructor(code, message, details = null) {
    super(message);
    this.name = "AppError";
    this.code = code;
    this.details = details;
    this.status =
      code === ERROR_CODES.VALIDATION_ERROR
        ? 400
        : code === ERROR_CODES.UNAUTHENTICATED
          ? 401
          : code === ERROR_CODES.FORBIDDEN || code === ERROR_CODES.STEP_UP_REQUIRED
            ? 403
            : code === ERROR_CODES.NOT_FOUND
              ? 404
              : code === ERROR_CODES.UPSTREAM_UNAVAILABLE
                ? 502
                : 500;
  }
}

export function randomId(prefix = "id") {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  const hex = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${prefix}-${hex}`;
}

export async function queryFirst() {
  return null;
}

export function redactPii(text) {
  let masked = String(text ?? "");
  masked = masked.replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, "[PRIVATE_KEY_REDACTED]");
  masked = masked.replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g, "[PRIVATE_KEY_REDACTED]");
  masked = masked.replace(/\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^/\s:@]+:[^/\s@]+@/gi, (m) => `${m.split("://")[0]}://[CREDENTIALS_REDACTED]@`);
  masked = masked.replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, "[AWS_KEY_REDACTED]");
  masked = masked.replace(/\bsk-[A-Za-z0-9_-]{20,}\b/g, "[API_KEY_REDACTED]");
  masked = masked.replace(/\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, "[GH_TOKEN_REDACTED]");
  masked = masked.replace(/Bearer\s+[A-Za-z0-9._-]{16,}/gi, "Bearer [TOKEN_REDACTED]");
  masked = masked.replace(/(\b(?:password|passwd|db_pass|jwt_secret|secret_key|api_secret)\s*[:=]\s*['"]?)([^'"\s,;}{]{4,})(['"]?)/gi, "$1[SECRET_REDACTED]$3");
  masked = masked.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[EMAIL_REDACTED]");
  masked = masked.replace(/\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/g, "[CPF_REDACTED]");
  return { masked };
}
