import { createHash } from "node:crypto";

export const REVOCATION_REASON_DOMAIN = "rampspec-revocation-reason-v1";
export const MAX_REVOCATION_REASON_BYTES = 256;

// C0, DEL, C1 and the Unicode line and paragraph separators.
const FORBIDDEN = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/u;

/**
 * Canonical commitment for `revoke_evidence`'s `reason_hash`:
 * SHA-256(domain || UTF-8 bytes of the reason). The bytes are hashed exactly as
 * given: no trimming, case folding or Unicode normalization.
 */
export function revocationReasonCommitment(reason) {
  if (typeof reason !== "string" || !reason.isWellFormed()) {
    throw new Error("revocation reason: must be a well-formed string");
  }
  const bytes = Buffer.from(reason, "utf8");
  if (bytes.length === 0 || bytes.length > MAX_REVOCATION_REASON_BYTES) {
    throw new Error(
      `revocation reason: must be 1 to ${MAX_REVOCATION_REASON_BYTES} UTF-8 bytes`,
    );
  }
  if (FORBIDDEN.test(reason)) {
    throw new Error("revocation reason: control characters are not allowed");
  }
  return createHash("sha256")
    .update(REVOCATION_REASON_DOMAIN, "utf8")
    .update(bytes)
    .digest("hex");
}
