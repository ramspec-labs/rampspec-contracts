// Canonical form of contract spec entries, shared by generation and verification.
export function asciiCompare(left, right) {
  return Buffer.from(left).compare(Buffer.from(right));
}

export function entryKey(entry) {
  const kind = Object.keys(entry)[0];
  const value = entry[kind];
  return `${kind}:${value?.name ?? value?.lib ?? ""}`;
}

export function canonicalize(value) {
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (!value || typeof value !== "object") {
    return value;
  }
  const entries = Object.entries(value)
    .map(([key, child]) => [key === "type_" ? "type" : key, canonicalize(child)])
    .sort(([left], [right]) => asciiCompare(left, right));
  return Object.fromEntries(entries);
}

export const CONTRACT_STEMS = {
  "evidence-registry": "evidence_registry",
  "policy-account-fixture": "policy_account_fixture",
  "web-auth-fixture": "web_auth_fixture",
};
