import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { CONTRACT_STEMS } from "./spec-canonical.mjs";

// provenance.json cannot describe itself, and the checksum inventory and release
// manifest are written after it and bind it.
export const PROVENANCE_EXCLUDED = new Set(["provenance.json", "checksums.sha256", "release-manifest.json"]);

const stems = Object.values(CONTRACT_STEMS);
const SEMVER = "[0-9]+\\.[0-9]+\\.[0-9]+(?:-[0-9A-Za-z.-]+)?";
const clientPattern = (name) => new RegExp(`^clients/rampspec-${name}-${SEMVER}\\.tgz$`);
const PUBLISHABLE = [
  ...stems.flatMap((stem) => [`wasm/${stem}\\.wasm`, `specs/${stem}\\.json`, `specs/${stem}\\.xdr-base64`]),
  "wasm/checksums\\.sha256", "wasm/provenance\\.json", "specs/manifest\\.json",
  "evidence/(?:deployments|docs|fixtures|security|tests-resource-budgets|upgrade)/.+",
  "evidence/release-manifest\\.schema\\.json",
  "npm-audit\\.json", "sbom\\.spdx\\.json", "migration-notes\\.md", "abi-ledger\\.json", "source\\.tar",
  "testnet-manifest\\.json", "signed-tag\\.txt",
].map((pattern) => new RegExp(`^${pattern}$`)).concat(Object.keys(CONTRACT_STEMS).map(clientPattern));

export function provenanceSubjects(records) {
  return records.filter((record) => !PROVENANCE_EXCLUDED.has(record.path))
    .map((record) => ({ name: record.path, sha256: record.sha256 }));
}

function requireArtifacts(manifest, digests) {
  const required = [
    ...stems.flatMap((stem) => [`wasm/${stem}.wasm`, `specs/${stem}.json`, `specs/${stem}.xdr-base64`]),
    "wasm/checksums.sha256", "wasm/provenance.json", "specs/manifest.json",
    "npm-audit.json", "sbom.spdx.json", "migration-notes.md", "abi-ledger.json", "source.tar",
  ];
  for (const name of required) {
    if (!digests.has(name)) throw new Error(`release artifact is missing: ${name}`);
  }
  for (const name of Object.keys(CONTRACT_STEMS)) {
    const packages = [...digests.keys()].filter((path) => clientPattern(name).test(path));
    if (packages.length !== 1) throw new Error(`release needs exactly one ${name} binding package, found ${packages.length}`);
  }
  if (manifest.testnetManifest !== (digests.has("testnet-manifest.json") ? "testnet-manifest.json" : null)) {
    throw new Error("release manifest and testnet manifest artifact disagree");
  }
  if (manifest.signedTag !== digests.has("signed-tag.txt")) throw new Error("release manifest and signed tag artifact disagree");
}

export async function verifyProvenance(root, manifest, records) {
  const provenance = JSON.parse(await readFile(join(root, "provenance.json"), "utf8"));
  if (provenance.schemaVersion !== 2) throw new Error("release provenance schema version is unsupported");
  for (const field of ["version", "sourceRevision", "sourceDirty", "createdAt"]) {
    if (provenance[field] !== manifest[field]) throw new Error(`release provenance ${field} differs from the release manifest`);
  }
  if (!Array.isArray(provenance.subjects)) throw new Error("release provenance has no subjects");

  const digests = new Map(provenanceSubjects(records).map((record) => [record.name, record.sha256]));
  const seen = new Set();
  for (const subject of provenance.subjects) {
    if (!subject || Object.keys(subject).sort().join() !== "name,sha256" || typeof subject.name !== "string") {
      throw new Error("release provenance subject is malformed");
    }
    if (seen.has(subject.name)) throw new Error(`release provenance subject is duplicated: ${subject.name}`);
    seen.add(subject.name);
    if (!digests.has(subject.name)) throw new Error(`release provenance subject has no artifact: ${subject.name}`);
    if (digests.get(subject.name) !== subject.sha256) throw new Error(`release provenance digest mismatch: ${subject.name}`);
  }
  for (const name of digests.keys()) {
    if (!seen.has(name)) throw new Error(`release artifact has no provenance subject: ${name}`);
    if (!PUBLISHABLE.some((pattern) => pattern.test(name))) throw new Error(`release contains an unknown artifact: ${name}`);
  }
  requireArtifacts(manifest, digests);

  // The digests declared by the specs, the build and the provenance must all name the shipped bytes.
  const specs = JSON.parse(await readFile(join(root, "specs", "manifest.json"), "utf8"));
  const wasmChecksums = await readFile(join(root, "wasm", "checksums.sha256"), "utf8");
  const listed = wasmChecksums.trim().split(/\r?\n/).sort();
  const shipped = stems.map((stem) => `${digests.get(`wasm/${stem}.wasm`)}  ${stem}.wasm`).sort();
  if (JSON.stringify(listed) !== JSON.stringify(shipped)) throw new Error("wasm checksum file differs from the shipped WASM");
  for (const [name, stem] of Object.entries(CONTRACT_STEMS)) {
    const entry = specs.contracts?.[name];
    const wasm = digests.get(`wasm/${stem}.wasm`);
    if (entry?.wasmSha256 !== wasm || provenance.wasmSha256?.[name] !== wasm) throw new Error(`${name} declared WASM digest differs from the shipped WASM`);
    if (entry.jsonSha256 !== digests.get(`specs/${stem}.json`) || entry.xdrSha256 !== digests.get(`specs/${stem}.xdr-base64`)) {
      throw new Error(`${name} declared spec digest differs from the shipped spec`);
    }
  }
}
