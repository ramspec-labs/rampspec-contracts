import assert from "node:assert/strict";
import test from "node:test";
import { cp, mkdtemp, mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { checksumRecords, renderChecksums, sha256, verifyReleaseBundle } from "./release-core.mjs";
import { provenanceSubjects } from "./provenance-core.mjs";
import { CONTRACT_STEMS } from "./spec-canonical.mjs";

const RELEASE = { version: "0.1.0", sourceRevision: "a".repeat(40), sourceDirty: false, createdAt: "2026-09-13T00:00:00Z" };

async function put(root, path, content) {
  await mkdir(dirname(join(root, path)), { recursive: true });
  await writeFile(join(root, path), content);
}
const readJson = async (path) => JSON.parse(await readFile(path, "utf8"));
const writeJson = (path, value) => writeFile(path, JSON.stringify(value));

// Recomputes checksums and the release manifest, as an attacker or packager would.
async function seal(root, overrides = {}) {
  const checksums = renderChecksums(await checksumRecords(root, new Set(["checksums.sha256", "release-manifest.json"])));
  await writeFile(join(root, "checksums.sha256"), checksums);
  await writeJson(join(root, "release-manifest.json"), {
    schemaVersion: 1, status: "candidate", ...RELEASE, securityCleared: false, testnetManifest: null,
    signedTag: false, checksumFileSha256: sha256(checksums), ...overrides,
  });
}

async function attest(root, mutate = () => {}) {
  const path = join(root, "provenance.json");
  const provenance = await readJson(path);
  provenance.subjects = provenanceSubjects(await checksumRecords(root));
  mutate(provenance);
  await writeJson(path, provenance);
}

async function bundle() {
  const root = await mkdtemp(join(tmpdir(), "rampspec-release-"));
  await cp("artifacts/specs", join(root, "specs"), { recursive: true });
  const specs = await readJson(join(root, "specs", "manifest.json"));
  const wasmSha256 = {};
  for (const [name, stem] of Object.entries(CONTRACT_STEMS)) {
    await put(root, `wasm/${stem}.wasm`, `wasm ${name}`);
    wasmSha256[name] = specs.contracts[name].wasmSha256 = sha256(`wasm ${name}`);
    await put(root, `clients/rampspec-${name}-0.1.0.tgz`, `package ${name}`);
    // The fixture declares its own spec digests so these tests do not depend on repository artifact freshness.
    specs.contracts[name].jsonSha256 = sha256(await readFile(join(root, "specs", `${stem}.json`)));
    specs.contracts[name].xdrSha256 = sha256(await readFile(join(root, "specs", `${stem}.xdr-base64`)));
  }
  await writeJson(join(root, "specs", "manifest.json"), specs);
  await put(root, "wasm/checksums.sha256", Object.entries(CONTRACT_STEMS).map(([name, stem]) => `${wasmSha256[name]}  ${stem}.wasm\n`).join(""));
  await put(root, "wasm/provenance.json", "{}");
  await put(root, "sbom.spdx.json", JSON.stringify({ spdxVersion: "SPDX-2.3", packages: [{ name: "x" }] }));
  await put(root, "npm-audit.json", "{}");
  await put(root, "source.tar", "source");
  await put(root, "evidence/docs/release-bundles.md", "evidence");
  await cp("release/migration-notes.md", join(root, "migration-notes.md"));
  await cp("release/abi-ledger.json", join(root, "abi-ledger.json"));
  await writeJson(join(root, "provenance.json"), { schemaVersion: 2, ...RELEASE, wasmSha256 });
  await attest(root);
  await seal(root);
  return root;
}

async function withBundle(run) {
  const root = await bundle();
  try { await run(root); } finally { await rm(root, { recursive: true, force: true }); }
}
const rejects = (root, expected) => assert.rejects(() => verifyReleaseBundle(root), expected);

test("verifies a complete candidate bundle", () => withBundle(async (root) => {
  assert.equal((await verifyReleaseBundle(root)).status, "candidate");
}));

test("rejects changed and unlisted payload files", () => withBundle(async (root) => {
  await writeFile(join(root, "wasm", "evidence_registry.wasm"), "altered");
  await rejects(root, /checksums differ/);
}));

test("released status cannot bypass security and deployment gates", () => withBundle(async (root) => {
  await seal(root, { status: "released" });
  await rejects(root, /mandatory gates/);
}));

test("provenance catches altered artifacts even after checksums are resealed", () => withBundle(async (root) => {
  await writeFile(join(root, "clients", "rampspec-web-auth-fixture-0.1.0.tgz"), "altered");
  await seal(root);
  await rejects(root, /provenance digest mismatch: clients\//);
}));

test("rejects missing and extra artifacts", () => withBundle(async (root) => {
  await put(root, "evidence/docs/extra.md", "extra");
  await seal(root);
  await rejects(root, /no provenance subject: evidence\/docs\/extra\.md/);
  await rm(join(root, "evidence/docs/extra.md"));
  await rm(join(root, "source.tar"));
  await seal(root);
  await rejects(root, /subject has no artifact: source\.tar/);
  await attest(root);
  await seal(root);
  await rejects(root, /artifact is missing: source\.tar/);
}));

test("rejects unknown artifacts even when attested", () => withBundle(async (root) => {
  await put(root, "clients/rogue.tgz", "rogue");
  await attest(root);
  await seal(root);
  await rejects(root, /unknown artifact: clients\/rogue\.tgz/);
}));

test("rejects a second binding package for one contract", () => withBundle(async (root) => {
  await put(root, "clients/rampspec-web-auth-fixture-0.2.0.tgz", "second");
  await attest(root);
  await seal(root);
  await rejects(root, /exactly one web-auth-fixture binding package, found 2/);
}));

test("rejects duplicate and malformed subjects and foreign release metadata", () => withBundle(async (root) => {
  const cases = [
    [(value) => value.subjects.push(value.subjects[0]), /duplicated/],
    [(value) => { value.subjects[0] = { name: value.subjects[0].name }; }, /malformed/],
    [(value) => { delete value.subjects; }, /no subjects/],
    [(value) => { value.sourceRevision = "b".repeat(40); }, /sourceRevision differs/],
    [(value) => { value.schemaVersion = 1; }, /schema version/],
  ];
  for (const [mutate, expected] of cases) {
    const path = join(root, "provenance.json");
    const original = await readFile(path);
    await attest(root, (value) => mutate(value));
    await seal(root);
    await rejects(root, expected);
    await writeFile(path, original);
  }
}));

test("rejects WASM that differs from the spec manifest digest", () => withBundle(async (root) => {
  await writeFile(join(root, "wasm", "web_auth_fixture.wasm"), "swapped");
  const path = join(root, "wasm", "checksums.sha256");
  const checksums = await readFile(path, "utf8");
  await writeFile(path, checksums.replace(sha256("wasm web-auth-fixture"), sha256("swapped")));
  await attest(root);
  await seal(root);
  await rejects(root, /declared WASM digest differs/);
}));

test("rejects a bundle whose ABI lacks migration notes", () => withBundle(async (root) => {
  await writeFile(join(root, "migration-notes.md"), "# Notes\n");
  await attest(root);
  await seal(root);
  await rejects(root, /migration notes section is missing/);
}));

test("rejects links that would ship without a checksum", { skip: process.platform === "win32" }, () => withBundle(async (root) => {
  await symlink(join(root, "source.tar"), join(root, "linked.tar"));
  await rejects(root, /unsupported file type/);
}));
