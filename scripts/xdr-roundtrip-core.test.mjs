import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CONTRACT_STEMS } from "./spec-canonical.mjs";
import { verifyXdrRoundTrip } from "./xdr-roundtrip-core.mjs";

// Stand-in for the Stellar CLI: base64 of the entry's JSON.
const codec = {
  decode: (line) => JSON.parse(Buffer.from(line, "base64").toString("utf8")),
  encode: (entry) => Buffer.from(JSON.stringify(entry)).toString("base64"),
};
const sha256 = (content) => createHash("sha256").update(content).digest("hex");
const entry = (name) => ({ function_v0: { doc: "", inputs: [], name, outputs: [] } });

async function specs() {
  const root = await mkdtemp(join(tmpdir(), "rampspec-xdr-"));
  const manifest = { schemaVersion: 1, contracts: {} };
  for (const [name, stem] of Object.entries(CONTRACT_STEMS)) {
    const entries = [entry(`${stem}_one`), entry(`${stem}_two`)];
    const json = `${JSON.stringify(entries, null, 2)}\n`;
    const xdr = `${entries.map(codec.encode).join("\n")}\n`;
    await writeFile(join(root, `${stem}.json`), json);
    await writeFile(join(root, `${stem}.xdr-base64`), xdr);
    manifest.contracts[name] = { json: `${stem}.json`, xdr: `${stem}.xdr-base64`, wasm: `${stem}.wasm`, jsonSha256: sha256(json), xdrSha256: sha256(xdr) };
  }
  await writeFile(join(root, "manifest.json"), JSON.stringify(manifest));
  return root;
}

// Rewrites one XDR file and, unless stale, records its new digest in the manifest.
async function replaceXdr(root, content, { stale = false } = {}) {
  await writeFile(join(root, "web_auth_fixture.xdr-base64"), content);
  if (stale) return;
  const manifest = JSON.parse(await readFile(join(root, "manifest.json"), "utf8"));
  manifest.contracts["web-auth-fixture"].xdrSha256 = sha256(content);
  await writeFile(join(root, "manifest.json"), JSON.stringify(manifest));
}

async function withSpecs(run) {
  const root = await specs();
  try { await run(root); } finally { await rm(root, { recursive: true, force: true }); }
}
const lines = async (root, stem) => (await readFile(join(root, `${stem}.xdr-base64`), "utf8")).trim().split("\n");

test("accepts matching JSON and XDR without modifying them", () => withSpecs(async (root) => {
  const before = await lines(root, "web_auth_fixture");
  assert.equal((await verifyXdrRoundTrip(root, codec)).length, 3);
  assert.deepEqual(await lines(root, "web_auth_fixture"), before);
}));

test("reports malformed XDR by file and line", () => withSpecs(async (root) => {
  const [first] = await lines(root, "web_auth_fixture");
  await replaceXdr(root, `${first}\n!!!!\n`);
  await assert.rejects(() => verifyXdrRoundTrip(root, codec), /web_auth_fixture\.xdr-base64:2: is not canonical base64/);
  await replaceXdr(root, `${first}\nAAAA\n`);
  await assert.rejects(() => verifyXdrRoundTrip(root, codec), /web_auth_fixture\.xdr-base64:2: does not decode/);
}));

test("reports stale XDR", () => withSpecs(async (root) => {
  const [first] = await lines(root, "web_auth_fixture");
  await replaceXdr(root, `${first}\n`, { stale: true });
  await assert.rejects(() => verifyXdrRoundTrip(root, codec), /stale or altered[\s\S]*has 1 entries, web_auth_fixture\.json has 2/);
}));

test("reports cross-contract XDR with the differing JSON path", () => withSpecs(async (root) => {
  await replaceXdr(root, `${(await lines(root, "evidence_registry")).join("\n")}\n`);
  await assert.rejects(() => verifyXdrRoundTrip(root, codec), /differs from web_auth_fixture\.json at \$\[0\]\.function_v0\.name/);
}));

test("rejects an encoding that does not reproduce the released bytes", () => withSpecs(async (root) => {
  await assert.rejects(() => verifyXdrRoundTrip(root, { ...codec, encode: () => "AAAA" }), /does not reproduce/);
}));

test("rejects extra, missing and unlisted artifacts", () => withSpecs(async (root) => {
  await writeFile(join(root, "rogue.xdr-base64"), "AAAA\n");
  await rm(join(root, "evidence_registry.json"));
  await assert.rejects(() => verifyXdrRoundTrip(root, codec), /evidence_registry\.json: cannot be read[\s\S]*rogue\.xdr-base64: is not a released spec/);
}));

test("rejects a manifest that drops a released contract", () => withSpecs(async (root) => {
  const manifest = JSON.parse(await readFile(join(root, "manifest.json"), "utf8"));
  delete manifest.contracts["evidence-registry"];
  await writeFile(join(root, "manifest.json"), JSON.stringify(manifest));
  await assert.rejects(() => verifyXdrRoundTrip(root, codec), /\$\.contracts\.evidence-registry\.json: expected evidence_registry\.json/);
}));
