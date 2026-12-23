import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { validateFixtureManifest } from "./fixture-manifest-core.mjs";
import {
  MAX_REVOCATION_REASON_BYTES,
  REVOCATION_REASON_DOMAIN,
  revocationReasonCommitment,
} from "./revocation-reason-core.mjs";

const valid = JSON.parse(await readFile("fixtures/manifest.json", "utf8"));

test("accepts the released test-only fixture inventory", () => {
  assert.equal(validateFixtureManifest(structuredClone(valid)).schemaVersion, 1);
});

test("rejects missing test-only metadata", () => {
  const manifest = structuredClone(valid);
  delete manifest.fixtures[0].testOnly;
  assert.throws(() => validateFixtureManifest(manifest), /explicitly test-only/);
});

test("rejects public-network fixture deployment", () => {
  const manifest = structuredClone(valid);
  manifest.fixtures[0].allowedNetworks.push("pubnet");
  assert.throws(() => validateFixtureManifest(manifest), /forbidden network pubnet/);
});

test("rejects shared fixture administration", () => {
  const manifest = structuredClone(valid);
  manifest.fixtures[1].adminRole = manifest.fixtures[0].adminRole;
  assert.throws(() => validateFixtureManifest(manifest), /admin roles must be distinct/);
});

test("pins published vector sets to their exact bytes", async () => {
  for (const { file, sha256 } of valid.vectorSets) {
    const content = await readFile(`fixtures/${file}`);
    assert.equal(createHash("sha256").update(content).digest("hex"), sha256, file);
  }
});

test("rejects malformed, duplicate or unpinned vector sets", () => {
  for (const [change, expected] of [
    [(sets) => sets.splice(0), /non-empty/],
    [(sets) => sets.push(structuredClone(sets[0])), /duplicate vector file/],
    [(sets) => (sets[0].file = "../Cargo.json"), /invalid or duplicate/],
    [(sets) => delete sets[0].contract, /identify its contract/],
    [(sets) => (sets[0].sha256 = "00"), /pin a lowercase SHA-256/],
  ]) {
    const manifest = structuredClone(valid);
    change(manifest.vectorSets);
    assert.throws(() => validateFixtureManifest(manifest), expected);
  }
});

test("published evidence metadata commitments match an independent derivation", async () => {
  const fixture = JSON.parse(
    await readFile("fixtures/evidence-metadata-vectors.json", "utf8"),
  );
  for (const vector of fixture.vectors) {
    const commitment = createHash("sha256")
      .update(fixture.domain, "utf8")
      .update(Buffer.from(vector.inputXdrHex, "hex"))
      .digest("hex");
    assert.equal(commitment, vector.commitmentHex, vector.name);
  }
});
