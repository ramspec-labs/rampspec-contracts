import assert from "node:assert/strict";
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

const reasons = JSON.parse(await readFile("fixtures/revocation-reason-vectors.json", "utf8"));
const fromHex = (value) => Buffer.from(value, "hex").toString("utf8");

test("reproduces every revocation reason commitment", () => {
  assert.equal(reasons.schemaVersion, 1);
  assert.equal(reasons.domain, REVOCATION_REASON_DOMAIN);
  assert.equal(reasons.domainHex, Buffer.from(reasons.domain).toString("hex"));
  assert.equal(reasons.maxReasonBytes, MAX_REVOCATION_REASON_BYTES);
  for (const vector of reasons.vectors) {
    assert.equal(fromHex(vector.reasonUtf8Hex), vector.reason, vector.name);
    assert.equal(revocationReasonCommitment(vector.reason), vector.commitmentHex, vector.name);
  }
  const commitments = new Set(reasons.vectors.map((vector) => vector.commitmentHex));
  assert.equal(commitments.size, reasons.vectors.length);
});

test("rejects every invalid revocation reason", () => {
  for (const vector of reasons.invalid) {
    assert.throws(
      () => revocationReasonCommitment(fromHex(vector.reasonUtf8Hex)),
      /revocation reason:/,
      vector.name,
    );
  }
  assert.throws(() => revocationReasonCommitment("\ud800"), /well-formed/);
  assert.throws(() => revocationReasonCommitment(undefined), /well-formed/);
});
