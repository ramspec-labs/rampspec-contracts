import assert from "node:assert/strict";
import test from "node:test";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { evaluateSizes, measureWasm, sizeLimit, validateSizeBaseline } from "./wasm-size-core.mjs";

const baseline = () => ({
  contracts: { "a.wasm": {}, "b.wasm": {} },
  wasmSize: {
    measuredAtRevision: "a".repeat(40),
    regressionTolerancePercent: 5,
    contracts: { "a.wasm": { baselineBytes: 1000, maxBytes: 2000 }, "b.wasm": { baselineBytes: 1000, maxBytes: 1020 } },
  },
});
const passed = (results) => results.map((result) => result.passed);

test("the committed size baseline is valid", async () => {
  const committed = JSON.parse(await readFile("tests/resource-budgets/baselines.json", "utf8"));
  assert.equal(Object.keys(validateSizeBaseline(committed).contracts).length, 3);
});

test("accepts sizes up to the limit and rejects one byte more", () => {
  const size = validateSizeBaseline(baseline());
  assert.deepEqual(passed(evaluateSizes(size, { "a.wasm": 1050, "b.wasm": 1020 })), [true, true]);
  assert.deepEqual(passed(evaluateSizes(size, { "a.wasm": 1051, "b.wasm": 1021 })), [false, false]);
});

test("the absolute ceiling caps the tolerance", () => {
  assert.equal(sizeLimit({ baselineBytes: 1000, maxBytes: 1020 }, 5), 1020);
});

test("reports each contract separately, including missing, empty and unreviewed artifacts", () => {
  const results = evaluateSizes(validateSizeBaseline(baseline()), { "a.wasm": 0, "c.wasm": 10 });
  assert.deepEqual(passed(results), [false, false, false]);
  assert.match(results[1].message, /b\.wasm: FAIL artifact is missing/);
  assert.match(results[2].message, /c\.wasm: FAIL 10 bytes, no reviewed size baseline/);
});

test("rejects incomplete or invalid baselines", () => {
  const mutations = [
    (value) => delete value.wasmSize,
    (value) => delete value.wasmSize.contracts["b.wasm"],
    (value) => { value.wasmSize.contracts["a.wasm"].baselineBytes = 3000; },
    (value) => { value.wasmSize.contracts["a.wasm"].maxBytes = 1.5; },
    (value) => { value.wasmSize.regressionTolerancePercent = -1; },
    (value) => { value.wasmSize.measuredAtRevision = "HEAD"; },
  ];
  for (const mutate of mutations) {
    const value = baseline();
    mutate(value);
    assert.throws(() => validateSizeBaseline(value), /size/);
  }
});

test("measures only wasm files and rejects a wasm directory entry", async () => {
  const root = await mkdtemp(join(tmpdir(), "rampspec-size-"));
  try {
    await writeFile(join(root, "a.wasm"), "1234");
    await writeFile(join(root, "checksums.sha256"), "ignored");
    assert.deepEqual(await measureWasm(root), { "a.wasm": 4 });
    await mkdir(join(root, "b.wasm"));
    await assert.rejects(() => measureWasm(root), /not a regular file/);
  } finally { await rm(root, { recursive: true, force: true }); }
});
