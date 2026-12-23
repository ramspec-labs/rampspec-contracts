import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import {
  checkWasmSurface,
  parseWasmSurface,
  specFunctionNames,
  TOOLCHAIN_EXPORT_NAMES,
  validateAllowlist,
  verifyWasmSurfaces,
} from "./wasm-surface-core.mjs";

// --- minimal WASM encoder -------------------------------------------------

const leb = (value) => {
  const out = [];
  let rest = value;
  do {
    let byte = rest & 0x7f;
    rest = Math.floor(rest / 128);
    if (rest > 0) byte |= 0x80;
    out.push(byte);
  } while (rest > 0);
  return out;
};
const text = (value) => {
  const bytes = [...new TextEncoder().encode(value)];
  return [...leb(bytes.length), ...bytes];
};
const section = (id, payload) => [id, ...leb(payload.length), ...payload];
const KIND = { function: 0, table: 1, memory: 2, global: 3 };

function buildWasm({ imports = [], exports = [] }) {
  const importPayload = [
    ...leb(imports.length),
    ...imports.flatMap(({ module, name, kind = "function" }) => [
      ...text(module),
      ...text(name),
      KIND[kind],
      ...(kind === "function" ? leb(0) : kind === "memory" ? [0, 1] : kind === "global" ? [0x7f, 0] : [0x70, 0, 1]),
    ]),
  ];
  const exportPayload = [
    ...leb(exports.length),
    ...exports.flatMap(({ name, kind = "function" }) => [...text(name), KIND[kind], ...leb(0)]),
  ];
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, [1, 0x60, 0, 0]),
    ...(imports.length ? section(2, importPayload) : []),
    ...section(7, exportPayload),
  ]);
}

const toolchain = [
  { name: "_", kind: "global" },
  { name: "__data_end", kind: "global" },
  { name: "__heap_base", kind: "global" },
  { name: "memory", kind: "memory" },
];
const hostImport = (module, name) => ({ module, name, kind: "function" });

const reviewedEntry = (overrides = {}) => ({
  kind: "fixture",
  exports: ["ping", "pong"],
  internalExports: toolchain.map((item) => ({ ...item })),
  imports: [hostImport("a", "0"), hostImport("l", "_")],
  ...overrides,
});
const spec = (...names) => names.map((name) => ({ function_v0: { name } }));
const cleanWasm = () =>
  buildWasm({
    imports: [hostImport("a", "0"), hostImport("l", "_")],
    exports: [{ name: "ping" }, { name: "pong" }, ...toolchain],
  });

function check(wasm, reviewed = reviewedEntry(), specNames = ["ping", "pong"]) {
  return checkWasmSurface({
    contract: "demo",
    surface: parseWasmSurface(wasm),
    specFunctions: specFunctionNames(spec(...specNames)),
    reviewed,
  });
}

// --- parser ---------------------------------------------------------------

test("parses imports and exports of every kind, sorted deterministically", () => {
  const surface = parseWasmSurface(
    buildWasm({
      imports: [hostImport("l", "_"), hostImport("a", "1"), { module: "env", name: "mem", kind: "memory" }],
      exports: [{ name: "zeta" }, { name: "alpha" }, { name: "memory", kind: "memory" }],
    }),
  );
  assert.deepEqual(
    surface.imports.map((item) => `${item.module}.${item.name}:${item.kind}`),
    ["a.1:function", "env.mem:memory", "l._:function"],
  );
  assert.deepEqual(surface.exports.map((item) => item.name), ["alpha", "memory", "zeta"]);
});

test("handles multi-byte names and multi-byte LEB128 lengths", () => {
  const long = "x".repeat(200);
  const surface = parseWasmSurface(buildWasm({ exports: [{ name: long }, { name: "naïve" }] }));
  assert.deepEqual(surface.exports.map((item) => item.name).sort(), ["naïve", long].sort());
});

test("rejects binaries that are not well-formed WASM", () => {
  assert.throws(() => parseWasmSurface(new Uint8Array([1, 2, 3])), /not a WASM binary/);
  const wrongVersion = buildWasm({});
  wrongVersion[4] = 2;
  assert.throws(() => parseWasmSurface(wrongVersion), /unsupported WASM binary version/);
  const truncated = cleanWasm().slice(0, -3);
  assert.throws(() => parseWasmSurface(truncated), /extends past the end|unexpected end/);
  const overlong = new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 7, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]);
  assert.throws(() => parseWasmSurface(overlong), /malformed LEB128/);
});

// --- allowlist validation -------------------------------------------------

test("the committed allowlist is valid and covers every manifest contract", async () => {
  const allowlist = validateAllowlist(JSON.parse(await readFile("release/wasm-surface-allowlist.json", "utf8")));
  const manifest = JSON.parse(await readFile("artifacts/specs/manifest.json", "utf8"));
  assert.deepEqual(Object.keys(allowlist.contracts).sort(), Object.keys(manifest.contracts).sort());
  const fixtures = JSON.parse(await readFile("fixtures/manifest.json", "utf8")).fixtures.map((item) => item.name);
  for (const [name, entry] of Object.entries(allowlist.contracts)) {
    assert.equal(entry.kind, fixtures.includes(name) ? "fixture" : "production", name);
    const specFile = JSON.parse(await readFile(`artifacts/specs/${manifest.contracts[name].json}`, "utf8"));
    assert.deepEqual(entry.exports, specFunctionNames(specFile), `${name} reviewed exports match the spec`);
  }
});

test("rejects allowlists that could hide a new entrypoint", () => {
  const base = () => ({ schemaVersion: 1, contracts: { demo: reviewedEntry() } });
  validateAllowlist(base());

  const hidden = base();
  hidden.contracts.demo.internalExports.push({ name: "sneaky_entrypoint", kind: "function" });
  assert.throws(() => validateAllowlist(hidden), /may only name toolchain exports/);

  const overlap = base();
  overlap.contracts.demo.exports = ["_", "ping"];
  assert.throws(() => validateAllowlist(overlap), /both a contract and an internal export/);

  const unsorted = base();
  unsorted.contracts.demo.exports = ["pong", "ping"];
  assert.throws(() => validateAllowlist(unsorted), /exports must be sorted/);

  const duplicate = base();
  duplicate.contracts.demo.imports.push(hostImport("l", "_"));
  assert.throws(() => validateAllowlist(duplicate), /imports must be sorted/);

  const badKind = base();
  badKind.contracts.demo.kind = "wallet";
  assert.throws(() => validateAllowlist(badKind), /kind must be one of/);

  const memoryImport = base();
  memoryImport.contracts.demo.imports.push({ module: "z", name: "mem", kind: "memory" });
  assert.throws(() => validateAllowlist(memoryImport), /must be a function import/);

  assert.throws(() => validateAllowlist({ schemaVersion: 2, contracts: {} }), /schemaVersion must be 1/);
  assert.throws(() => validateAllowlist({ schemaVersion: 1, contracts: {} }), /must not be empty/);
});

test("toolchain export names are a fixed, minimal set", () => {
  assert.deepEqual([...TOOLCHAIN_EXPORT_NAMES], ["__data_end", "__heap_base", "_", "memory"]);
});

// --- surface checks -------------------------------------------------------

test("accepts a surface that matches the reviewed allowlist and spec", () => {
  assert.deepEqual(check(cleanWasm()), { errors: [], warnings: [] });
});

test("an unreviewed import fails with a precise diagnostic", () => {
  const wasm = buildWasm({
    imports: [hostImport("a", "0"), hostImport("l", "_"), hostImport("x", "7")],
    exports: [{ name: "ping" }, { name: "pong" }, ...toolchain],
  });
  const { errors } = check(wasm);
  assert.equal(errors.length, 1);
  assert.match(errors[0], /fixture contract demo: unreviewed WASM import x\.7/);
});

test("non-function imports are never accepted", () => {
  const wasm = buildWasm({
    imports: [hostImport("a", "0"), hostImport("l", "_"), { module: "env", name: "memory", kind: "memory" }],
    exports: [{ name: "ping" }, { name: "pong" }, ...toolchain],
  });
  assert.match(check(wasm).errors[0], /unreviewed memory import env\.memory/);
});

test("a reviewed import that disappears is a warning, not a failure", () => {
  const wasm = buildWasm({
    imports: [hostImport("a", "0")],
    exports: [{ name: "ping" }, { name: "pong" }, ...toolchain],
  });
  const result = check(wasm);
  assert.deepEqual(result.errors, []);
  assert.match(result.warnings[0], /reviewed import l\._ is no longer present/);
});

test("a new exported entrypoint fails even when it is added to the spec", () => {
  const wasm = buildWasm({
    imports: [hostImport("a", "0"), hostImport("l", "_")],
    exports: [{ name: "ping" }, { name: "pong" }, { name: "drain_funds" }, ...toolchain],
  });
  const { errors } = check(wasm, reviewedEntry(), ["drain_funds", "ping", "pong"]);
  assert.deepEqual(errors, [
    "fixture contract demo: unreviewed WASM export drain_funds; add it to the allowlist after ABI review",
  ]);
});

test("an export missing from the spec is reported alongside the missing review", () => {
  const wasm = buildWasm({
    imports: [hostImport("a", "0"), hostImport("l", "_")],
    exports: [{ name: "ping" }, { name: "pong" }, { name: "hidden" }, ...toolchain],
  });
  const { errors } = check(wasm);
  assert.equal(errors.length, 2);
  assert.match(errors.join("\n"), /unreviewed WASM export hidden/);
  assert.match(errors.join("\n"), /WASM export hidden is missing from the contract spec/);
});

test("a reviewed export that the WASM no longer exposes fails", () => {
  const wasm = buildWasm({
    imports: [hostImport("a", "0"), hostImport("l", "_")],
    exports: [{ name: "ping" }, ...toolchain],
  });
  const { errors } = check(wasm);
  assert.match(errors.join("\n"), /reviewed export pong is missing from the WASM/);
  assert.match(errors.join("\n"), /spec function pong is not exported by the WASM/);
});

test("spec and WASM disagreeing on a reviewed export fails", () => {
  const { errors } = check(cleanWasm(), reviewedEntry(), ["ping"]);
  assert.match(errors.join("\n"), /WASM export pong is missing from the contract spec/);
  assert.match(errors.join("\n"), /reviewed export pong is missing from the contract spec/);
});

test("toolchain exports must be listed explicitly with the reviewed kind", () => {
  const missing = check(cleanWasm(), reviewedEntry({ internalExports: toolchain.slice(0, 3) }));
  assert.deepEqual(missing.errors, [
    "fixture contract demo: toolchain export memory (memory) is not in internalExports",
  ]);

  const wrongKind = check(
    cleanWasm(),
    reviewedEntry({
      internalExports: toolchain.map((item) => (item.name === "memory" ? { name: "memory", kind: "function" } : item)),
    }),
  );
  assert.match(wrongKind.errors[0], /internal export memory is a memory, reviewed as function/);
});

test("a toolchain name exported as a contract function is not hidden", () => {
  const wasm = buildWasm({
    imports: [hostImport("a", "0"), hostImport("l", "_")],
    exports: [{ name: "ping" }, { name: "pong" }, ...toolchain.filter((item) => item.name !== "_"), { name: "_", kind: "function" }],
  });
  assert.match(check(wasm).errors[0], /internal export _ is a function, reviewed as global/);
});

test("non-function exports outside the toolchain set fail", () => {
  const wasm = buildWasm({
    imports: [hostImport("a", "0"), hostImport("l", "_")],
    exports: [{ name: "ping" }, { name: "pong" }, { name: "table", kind: "table" }, ...toolchain],
  });
  assert.match(check(wasm).errors[0], /unreviewed table export table/);
});

// --- release-level orchestration -----------------------------------------

function release(overrides = {}) {
  return {
    specManifest: {
      contracts: {
        demo: { json: "demo.json", wasm: "demo.wasm" },
        vault: { json: "vault.json", wasm: "vault.wasm" },
      },
    },
    fixtureManifest: { fixtures: [{ name: "demo" }] },
    allowlist: {
      schemaVersion: 1,
      contracts: {
        demo: reviewedEntry(),
        vault: reviewedEntry({ kind: "production" }),
      },
    },
    wasmBytes: new Map([
      ["demo.wasm", cleanWasm()],
      ["vault.wasm", cleanWasm()],
    ]),
    specs: new Map([
      ["demo.json", spec("ping", "pong")],
      ["vault.json", spec("ping", "pong")],
    ]),
    ...overrides,
  };
}

test("production and fixture contracts are both verified", () => {
  assert.deepEqual(verifyWasmSurfaces(release()), { errors: [], warnings: [] });

  const rogue = buildWasm({
    imports: [hostImport("a", "0"), hostImport("l", "_"), hostImport("t", "9")],
    exports: [{ name: "ping" }, { name: "pong" }, ...toolchain],
  });
  const production = verifyWasmSurfaces(release({ wasmBytes: new Map([["demo.wasm", cleanWasm()], ["vault.wasm", rogue]]) }));
  assert.deepEqual(production.errors, ["production contract vault: unreviewed WASM import t.9; review the host capability and add it to the allowlist"]);
  const fixture = verifyWasmSurfaces(release({ wasmBytes: new Map([["demo.wasm", rogue], ["vault.wasm", cleanWasm()]]) }));
  assert.match(fixture.errors[0], /^fixture contract demo: unreviewed WASM import t\.9/);
});

test("a contract without a reviewed entry, or an entry without a contract, fails", () => {
  const noEntry = release();
  delete noEntry.allowlist.contracts.vault;
  assert.match(verifyWasmSurfaces(noEntry).errors[0], /contract vault has no reviewed WASM surface allowlist entry/);

  const stale = release();
  stale.allowlist.contracts.ghost = reviewedEntry();
  assert.match(verifyWasmSurfaces(stale).errors[0], /allowlist entry ghost does not match any contract/);
});

test("a missing, unexpected or unparsable WASM artifact fails", () => {
  const missing = release({ wasmBytes: new Map([["demo.wasm", cleanWasm()]]) });
  assert.match(verifyWasmSurfaces(missing).errors[0], /WASM artifact vault\.wasm was not found/);

  const extra = release();
  extra.wasmBytes.set("sneaky.wasm", cleanWasm());
  assert.match(verifyWasmSurfaces(extra).errors[0], /unexpected WASM artifact sneaky\.wasm/);

  const corrupt = release();
  corrupt.wasmBytes.set("vault.wasm", new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7, 8]));
  assert.match(verifyWasmSurfaces(corrupt).errors[0], /vault: cannot parse vault\.wasm: not a WASM binary/);
});

test("a contract reviewed under the wrong classification fails", () => {
  const wrong = release();
  wrong.allowlist.contracts.demo.kind = "production";
  assert.match(verifyWasmSurfaces(wrong).errors[0], /reviewed as production but the manifests classify it as fixture/);
});

test("verification is deterministic across repeated runs", () => {
  const input = release({ wasmBytes: new Map([["demo.wasm", buildWasm({ exports: [{ name: "b" }, { name: "a" }] })], ["vault.wasm", cleanWasm()]]) });
  assert.deepEqual(verifyWasmSurfaces(input), verifyWasmSurfaces(input));
});
