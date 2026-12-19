// Fails release validation when a built contract WASM exposes an import or an
// export that has not been reviewed, or when its exports disagree with the
// generated contract spec.
//
//   node scripts/verify-wasm-surface.mjs [wasm-directory]
//   node scripts/verify-wasm-surface.mjs [wasm-directory] --print
//
// `--print` writes a candidate allowlist entry per contract to stdout for
// review; it never writes the allowlist file and never passes or fails a build.
import { readdir, readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import {
  describeSurface,
  parseWasmSurface,
  specFunctionNames,
  verifyWasmSurfaces,
} from "./wasm-surface-core.mjs";

const args = process.argv.slice(2);
const print = args.includes("--print");
const positional = args.filter((arg) => !arg.startsWith("--"));
const artifactDirectory = resolve(positional[0] ?? "artifacts/wasm");
const specDirectory = resolve("artifacts/specs");

const readJson = async (path) => JSON.parse(await readFile(path, "utf8"));
const specManifest = await readJson(join(specDirectory, "manifest.json"));
const fixtureManifest = await readJson("fixtures/manifest.json");

const wasmBytes = new Map();
for (const file of (await readdir(artifactDirectory)).filter((name) => name.endsWith(".wasm")).sort()) {
  wasmBytes.set(file, await readFile(join(artifactDirectory, file)));
}
const specs = new Map();
for (const entry of Object.values(specManifest.contracts)) {
  specs.set(entry.json, await readJson(join(specDirectory, entry.json)));
}

if (print) {
  const fixtureNames = new Set(fixtureManifest.fixtures.map((fixture) => fixture.name));
  const contracts = {};
  for (const [name, entry] of Object.entries(specManifest.contracts).sort(([a], [b]) => (a < b ? -1 : 1))) {
    contracts[name] = describeSurface({
      kind: fixtureNames.has(name) ? "fixture" : "production",
      surface: parseWasmSurface(wasmBytes.get(entry.wasm)),
      specFunctions: specFunctionNames(specs.get(entry.json)),
    });
  }
  process.stdout.write(`${JSON.stringify({ schemaVersion: 1, contracts }, null, 2)}\n`);
} else {
  const allowlist = await readJson("release/wasm-surface-allowlist.json");
  const { errors, warnings } = verifyWasmSurfaces({
    specManifest,
    fixtureManifest,
    allowlist,
    wasmBytes,
    specs,
  });
  for (const warning of warnings) {
    process.stderr.write(`warning: ${warning}\n`);
  }
  if (errors.length > 0) {
    for (const error of errors) {
      process.stderr.write(`error: ${error}\n`);
    }
    process.stderr.write(`WASM surface verification failed with ${errors.length} error(s)\n`);
    process.exit(1);
  }
  process.stdout.write("WASM imports and exports match the reviewed allowlist and contract specs\n");
}
