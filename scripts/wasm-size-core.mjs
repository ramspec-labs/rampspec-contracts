import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";

const REVISION = /^[0-9a-f]{40}$/;
const positiveInteger = (value) => Number.isInteger(value) && value > 0;

export function validateSizeBaseline(baseline) {
  const size = baseline?.wasmSize;
  if (!size || !REVISION.test(size.measuredAtRevision ?? "")) throw new Error("wasm size baseline must name the revision it was measured at");
  const tolerance = size.regressionTolerancePercent;
  if (!Number.isInteger(tolerance) || tolerance < 0 || tolerance > 100) throw new Error("wasm size tolerance must be a whole percentage from 0 to 100");
  const names = Object.keys(size.contracts ?? {}).sort();
  if (names.length === 0 || JSON.stringify(names) !== JSON.stringify(Object.keys(baseline.contracts ?? {}).sort())) {
    throw new Error("wasm size baselines must cover exactly the budgeted contracts");
  }
  for (const name of names) {
    const { baselineBytes, maxBytes } = size.contracts[name];
    if (!positiveInteger(baselineBytes) || !positiveInteger(maxBytes) || baselineBytes > maxBytes) {
      throw new Error(`${name} has an invalid wasm size baseline`);
    }
  }
  return size;
}

export function sizeLimit({ baselineBytes, maxBytes }, tolerancePercent) {
  return Math.min(maxBytes, Math.floor((baselineBytes * (100 + tolerancePercent)) / 100));
}

// Every contract is evaluated so one failure does not hide another.
export function evaluateSizes(size, measured) {
  const names = [...new Set([...Object.keys(size.contracts), ...Object.keys(measured)])].sort();
  return names.map((name) => {
    const budget = size.contracts[name];
    const bytes = measured[name];
    if (!budget) return { name, bytes, passed: false, message: `${name}: FAIL ${bytes} bytes, no reviewed size baseline` };
    if (bytes === undefined) return { name, passed: false, message: `${name}: FAIL artifact is missing` };
    const limit = sizeLimit(budget, size.regressionTolerancePercent);
    const delta = bytes - budget.baselineBytes;
    const passed = bytes > 0 && bytes <= limit;
    return {
      name,
      bytes,
      passed,
      message: `${name}: ${passed ? "ok" : "FAIL"} ${bytes} bytes, baseline ${budget.baselineBytes} (${delta >= 0 ? "+" : ""}${delta}), limit ${limit}`,
    };
  });
}

export async function measureWasm(directory) {
  const measured = {};
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    if (!entry.name.endsWith(".wasm")) continue;
    if (!entry.isFile()) throw new Error(`${entry.name} is not a regular file`);
    measured[entry.name] = (await readFile(join(directory, entry.name))).length;
  }
  return measured;
}
