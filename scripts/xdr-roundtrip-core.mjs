import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { join } from "node:path";
import { CONTRACT_STEMS, canonicalize } from "./spec-canonical.mjs";

const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const sha256 = (content) => createHash("sha256").update(content).digest("hex");

export function firstDifference(expected, actual, path) {
  if (expected === actual) return null;
  const isObject = (value) => value !== null && typeof value === "object";
  if (!isObject(expected) || !isObject(actual) || Array.isArray(expected) !== Array.isArray(actual)) return path;
  for (const key of new Set([...Object.keys(expected), ...Object.keys(actual)])) {
    const child = Array.isArray(expected) ? `${path}[${key}]` : `${path}.${key}`;
    if (!(key in expected) || !(key in actual)) return child;
    const difference = firstDifference(expected[key], actual[key], child);
    if (difference) return difference;
  }
  return null;
}

async function verifyContract(directory, name, entry, codec, errors) {
  const stem = CONTRACT_STEMS[name];
  const names = { json: `${stem}.json`, xdr: `${stem}.xdr-base64`, wasm: `${stem}.wasm` };
  for (const [field, expected] of Object.entries(names)) {
    if (entry?.[field] !== expected) errors.push(`manifest.json $.contracts.${name}.${field}: expected ${expected}`);
  }
  const read = async (file, field) => {
    let content;
    try {
      content = await readFile(join(directory, file), "utf8");
    } catch (error) {
      errors.push(`${file}: cannot be read (${error.code ?? error.message})`);
      return null;
    }
    if (sha256(content) !== entry?.[field]) errors.push(`${file}: digest differs from manifest.json $.contracts.${name}.${field} (stale or altered)`);
    return content;
  };
  const json = await read(names.json, "jsonSha256");
  const xdr = await read(names.xdr, "xdrSha256");
  if (json === null || xdr === null) return;

  let entries;
  try {
    entries = JSON.parse(json);
  } catch {
    errors.push(`${names.json}: is not valid JSON`);
    return;
  }
  if (!Array.isArray(entries) || entries.length === 0) {
    errors.push(`${names.json} $: must be a non-empty array of spec entries`);
    return;
  }
  if (json !== `${JSON.stringify(entries.map(canonicalize), null, 2)}\n`) errors.push(`${names.json}: is not in canonical form`);
  if (!xdr.endsWith("\n")) errors.push(`${names.xdr}: must end with a newline`);
  const lines = xdr.replace(/\n$/, "").split("\n");
  if (lines.length !== entries.length) errors.push(`${names.xdr}: has ${lines.length} entries, ${names.json} has ${entries.length}`);

  for (let index = 0; index < Math.min(lines.length, entries.length); index += 1) {
    const line = lines[index];
    const location = `${names.xdr}:${index + 1}`;
    if (!line || !BASE64.test(line)) {
      errors.push(`${location}: is not canonical base64`);
      continue;
    }
    let decoded;
    try {
      decoded = await codec.decode(line);
    } catch {
      errors.push(`${location}: does not decode as ScSpecEntry`);
      continue;
    }
    const difference = firstDifference(entries[index], canonicalize(decoded), `$[${index}]`);
    if (difference) {
      errors.push(`${location}: decoded entry differs from ${names.json} at ${difference}`);
      continue;
    }
    try {
      if ((await codec.encode(decoded)) !== line) errors.push(`${location}: re-encoding does not reproduce the released bytes`);
    } catch {
      errors.push(`${location}: decoded entry cannot be re-encoded`);
    }
  }
}

export async function verifyXdrRoundTrip(directory, codec) {
  const manifest = JSON.parse(await readFile(join(directory, "manifest.json"), "utf8"));
  if (manifest.schemaVersion !== 1) throw new Error("manifest.json $.schemaVersion: unsupported version");
  const expected = Object.keys(CONTRACT_STEMS);
  const listed = Object.keys(manifest.contracts ?? {});
  const errors = [];
  for (const name of listed.filter((value) => !expected.includes(value))) errors.push(`manifest.json $.contracts.${name}: unknown contract`);
  const inventory = new Set(["manifest.json"]);
  for (const name of expected) {
    const stem = CONTRACT_STEMS[name];
    inventory.add(`${stem}.json`).add(`${stem}.xdr-base64`);
    await verifyContract(directory, name, manifest.contracts?.[name], codec, errors);
  }
  for (const file of await readdir(directory)) {
    if (!inventory.has(file)) errors.push(`${file}: is not a released spec artifact`);
  }
  if (errors.length > 0) throw new Error(`XDR round-trip verification failed:\n${errors.join("\n")}`);
  return expected;
}
