import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { CONTRACT_STEMS, asciiCompare, canonicalize, entryKey } from "./spec-canonical.mjs";

const HASH = /^[0-9a-f]{64}$/;
const PLACEHOLDER = /\b(?:TODO|TBD|FIXME)\b/i;
const sha256 = (content) => createHash("sha256").update(content).digest("hex");

// Documentation strings are metadata: they do not change what a consumer can call or decode.
function withoutDocs(value) {
  if (Array.isArray(value)) return value.map(withoutDocs);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(Object.entries(value).filter(([key]) => key !== "doc").map(([key, child]) => [key, withoutDocs(child)]));
}

export function abiDigest(entries) {
  const sorted = Object.keys(entries).sort(asciiCompare).map((key) => [key, entries[key]]);
  return sha256(JSON.stringify(sorted));
}

export function abiRecord(spec) {
  const entries = {};
  for (const entry of spec) {
    const key = entryKey(entry);
    if (Object.hasOwn(entries, key)) throw new Error(`duplicate spec entry ${key}`);
    entries[key] = sha256(JSON.stringify(canonicalize(withoutDocs(entry))));
  }
  return { abiSha256: abiDigest(entries), entries };
}

export function parseAbiNotes(markdown) {
  const sections = new Map();
  let current = null;
  for (const line of markdown.split(/\r?\n/)) {
    const heading = /^### ABI ([a-z-]+) ([0-9a-f]{64})\s*$/.exec(line);
    if (heading) {
      const key = `${heading[1]} ${heading[2]}`;
      if (sections.has(key)) throw new Error(`migration notes repeat the section for ${key}`);
      current = {};
      sections.set(key, current);
    } else if (line.startsWith("#")) {
      current = null;
    } else if (current) {
      const field = /^- (Previous|Compatibility|Consumer guidance|Migration plan):\s*(.*?)\s*$/.exec(line);
      if (!field) continue;
      if (Object.hasOwn(current, field[1])) throw new Error(`migration notes repeat the field ${field[1]}`);
      current[field[1]] = field[2];
    }
  }
  return sections;
}

export function describeChange(previous, next) {
  const keys = (object) => Object.keys(object).sort(asciiCompare);
  return {
    added: keys(next).filter((key) => !Object.hasOwn(previous, key)),
    removed: keys(previous).filter((key) => !Object.hasOwn(next, key)),
    changed: keys(previous).filter((key) => Object.hasOwn(next, key) && previous[key] !== next[key]),
  };
}

function requireText(section, field, label) {
  const value = section[field] ?? "";
  if (value.length < 20 || PLACEHOLDER.test(value)) throw new Error(`${label}: "${field}" needs real guidance`);
}

export function validateAbiHistory(specs, ledger, markdown) {
  if (ledger?.schemaVersion !== 1) throw new Error("ABI ledger schema version is unsupported");
  const names = Object.keys(specs).sort();
  if (JSON.stringify(Object.keys(ledger.contracts ?? {}).sort()) !== JSON.stringify(names)) {
    throw new Error("ABI ledger must cover exactly the released contracts");
  }
  const notes = parseAbiNotes(markdown);
  const documented = new Set();
  for (const name of names) {
    const history = ledger.contracts[name];
    if (!Array.isArray(history) || history.length === 0) throw new Error(`${name}: ABI ledger history is empty`);
    const current = abiRecord(specs[name]);
    const latest = history.at(-1);
    if (latest.abiSha256 !== current.abiSha256) {
      const change = describeChange(latest.entries ?? {}, current.entries);
      throw new Error(`${name}: ABI ${current.abiSha256} has no migration record; added [${change.added}] removed [${change.removed}] changed [${change.changed}]`);
    }
    history.forEach((record, index) => {
      const label = `${name} ${record.abiSha256}`;
      if (!HASH.test(record.abiSha256 ?? "") || abiDigest(record.entries ?? {}) !== record.abiSha256) {
        throw new Error(`${label}: ledger entries do not match the recorded digest`);
      }
      const section = notes.get(label);
      if (!section) throw new Error(`${label}: migration notes section is missing`);
      documented.add(label);
      const previous = index === 0 ? null : history[index - 1];
      if (section.Previous !== (previous?.abiSha256 ?? "none")) throw new Error(`${label}: "Previous" does not match the ledger`);
      let allowed = ["initial"];
      if (previous) {
        const change = describeChange(previous.entries, record.entries);
        allowed = change.removed.length + change.changed.length > 0 ? ["breaking"] : ["additive", "breaking"];
      }
      if (!allowed.includes(section.Compatibility)) throw new Error(`${label}: "Compatibility" must be ${allowed.join(" or ")}`);
      requireText(section, "Consumer guidance", label);
      if (section.Compatibility === "breaking") requireText(section, "Migration plan", label);
    });
  }
  for (const key of notes.keys()) {
    if (!documented.has(key)) throw new Error(`${key}: migration notes section has no ledger record`);
  }
}

export async function readSpecs(directory) {
  const specs = {};
  for (const [name, stem] of Object.entries(CONTRACT_STEMS)) {
    specs[name] = JSON.parse(await readFile(join(directory, `${stem}.json`), "utf8"));
  }
  return specs;
}

export async function verifyAbiMigrations({ specDirectory, ledgerPath, notesPath }) {
  validateAbiHistory(
    await readSpecs(specDirectory),
    JSON.parse(await readFile(ledgerPath, "utf8")),
    await readFile(notesPath, "utf8"),
  );
}
