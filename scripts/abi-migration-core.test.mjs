import assert from "node:assert/strict";
import test from "node:test";
import { abiRecord, validateAbiHistory, verifyAbiMigrations } from "./abi-migration-core.mjs";

const fn = (name, type = "u32", doc = "") => ({ function_v0: { doc, inputs: [{ doc, name: "value", type }], name, outputs: [] } });
const GUIDANCE = "Regenerate clients before calling the contract.";
const section = (record, previous, compatibility, extra = "") => [
  `### ABI registry ${record.abiSha256}`, "",
  `- Previous: ${previous}`, `- Compatibility: ${compatibility}`, `- Consumer guidance: ${GUIDANCE}`, extra, "",
].join("\n");

const first = abiRecord([fn("one")]);
const ledger = (...records) => ({ schemaVersion: 1, contracts: { registry: records } });
const initialNotes = section(first, "none", "initial");

test("the committed ledger and notes match the committed specs", async () => {
  await verifyAbiMigrations({ specDirectory: "artifacts/specs", ledgerPath: "release/abi-ledger.json", notesPath: "release/migration-notes.md" });
});

test("documentation and ordering changes need no migration record", () => {
  validateAbiHistory({ registry: [fn("one", "u32", "new docs")] }, ledger(first), initialNotes);
  assert.equal(abiRecord([fn("a"), fn("b")]).abiSha256, abiRecord([fn("b"), fn("a")]).abiSha256);
});

test("an unrecorded ABI change names what changed", () => {
  assert.throws(() => validateAbiHistory({ registry: [fn("one", "u64"), fn("two")] }, ledger(first), initialNotes),
    /added \[function_v0:two\] removed \[\] changed \[function_v0:one\]/);
});

test("accepts documented additive and breaking changes", () => {
  const additive = abiRecord([fn("one"), fn("two")]);
  validateAbiHistory({ registry: [fn("one"), fn("two")] }, ledger(first, additive),
    initialNotes + section(additive, first.abiSha256, "additive"));
  const breaking = abiRecord([fn("one", "u64")]);
  validateAbiHistory({ registry: [fn("one", "u64")] }, ledger(first, breaking),
    initialNotes + section(breaking, first.abiSha256, "breaking", "- Migration plan: Deploy a new contract id and replay the indexer."));
});

test("removed or retyped entries cannot be labelled additive", () => {
  const breaking = abiRecord([fn("one", "u64")]);
  assert.throws(() => validateAbiHistory({ registry: [fn("one", "u64")] }, ledger(first, breaking),
    initialNotes + section(breaking, first.abiSha256, "additive")), /"Compatibility" must be breaking/);
});

test("rejects missing, placeholder, duplicate, orphaned and mislinked guidance", () => {
  const specs = { registry: [fn("one")] };
  const cases = [
    ["", /section is missing/],
    [initialNotes.replace(GUIDANCE, "TODO: write the guidance later"), /needs real guidance/],
    [initialNotes + initialNotes, /repeat the section/],
    [initialNotes + section(abiRecord([fn("gone")]), "none", "initial"), /no ledger record/],
    [section(first, "0".repeat(64), "initial"), /"Previous" does not match/],
  ];
  for (const [notes, expected] of cases) assert.throws(() => validateAbiHistory(specs, ledger(first), notes), expected);
});

test("a breaking change needs a migration plan", () => {
  const breaking = abiRecord([fn("two")]);
  assert.throws(() => validateAbiHistory({ registry: [fn("two")] }, ledger(first, breaking),
    initialNotes + section(breaking, first.abiSha256, "breaking")), /"Migration plan" needs real guidance/);
});

test("rejects a tampered ledger and uncovered contracts", () => {
  const tampered = { ...first, entries: { ...first.entries, "function_v0:extra": "0".repeat(64) } };
  assert.throws(() => validateAbiHistory({ registry: [fn("one")] }, ledger(tampered), initialNotes), /do not match the recorded digest/);
  assert.throws(() => validateAbiHistory({ registry: [fn("one")], other: [fn("one")] }, ledger(first), initialNotes), /exactly the released contracts/);
  assert.throws(() => abiRecord([fn("one"), fn("one")]), /duplicate spec entry/);
});
