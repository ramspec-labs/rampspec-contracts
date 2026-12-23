import { abiRecord, readSpecs, verifyAbiMigrations } from "./abi-migration-core.mjs";

if (process.argv.includes("--print")) {
  const specs = await readSpecs("artifacts/specs");
  const records = Object.fromEntries(Object.entries(specs).map(([name, spec]) => [name, abiRecord(spec)]));
  process.stdout.write(`${JSON.stringify(records, null, 2)}\n`);
} else {
  await verifyAbiMigrations({
    specDirectory: "artifacts/specs",
    ledgerPath: "release/abi-ledger.json",
    notesPath: "release/migration-notes.md",
  });
  process.stdout.write("every released ABI has migration guidance\n");
}
