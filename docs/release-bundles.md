# Release Bundles

A RampSpec contract release is a verifiable directory containing optimized WASM and build metadata, canonical JSON/XDR specifications, packed TypeScript clients, deployment/security/policy evidence, migration notes, source archive, SPDX 2.3 SBOM, provenance, and a checksum inventory. `release-manifest.json` binds the version and source revision to that inventory.

## Provenance subjects

`provenance.json` (schema version 2) lists a `{ name, sha256 }` subject for every file in the bundle except itself, `checksums.sha256` and `release-manifest.json`, which are written afterwards and bind it. `scripts/verify-release.mjs` fails on a missing, duplicate, altered or extra subject, on a file outside the publishable layout, on a missing required artifact, on anything other than one binding package per contract, on links or special files, and when the spec manifest, WASM checksum file or provenance declare a digest that differs from the shipped bytes. Its version, source revision, dirty flag and creation time must match the release manifest.

Provenance is not signed. It detects corruption and inconsistent packaging; authenticity still rests on the signed tag.

## XDR and ABI gates

`node scripts/verify-xdr-roundtrip.mjs` requires the Stellar CLI. It decodes every line of each released `.xdr-base64` specification, compares it with the matching JSON entry, re-encodes it and requires identical bytes. Failures name the file, line and JSON path.

`node scripts/verify-abi-migrations.mjs` requires a record in `release/abi-ledger.json` and a matching section in `release/migration-notes.md` for the current ABI of each contract. Documentation strings, entry order and rebuilt WASM do not change the ABI digest. When the ABI changes:

1. Regenerate the specifications with the repository scripts.
2. Run `node scripts/verify-abi-migrations.mjs --print` and append the contract's new record to its ledger history. Never rewrite earlier records.
3. Add a `### ABI <contract> <digest>` section with `- Previous:`, `- Compatibility:` and `- Consumer guidance:` lines. Removing or changing any entry requires `breaking` and a `- Migration plan:` line.

The gate checks that the record exists and is consistent. Whether the guidance is adequate is decided in pull request review, which must also confirm that earlier ledger records were not rewritten.

Build a non-publishable candidate while external review is pending:

```text
node scripts/build-release.mjs --version 0.1.0-review.1 --allow-uncleared-candidate
node scripts/verify-release.mjs artifacts/releases/v0.1.0-review.1
```

Candidate status is visibly distinct from a release and cannot create a tag. `--allow-dirty-candidate` is available only for local packaging development; its provenance records `sourceDirty: true` and it must never be distributed as release evidence.

After independent review and remediation are cleared and a live testnet manifest passes RPC verification, build the release from a clean checkout with `--testnet-manifest path --sign-tag`. The command refuses missing gates, verifies the completed bundle, and creates a signed `v<version>` Git tag. Publish only after `node scripts/verify-release.mjs <bundle> --require-release` succeeds in a clean environment and the signed tag is independently verified.

Checksums cover every payload file and reject additions as well as modifications or omissions. `npm-audit.json` records every generated-client advisory; release status rejects any unresolved moderate, high, or critical result, while a candidate preserves the evidence for remediation. Consumers must verify the bundle before extracting `source.tar`, installing a client package, or trusting a WASM hash. Fixture client packages remain test-only even when included for reproducible interoperability tests.
