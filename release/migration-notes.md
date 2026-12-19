# Contract Migration Notes

The initial `0.1.x` evidence-registry line uses storage schema version `1`. It has no predecessor data migration. Consumers must pin the exact WASM and generated-client hashes in the release manifest and treat unknown schema versions, errors, event shapes, or contract IDs as incompatible.

Future releases must describe storage reads/writes, event and error compatibility, indexer replay requirements, binding changes, TTL effects, and rollback constraints here before packaging. Additive source changes are not automatically storage-compatible. A release that changes contract behavior requires a fresh testnet deployment manifest and successful upgrade rehearsal even when the public ABI is unchanged.

The web-auth and policy-account packages are test fixtures. Their bindings may be used only in deterministic test environments and must not be migrated into pubnet authentication or custody logic.

## ABI change records

One section per released ABI, matching `release/abi-ledger.json`. The first records are the baseline taken from the committed specifications.

### ABI evidence-registry 016ef19bf7b77786a846247a4ec688b23d9db8d082fe3296b3dfc790de5e5957

- Previous: none
- Compatibility: initial
- Consumer guidance: First recorded registry ABI. Pin the released WASM and client hashes and treat unknown errors or event shapes as incompatible.

### ABI policy-account-fixture 4f0cba5c0079cb9a1cf1d63bad0af6370418646feeecf4f0dfd263d5114da61f

- Previous: none
- Compatibility: initial
- Consumer guidance: First recorded fixture ABI. Use these bindings only in deterministic test environments, never for pubnet custody.

### ABI web-auth-fixture 1eb8ee9bb3fe4bc4e16fba468afc4cf25dd5d05f999a2c88fa51b42cd6e0c0cd

- Previous: none
- Compatibility: initial
- Consumer guidance: First recorded fixture ABI. Use these bindings only in deterministic test environments, never for pubnet authentication.
