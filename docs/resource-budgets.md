# Resource Budgets

The reviewed upper bounds are stored in `tests/resource-budgets/baselines.json`. CI compares that inventory with each optimized WASM specification, so a new public method cannot ship without CPU, memory, storage-write, event, and TTL classifications.

Native Soroban tests enforce representative maximum-input and replacement-chain ceilings. Native estimates understate WASM execution, so these values are regression tripwires rather than fee predictions. Before any testnet or pubnet release, simulate the exact optimized WASM and record ledger, RPC, CPU instructions, memory bytes, read/write footprint, event bytes, and resource fee in the release evidence.

The default regression tolerance is 15 percent. Raising a ceiling requires a reviewed change to the baseline file, an explanation in the pull request, and a fresh optimized-WASM simulation. A toolchain, SDK, protocol, storage-layout, or compiler change invalidates comparisons until the baseline is remeasured.

`webAuthConfigurationScenarios` holds tighter ceilings for web auth `initialize` and `configure` at the widest valid window (`u32::MAX` bounds), including idempotent, invalid, unauthorized and repeated calls. `contracts/web-auth-fixture/tests/resource_budgets.rs` reads them from the baseline file and requires refused and no-op calls to leave configuration, generation, TTL and events untouched. `storageWritesMax` counts contract writes: `initialize` and an effective `configure` write the configuration and its generation, and the host adds one replay-protection entry per signature, which the test allows for separately.

Storage growth is linear for ordinary publication and explicitly modeled in the baseline. Supersession adds the replacement record, active lookup, and forward link. TTL maintenance requires at least one successful extension transaction per live persistent entry inside each configured TTL window. Pubnet approval remains blocked until live entry count, current network fee rates, and retention targets produce a reviewed cost forecast.

Supersession validation permits at most 24 forward links. Under the pinned SDK 27 native test environment, the longest valid walk measures 1,060,041 CPU instructions, 116,936 memory bytes, 34 in-memory reads, and 6 writes. CI enforces reviewed ceilings of 1,250,000 instructions, 140,000 memory bytes, 40 in-memory reads, and 7 writes, providing at least 15 percent headroom. The broader release baseline remains conservative for optimized-WASM simulation, which is mandatory because native measurements omit VM and transaction-envelope costs.

## WASM Size Gate

`scripts/verify-resource-budgets.mjs` measures every optimized WASM in the artifact directory against `wasmSize` in `tests/resource-budgets/baselines.json`. It runs in CI after the reproducible build and again in `scripts/build-release.mjs` before packaging.

A contract fails when it is larger than the lower of its `maxBytes` ceiling and its `baselineBytes` plus `regressionTolerancePercent`. A missing artifact or a `.wasm` file without a baseline also fails. Each contract is reported separately before the gate fails. The `maxBytes` values are repository policy, not a network limit.

To move a baseline, build with `bash scripts/build-reproducible.sh`, record the new byte counts and the source revision in `measuredAtRevision`, and explain the growth in the pull request.

The current baselines were measured at revision `7e21eb8`, the newest revision that compiled when the gate was introduced, on Linux with `stellar contract build` from Stellar CLI 27.1.0. Remeasure them from the pinned container once the current source compiles.
