# Resource Budgets

The reviewed upper bounds are stored in `tests/resource-budgets/baselines.json`. CI compares that inventory with each optimized WASM specification, so a new public method cannot ship without CPU, memory, storage-write, event, and TTL classifications.

Native Soroban tests enforce representative maximum-input and replacement-chain ceilings. Native estimates understate WASM execution, so these values are regression tripwires rather than fee predictions. Before any testnet or pubnet release, simulate the exact optimized WASM and record ledger, RPC, CPU instructions, memory bytes, read/write footprint, event bytes, and resource fee in the release evidence.

The default regression tolerance is 15 percent. Raising a ceiling requires a reviewed change to the baseline file, an explanation in the pull request, and a fresh optimized-WASM simulation. A toolchain, SDK, protocol, storage-layout, or compiler change invalidates comparisons until the baseline is remeasured.

Storage growth is linear for ordinary publication and explicitly modeled in the baseline. Supersession adds the replacement record, active lookup, and forward link. TTL maintenance requires at least one successful extension transaction per live persistent entry inside each configured TTL window. Pubnet approval remains blocked until live entry count, current network fee rates, and retention targets produce a reviewed cost forecast.

Supersession validation permits at most 24 forward links. Under the pinned SDK 27 native test environment, the longest valid walk measures 1,060,041 CPU instructions, 116,936 memory bytes, 34 in-memory reads, and 6 writes. CI enforces reviewed ceilings of 1,250,000 instructions, 140,000 memory bytes, 40 in-memory reads, and 7 writes, providing at least 15 percent headroom. The broader release baseline remains conservative for optimized-WASM simulation, which is mandatory because native measurements omit VM and transaction-envelope costs.

## Evidence lookup reads

`get_evidence`, `is_active` and `get_attestor` are pinned by the `evidenceLookupScenarios` entries in the baseline file, which `tests/resource_budgets.rs` enforces. Ledger reads are in-memory plus disk read entries.

| Lookup | Measured CPU / memory | CPU / memory ceiling | Ledger reads | Writes / events |
| --- | --- | --- | --- | --- |
| `get_evidence`, present | 78,785 / 10,458 | 100,000 / 13,500 | 3 | 0 / 0 |
| `is_active`, present | 64,251 / 8,884 | 82,000 / 11,500 | 3 | 0 / 0 |
| `get_attestor`, present | 53,752 / 7,670 | 68,000 / 10,000 | 3 | 0 / 0 |
| Any of the three, missing | 27,524 / 4,431 | 35,000 / 5,600 | 2 | 0 / 0 |

Measurements are the worst case of a fresh instance and one past its TTL threshold, in the pinned SDK 27 native test environment. Ceilings leave about 27 percent headroom. A present lookup may extend the instance TTL and never the record's; a missing lookup changes no TTL. Revoked and superseded records use the same ceilings. These native numbers are regression tripwires, not WASM fee predictions.
