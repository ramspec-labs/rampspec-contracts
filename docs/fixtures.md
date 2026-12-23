# Authentication Fixtures

`web-auth-fixture` and `policy-account-fixture` are deterministic interoperability test contracts. They are not production wallets, evidence registries, custody contracts, or security endorsements.

The fixture release boundary is enforced by `fixtures/manifest.json` and CI:

- every fixture must set `testOnly` to `true`, `productionUse` to `false`, and `holdsFunds` to `false`;
- allowed deployments are limited to local networks and Stellar testnet;
- the two contracts use distinct administration roles and must be initialized with distinct addresses;
- fixture WASM must expose `is_test_only` and its expected authentication entrypoint;
- custody, token, upgrade, and production evidence-publication entrypoints are forbidden.

The web-auth fixture follows the pinned SEP-45 draft 0.1.1 `web_auth_verify(Map<Symbol, String>)` shape and has no contract sub-invocations. Every text argument rejects empty or overlong values, C0 and C1 control code points, DEL, and Unicode line/paragraph separators before authorization or nonce hashing. Malformed text emits no event and creates no nonce marker. Successful verification creates a consumed nonce marker in temporary storage with a 720-ledger renewal threshold and 17,280-ledger target TTL (approximately one hour below threshold and one day retained). Replay checks do not renew this TTL; reset removes it and failed verification or reset attempts create no marker and emit no success event. 

Nonce reset and fixture mode transitions are covered by `contracts/web-auth-fixture/tests/nonce_isolation.rs` and `tests/mode_transitions.rs`:

- `reset_nonce` removes exactly the marker for the named nonce. Other nonce markers, their remaining TTLs, the configuration and the configuration generation are unchanged, and the only event is one `FixtureNonceReset` carrying the nonce hash. Unauthorized, malformed, unknown, already-reset or expired-nonce attempts and attempts before initialization fail without events, writes or TTL changes.
- `web_auth_verify` evaluates, in order: argument validation, initialization, the ledger window (`NotYetValid`, `Expired`, both bounds inclusive), the fixture mode (`Rejected`), replay (`Replay`) and authorization. Window errors therefore take precedence over `Rejected`, and `Rejected` takes precedence over `Replay`.
- `configure` validates the window, requires administrator authorization (also for a no-op) and only then writes. Every transition between `Accept` and `Reject` takes effect immediately, bumps the configuration generation only when something changed, and never touches existing nonce markers or their TTLs. A refused `configure` or `initialize` leaves mode, window, generation, events, nonce state and TTLs unchanged.

The policy-account fixture implements Soroban `__check_auth` for controlled Ed25519 and passkey-compatible tests. Passkey policy storage accepts only uncompressed, non-identity public keys that decode to valid P-256 curve points. Passkey mode accepts authenticator data from 37 through 512 bytes, rejects inputs outside those bounds before cryptographic work or replay storage, checks the P-256 assertion signature, and binds it to the authorization payload. It does not replace browser verification of origin, RP ID, user presence, or attestation.

Policy-account authorization is bounded to at most 16 signature envelopes per
attempt in both modes. A configured public key contributes weight at most once;
duplicate passkey keys are rejected before assertion validation and failed
attempts do not consume the payload replay marker.

Signers are stored in canonical order: ascending by public key bytes (32-byte
Ed25519 keys, 65-byte uncompressed P-256 keys), whatever order `initialize`,
`set_signers` or `set_passkeys` receives them in. Duplicate keys are rejected
first, on the list as given. Equivalent policies therefore store the same
configuration and share one commitment, and an update that only reorders
signers is a no-op: no write, no new version, no event. A configuration stored
before this rule took effect is rewritten in canonical order by its next
effective change. `fixtures/policy-commitment-vectors.json` publishes
commitments for fixed test-only policies; `tests/commitment_ordering.rs` checks
it against the contract and regenerates it with `RAMPSPEC_WRITE_VECTORS=1`.

`fixtures/passkey-assertion-vectors.json` publishes positive and negative
passkey assertions for a fixed two-key policy, independent of runtime-generated
test keys. Its keys come from fixed test-only seeds and its signatures are
RFC 6979 deterministic, so the file is byte-stable; it holds no production keys,
credentials or relying-party identifiers. Each vector records its outcome:
accepted, a contract error (`InvalidPasskey` for a challenge that differs from
the payload, out-of-range authenticator data or a high-S signature;
`UnauthorizedSigner` for a key outside the policy), or a host trap for a failed
P-256 verification. No refused or trapped vector leaves a replay marker.
`contracts/policy-account-fixture/tests/passkey_vectors.rs` checks the file
against `__check_auth` and regenerates it with `RAMPSPEC_WRITE_VECTORS=1`;
`scripts/passkey-vectors.test.mjs` reproduces every outcome with Node's own
P-256 implementation.

Successful initialization and effective changes to signers, passkeys, or
controls publish `PolicyConfigurationChanged`. The event contains a monotonic
configuration version, signature mode, signer count, threshold, and SHA-256
commitment to the complete policy. It never includes public keys, signature
bytes, authenticator data, or client data. Invalid and no-op configuration
calls do not write storage, advance the version, or emit an event.

The configuration version is a `u32` that starts at 1 and advances by exactly one
per effective change, so `u32::MAX` is the last version a fixture can reach. An
effective change at that version fails with `InvalidPolicy` (error 3) before
anything is written: configuration, its commitment, the version, replay markers
and TTLs stay as they were, and no event is published. The version never wraps
or repeats. No-op calls still succeed at the bound, and authorization is checked
before the version, so an unauthorized caller gets an authorization failure
rather than the overflow error. `tests/versioning.rs` pins this behaviour.

Do not deploy either fixture to pubnet, place assets under its address, reuse production administrator identities, or describe fixture acceptance as proof that a production wallet is secure.
