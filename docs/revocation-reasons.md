# Revocation Reason Commitments

`revoke_evidence(id, reason_hash, revoker)` stores no reason text. It emits
`reason_hash` in the `evidence_revoked` event. The contract treats the value as
opaque and rejects only 32 zero bytes, so independent consumers need one shared
derivation to check a disclosed reason against an event.

## Canonical derivation (v1)

    reason_hash = SHA-256("rampspec-revocation-reason-v1" || UTF-8(reason))

- The reason is 1 to 256 UTF-8 bytes.
- C0 and C1 control characters, DEL, U+2028 and U+2029 are not allowed.
- The bytes are hashed exactly as given: no trimming, case folding or Unicode
  normalization. Disclose the same bytes that were committed.
- The domain has no length prefix or separator after it. It is fixed, and a
  different derivation must use a different domain.

The rules apply off chain, when the commitment is built. The contract cannot
check them, and hashes revoked before this convention remain valid.

A commitment to a short or predictable reason can be recovered by guessing.
Never put private, customer or credential data in a reason.

## Compatibility vectors

`fixtures/revocation-reason-vectors.json` holds accepted reasons with their
commitments and rejected reasons (as UTF-8 hex). The reference derivation is
`scripts/revocation-reason-core.mjs`. The vectors are checked by
`node --test scripts/fixture-manifest-core.test.mjs` and by
`cargo test -p evidence-registry --test revocation_reason_vectors`.
