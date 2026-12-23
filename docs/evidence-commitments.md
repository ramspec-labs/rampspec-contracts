# Evidence Commitments And Registry Read State

## Evidence metadata commitments

A metadata commitment binds every field of one `EvidenceInput` under its own
domain tag, so it cannot be mistaken for a report hash, an evidence ID, a
revocation reason hash or an untagged digest:

    commitment = SHA-256("rampspec-evidence-metadata-v1" || XDR(EvidenceInput))

`XDR(EvidenceInput)` is the ScVal encoding of the contract type. The domain has
no length prefix or separator; a different derivation must use a different
domain.

Rust consumers call `evidence_registry::evidence_metadata_commitment`. It applies
the same field checks as `publish_evidence` and returns the same errors, so no
commitment exists for metadata the registry would refuse. It does not check the
attestor, authorization or pause state. The registry does not store, emit or
require the commitment, so records, events and the contract ABI are unchanged by
it.

`fixtures/evidence-metadata-vectors.json` publishes known answers.

## Revocation reason limits

`revocation_reason_hash(reason)` checks a reason and returns the `reason_hash`
to pass to `revoke_evidence`:

    reason_hash = SHA-256("rampspec-revocation-reason-v1" || UTF-8(reason))

- 1 to 256 UTF-8 bytes. Limits count bytes, so 256 bytes hold at most 128
  two-byte characters.
- No C0 or C1 control characters, DEL, U+2028 or U+2029.
- Bytes are hashed exactly as given: no trimming, case folding or Unicode
  normalization.

A reason outside these limits fails with `InvalidReason` (code 19) before any
hashing. The method is read-only: it needs no authorization or initialization and
writes no storage, TTL or event.

**Call it through simulation only.** A submitted transaction records its
arguments, including the reason text, on a public ledger. Never put private,
customer or credential data in a reason; a commitment to a short or predictable
reason can also be recovered by guessing.

`revoke_evidence` still takes only the hash and cannot check how it was derived.
It rejects 32 zero bytes, as before, and authorizes the publisher or
administrator.

## Paused and active read state

`fixtures/registry-state-vectors.json` publishes the serialized `is_paused`
result, the instance storage key and the `pause_changed` topics and data for the
active, paused and resumed states, with the error codes for reads before
initialization and writes while paused. Values are lowercase hex of ScVal XDR.

`set_paused` publishes one `pause_changed` event per change of state. Repeating
the current state succeeds with no event, write or TTL extension.

## Regenerating vectors

    RAMPSPEC_WRITE_VECTORS=1 cargo test -p evidence-registry --test compatibility_vectors

Then update the `sha256` values under `vectorSets` in `fixtures/manifest.json`.
CI checks both.
