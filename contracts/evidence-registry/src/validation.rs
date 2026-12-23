use rampspec_shared_types::{
    ContractError, EVIDENCE_METADATA_DOMAIN, EvidenceInput, MAX_REVOCATION_REASON_BYTES,
    MAX_SCORE_BPS, REVOCATION_REASON_DOMAIN, SCHEMA_VERSION, SUPPORTED_PROTOCOL_BITMAP,
};
use soroban_sdk::{Bytes, BytesN, Env, String, xdr::ToXdr};

/// Commits to the complete metadata of one publication:
/// `SHA-256(EVIDENCE_METADATA_DOMAIN || XDR(input))`.
///
/// The input must pass the same checks as `publish_evidence`, so no commitment
/// exists for metadata the registry would refuse. This is a library function:
/// the contract neither stores nor requires the result.
///
/// # Errors
///
/// Returns the error `publish_evidence` would return for the same input fields.
pub fn evidence_metadata_commitment(
    env: &Env,
    input: &EvidenceInput,
) -> Result<BytesN<32>, ContractError> {
    validate_input(input, None, SCHEMA_VERSION)?;
    let mut preimage = Bytes::from_slice(env, EVIDENCE_METADATA_DOMAIN);
    preimage.append(&input.clone().to_xdr(env));
    Ok(env.crypto().sha256(&preimage).into())
}

/// Checks the reason limits, then derives
/// `SHA-256(REVOCATION_REASON_DOMAIN || UTF-8(reason))` over the exact bytes.
pub(crate) fn revocation_reason_hash(
    env: &Env,
    reason: &String,
) -> Result<BytesN<32>, ContractError> {
    let length = reason.len();
    if length == 0 || length > MAX_REVOCATION_REASON_BYTES {
        return Err(ContractError::InvalidReason);
    }
    let mut buffer = [0; MAX_REVOCATION_REASON_BYTES as usize];
    let bytes = &mut buffer[..length as usize];
    reason.copy_into_slice(bytes);
    let text = core::str::from_utf8(bytes).map_err(|_| ContractError::InvalidReason)?;
    if text
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err(ContractError::InvalidReason);
    }
    let mut preimage = Bytes::from_slice(env, REVOCATION_REASON_DOMAIN);
    preimage.extend_from_slice(bytes);
    Ok(env.crypto().sha256(&preimage).into())
}

/// A commitment is exactly 32 bytes by type; the all-zero placeholder is rejected.
pub(crate) fn validate_commitment(commitment: &BytesN<32>) -> Result<(), ContractError> {
    if commitment.to_array() == [0; 32] {
        return Err(ContractError::InvalidHash);
    }
    Ok(())
}

pub(crate) fn validate_metadata_version(version: u32) -> Result<(), ContractError> {
    if version == 0 || version > MAX_ATTESTOR_METADATA_VERSION {
        return Err(ContractError::InvalidMetadataVersion);
    }
    Ok(())
}

pub(crate) fn validate_input(
    input: &EvidenceInput,
    supersedes: Option<&BytesN<32>>,
    schema_version: u32,
) -> Result<(), ContractError> {
    if schema_version != SCHEMA_VERSION {
        return Err(ContractError::UpgradeNotAllowed);
    }

    let hashes = [
        &input.report_hash,
        &input.target_hash,
        &input.suite_hash,
        &input.specs_hash,
        &input.artifact_root,
    ];
    if hashes.iter().any(|hash| hash.to_array() == [0; 32])
        || supersedes.is_some_and(|id| id.to_array() == [0; 32])
    {
        return Err(ContractError::InvalidHash);
    }
    if input.score_bps > MAX_SCORE_BPS {
        return Err(ContractError::InvalidScore);
    }
    if input.protocol_bitmap == 0 || input.protocol_bitmap & !SUPPORTED_PROTOCOL_BITMAP != 0 {
        return Err(ContractError::InvalidCounts);
    }

    let total = input
        .passed
        .checked_add(input.failed)
        .and_then(|value| value.checked_add(input.warnings))
        .and_then(|value| value.checked_add(input.skipped))
        .ok_or(ContractError::InvalidCounts)?;
    if total == 0 {
        return Err(ContractError::InvalidCounts);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rampspec_shared_types::{EVIDENCE_ID_DOMAIN, NetworkKind};
    use soroban_sdk::{Address, testutils::Address as _};

    fn reason(env: &Env, bytes: &[u8]) -> Result<BytesN<32>, ContractError> {
        revocation_reason_hash(env, &String::from_bytes(env, bytes))
    }

    #[test]
    fn accepts_reasons_at_the_byte_limits() {
        let env = Env::default();
        assert!(reason(&env, b"x").is_ok());
        assert!(reason(&env, &[b'a'; 256]).is_ok());
        // 128 two-byte characters fill the limit exactly.
        let mut wide = [0; 256];
        for pair in wide.chunks_exact_mut(2) {
            pair.copy_from_slice("\u{e9}".as_bytes());
        }
        assert!(reason(&env, &wide).is_ok());
    }

    #[test]
    fn rejects_reasons_outside_the_limits() {
        let env = Env::default();
        let rejected: [&[u8]; 10] = [
            b"",
            &[b'a'; 257],
            b"nul\0",
            b"line\nbreak",
            b"tab\t",
            b"del\x7f",
            "c1\u{85}".as_bytes(),
            "separator\u{2028}".as_bytes(),
            "separator\u{2029}".as_bytes(),
            b"invalid-utf8\xff",
        ];
        for bytes in rejected {
            assert_eq!(
                reason(&env, bytes),
                Err(ContractError::InvalidReason),
                "{bytes:?}"
            );
        }
    }

    #[test]
    fn reason_hash_matches_an_independent_known_answer() {
        // SHA-256("rampspec-revocation-reason-v1report-withdrawn"), computed outside Rust.
        let env = Env::default();
        assert_eq!(
            reason(&env, b"report-withdrawn").unwrap().to_array(),
            [
                0xc0, 0x31, 0x88, 0x61, 0xd9, 0x8e, 0xa5, 0x1e, 0xa8, 0x7f, 0xdd, 0x1d, 0x80, 0xeb,
                0x9f, 0xd9, 0x03, 0xf9, 0x31, 0x10, 0x87, 0xea, 0x0d, 0x73, 0x0d, 0x8b, 0x19, 0xa6,
                0x07, 0xc8, 0x3d, 0xbb,
            ]
        );
    }

    #[test]
    fn metadata_commitment_is_domain_separated() {
        let env = Env::default();
        let input = valid_input(&env);
        let encoded = input.clone().to_xdr(&env);
        let commitment = evidence_metadata_commitment(&env, &input).unwrap();

        let untagged: BytesN<32> = env.crypto().sha256(&encoded).into();
        assert_ne!(commitment, untagged);
        for domain in [&EVIDENCE_ID_DOMAIN[..], &REVOCATION_REASON_DOMAIN[..]] {
            let mut preimage = Bytes::from_slice(&env, domain);
            preimage.append(&encoded);
            let other: BytesN<32> = env.crypto().sha256(&preimage).into();
            assert_ne!(commitment, other);
        }
    }

    #[test]
    fn metadata_commitment_rejects_what_publication_rejects() {
        let env = Env::default();
        let mut input = valid_input(&env);
        input.specs_hash = BytesN::from_array(&env, &[0; 32]);
        assert_eq!(
            evidence_metadata_commitment(&env, &input),
            Err(ContractError::InvalidHash)
        );
        input = valid_input(&env);
        input.score_bps = MAX_SCORE_BPS + 1;
        assert_eq!(
            evidence_metadata_commitment(&env, &input),
            Err(ContractError::InvalidScore)
        );
        input = valid_input(&env);
        input.passed = 0;
        assert_eq!(
            evidence_metadata_commitment(&env, &input),
            Err(ContractError::InvalidCounts)
        );
    }

    fn valid_input(env: &Env) -> EvidenceInput {
        EvidenceInput {
            publisher: Address::generate(env),
            report_hash: BytesN::from_array(env, &[1; 32]),
            target_hash: BytesN::from_array(env, &[2; 32]),
            suite_hash: BytesN::from_array(env, &[3; 32]),
            specs_hash: BytesN::from_array(env, &[4; 32]),
            artifact_root: BytesN::from_array(env, &[5; 32]),
            network: NetworkKind::Testnet,
            protocol_bitmap: 1,
            score_bps: MAX_SCORE_BPS,
            passed: 1,
            failed: 0,
            warnings: 0,
            skipped: 0,
        }
    }

    #[test]
    fn bounds_metadata_versions_and_commitments() {
        let env = Env::default();
        for version in [1, MAX_ATTESTOR_METADATA_VERSION] {
            assert_eq!(validate_metadata_version(version), Ok(()));
        }
        for version in [0, MAX_ATTESTOR_METADATA_VERSION + 1, u32::MAX] {
            assert_eq!(
                validate_metadata_version(version),
                Err(ContractError::InvalidMetadataVersion)
            );
        }
        assert_eq!(
            validate_commitment(&BytesN::from_array(&env, &[0; 32])),
            Err(ContractError::InvalidHash)
        );
        let mut last_bit = [0; 32];
        last_bit[31] = 1;
        assert_eq!(
            validate_commitment(&BytesN::from_array(&env, &last_bit)),
            Ok(())
        );
    }

    #[test]
    fn accepts_documented_boundaries() {
        let env = Env::default();
        let mut input = valid_input(&env);
        assert_eq!(validate_input(&input, None, SCHEMA_VERSION), Ok(()));
        input.score_bps = 0;
        input.protocol_bitmap = SUPPORTED_PROTOCOL_BITMAP;
        assert_eq!(validate_input(&input, None, SCHEMA_VERSION), Ok(()));
    }

    #[test]
    fn rejects_each_zero_hash() {
        let env = Env::default();
        let zero = BytesN::from_array(&env, &[0; 32]);
        let mut cases = [
            valid_input(&env),
            valid_input(&env),
            valid_input(&env),
            valid_input(&env),
            valid_input(&env),
        ];
        cases[0].report_hash = zero.clone();
        cases[1].target_hash = zero.clone();
        cases[2].suite_hash = zero.clone();
        cases[3].specs_hash = zero.clone();
        cases[4].artifact_root = zero.clone();
        for input in cases {
            assert_eq!(
                validate_input(&input, None, SCHEMA_VERSION),
                Err(ContractError::InvalidHash)
            );
        }
        assert_eq!(
            validate_input(&valid_input(&env), Some(&zero), SCHEMA_VERSION),
            Err(ContractError::InvalidHash)
        );
    }

    #[test]
    fn rejects_score_bitmap_and_count_failures() {
        let env = Env::default();
        let mut score = valid_input(&env);
        score.score_bps = MAX_SCORE_BPS + 1;
        assert_eq!(
            validate_input(&score, None, SCHEMA_VERSION),
            Err(ContractError::InvalidScore)
        );

        for bitmap in [0, SUPPORTED_PROTOCOL_BITMAP + 1, u64::MAX] {
            let mut input = valid_input(&env);
            input.protocol_bitmap = bitmap;
            assert_eq!(
                validate_input(&input, None, SCHEMA_VERSION),
                Err(ContractError::InvalidCounts)
            );
        }

        let mut empty = valid_input(&env);
        empty.passed = 0;
        assert_eq!(
            validate_input(&empty, None, SCHEMA_VERSION),
            Err(ContractError::InvalidCounts)
        );
        let mut overflow = valid_input(&env);
        overflow.passed = u32::MAX;
        overflow.failed = 1;
        assert_eq!(
            validate_input(&overflow, None, SCHEMA_VERSION),
            Err(ContractError::InvalidCounts)
        );
    }

    #[test]
    fn rejects_an_incompatible_schema() {
        let env = Env::default();
        assert_eq!(
            validate_input(&valid_input(&env), None, SCHEMA_VERSION + 1),
            Err(ContractError::UpgradeNotAllowed)
        );
    }
}
