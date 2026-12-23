#![no_std]

use soroban_sdk::{Address, BytesN, Symbol, contracterror, contracttype};

pub const SCHEMA_VERSION: u32 = 1;
pub const STORAGE_LAYOUT_VERSION: u32 = 1;
pub const MAX_SCORE_BPS: u32 = 10_000;
pub const SUPPORTED_PROTOCOL_BITMAP: u64 = 0x00ff;
/// Highest accepted attestor metadata commitment version.
pub const MAX_ATTESTOR_METADATA_VERSION: u32 = 65_535;
pub const EVIDENCE_ID_DOMAIN: &[u8; 20] = b"rampspec-evidence-v1";
/// Domain tag that separates evidence metadata commitments from other 32-byte hashes.
pub const EVIDENCE_METADATA_DOMAIN: &[u8; 29] = b"rampspec-evidence-metadata-v1";
/// Domain tag for revocation reason commitments.
pub const REVOCATION_REASON_DOMAIN: &[u8; 29] = b"rampspec-revocation-reason-v1";
pub const MAX_REVOCATION_REASON_BYTES: u32 = 256;

pub type Hash32 = BytesN<32>;
pub type EvidenceId = BytesN<32>;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ContractError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    Unauthorized = 3,
    Paused = 4,
    InvalidHash = 5,
    InvalidCounts = 6,
    InvalidScore = 7,
    AttestorNotRegistered = 8,
    AttestorDisabled = 9,
    EvidenceAlreadyExists = 10,
    EvidenceNotFound = 11,
    EvidenceNotActive = 12,
    InvalidSupersession = 13,
    AdminProposalMissing = 14,
    UpgradeNotAllowed = 15,
    AdminProposalExpired = 16,
    // 17 and 18 are left free for changes under review.
    InvalidReason = 19,
}

impl ContractError {
    /// Reviewed name and code of every error, checked against the published spec.
    pub const SNAPSHOT_DISCRIMINANTS: &'static [(&'static str, u32)] = &[
        ("AlreadyInitialized", Self::AlreadyInitialized as u32),
        ("NotInitialized", Self::NotInitialized as u32),
        ("Unauthorized", Self::Unauthorized as u32),
        ("Paused", Self::Paused as u32),
        ("InvalidHash", Self::InvalidHash as u32),
        ("InvalidCounts", Self::InvalidCounts as u32),
        ("InvalidScore", Self::InvalidScore as u32),
        ("AttestorNotRegistered", Self::AttestorNotRegistered as u32),
        ("AttestorDisabled", Self::AttestorDisabled as u32),
        ("EvidenceAlreadyExists", Self::EvidenceAlreadyExists as u32),
        ("EvidenceNotFound", Self::EvidenceNotFound as u32),
        ("EvidenceNotActive", Self::EvidenceNotActive as u32),
        ("InvalidSupersession", Self::InvalidSupersession as u32),
        ("AdminProposalMissing", Self::AdminProposalMissing as u32),
        ("UpgradeNotAllowed", Self::UpgradeNotAllowed as u32),
        ("AdminProposalExpired", Self::AdminProposalExpired as u32),
        ("InvalidReason", Self::InvalidReason as u32),
    ];
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyConfigV2 {
    pub version: u32, // 2
    pub required_contract: Option<Address>,
    pub required_function: Option<Symbol>,
    /// Optional SHA-256 digest over the canonical XDR of the complete authorized Context.
    pub expected_context_digest: Option<BytesN<32>>,
    pub max_uses: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NetworkKind {
    Testnet,
    Futurenet,
    Pubnet,
    Standalone,
}

impl NetworkKind {
    #[must_use]
    pub const fn discriminant(&self) -> u32 {
        match self {
            Self::Testnet => 0,
            Self::Futurenet => 1,
            Self::Pubnet => 2,
            Self::Standalone => 3,
        }
    }
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EvidenceStatus {
    Active,
    Superseded,
    Revoked,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceInput {
    pub publisher: Address,
    pub report_hash: BytesN<32>,
    pub target_hash: BytesN<32>,
    pub suite_hash: BytesN<32>,
    pub specs_hash: BytesN<32>,
    pub artifact_root: BytesN<32>,
    pub network: NetworkKind,
    pub protocol_bitmap: u64,
    pub score_bps: u32,
    pub passed: u32,
    pub failed: u32,
    pub warnings: u32,
    pub skipped: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceRecord {
    pub id: BytesN<32>,
    pub publisher: Address,
    pub report_hash: BytesN<32>,
    pub target_hash: BytesN<32>,
    pub suite_hash: BytesN<32>,
    pub specs_hash: BytesN<32>,
    pub artifact_root: BytesN<32>,
    pub network: NetworkKind,
    pub protocol_bitmap: u64,
    pub score_bps: u32,
    pub passed: u32,
    pub failed: u32,
    pub warnings: u32,
    pub skipped: u32,
    pub created_ledger: u32,
    pub status: EvidenceStatus,
    pub supersedes: Option<BytesN<32>>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttestorRecord {
    pub attestor: Address,
    pub metadata_hash: BytesN<32>,
    pub enabled: bool,
    pub registered_ledger: u32,
    pub updated_ledger: u32,
}

/// Versioned commitment to an attestor's reviewed off-chain metadata.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttestorMetadataRecord {
    pub version: u32,
    pub commitment: BytesN<32>,
    pub committed_ledger: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InitializationManifest {
    pub schema_version: u32,
    pub storage_layout_version: u32,
    pub manifest_hash: BytesN<32>,
    pub committed_ledger: u32,
    pub committed_by: Address,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceBatchResult {
    pub id: BytesN<32>,
    pub evidence: Option<EvidenceRecord>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageKeyCompatibility {
    pub schema_version: u32,
    pub storage_layout_version: u32,
    pub key_version: u32,
    pub supported_key_versions: Vec<u32>,
}

#[contracttype]
#[derive(Clone)]
pub enum InstanceKeyV1 {
    Admin,
    PendingAdmin,
    PendingAdminDeadline,
    Paused,
    SchemaVersion,
    CurrentWasmHash,
    InitializationManifest,
}

#[contracttype]
#[derive(Clone)]
pub enum PersistentKeyV1 {
    Attestor(Address),
    Evidence(BytesN<32>),
    ActiveReport(Address, BytesN<32>, NetworkKind),
    SupersededBy(BytesN<32>),
    AttestorMetadata(Address),
}

impl ContractError {
    /// Exhaustive compile-time check ensuring every variant has a reviewed name.
    #[must_use]
    pub const fn variant_name(self) -> &'static str {
        match self {
            // Keep this match exhaustive (no wildcard `_` arm) so new variants fail to compile
            // until explicitly added here and to `SNAPSHOT_DISCRIMINANTS`.
            Self::AlreadyInitialized => "AlreadyInitialized",
            Self::NotInitialized => "NotInitialized",
            Self::Unauthorized => "Unauthorized",
            Self::Paused => "Paused",
            Self::InvalidHash => "InvalidHash",
            Self::InvalidCounts => "InvalidCounts",
            Self::InvalidScore => "InvalidScore",
            Self::AttestorNotRegistered => "AttestorNotRegistered",
            Self::AttestorDisabled => "AttestorDisabled",
            Self::EvidenceAlreadyExists => "EvidenceAlreadyExists",
            Self::EvidenceNotFound => "EvidenceNotFound",
            Self::EvidenceNotActive => "EvidenceNotActive",
            Self::InvalidSupersession => "InvalidSupersession",
            Self::AdminProposalMissing => "AdminProposalMissing",
            Self::UpgradeNotAllowed => "UpgradeNotAllowed",
            Self::AdminProposalExpired => "AdminProposalExpired",
        }
    }

    pub const SNAPSHOT_DISCRIMINANTS: &'static [(&'static str, u32)] = &[
        ("AlreadyInitialized", Self::AlreadyInitialized as u32),
        ("NotInitialized", Self::NotInitialized as u32),
        ("Unauthorized", Self::Unauthorized as u32),
        ("Paused", Self::Paused as u32),
        ("InvalidHash", Self::InvalidHash as u32),
        ("InvalidCounts", Self::InvalidCounts as u32),
        ("InvalidScore", Self::InvalidScore as u32),
        ("AttestorNotRegistered", Self::AttestorNotRegistered as u32),
        ("AttestorDisabled", Self::AttestorDisabled as u32),
        ("EvidenceAlreadyExists", Self::EvidenceAlreadyExists as u32),
        ("EvidenceNotFound", Self::EvidenceNotFound as u32),
        ("EvidenceNotActive", Self::EvidenceNotActive as u32),
        ("InvalidSupersession", Self::InvalidSupersession as u32),
        ("AdminProposalMissing", Self::AdminProposalMissing as u32),
        ("UpgradeNotAllowed", Self::UpgradeNotAllowed as u32),
        ("AdminProposalExpired", Self::AdminProposalExpired as u32),
    ];
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::{Env, xdr::FromXdr, xdr::ToXdr};

    #[test]
    fn network_encoding_round_trips_and_is_unambiguous() {
        let env = Env::default();
        let values = [
            NetworkKind::Testnet,
            NetworkKind::Futurenet,
            NetworkKind::Pubnet,
            NetworkKind::Standalone,
        ];

        for (index, value) in values.iter().enumerate() {
            let encoded = value.clone().to_xdr(&env);
            let decoded = NetworkKind::from_xdr(&env, &encoded).unwrap();
            assert_eq!(decoded, *value);
            assert_eq!(value.discriminant(), u32::try_from(index).unwrap());

            for other in values.iter().skip(index + 1) {
                assert_ne!(encoded, other.clone().to_xdr(&env));
            }
        }
    }

    #[test]
    fn documented_boundaries_are_stable() {
        assert_eq!(SCHEMA_VERSION, 1);
        assert_eq!(STORAGE_LAYOUT_VERSION, 1);
        assert_eq!(MAX_SCORE_BPS, 10_000);
        assert_eq!(EVIDENCE_ID_DOMAIN, b"rampspec-evidence-v1");
    }

    #[test]
    fn storage_key_encodings_are_distinct() {
        let env = Env::default();
        let instance_keys = [
            InstanceKeyV1::Admin.to_xdr(&env),
            InstanceKeyV1::PendingAdmin.to_xdr(&env),
            InstanceKeyV1::PendingAdminDeadline.to_xdr(&env),
            InstanceKeyV1::Paused.to_xdr(&env),
            InstanceKeyV1::SchemaVersion.to_xdr(&env),
            InstanceKeyV1::CurrentWasmHash.to_xdr(&env),
        ];

        for (index, key) in instance_keys.iter().enumerate() {
            for other in instance_keys.iter().skip(index + 1) {
                assert_ne!(key, other);
            }
        }
    }

    #[test]
    fn error_codes_are_stable() {
        let cases = [
            (ContractError::AlreadyInitialized, 1),
            (ContractError::NotInitialized, 2),
            (ContractError::Unauthorized, 3),
            (ContractError::Paused, 4),
            (ContractError::InvalidHash, 5),
            (ContractError::InvalidCounts, 6),
            (ContractError::InvalidScore, 7),
            (ContractError::AttestorNotRegistered, 8),
            (ContractError::AttestorDisabled, 9),
            (ContractError::EvidenceAlreadyExists, 10),
            (ContractError::EvidenceNotFound, 11),
            (ContractError::EvidenceNotActive, 12),
            (ContractError::InvalidSupersession, 13),
            (ContractError::AdminProposalMissing, 14),
            (ContractError::UpgradeNotAllowed, 15),
            (ContractError::AdminProposalExpired, 16),
            (ContractError::InvalidReason, 19),
        ];

        for (error, expected) in cases {
            assert_eq!(error as u32, expected);
        }
    }
}
