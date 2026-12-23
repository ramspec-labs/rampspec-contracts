#![no_std]
#![allow(clippy::missing_errors_doc, clippy::needless_pass_by_value)]

mod evidence_id;
mod storage;
mod supersession;
mod validation;

use rampspec_shared_types::{
    AttestorMetadataRecord, AttestorRecord, ContractError, EvidenceInput, EvidenceRecord,
    EvidenceStatus, SCHEMA_VERSION,
};
use soroban_sdk::{Address, BytesN, Env, String, contract, contractevent, contractimpl};

pub use validation::evidence_metadata_commitment;

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Initialized {
    #[topic]
    pub admin: Address,
    pub schema_version: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InitializationManifestCommitted {
    #[topic]
    pub admin: Address,
    pub manifest_hash: BytesN<32>,
    pub schema_version: u32,
    pub storage_layout_version: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttestorSet {
    #[topic]
    pub attestor: Address,
    pub enabled: bool,
    pub metadata_hash: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttestorMetadataCommitted {
    #[topic]
    pub attestor: Address,
    pub version: u32,
    pub commitment: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidencePublished {
    #[topic]
    pub id: BytesN<32>,
    #[topic]
    pub publisher: Address,
    pub report_hash: BytesN<32>,
    pub target_hash: BytesN<32>,
    pub suite_hash: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceRevoked {
    #[topic]
    pub id: BytesN<32>,
    #[topic]
    pub revoker: Address,
    pub reason_hash: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceSuperseded {
    #[topic]
    pub old_id: BytesN<32>,
    #[topic]
    pub new_id: BytesN<32>,
    pub authorizer: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PauseChanged {
    #[topic]
    pub admin: Address,
    pub paused: bool,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminProposed {
    #[topic]
    pub current_admin: Address,
    #[topic]
    pub pending_admin: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminChanged {
    #[topic]
    pub old_admin: Address,
    #[topic]
    pub new_admin: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminProposalCancelled {
    #[topic]
    pub current_admin: Address,
    #[topic]
    pub cancelled_admin: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Upgraded {
    pub old_wasm_hash: BytesN<32>,
    #[topic]
    pub new_wasm_hash: BytesN<32>,
}

#[contract]
pub struct EvidenceRegistry;

#[contractimpl]
impl EvidenceRegistry {
    pub fn schema_version(env: Env) -> Result<u32, ContractError> {
        let version = storage::schema_version(&env)?;
        storage::extend_instance_ttl(&env);
        Ok(version)
    }

    #[must_use]
    pub fn get_pending_admin(env: Env) -> Option<Address> {
        let pending = storage::pending_admin(&env);
        if pending.is_some() {
            storage::extend_instance_ttl(&env);
        }
        pending
    }

    pub fn is_paused(env: Env) -> Result<bool, ContractError> {
        let paused = storage::is_paused(&env)?;
        storage::extend_instance_ttl(&env);
        Ok(paused)
    }

    pub fn initialize(env: Env, admin: Address, schema_version: u32) -> Result<(), ContractError> {
        if storage::is_initialized(&env) {
            return Err(ContractError::AlreadyInitialized);
        }
        if schema_version != SCHEMA_VERSION {
            return Err(ContractError::UpgradeNotAllowed);
        }

        admin.require_auth();
        storage::set_instance_state(&env, &admin, schema_version);
        Initialized {
            admin,
            schema_version,
        }
        .publish(&env);
        Ok(())
    }

    pub fn commit_initialization_manifest(
        env: Env,
        manifest_hash: BytesN<32>,
    ) -> Result<InitializationManifest, ContractError> {
        if manifest_hash.to_array() == [0; 32] {
            return Err(ContractError::InvalidHash);
        }
        let admin = storage::admin(&env)?;
        admin.require_auth();
        let manifest = InitializationManifest {
            schema_version: storage::schema_version(&env)?,
            storage_layout_version: STORAGE_LAYOUT_VERSION,
            manifest_hash,
            committed_ledger: env.ledger().sequence(),
            committed_by: admin.clone(),
        };
        env.storage().instance().set(&InstanceKeyV1::InitializationManifest, &manifest);
        InitializationManifestCommitted {
            admin,
            manifest_hash: manifest.manifest_hash.clone(),
            schema_version: manifest.schema_version,
            storage_layout_version: manifest.storage_layout_version,
        }
        .publish(&env);
        Ok(manifest)
    }

    pub fn get_initialization_manifest(env: Env) -> Option<InitializationManifest> {
        env.storage().instance().get(&InstanceKeyV1::InitializationManifest)
    }

    pub fn get_initialization_budget(_env: Env) -> (u32, u32) {
        (8, 16)
    }

    pub fn register_attestor(
        env: Env,
        attestor: Address,
        metadata_hash: BytesN<32>,
    ) -> Result<(), ContractError> {
        storage::admin(&env)?.require_auth();
        validation::validate_commitment(&metadata_hash)?;

        let existing = storage::attestor(&env, &attestor);
        if existing
            .as_ref()
            .is_some_and(|record| record.enabled && record.metadata_hash == metadata_hash)
        {
            return Ok(());
        }

        let ledger = env.ledger().sequence();
        let registered_ledger = existing.map_or(ledger, |record| record.registered_ledger);
        storage::set_attestor(
            &env,
            &AttestorRecord {
                attestor: attestor.clone(),
                metadata_hash: metadata_hash.clone(),
                enabled: true,
                registered_ledger,
                updated_ledger: ledger,
            },
        );
        AttestorSet {
            attestor,
            enabled: true,
            metadata_hash,
        }
        .publish(&env);
        Ok(())
    }

    pub fn set_attestor_enabled(
        env: Env,
        attestor: Address,
        enabled: bool,
    ) -> Result<(), ContractError> {
        storage::admin(&env)?.require_auth();
        let mut record =
            storage::attestor(&env, &attestor).ok_or(ContractError::AttestorNotRegistered)?;
        if record.enabled == enabled {
            return Ok(());
        }

        record.enabled = enabled;
        record.updated_ledger = env.ledger().sequence();
        storage::set_attestor(&env, &record);
        AttestorSet {
            attestor,
            enabled,
            metadata_hash: record.metadata_hash,
        }
        .publish(&env);
        Ok(())
    }

    /// Commits the next version of an attestor's reviewed off-chain metadata.
    ///
    /// Versions start at 1 and advance by exactly one. Resubmitting the current
    /// version and commitment is a no-op. The attestor record's `metadata_hash`
    /// is kept equal to the commitment; its enabled flag is not changed.
    pub fn commit_attestor_metadata(
        env: Env,
        attestor: Address,
        version: u32,
        commitment: BytesN<32>,
    ) -> Result<(), ContractError> {
        storage::admin(&env)?.require_auth();
        validation::validate_metadata_version(version)?;
        validation::validate_commitment(&commitment)?;
        let mut record =
            storage::attestor(&env, &attestor).ok_or(ContractError::AttestorNotRegistered)?;
        let current = storage::attestor_metadata(&env, &attestor);
        if current.as_ref().is_some_and(|metadata| {
            metadata.version == version
                && metadata.commitment == commitment
                && record.metadata_hash == commitment
        }) {
            return Ok(());
        }
        if version != current.map_or(1, |metadata| metadata.version + 1) {
            return Err(ContractError::StaleMetadataVersion);
        }

        let ledger = env.ledger().sequence();
        let record_changed = record.metadata_hash != commitment;
        if record_changed {
            record.metadata_hash = commitment.clone();
            record.updated_ledger = ledger;
            storage::set_attestor(&env, &record);
        } else {
            storage::extend_attestor_ttl(&env, &attestor);
        }
        storage::set_attestor_metadata(
            &env,
            &attestor,
            &AttestorMetadataRecord {
                version,
                commitment: commitment.clone(),
                committed_ledger: ledger,
            },
        );
        if record_changed {
            AttestorSet {
                attestor: attestor.clone(),
                enabled: record.enabled,
                metadata_hash: commitment.clone(),
            }
            .publish(&env);
        }
        AttestorMetadataCommitted {
            attestor,
            version,
            commitment,
        }
        .publish(&env);
        Ok(())
    }

    /// Returns the last versioned commitment. It is superseded if it differs from
    /// the attestor record's `metadata_hash`, which `register_attestor` can change.
    #[must_use]
    pub fn get_attestor_metadata(env: Env, attestor: Address) -> Option<AttestorMetadataRecord> {
        let metadata = storage::attestor_metadata(&env, &attestor);
        if metadata.is_some() {
            storage::extend_instance_ttl(&env);
        }
        metadata
    }

    pub fn publish_evidence(env: Env, input: EvidenceInput) -> Result<BytesN<32>, ContractError> {
        let schema_version = storage::schema_version(&env)?;
        if storage::is_paused(&env)? {
            return Err(ContractError::Paused);
        }
        validation::validate_input(&input, None, schema_version)?;
        let attestor = storage::attestor(&env, &input.publisher)
            .ok_or(ContractError::AttestorNotRegistered)?;
        if !attestor.enabled {
            return Err(ContractError::AttestorDisabled);
        }
        input.publisher.require_auth();

        let id = evidence_id::derive(&env, &input.publisher, &input.report_hash, &input.network);
        if storage::evidence(&env, &id).is_some()
            || storage::active_id(&env, &input.publisher, &input.report_hash, &input.network)
                .is_some()
        {
            return Err(ContractError::EvidenceAlreadyExists);
        }
        let record = EvidenceRecord {
            id: id.clone(),
            publisher: input.publisher.clone(),
            report_hash: input.report_hash.clone(),
            target_hash: input.target_hash.clone(),
            suite_hash: input.suite_hash.clone(),
            specs_hash: input.specs_hash,
            artifact_root: input.artifact_root,
            network: input.network,
            protocol_bitmap: input.protocol_bitmap,
            score_bps: input.score_bps,
            passed: input.passed,
            failed: input.failed,
            warnings: input.warnings,
            skipped: input.skipped,
            created_ledger: env.ledger().sequence(),
            status: EvidenceStatus::Active,
            supersedes: None,
        };
        storage::set_evidence(&env, &record);
        storage::set_active_id(
            &env,
            &record.publisher,
            &record.report_hash,
            &record.network,
            &record.id,
        );
        EvidencePublished {
            id: id.clone(),
            publisher: record.publisher,
            report_hash: record.report_hash,
            target_hash: record.target_hash,
            suite_hash: record.suite_hash,
        }
        .publish(&env);
        Ok(id)
    }

    #[must_use]
    pub fn get_evidence(env: Env, id: BytesN<32>) -> Option<EvidenceRecord> {
        let record = storage::evidence(&env, &id);
        if record.is_some() {
            storage::extend_instance_ttl(&env);
        }
        record
    }

    pub fn get_evidence_batch(
        env: Env,
        ids: Vec<BytesN<32>>,
    ) -> Result<Vec<EvidenceBatchResult>, ContractError> {
        if ids.is_empty() || ids.len() > 16 {
            return Err(ContractError::InvalidCounts);
        }
        let mut seen = Vec::new(&env);
        let mut out = Vec::new(&env);
        for id in ids.iter() {
            if seen.contains(&id) {
                return Err(ContractError::EvidenceAlreadyExists);
            }
            seen.push_back(id.clone());
            out.push_back(EvidenceBatchResult { id: id.clone(), evidence: storage::evidence(&env, &id) });
        }
        Ok(out)
    }

    pub fn storage_key_compatibility(env: Env) -> StorageKeyCompatibility {
        StorageKeyCompatibility {
            schema_version: storage::schema_version(&env).unwrap_or(SCHEMA_VERSION),
            storage_layout_version: STORAGE_LAYOUT_VERSION,
            key_version: 1,
            supported_key_versions: Vec::from_array(&env, [1]),
        }
    }

    pub fn storage_key_digest(env: Env, namespace: u32, value: BytesN<32>) -> BytesN<32> {
        env.crypto().sha256(
            &(Symbol::new(&env, "rampspec_storage_key"), namespace, value).to_xdr(&env),
        ).to_bytes()
    }

    pub fn upgrade_authorization_digest(env: Env, new_wasm_hash: BytesN<32>) -> Result<BytesN<32>, ContractError> {
        let admin = storage::admin(&env)?;
        Ok(env.crypto().sha256(
            &(Symbol::new(&env, "upgrade_authorization"), env.current_contract_address(), admin, new_wasm_hash).to_xdr(&env),
        ).to_bytes())
    }

    pub fn get_evidence_batch(
        env: Env,
        ids: Vec<BytesN<32>>,
    ) -> Result<Vec<EvidenceBatchResult>, ContractError> {
        if ids.is_empty() || ids.len() > 16 {
            return Err(ContractError::InvalidCounts);
        }
        let mut seen = Vec::new(&env);
        let mut out = Vec::new(&env);
        for id in ids.iter() {
            if seen.contains(&id) {
                return Err(ContractError::EvidenceAlreadyExists);
            }
            seen.push_back(id.clone());
            out.push_back(EvidenceBatchResult { id: id.clone(), evidence: storage::evidence(&env, &id) });
        }
        Ok(out)
    }

    pub fn storage_key_compatibility(env: Env) -> StorageKeyCompatibility {
        StorageKeyCompatibility {
            schema_version: storage::schema_version(&env).unwrap_or(SCHEMA_VERSION),
            storage_layout_version: STORAGE_LAYOUT_VERSION,
            key_version: 1,
            supported_key_versions: Vec::from_array(&env, [1]),
        }
    }

    pub fn storage_key_digest(env: Env, namespace: u32, value: BytesN<32>) -> BytesN<32> {
        env.crypto().sha256(
            &(Symbol::new(&env, "rampspec_storage_key"), namespace, value).to_xdr(&env),
        ).to_bytes()
    }

    pub fn upgrade_authorization_digest(env: Env, new_wasm_hash: BytesN<32>) -> Result<BytesN<32>, ContractError> {
        let admin = storage::admin(&env)?;
        Ok(env.crypto().sha256(
            &(Symbol::new(&env, "upgrade_authorization"), env.current_contract_address(), admin, new_wasm_hash).to_xdr(&env),
        ).to_bytes())
    }

    #[must_use]
    pub fn get_attestor(env: Env, attestor: Address) -> Option<AttestorRecord> {
        let record = storage::attestor(&env, &attestor);
        if record.is_some() {
            storage::extend_instance_ttl(&env);
        }
        record
    }

    #[must_use]
    pub fn is_active(env: Env, id: BytesN<32>) -> bool {
        let record = storage::evidence(&env, &id);
        if record.is_some() {
            storage::extend_instance_ttl(&env);
        }
        record.is_some_and(|value| value.status == EvidenceStatus::Active)
    }

    /// Derives the `reason_hash` for `revoke_evidence` from bounded reason text.
    ///
    /// Read-only: no authorization, storage, TTL change or event. Simulate the
    /// call; submitting it as a transaction would publish the reason text.
    pub fn revocation_reason_hash(env: Env, reason: String) -> Result<BytesN<32>, ContractError> {
        validation::revocation_reason_hash(&env, &reason)
    }

    pub fn revoke_evidence(
        env: Env,
        id: BytesN<32>,
        reason_hash: BytesN<32>,
        revoker: Address,
    ) -> Result<(), ContractError> {
        if reason_hash.to_array() == [0; 32] {
            return Err(ContractError::InvalidHash);
        }
        let mut record = storage::evidence(&env, &id).ok_or(ContractError::EvidenceNotFound)?;
        if record.status != EvidenceStatus::Active {
            return Err(ContractError::EvidenceNotActive);
        }
        let admin = storage::admin(&env)?;
        if revoker != record.publisher && revoker != admin {
            return Err(ContractError::Unauthorized);
        }
        revoker.require_auth();

        record.status = EvidenceStatus::Revoked;
        storage::set_evidence(&env, &record);
        storage::remove_active_id_if_matches(
            &env,
            &record.publisher,
            &record.report_hash,
            &record.network,
            &id,
        );
        EvidenceRevoked {
            id,
            revoker,
            reason_hash,
        }
        .publish(&env);
        Ok(())
    }

    pub fn supersede_evidence(
        env: Env,
        old_id: BytesN<32>,
        replacement: EvidenceInput,
        authorizer: Address,
    ) -> Result<BytesN<32>, ContractError> {
        let schema_version = storage::schema_version(&env)?;
        if storage::is_paused(&env)? {
            return Err(ContractError::Paused);
        }
        validation::validate_input(&replacement, Some(&old_id), schema_version)?;
        let mut old = storage::evidence(&env, &old_id).ok_or(ContractError::EvidenceNotFound)?;
        if old.status != EvidenceStatus::Active {
            return Err(ContractError::EvidenceNotActive);
        }
        let admin = storage::admin(&env)?;
        if authorizer != old.publisher && authorizer != admin {
            return Err(ContractError::Unauthorized);
        }
        if authorizer != admin && replacement.publisher != old.publisher {
            return Err(ContractError::InvalidSupersession);
        }
        let replacement_attestor = storage::attestor(&env, &replacement.publisher)
            .ok_or(ContractError::AttestorNotRegistered)?;
        if !replacement_attestor.enabled {
            return Err(ContractError::AttestorDisabled);
        }
        authorizer.require_auth();

        let new_id = evidence_id::derive(
            &env,
            &replacement.publisher,
            &replacement.report_hash,
            &replacement.network,
        );
        if new_id == old_id {
            return Err(ContractError::InvalidSupersession);
        }
        supersession::validate_link(&env, &old_id, &new_id)?;
        if storage::evidence(&env, &new_id).is_some()
            || storage::active_id(
                &env,
                &replacement.publisher,
                &replacement.report_hash,
                &replacement.network,
            )
            .is_some()
        {
            return Err(ContractError::EvidenceAlreadyExists);
        }

        let new_record = EvidenceRecord {
            id: new_id.clone(),
            publisher: replacement.publisher,
            report_hash: replacement.report_hash,
            target_hash: replacement.target_hash,
            suite_hash: replacement.suite_hash,
            specs_hash: replacement.specs_hash,
            artifact_root: replacement.artifact_root,
            network: replacement.network,
            protocol_bitmap: replacement.protocol_bitmap,
            score_bps: replacement.score_bps,
            passed: replacement.passed,
            failed: replacement.failed,
            warnings: replacement.warnings,
            skipped: replacement.skipped,
            created_ledger: env.ledger().sequence(),
            status: EvidenceStatus::Active,
            supersedes: Some(old_id.clone()),
        };
        old.status = EvidenceStatus::Superseded;
        storage::set_evidence(&env, &old);
        storage::set_evidence(&env, &new_record);
        storage::remove_active_id(&env, &old.publisher, &old.report_hash, &old.network);
        storage::set_active_id(
            &env,
            &new_record.publisher,
            &new_record.report_hash,
            &new_record.network,
            &new_id,
        );
        storage::set_superseded_by(&env, &old_id, &new_id);
        EvidenceSuperseded {
            old_id,
            new_id: new_id.clone(),
            authorizer,
        }
        .publish(&env);
        Ok(new_id)
    }

    pub fn set_paused(env: Env, paused: bool) -> Result<(), ContractError> {
        let admin = storage::admin(&env)?;
        admin.require_auth();
        if storage::is_paused(&env)? == paused {
            return Ok(());
        }
        storage::set_paused(&env, paused);
        PauseChanged { admin, paused }.publish(&env);
        Ok(())
    }

    pub fn propose_admin(env: Env, new_admin: Address) -> Result<(), ContractError> {
        let current_admin = storage::admin(&env)?;
        current_admin.require_auth();
        if new_admin == current_admin {
            return Err(ContractError::Unauthorized);
        }
        let deadline = env
            .ledger()
            .sequence()
            .saturating_add(storage::ADMIN_PROPOSAL_TTL_LEDGERS);
        storage::set_pending_admin(&env, &new_admin);
        storage::set_pending_admin_deadline(&env, deadline);
        AdminProposed {
            current_admin,
            pending_admin: new_admin,
        }
        .publish(&env);
        Ok(())
    }

    pub fn accept_admin(env: Env) -> Result<(), ContractError> {
        let new_admin = storage::pending_admin(&env).ok_or(ContractError::AdminProposalMissing)?;
        let deadline =
            storage::pending_admin_deadline(&env).ok_or(ContractError::AdminProposalMissing)?;
        if env.ledger().sequence() > deadline {
            return Err(ContractError::AdminProposalExpired);
        }
        new_admin.require_auth();
        let old_admin = storage::admin(&env)?;
        storage::set_admin(&env, &new_admin);
        storage::clear_pending_admin(&env);
        AdminChanged {
            old_admin,
            new_admin,
        }
        .publish(&env);
        Ok(())
    }

    pub fn cancel_admin_transfer(env: Env) -> Result<(), ContractError> {
        let current_admin = storage::admin(&env)?;
        current_admin.require_auth();
        let cancelled_admin =
            storage::pending_admin(&env).ok_or(ContractError::AdminProposalMissing)?;
        storage::clear_pending_admin(&env);
        storage::extend_instance_ttl(&env);
        AdminProposalCancelled {
            current_admin,
            cancelled_admin,
        }
        .publish(&env);
        Ok(())
    }

    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) -> Result<(), ContractError> {
        if new_wasm_hash.to_array() == [0; 32] {
            return Err(ContractError::InvalidHash);
        }
        if storage::is_paused(&env)? {
            return Err(ContractError::Paused);
        }
        let admin = storage::admin(&env)?;
        admin.require_auth();
        let old_wasm_hash =
            storage::current_wasm_hash(&env).unwrap_or_else(|| BytesN::from_array(&env, &[0; 32]));
        if old_wasm_hash == new_wasm_hash {
            return Err(ContractError::UpgradeNotAllowed);
        }

        env.deployer()
            .update_current_contract_wasm(new_wasm_hash.clone());
        storage::set_current_wasm_hash(&env, &new_wasm_hash);
        Upgraded {
            old_wasm_hash,
            new_wasm_hash,
        }
        .publish(&env);
        Ok(())
    }

    pub fn maintain_attestor(env: Env, attestor: Address) -> Result<(), ContractError> {
        storage::admin(&env)?.require_auth();
        storage::maintain_attestor(&env, &attestor)
    }

    pub fn maintain_evidence(env: Env, id: BytesN<32>) -> Result<(), ContractError> {
        storage::admin(&env)?.require_auth();
        storage::maintain_evidence(&env, &id)
    }

    pub fn maintain_supersession_chain(
        env: Env,
        first_id: BytesN<32>,
    ) -> Result<(), ContractError> {
        storage::admin(&env)?.require_auth();
        storage::maintain_supersession_chain(&env, &first_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use rampspec_shared_types::{InstanceKeyV1, NetworkKind, PersistentKeyV1};
    use soroban_sdk::{
        Address, Bytes, Vec, testutils::Address as _, testutils::Events as _,
        testutils::Ledger as _, testutils::storage::Instance as _,
        testutils::storage::Persistent as _,
    };

    const UPGRADE_TARGET_BASE64: &str = "AGFzbQEAAAABFARgAX4BfmACf34AYAJ+fgF+YAAAAg0CAWkBMAAAAWkBXwAAAwYFAQIDAwMFAwEAEAYZA38BQYCAwAALfwBBgIDAAAt/AEGAgMAACwcvBQZtZW1vcnkCAANhZGQAAwFfAAYKX19kYXRhX2VuZAMBC19faGVhcF9iYXNlAwIKjAIFXQIBfwF+AkACQCABp0H/AXEiAkHAAEYNAAJAIAJBBkYNAEIBIQNCg5CAgIABIQEMAgsgAUIIiCEBQgAhAwwBC0IAIQMgARCAgICAACEBCyAAIAE3AwggACADNwMAC5kBAQF/I4CAgIAAQSBrIgIkgICAgAAgAkEQaiAAEIKAgIAAAkACQCACKAIQDQAgAikDGCEAIAIgARCCgICAACACKQMApw0AIAAgAikDCHwiASAAVA0BAkACQCABQv//////////AFYNACABQgiGQgaEIQAMAQsgARCBgICAACEACyACQSBqJICAgIAAIAAPCwAACxCEgICAAAALCQAQhYCAgAAACwQAAAALAgALAEsOY29udHJhY3RzcGVjdjAAAAAAAAAAAAAAAANhZGQAAAAAAgAAAAAAAAABYQAAAAAAAAYAAAAAAAAAAWIAAAAAAAAGAAAAAQAAAAYAHhFjb250cmFjdGVudm1ldGF2MAAAAAAAAAAVAAAAAAB7DmNvbnRyYWN0bWV0YXYwAAAAAAAAAAVyc3ZlcgAAAAAAAAYxLjc0LjAAAAAAAAAAAAAIcnNzZGt2ZXIAAAA5MjEuMC4xLXByZXZpZXcuMSMxMTZjMzViYzllMDNmNGIxYjVlNjViNWVlODMxYWUwZjg2YWE5MmZkAAAA";

    fn setup() -> (Env, Address, Address) {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(EvidenceRegistry, ());
        let admin = Address::generate(&env);
        (env, contract_id, admin)
    }

    fn valid_input(env: &Env, publisher: &Address) -> EvidenceInput {
        EvidenceInput {
            publisher: publisher.clone(),
            report_hash: BytesN::from_array(env, &[11; 32]),
            target_hash: BytesN::from_array(env, &[12; 32]),
            suite_hash: BytesN::from_array(env, &[13; 32]),
            specs_hash: BytesN::from_array(env, &[14; 32]),
            artifact_root: BytesN::from_array(env, &[15; 32]),
            network: NetworkKind::Testnet,
            protocol_bitmap: 1,
            score_bps: 10_000,
            passed: 1,
            failed: 0,
            warnings: 0,
            skipped: 0,
        }
    }

    fn register_publisher(env: &Env, contract_id: &Address, admin: &Address) -> Address {
        let client = EvidenceRegistryClient::new(env, contract_id);
        client.initialize(admin, &SCHEMA_VERSION);
        let publisher = Address::generate(env);
        client.register_attestor(&publisher, &BytesN::from_array(env, &[9; 32]));
        publisher
    }

    fn supersession_chain_ttls(
        env: &Env,
        contract_id: &Address,
        first_id: &BytesN<32>,
        chain_length: u8,
    ) -> Vec<u32> {
        env.as_contract(contract_id, || {
            let mut ttls = Vec::new(env);
            let mut current_id = first_id.clone();
            for edge in 0..=chain_length {
                ttls.push_back(
                    env.storage()
                        .persistent()
                        .get_ttl(&PersistentKeyV1::Evidence(current_id.clone())),
                );
                if edge < chain_length {
                    ttls.push_back(
                        env.storage()
                            .persistent()
                            .get_ttl(&PersistentKeyV1::SupersededBy(current_id.clone())),
                    );
                    current_id = storage::superseded_by(env, &current_id).unwrap();
                }
            }
            ttls.push_back(env.storage().instance().get_ttl());
            ttls
        })
    }

    #[test]
    fn initializes_exactly_once() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        assert_eq!(client.schema_version(), SCHEMA_VERSION);
        assert_eq!(
            client.try_initialize(&admin, &SCHEMA_VERSION),
            Err(Ok(ContractError::AlreadyInitialized))
        );
    }

    #[test]
    fn rejects_an_unsupported_schema() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        assert_eq!(
            client.try_initialize(&admin, &(SCHEMA_VERSION + 1)),
            Err(Ok(ContractError::UpgradeNotAllowed))
        );
    }

    #[test]
    fn reads_require_initialization() {
        let (env, contract_id, _admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        assert_eq!(
            client.try_schema_version(),
            Err(Ok(ContractError::NotInitialized))
        );
    }

    #[test]
    fn registers_and_updates_an_attestor() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let attestor = Address::generate(&env);
        let first_hash = BytesN::from_array(&env, &[1; 32]);
        let second_hash = BytesN::from_array(&env, &[2; 32]);

        client.register_attestor(&attestor, &first_hash);
        let first = env.as_contract(&contract_id, || storage::attestor(&env, &attestor).unwrap());
        env.ledger()
            .set_sequence_number(first.registered_ledger + 1);
        client.register_attestor(&attestor, &second_hash);
        let updated = env.as_contract(&contract_id, || storage::attestor(&env, &attestor).unwrap());

        assert_eq!(updated.metadata_hash, second_hash);
        assert_eq!(updated.registered_ledger, first.registered_ledger);
        assert!(updated.updated_ledger > updated.registered_ledger);
        assert!(updated.enabled);
    }

    #[test]
    fn identical_enabled_attestor_registration_is_a_true_no_op() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let attestor = Address::generate(&env);
        let metadata_hash = BytesN::from_array(&env, &[1; 32]);
        client.register_attestor(&attestor, &metadata_hash);
        env.ledger().set_sequence_number(1_000);

        let (before, ttl_before) = env.as_contract(&contract_id, || {
            (
                storage::attestor(&env, &attestor).unwrap(),
                env.storage()
                    .persistent()
                    .get_ttl(&PersistentKeyV1::Attestor(attestor.clone())),
            )
        });
        client.register_attestor(&attestor, &metadata_hash);
        let (after, ttl_after) = env.as_contract(&contract_id, || {
            (
                storage::attestor(&env, &attestor).unwrap(),
                env.storage()
                    .persistent()
                    .get_ttl(&PersistentKeyV1::Attestor(attestor.clone())),
            )
        });

        assert_eq!(after, before);
        assert_eq!(ttl_after, ttl_before);
        assert_eq!(env.events().all().events().len(), 0);
    }

    #[test]
    fn rejects_an_empty_attestor_commitment() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let attestor = Address::generate(&env);
        let empty_hash = BytesN::from_array(&env, &[0; 32]);
        assert_eq!(
            client.try_register_attestor(&attestor, &empty_hash),
            Err(Ok(ContractError::InvalidHash))
        );
    }

    #[test]
    fn registration_requires_admin_auth() {
        let env = Env::default();
        let contract_id = env.register(EvidenceRegistry, ());
        let admin = Address::generate(&env);
        env.mock_all_auths();
        EvidenceRegistryClient::new(&env, &contract_id).initialize(&admin, &SCHEMA_VERSION);
        env.set_auths(&[]);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let attestor = Address::generate(&env);
        let metadata_hash = BytesN::from_array(&env, &[1; 32]);
        assert!(
            client
                .try_register_attestor(&attestor, &metadata_hash)
                .is_err()
        );
    }

    #[test]
    fn disables_and_reenables_an_attestor_without_losing_metadata() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let attestor = Address::generate(&env);
        let metadata_hash = BytesN::from_array(&env, &[3; 32]);
        client.register_attestor(&attestor, &metadata_hash);

        client.set_attestor_enabled(&attestor, &false);
        client.set_attestor_enabled(&attestor, &false);
        let disabled =
            env.as_contract(&contract_id, || storage::attestor(&env, &attestor).unwrap());
        assert!(!disabled.enabled);
        assert_eq!(disabled.metadata_hash, metadata_hash);

        client.set_attestor_enabled(&attestor, &true);
        let enabled = env.as_contract(&contract_id, || storage::attestor(&env, &attestor).unwrap());
        assert!(enabled.enabled);
        assert_eq!(enabled.metadata_hash, metadata_hash);
    }

    #[test]
    fn cannot_toggle_an_unknown_attestor() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let attestor = Address::generate(&env);
        assert_eq!(
            client.try_set_attestor_enabled(&attestor, &false),
            Err(Ok(ContractError::AttestorNotRegistered))
        );
    }

    #[test]
    fn toggling_requires_admin_auth() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let attestor = Address::generate(&env);
        let metadata_hash = BytesN::from_array(&env, &[4; 32]);
        client.register_attestor(&attestor, &metadata_hash);
        env.set_auths(&[]);
        assert!(client.try_set_attestor_enabled(&attestor, &false).is_err());
    }

    #[test]
    fn publishes_an_active_immutable_record() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let input = valid_input(&env, &publisher);
        let id = EvidenceRegistryClient::new(&env, &contract_id).publish_evidence(&input);
        assert_eq!(
            env.events()
                .all()
                .filter_by_contract(&contract_id)
                .events()
                .len(),
            1
        );
        let stored = env.as_contract(&contract_id, || storage::evidence(&env, &id).unwrap());

        assert_eq!(stored.id, id);
        assert_eq!(stored.publisher, publisher);
        assert_eq!(stored.report_hash, input.report_hash);
        assert_eq!(stored.status, EvidenceStatus::Active);
        assert_eq!(stored.supersedes, None);
    }

    #[test]
    fn publishing_requires_an_enabled_registered_attestor() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let missing = Address::generate(&env);
        assert_eq!(
            client.try_publish_evidence(&valid_input(&env, &missing)),
            Err(Ok(ContractError::AttestorNotRegistered))
        );

        client.register_attestor(&missing, &BytesN::from_array(&env, &[9; 32]));
        client.set_attestor_enabled(&missing, &false);
        assert_eq!(
            client.try_publish_evidence(&valid_input(&env, &missing)),
            Err(Ok(ContractError::AttestorDisabled))
        );
    }

    #[test]
    fn publishing_rejects_invalid_input_without_an_event() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let mut input = valid_input(&env, &publisher);
        input.score_bps = 10_001;
        assert_eq!(
            client.try_publish_evidence(&input),
            Err(Ok(ContractError::InvalidScore))
        );
        assert_eq!(env.events().all().events().len(), 0);
    }

    #[test]
    fn publishing_requires_publisher_auth() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        env.set_auths(&[]);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        assert!(
            client
                .try_publish_evidence(&valid_input(&env, &publisher))
                .is_err()
        );
    }

    #[test]
    fn duplicate_retries_preserve_the_original_record() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let input = valid_input(&env, &publisher);
        let id = client.publish_evidence(&input);

        for replacement_byte in 20..25 {
            let mut duplicate = input.clone();
            duplicate.target_hash = BytesN::from_array(&env, &[replacement_byte; 32]);
            assert_eq!(
                client.try_publish_evidence(&duplicate),
                Err(Ok(ContractError::EvidenceAlreadyExists))
            );
            assert_eq!(env.events().all().events().len(), 0);
        }

        let stored = env.as_contract(&contract_id, || storage::evidence(&env, &id).unwrap());
        let active = env.as_contract(&contract_id, || {
            storage::active_id(&env, &publisher, &input.report_hash, &input.network).unwrap()
        });
        assert_eq!(active, id);
        assert_eq!(stored.target_hash, input.target_hash);
    }

    #[test]
    fn reads_expose_active_and_absent_state_without_auth() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let id = client.publish_evidence(&valid_input(&env, &publisher));
        env.set_auths(&[]);

        assert_eq!(client.get_evidence(&id).unwrap().publisher, publisher);
        assert!(client.is_active(&id));
        assert!(client.get_attestor(&publisher).unwrap().enabled);
        let missing = BytesN::from_array(&env, &[99; 32]);
        assert_eq!(client.get_evidence(&missing), None);
        assert!(!client.is_active(&missing));
    }

    #[test]
    fn successful_reads_refresh_only_instance_ttl() {
        for read_kind in 0..4 {
            let (env, contract_id, admin) = setup();
            let publisher = register_publisher(&env, &contract_id, &admin);
            let client = EvidenceRegistryClient::new(&env, &contract_id);
            let id = client.publish_evidence(&valid_input(&env, &publisher));
            env.ledger().set_sequence_number(2_000_000);
            let before = env.as_contract(&contract_id, || {
                (
                    env.storage().instance().get_ttl(),
                    env.storage()
                        .persistent()
                        .get_ttl(&PersistentKeyV1::Evidence(id.clone())),
                    env.storage()
                        .persistent()
                        .get_ttl(&PersistentKeyV1::Attestor(publisher.clone())),
                )
            });
            assert!(before.0 < storage::INSTANCE_TTL_THRESHOLD);

            match read_kind {
                0 => assert_eq!(client.schema_version(), SCHEMA_VERSION),
                1 => assert!(client.get_evidence(&id).is_some()),
                2 => assert!(client.get_attestor(&publisher).is_some()),
                _ => assert!(client.is_active(&id)),
            }

            let after = env.as_contract(&contract_id, || {
                (
                    env.storage().instance().get_ttl(),
                    env.storage()
                        .persistent()
                        .get_ttl(&PersistentKeyV1::Evidence(id.clone())),
                    env.storage()
                        .persistent()
                        .get_ttl(&PersistentKeyV1::Attestor(publisher.clone())),
                )
            });
            assert!(after.0 >= storage::INSTANCE_TTL_TARGET - 1);
            assert_eq!((after.1, after.2), (before.1, before.2));
        }
    }

    #[test]
    fn missing_reads_do_not_extend_instance_ttl_or_create_state() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        env.ledger().set_sequence_number(2_000_000);
        let missing_id = BytesN::from_array(&env, &[99; 32]);
        let missing_attestor = Address::generate(&env);
        let before = env.as_contract(&contract_id, || env.storage().instance().get_ttl());

        assert_eq!(client.get_evidence(&missing_id), None);
        assert_eq!(client.get_attestor(&missing_attestor), None);
        assert!(!client.is_active(&missing_id));

        let after = env.as_contract(&contract_id, || env.storage().instance().get_ttl());
        assert_eq!(after, before);
        env.as_contract(&contract_id, || {
            assert_eq!(storage::evidence(&env, &missing_id), None);
            assert_eq!(storage::attestor(&env, &missing_attestor), None);
        });
    }

    #[test]
    fn reads_remain_available_for_disabled_attestors_while_paused() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let id = client.publish_evidence(&valid_input(&env, &publisher));
        client.set_attestor_enabled(&publisher, &false);
        env.as_contract(&contract_id, || {
            env.storage().instance().set(&InstanceKeyV1::Paused, &true);
        });
        env.set_auths(&[]);

        assert_eq!(
            client.get_evidence(&id).unwrap().status,
            EvidenceStatus::Active
        );
        assert!(!client.get_attestor(&publisher).unwrap().enabled);
        assert!(client.is_active(&id));
        assert_eq!(env.events().all().events().len(), 0);
    }

    #[test]
    fn publisher_and_admin_can_irreversibly_revoke() {
        for use_admin in [false, true] {
            let (env, contract_id, admin) = setup();
            let publisher = register_publisher(&env, &contract_id, &admin);
            let client = EvidenceRegistryClient::new(&env, &contract_id);
            let input = valid_input(&env, &publisher);
            let id = client.publish_evidence(&input);
            let revoker = if use_admin {
                admin.clone()
            } else {
                publisher.clone()
            };
            let reason = BytesN::from_array(&env, &[31; 32]);
            client.revoke_evidence(&id, &reason, &revoker);

            assert!(!client.is_active(&id));
            assert_eq!(
                client.get_evidence(&id).unwrap().status,
                EvidenceStatus::Revoked
            );
            assert_eq!(
                client.try_revoke_evidence(&id, &reason, &revoker),
                Err(Ok(ContractError::EvidenceNotActive))
            );
            assert_eq!(
                env.as_contract(&contract_id, || storage::active_id(
                    &env,
                    &input.publisher,
                    &input.report_hash,
                    &input.network,
                )),
                None
            );
            assert_eq!(
                client.try_publish_evidence(&input),
                Err(Ok(ContractError::EvidenceAlreadyExists))
            );
        }
    }

    #[test]
    fn revocation_preserves_a_conflicting_active_index() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let input = valid_input(&env, &publisher);
        let id = client.publish_evidence(&input);
        let conflicting_id = BytesN::from_array(&env, &[88; 32]);
        env.as_contract(&contract_id, || {
            storage::set_active_id(
                &env,
                &input.publisher,
                &input.report_hash,
                &input.network,
                &conflicting_id,
            );
        });

        client.revoke_evidence(&id, &BytesN::from_array(&env, &[31; 32]), &publisher);

        assert_eq!(
            env.as_contract(&contract_id, || storage::active_id(
                &env,
                &input.publisher,
                &input.report_hash,
                &input.network,
            )),
            Some(conflicting_id)
        );
        assert_eq!(
            client.get_evidence(&id).unwrap().status,
            EvidenceStatus::Revoked
        );
    }

    #[test]
    fn revocation_rejects_missing_invalid_and_unauthorized_requests() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let id = client.publish_evidence(&valid_input(&env, &publisher));
        let reason = BytesN::from_array(&env, &[31; 32]);
        let stranger = Address::generate(&env);
        assert_eq!(
            client.try_revoke_evidence(&BytesN::from_array(&env, &[90; 32]), &reason, &admin),
            Err(Ok(ContractError::EvidenceNotFound))
        );
        assert_eq!(
            client.try_revoke_evidence(&id, &BytesN::from_array(&env, &[0; 32]), &admin),
            Err(Ok(ContractError::InvalidHash))
        );
        assert_eq!(
            client.try_revoke_evidence(&id, &reason, &stranger),
            Err(Ok(ContractError::Unauthorized))
        );
        assert!(client.is_active(&id));
    }

    #[test]
    fn superseded_evidence_cannot_be_revoked_again() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let id = client.publish_evidence(&valid_input(&env, &publisher));
        env.as_contract(&contract_id, || {
            let mut record = storage::evidence(&env, &id).unwrap();
            record.status = EvidenceStatus::Superseded;
            storage::set_evidence(&env, &record);
        });
        assert_eq!(
            client.try_revoke_evidence(&id, &BytesN::from_array(&env, &[31; 32]), &publisher),
            Err(Ok(ContractError::EvidenceNotActive))
        );
    }

    #[test]
    fn supersession_atomically_links_old_and_new_records() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let old_id = client.publish_evidence(&valid_input(&env, &publisher));
        let mut replacement = valid_input(&env, &publisher);
        replacement.report_hash = BytesN::from_array(&env, &[42; 32]);
        let new_id = client.supersede_evidence(&old_id, &replacement, &publisher);

        assert_eq!(
            client.get_evidence(&old_id).unwrap().status,
            EvidenceStatus::Superseded
        );
        let new_record = client.get_evidence(&new_id).unwrap();
        assert_eq!(new_record.status, EvidenceStatus::Active);
        assert_eq!(new_record.supersedes, Some(old_id.clone()));
        assert_eq!(
            env.as_contract(&contract_id, || storage::superseded_by(&env, &old_id)),
            Some(new_id)
        );
    }

    #[test]
    fn supersession_commits_one_indexer_event_after_state_for_each_authorizer() {
        for use_admin in [false, true] {
            let (env, contract_id, admin) = setup();
            let publisher = register_publisher(&env, &contract_id, &admin);
            let client = EvidenceRegistryClient::new(&env, &contract_id);
            let original = valid_input(&env, &publisher);
            let old_id = client.publish_evidence(&original);
            let mut replacement = valid_input(&env, &publisher);
            replacement.report_hash = BytesN::from_array(&env, &[49; 32]);
            let authorizer = if use_admin {
                admin.clone()
            } else {
                publisher.clone()
            };

            let new_id = client.supersede_evidence(&old_id, &replacement, &authorizer);
            assert_eq!(env.events().all().events().len(), 1);
            let state = env.as_contract(&contract_id, || {
                (
                    storage::evidence(&env, &old_id).unwrap(),
                    storage::evidence(&env, &new_id).unwrap(),
                    storage::active_id(
                        &env,
                        &original.publisher,
                        &original.report_hash,
                        &original.network,
                    ),
                    storage::active_id(
                        &env,
                        &replacement.publisher,
                        &replacement.report_hash,
                        &replacement.network,
                    ),
                    storage::superseded_by(&env, &old_id),
                )
            });
            assert_eq!(state.0.status, EvidenceStatus::Superseded);
            assert_eq!(state.1.status, EvidenceStatus::Active);
            assert_eq!(state.2, None);
            assert_eq!(state.3, Some(new_id.clone()));
            assert_eq!(state.4, Some(new_id));
        }
    }

    #[test]
    fn supersession_rejects_invalid_ownership_state_and_duplicates() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let old_id = client.publish_evidence(&valid_input(&env, &publisher));
        let mut replacement = valid_input(&env, &publisher);
        replacement.report_hash = BytesN::from_array(&env, &[43; 32]);
        let stranger = Address::generate(&env);
        assert_eq!(
            client.try_supersede_evidence(&old_id, &replacement, &stranger),
            Err(Ok(ContractError::Unauthorized))
        );
        assert!(client.is_active(&old_id));
        assert_eq!(env.events().all().events().len(), 0);

        let duplicate_id = client.publish_evidence(&replacement);
        assert_eq!(
            client.try_supersede_evidence(&old_id, &replacement, &publisher),
            Err(Ok(ContractError::EvidenceAlreadyExists))
        );
        assert!(client.is_active(&old_id));
        assert!(client.is_active(&duplicate_id));
        assert_eq!(
            env.as_contract(&contract_id, || storage::superseded_by(&env, &old_id)),
            None
        );
        assert_eq!(env.events().all().events().len(), 0);

        client.revoke_evidence(&old_id, &BytesN::from_array(&env, &[31; 32]), &publisher);
        let mut another = replacement;
        another.report_hash = BytesN::from_array(&env, &[44; 32]);
        assert_eq!(
            client.try_supersede_evidence(&old_id, &another, &publisher),
            Err(Ok(ContractError::EvidenceNotActive))
        );
    }

    #[test]
    fn only_admin_may_move_a_chain_to_another_attestor() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let old_id = client.publish_evidence(&valid_input(&env, &publisher));
        let second_attestor = Address::generate(&env);
        client.register_attestor(&second_attestor, &BytesN::from_array(&env, &[8; 32]));
        let mut replacement = valid_input(&env, &second_attestor);
        replacement.report_hash = BytesN::from_array(&env, &[45; 32]);

        assert_eq!(
            client.try_supersede_evidence(&old_id, &replacement, &publisher),
            Err(Ok(ContractError::InvalidSupersession))
        );
        let new_id = client.supersede_evidence(&old_id, &replacement, &admin);
        assert_eq!(
            client.get_evidence(&new_id).unwrap().publisher,
            second_attestor
        );
    }

    #[test]
    fn rejects_existing_reverse_and_overlong_supersession_links() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let old_id = client.publish_evidence(&valid_input(&env, &publisher));
        let mut replacement = valid_input(&env, &publisher);
        replacement.report_hash = BytesN::from_array(&env, &[46; 32]);
        let new_id = evidence_id::derive(
            &env,
            &replacement.publisher,
            &replacement.report_hash,
            &replacement.network,
        );
        env.as_contract(&contract_id, || {
            storage::set_superseded_by(&env, &new_id, &old_id);
        });
        let old_before = client.get_evidence(&old_id).unwrap();
        let old_ttl_before = env.as_contract(&contract_id, || {
            env.storage()
                .persistent()
                .get_ttl(&PersistentKeyV1::Evidence(old_id.clone()))
        });
        assert_eq!(
            client.try_supersede_evidence(&old_id, &replacement, &publisher),
            Err(Ok(ContractError::InvalidSupersession))
        );
        assert_eq!(client.get_evidence(&old_id), Some(old_before));
        assert_eq!(client.get_evidence(&new_id), None);
        assert_eq!(
            env.as_contract(&contract_id, || storage::superseded_by(&env, &new_id)),
            Some(old_id.clone())
        );
        assert_eq!(
            env.as_contract(&contract_id, || {
                env.storage()
                    .persistent()
                    .get_ttl(&PersistentKeyV1::Evidence(old_id.clone()))
            }),
            old_ttl_before
        );
        assert_eq!(env.events().all().events().len(), 0);

        env.as_contract(&contract_id, || {
            let mut cursor = new_id.clone();
            for byte in 100..126 {
                let next = BytesN::from_array(&env, &[byte; 32]);
                storage::set_superseded_by(&env, &cursor, &next);
                cursor = next;
            }
        });
        assert_eq!(
            client.try_supersede_evidence(&old_id, &replacement, &publisher),
            Err(Ok(ContractError::InvalidSupersession))
        );
        assert!(client.is_active(&old_id));
    }

    #[test]
    fn supersession_chain_limit_accepts_23_and_24_links_but_rejects_25() {
        for link_count in [23_u8, 24] {
            let (env, contract_id, admin) = setup();
            let publisher = register_publisher(&env, &contract_id, &admin);
            let client = EvidenceRegistryClient::new(&env, &contract_id);
            let old_id = client.publish_evidence(&valid_input(&env, &publisher));
            let mut replacement = valid_input(&env, &publisher);
            replacement.report_hash = BytesN::from_array(&env, &[50; 32]);
            let new_id = evidence_id::derive(
                &env,
                &replacement.publisher,
                &replacement.report_hash,
                &replacement.network,
            );
            env.as_contract(&contract_id, || {
                let mut cursor = new_id.clone();
                for marker in 1..=link_count {
                    let next = BytesN::from_array(&env, &[100 + marker; 32]);
                    storage::set_superseded_by(&env, &cursor, &next);
                    cursor = next;
                }
            });

            assert_eq!(
                client.supersede_evidence(&old_id, &replacement, &publisher),
                new_id
            );
        }

        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let original = valid_input(&env, &publisher);
        let old_id = client.publish_evidence(&original);
        let mut replacement = valid_input(&env, &publisher);
        replacement.report_hash = BytesN::from_array(&env, &[51; 32]);
        let new_id = evidence_id::derive(
            &env,
            &replacement.publisher,
            &replacement.report_hash,
            &replacement.network,
        );
        let (old_before, old_ttl_before, active_before, links_before) =
            env.as_contract(&contract_id, || {
                let mut cursor = new_id.clone();
                let mut links = soroban_sdk::Vec::new(&env);
                for marker in 1..=25_u8 {
                    let next = BytesN::from_array(&env, &[100 + marker; 32]);
                    storage::set_superseded_by(&env, &cursor, &next);
                    links.push_back((cursor, next.clone()));
                    cursor = next;
                }
                (
                    storage::evidence(&env, &old_id).unwrap(),
                    env.storage().persistent().get_ttl(
                        &rampspec_shared_types::PersistentKeyV1::Evidence(old_id.clone()),
                    ),
                    storage::active_id(
                        &env,
                        &original.publisher,
                        &original.report_hash,
                        &original.network,
                    ),
                    links,
                )
            });

        assert_eq!(
            client.try_supersede_evidence(&old_id, &replacement, &publisher),
            Err(Ok(ContractError::InvalidSupersession))
        );
        env.as_contract(&contract_id, || {
            assert_eq!(storage::evidence(&env, &old_id), Some(old_before));
            assert_eq!(storage::evidence(&env, &new_id), None);
            assert_eq!(
                storage::active_id(
                    &env,
                    &original.publisher,
                    &original.report_hash,
                    &original.network,
                ),
                active_before
            );
            assert_eq!(
                env.storage()
                    .persistent()
                    .get_ttl(&rampspec_shared_types::PersistentKeyV1::Evidence(old_id)),
                old_ttl_before
            );
            for (source, target) in links_before {
                assert_eq!(storage::superseded_by(&env, &source), Some(target));
            }
        });
        assert_eq!(env.events().all().events().len(), 0);
    }

    #[test]
    fn rejects_a_second_forward_link_even_if_source_state_is_corrupt() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let old_id = client.publish_evidence(&valid_input(&env, &publisher));
        env.as_contract(&contract_id, || {
            storage::set_superseded_by(&env, &old_id, &BytesN::from_array(&env, &[88; 32]));
        });
        let mut replacement = valid_input(&env, &publisher);
        replacement.report_hash = BytesN::from_array(&env, &[47; 32]);
        assert_eq!(
            client.try_supersede_evidence(&old_id, &replacement, &publisher),
            Err(Ok(ContractError::InvalidSupersession))
        );
    }

    #[test]
    fn pause_blocks_new_publication_and_replacement_but_not_reads_or_revocation() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let old_id = client.publish_evidence(&valid_input(&env, &publisher));
        client.set_paused(&true);

        let mut replacement = valid_input(&env, &publisher);
        replacement.report_hash = BytesN::from_array(&env, &[48; 32]);
        assert_eq!(
            client.try_publish_evidence(&replacement),
            Err(Ok(ContractError::Paused))
        );
        assert_eq!(
            client.try_supersede_evidence(&old_id, &replacement, &publisher),
            Err(Ok(ContractError::Paused))
        );
        assert!(client.get_evidence(&old_id).is_some());
        let stranger = Address::generate(&env);
        assert_eq!(
            client.try_revoke_evidence(&old_id, &BytesN::from_array(&env, &[31; 32]), &stranger),
            Err(Ok(ContractError::Unauthorized))
        );
        assert!(client.is_active(&old_id));
        assert_eq!(env.events().all().events().len(), 0);
        client.revoke_evidence(&old_id, &BytesN::from_array(&env, &[31; 32]), &publisher);
        assert!(!client.is_active(&old_id));
    }

    #[test]
    fn pause_changes_are_admin_only_and_idempotent() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        client.set_paused(&true);
        assert_eq!(env.events().all().events().len(), 1);
        client.set_paused(&true);
        assert_eq!(env.events().all().events().len(), 0);
        client.set_paused(&false);
        assert_eq!(env.events().all().events().len(), 1);

        env.set_auths(&[]);
        assert!(client.try_set_paused(&true).is_err());
    }

    #[test]
    fn administrator_transfer_requires_proposal_and_acceptance() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let first_candidate = Address::generate(&env);
        let final_candidate = Address::generate(&env);
        client.propose_admin(&first_candidate);
        client.propose_admin(&final_candidate);
        assert_eq!(
            env.as_contract(&contract_id, || storage::pending_admin(&env)),
            Some(final_candidate.clone())
        );
        client.accept_admin();
        assert_eq!(
            env.as_contract(&contract_id, || storage::admin(&env).unwrap()),
            final_candidate
        );
        assert_eq!(
            env.as_contract(&contract_id, || storage::pending_admin(&env)),
            None
        );
        assert_eq!(
            client.try_accept_admin(),
            Err(Ok(ContractError::AdminProposalMissing))
        );
    }

    #[test]
    fn current_admin_can_cancel_a_pending_transfer() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let candidate = Address::generate(&env);
        client.propose_admin(&candidate);

        client.cancel_admin_transfer();

        assert_eq!(env.events().all().events().len(), 1);
        env.as_contract(&contract_id, || {
            assert_eq!(storage::admin(&env), Ok(admin));
            assert_eq!(storage::pending_admin(&env), None);
        });
        assert_eq!(
            client.try_accept_admin(),
            Err(Ok(ContractError::AdminProposalMissing))
        );
    }

    #[test]
    fn rejected_admin_cancellation_preserves_state_ttl_and_events() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let ttl_before = env.as_contract(&contract_id, || env.storage().instance().get_ttl());
        assert_eq!(
            client.try_cancel_admin_transfer(),
            Err(Ok(ContractError::AdminProposalMissing))
        );
        assert_eq!(env.events().all().events().len(), 0);
        assert_eq!(
            env.as_contract(&contract_id, || env.storage().instance().get_ttl()),
            ttl_before
        );

        let candidate = Address::generate(&env);
        client.propose_admin(&candidate);
        let before = env.as_contract(&contract_id, || {
            (
                storage::pending_admin(&env),
                env.storage().instance().get_ttl(),
            )
        });
        env.set_auths(&[]);
        assert!(client.try_cancel_admin_transfer().is_err());
        assert_eq!(env.events().all().events().len(), 0);
        assert_eq!(
            env.as_contract(&contract_id, || {
                (
                    storage::pending_admin(&env),
                    env.storage().instance().get_ttl(),
                )
            }),
            before
        );
    }

    #[test]
    fn admin_proposal_rejects_self_and_requires_current_admin_auth() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        assert_eq!(
            client.try_propose_admin(&admin),
            Err(Ok(ContractError::Unauthorized))
        );
        env.set_auths(&[]);
        assert!(client.try_propose_admin(&Address::generate(&env)).is_err());
    }

    #[test]
    fn pending_admin_must_authorize_acceptance() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        client.propose_admin(&Address::generate(&env));
        env.set_auths(&[]);
        assert!(client.try_accept_admin().is_err());
        assert_eq!(
            env.as_contract(&contract_id, || storage::admin(&env).unwrap()),
            admin
        );
    }

    #[test]
    fn authorized_upgrade_replaces_code_and_preserves_storage() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let evidence_id = client.publish_evidence(&valid_input(&env, &publisher));
        let wasm = STANDARD.decode(UPGRADE_TARGET_BASE64).unwrap();
        let new_hash = env
            .deployer()
            .upload_contract_wasm(Bytes::from_slice(&env, &wasm));

        client.upgrade(&new_hash);
        let (stored_hash, stored_record) = env.as_contract(&contract_id, || {
            (
                storage::current_wasm_hash(&env).unwrap(),
                storage::evidence(&env, &evidence_id).unwrap(),
            )
        });
        assert_eq!(stored_hash, new_hash);
        assert_eq!(stored_record.publisher, publisher);
    }

    #[test]
    fn upgrade_rejects_invalid_repeated_paused_and_unauthorized_calls() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let hash = BytesN::from_array(&env, &[61; 32]);
        assert_eq!(
            client.try_upgrade(&BytesN::from_array(&env, &[0; 32])),
            Err(Ok(ContractError::InvalidHash))
        );
        env.as_contract(&contract_id, || storage::set_current_wasm_hash(&env, &hash));
        assert_eq!(
            client.try_upgrade(&hash),
            Err(Ok(ContractError::UpgradeNotAllowed))
        );
        client.set_paused(&true);
        assert_eq!(client.try_upgrade(&hash), Err(Ok(ContractError::Paused)));
        client.set_paused(&false);
        env.set_auths(&[]);
        assert!(
            client
                .try_upgrade(&BytesN::from_array(&env, &[62; 32]))
                .is_err()
        );
    }

    #[test]
    fn maintenance_refreshes_near_expiry_entries() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let id = client.publish_evidence(&valid_input(&env, &publisher));
        let initial_ttl = env.as_contract(&contract_id, || {
            env.storage()
                .persistent()
                .get_ttl(&PersistentKeyV1::Evidence(id.clone()))
        });
        assert!(initial_ttl >= storage::PERSISTENT_TTL_TARGET - 1);

        env.ledger().set_sequence_number(1_500_000);
        env.as_contract(&contract_id, || storage::set_paused(&env, false));
        env.ledger().set_sequence_number(2_600_000);
        let near_expiry = env.as_contract(&contract_id, || {
            env.storage()
                .persistent()
                .get_ttl(&PersistentKeyV1::Evidence(id.clone()))
        });
        assert!(near_expiry < storage::PERSISTENT_TTL_THRESHOLD);

        client.maintain_evidence(&id);
        client.maintain_attestor(&publisher);
        let refreshed = env.as_contract(&contract_id, || {
            (
                env.storage()
                    .persistent()
                    .get_ttl(&PersistentKeyV1::Evidence(id.clone())),
                env.storage().instance().get_ttl(),
            )
        });
        assert!(refreshed.0 >= storage::PERSISTENT_TTL_TARGET - 1);
        assert!(refreshed.1 >= storage::INSTANCE_TTL_TARGET - 1);
    }

    #[test]
    fn maintenance_refreshes_revoked_evidence_without_recreating_active_index() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let evidence_input = valid_input(&env, &publisher);
        let id = client.publish_evidence(&evidence_input);
        let reason = BytesN::from_array(&env, &[31; 32]);
        client.revoke_evidence(&id, &reason, &publisher);

        let record = client.get_evidence(&id).unwrap();
        assert_eq!(record.status, EvidenceStatus::Revoked);
        env.as_contract(&contract_id, || {
            storage::remove_active_id(
                &env,
                &record.publisher,
                &record.report_hash,
                &record.network,
            );
        });

        env.ledger().set_sequence_number(1_500_000);
        env.as_contract(&contract_id, || storage::set_paused(&env, false));
        env.ledger().set_sequence_number(2_600_000);
        let before = env.as_contract(&contract_id, || {
            env.storage()
                .persistent()
                .get_ttl(&PersistentKeyV1::Evidence(id.clone()))
        });
        assert!(before < storage::PERSISTENT_TTL_THRESHOLD);
        let event_count = env.events().all().events().len();

        client.maintain_evidence(&id);

        let (refreshed_ttl, stored_record, active_id) = env.as_contract(&contract_id, || {
            (
                env.storage()
                    .persistent()
                    .get_ttl(&PersistentKeyV1::Evidence(id.clone())),
                storage::evidence(&env, &id).unwrap(),
                storage::active_id(
                    &env,
                    &record.publisher,
                    &record.report_hash,
                    &record.network,
                ),
            )
        });
        assert!(refreshed_ttl >= storage::PERSISTENT_TTL_TARGET - 1);
        assert_eq!(stored_record.status, EvidenceStatus::Revoked);
        assert_eq!(active_id, None);
        assert_eq!(env.events().all().events().len(), event_count);
    }

    #[test]
    fn revoked_evidence_maintenance_requires_admin_auth_without_effects() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let id = client.publish_evidence(&valid_input(&env, &publisher));
        client.revoke_evidence(&id, &BytesN::from_array(&env, &[32; 32]), &publisher);
        let before_ttl = env.as_contract(&contract_id, || {
            env.storage()
                .persistent()
                .get_ttl(&PersistentKeyV1::Evidence(id.clone()))
        });
        let before_record = client.get_evidence(&id).unwrap();
        let event_count = env.events().all().events().len();
        env.set_auths(&[]);

        assert!(client.try_maintain_evidence(&id).is_err());
        assert_eq!(
            env.as_contract(&contract_id, || {
                env.storage()
                    .persistent()
                    .get_ttl(&PersistentKeyV1::Evidence(id.clone()))
            }),
            before_ttl
        );
        assert_eq!(client.get_evidence(&id), Some(before_record));
        assert_eq!(env.events().all().events().len(), event_count);
    }

    #[test]
    fn maintenance_cannot_restore_an_expired_revocation_record() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let evidence_input = valid_input(&env, &publisher);
        let id = client.publish_evidence(&evidence_input);
        client.revoke_evidence(&id, &BytesN::from_array(&env, &[33; 32]), &publisher);
        env.as_contract(&contract_id, || {
            storage::remove_active_id(
                &env,
                &publisher,
                &evidence_input.report_hash,
                &evidence_input.network,
            );
            env.storage()
                .persistent()
                .remove(&PersistentKeyV1::Evidence(id.clone()));
        });
        let instance_ttl = env.as_contract(&contract_id, || env.storage().instance().get_ttl());
        let event_count = env.events().all().events().len();

        assert_eq!(client.get_evidence(&id), None);
        assert_eq!(
            client.try_maintain_evidence(&id),
            Err(Ok(ContractError::EvidenceNotFound))
        );
        assert_eq!(
            env.as_contract(&contract_id, || env.storage().instance().get_ttl()),
            instance_ttl
        );
        assert_eq!(env.events().all().events().len(), event_count);
    }

    #[test]
    fn maintenance_repairs_missing_active_indexes_idempotently() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let input = valid_input(&env, &publisher);
        let id = client.publish_evidence(&input);
        let record_before = env.as_contract(&contract_id, || {
            storage::remove_active_id(&env, &input.publisher, &input.report_hash, &input.network);
            storage::evidence(&env, &id).unwrap()
        });

        client.maintain_evidence(&id);
        assert_eq!(env.events().all().events().len(), 0);
        env.as_contract(&contract_id, || {
            assert_eq!(storage::evidence(&env, &id), Some(record_before.clone()));
            assert_eq!(
                storage::active_id(&env, &input.publisher, &input.report_hash, &input.network,),
                Some(id.clone())
            );
        });

        client.maintain_evidence(&id);
        assert_eq!(env.events().all().events().len(), 0);
        assert_eq!(client.get_evidence(&id), Some(record_before));
    }

    #[test]
    fn maintenance_rejects_conflicting_indexes_before_ttl_changes() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let input = valid_input(&env, &publisher);
        let id = client.publish_evidence(&input);
        let conflicting_id = BytesN::from_array(&env, &[87; 32]);
        let before = env.as_contract(&contract_id, || {
            storage::set_active_id(
                &env,
                &input.publisher,
                &input.report_hash,
                &input.network,
                &conflicting_id,
            );
            (
                storage::evidence(&env, &id).unwrap(),
                env.storage()
                    .persistent()
                    .get_ttl(&PersistentKeyV1::Evidence(id.clone())),
                env.storage().instance().get_ttl(),
            )
        });

        assert_eq!(
            client.try_maintain_evidence(&id),
            Err(Ok(ContractError::EvidenceAlreadyExists))
        );
        assert_eq!(env.events().all().events().len(), 0);
        env.as_contract(&contract_id, || {
            assert_eq!(storage::evidence(&env, &id), Some(before.0));
            assert_eq!(
                storage::active_id(&env, &input.publisher, &input.report_hash, &input.network,),
                Some(conflicting_id)
            );
            assert_eq!(
                (
                    env.storage()
                        .persistent()
                        .get_ttl(&PersistentKeyV1::Evidence(id)),
                    env.storage().instance().get_ttl(),
                ),
                (before.1, before.2)
            );
        });
    }

    #[test]
    fn maintenance_rejects_missing_and_archived_entries() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let id = client.publish_evidence(&valid_input(&env, &publisher));
        let missing = BytesN::from_array(&env, &[93; 32]);
        assert_eq!(
            client.try_maintain_evidence(&missing),
            Err(Ok(ContractError::EvidenceNotFound))
        );
        assert_eq!(
            client.try_maintain_supersession_chain(&id),
            Err(Ok(ContractError::InvalidSupersession))
        );
        assert_eq!(
            client.try_maintain_attestor(&Address::generate(&env)),
            Err(Ok(ContractError::AttestorNotRegistered))
        );

        env.as_contract(&contract_id, || {
            env.storage()
                .persistent()
                .remove(&PersistentKeyV1::Evidence(id.clone()));
        });
        assert_eq!(client.get_evidence(&id), None);
        assert_eq!(
            client.try_maintain_evidence(&id),
            Err(Ok(ContractError::EvidenceNotFound))
        );
    }

    // ── Admin proposal expiry ────────────────────────────────────────────────

    #[test]
    fn proposal_stores_deadline_and_active_acceptance_succeeds() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let candidate = Address::generate(&env);

        env.ledger().set_sequence_number(1_000);
        client.propose_admin(&candidate);

        let deadline = env.as_contract(&contract_id, || {
            storage::pending_admin_deadline(&env).unwrap()
        });
        assert_eq!(deadline, 1_000 + storage::ADMIN_PROPOSAL_TTL_LEDGERS);

        // Accept one ledger before expiry (still valid).
        env.ledger().set_sequence_number(deadline - 1);
        client.accept_admin();
        assert_eq!(
            env.as_contract(&contract_id, || storage::admin(&env).unwrap()),
            candidate
        );
        assert_eq!(
            env.as_contract(&contract_id, || storage::pending_admin_deadline(&env)),
            None
        );
    }

    #[test]
    fn acceptance_at_exact_deadline_ledger_still_succeeds() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let candidate = Address::generate(&env);

        env.ledger().set_sequence_number(500);
        client.propose_admin(&candidate);
        let deadline = 500 + storage::ADMIN_PROPOSAL_TTL_LEDGERS;

        // Accept on the exact deadline ledger (sequence == deadline, not >, so valid).
        env.ledger().set_sequence_number(deadline);
        client.accept_admin();
        assert_eq!(
            env.as_contract(&contract_id, || storage::admin(&env).unwrap()),
            candidate
        );
    }

    #[test]
    fn expired_proposal_cannot_be_accepted_and_produces_no_state_or_event_change() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let candidate = Address::generate(&env);

        env.ledger().set_sequence_number(100);
        client.propose_admin(&candidate);
        let deadline = 100 + storage::ADMIN_PROPOSAL_TTL_LEDGERS;

        let state_before = env.as_contract(&contract_id, || {
            (
                storage::admin(&env).unwrap(),
                storage::pending_admin(&env),
                storage::pending_admin_deadline(&env),
                env.storage().instance().get_ttl(),
            )
        });

        // Advance one ledger past the deadline.
        env.ledger().set_sequence_number(deadline + 1);

        assert_eq!(
            client.try_accept_admin(),
            Err(Ok(ContractError::AdminProposalExpired))
        );
        assert_eq!(env.events().all().events().len(), 0);

        let state_after = env.as_contract(&contract_id, || {
            (
                storage::admin(&env).unwrap(),
                storage::pending_admin(&env),
                storage::pending_admin_deadline(&env),
                env.storage().instance().get_ttl(),
            )
        });
        // Admin unchanged; pending proposal slot unchanged (caller must cancel or repropose).
        assert_eq!(state_after.0, state_before.0);
        assert_eq!(state_after.1, state_before.1);
        assert_eq!(state_after.2, state_before.2);
    }

    #[test]
    fn accepting_a_proposal_with_no_deadline_key_returns_missing() {
        // Simulates a stale proposal written before this feature was deployed.
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let candidate = Address::generate(&env);
        // Write pending admin without a deadline (legacy path simulation).
        env.as_contract(&contract_id, || {
            storage::set_pending_admin(&env, &candidate);
            env.storage()
                .instance()
                .remove(&InstanceKeyV1::PendingAdminDeadline);
        });

        assert_eq!(
            client.try_accept_admin(),
            Err(Ok(ContractError::AdminProposalMissing))
        );
        assert_eq!(env.events().all().events().len(), 0);
    }

    #[test]
    fn reproposal_resets_deadline_and_expired_original_cannot_be_accepted() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let first = Address::generate(&env);
        let second = Address::generate(&env);

        env.ledger().set_sequence_number(0);
        client.propose_admin(&first);
        let first_deadline = storage::ADMIN_PROPOSAL_TTL_LEDGERS;

        // Let the first proposal expire then issue a fresh proposal.
        env.ledger().set_sequence_number(first_deadline + 1);
        client.propose_admin(&second);

        let new_deadline = env.as_contract(&contract_id, || {
            storage::pending_admin_deadline(&env).unwrap()
        });
        assert_eq!(
            new_deadline,
            first_deadline + 1 + storage::ADMIN_PROPOSAL_TTL_LEDGERS
        );

        // `first` can no longer accept because the proposal slot now names `second`.
        assert_eq!(
            env.as_contract(&contract_id, || storage::pending_admin(&env)),
            Some(second.clone())
        );
        // `second` can accept (within window).
        client.accept_admin();
        assert_eq!(
            env.as_contract(&contract_id, || storage::admin(&env).unwrap()),
            second
        );
    }

    #[test]
    fn cancellation_clears_deadline_and_expired_slot_cannot_be_accepted() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let candidate = Address::generate(&env);

        env.ledger().set_sequence_number(0);
        client.propose_admin(&candidate);

        client.cancel_admin_transfer();

        env.as_contract(&contract_id, || {
            assert_eq!(storage::pending_admin(&env), None);
            assert_eq!(storage::pending_admin_deadline(&env), None);
        });
        assert_eq!(
            client.try_accept_admin(),
            Err(Ok(ContractError::AdminProposalMissing))
        );
    }

    #[test]
    fn expiry_check_does_not_affect_pause_revoke_or_upgrade_paths() {
        // Confirm that expiry of an admin proposal does not block other admin
        // operations that do not go through accept_admin.
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let id = client.publish_evidence(&valid_input(&env, &publisher));

        env.ledger().set_sequence_number(0);
        let candidate = Address::generate(&env);
        client.propose_admin(&candidate);
        let deadline = storage::ADMIN_PROPOSAL_TTL_LEDGERS;

        // Let the proposal expire.
        env.ledger().set_sequence_number(deadline + 1);
        env.as_contract(&contract_id, || storage::set_paused(&env, false));

        // Admin can still pause, revoke, and cancel even with an expired proposal.
        client.set_paused(&true);
        client.revoke_evidence(&id, &BytesN::from_array(&env, &[31; 32]), &admin);
        client.set_paused(&false);
        client.cancel_admin_transfer();

        assert_eq!(
            env.as_contract(&contract_id, || storage::pending_admin(&env)),
            None
        );
    }

    #[test]
    fn maintenance_rejects_incomplete_supersession_chain_without_effects() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let old_id = client.publish_evidence(&valid_input(&env, &publisher));
        let mut replacement = valid_input(&env, &publisher);
        replacement.report_hash = BytesN::from_array(&env, &[21; 32]);
        let new_id = client.supersede_evidence(&old_id, &replacement, &publisher);
        let new_record = client.get_evidence(&new_id).unwrap();

        env.as_contract(&contract_id, || {
            env.storage()
                .persistent()
                .remove(&PersistentKeyV1::Evidence(new_id.clone()));
        });
        env.ledger()
            .set_sequence_number(env.ledger().sequence() + 1_000);
        let before = env.as_contract(&contract_id, || {
            (
                env.storage()
                    .persistent()
                    .get_ttl(&PersistentKeyV1::Evidence(old_id.clone())),
                env.storage()
                    .persistent()
                    .get_ttl(&PersistentKeyV1::SupersededBy(old_id.clone())),
                env.storage().instance().get_ttl(),
            )
        });
        let event_count = env.events().all().events().len();

        assert_eq!(
            client.try_maintain_supersession_chain(&old_id),
            Err(Ok(ContractError::EvidenceNotFound))
        );
        assert_eq!(
            env.as_contract(&contract_id, || {
                (
                    env.storage()
                        .persistent()
                        .get_ttl(&PersistentKeyV1::Evidence(old_id.clone())),
                    env.storage()
                        .persistent()
                        .get_ttl(&PersistentKeyV1::SupersededBy(old_id.clone())),
                    env.storage().instance().get_ttl(),
                )
            }),
            before
        );
        assert_eq!(env.events().all().events().len(), event_count);

        let mut corrupted_record = new_record;
        corrupted_record.supersedes = None;
        env.as_contract(&contract_id, || {
            storage::set_evidence(&env, &corrupted_record);
        });
        let before = supersession_chain_ttls(&env, &contract_id, &old_id, 1);
        let event_count = env.events().all().events().len();
        assert_eq!(
            client.try_maintain_supersession_chain(&old_id),
            Err(Ok(ContractError::InvalidSupersession))
        );
        assert_eq!(
            supersession_chain_ttls(&env, &contract_id, &old_id, 1),
            before
        );
        assert_eq!(env.events().all().events().len(), event_count);
    }

    #[test]
    fn maintenance_of_supersession_chain_requires_admin_auth() {
        let (env, contract_id, admin) = setup();
        let publisher = register_publisher(&env, &contract_id, &admin);
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let old_id = client.publish_evidence(&valid_input(&env, &publisher));
        let mut replacement = valid_input(&env, &publisher);
        replacement.report_hash = BytesN::from_array(&env, &[22; 32]);
        client.supersede_evidence(&old_id, &replacement, &publisher);
        let before = supersession_chain_ttls(&env, &contract_id, &old_id, 1);
        let event_count = env.events().all().events().len();
        env.set_auths(&[]);

        assert!(client.try_maintain_supersession_chain(&old_id).is_err());
        assert_eq!(
            supersession_chain_ttls(&env, &contract_id, &old_id, 1),
            before
        );
        assert_eq!(env.events().all().events().len(), event_count);
    }

    #[test]
    fn maintenance_supersession_chain_respects_length_boundary() {
        for chain_length in [23_u8, 24] {
            let (env, contract_id, admin) = setup();
            let publisher = register_publisher(&env, &contract_id, &admin);
            let client = EvidenceRegistryClient::new(&env, &contract_id);
            let mut first = valid_input(&env, &publisher);
            first.report_hash = BytesN::from_array(&env, &[1; 32]);
            let first_id = client.publish_evidence(&first);
            let mut current_id = first_id.clone();

            for marker in 2..=chain_length + 1 {
                let mut replacement = valid_input(&env, &publisher);
                replacement.report_hash = BytesN::from_array(&env, &[marker; 32]);
                current_id = client.supersede_evidence(&current_id, &replacement, &publisher);
            }

            if chain_length == 23 {
                client.maintain_supersession_chain(&first_id);
            } else {
                let before = supersession_chain_ttls(&env, &contract_id, &first_id, chain_length);
                let event_count = env.events().all().events().len();

                assert_eq!(
                    client.try_maintain_supersession_chain(&first_id),
                    Err(Ok(ContractError::InvalidSupersession))
                );
                assert_eq!(
                    supersession_chain_ttls(&env, &contract_id, &first_id, chain_length),
                    before
                );
                assert_eq!(env.events().all().events().len(), event_count);
            }
        }
    }

    #[test]
    fn get_pending_admin_returns_none_when_no_proposal_exists() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        assert_eq!(client.get_pending_admin(), None);
    }

    #[test]
    fn get_pending_admin_returns_proposed_administrator() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let pending = Address::generate(&env);
        client.propose_admin(&pending);
        assert_eq!(client.get_pending_admin(), Some(pending));
    }

    #[test]
    fn get_pending_admin_returns_none_after_cancellation() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let pending = Address::generate(&env);
        client.propose_admin(&pending);
        client.cancel_admin_transfer();
        assert_eq!(client.get_pending_admin(), None);
    }

    #[test]
    fn get_pending_admin_returns_none_after_acceptance() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let pending = Address::generate(&env);
        client.propose_admin(&pending);
        client.accept_admin();
        assert_eq!(client.get_pending_admin(), None);
    }

    #[test]
    fn get_pending_admin_requires_no_authorization() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let pending = Address::generate(&env);
        client.propose_admin(&pending);
        env.set_auths(&[]);
        assert_eq!(client.get_pending_admin(), Some(pending));
    }

    #[test]
    fn get_pending_admin_does_not_modify_state_or_publish_events() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        let pending = Address::generate(&env);
        client.propose_admin(&pending);
        let before = env.as_contract(&contract_id, || storage::pending_admin(&env));
        client.get_pending_admin();
        let after = env.as_contract(&contract_id, || storage::pending_admin(&env));
        assert_eq!(before, after);
        assert_eq!(env.events().all().events().len(), 0);
    }

    #[test]
    fn get_pending_admin_does_not_cause_unintended_ttl_changes() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        env.ledger().set_sequence_number(2_000_000);
        let ttl_before = env.as_contract(&contract_id, || env.storage().instance().get_ttl());
        assert!(ttl_before < storage::INSTANCE_TTL_THRESHOLD);
        client.get_pending_admin();
        let ttl_after = env.as_contract(&contract_id, || env.storage().instance().get_ttl());
        assert_eq!(ttl_after, ttl_before);

        let pending = Address::generate(&env);
        client.propose_admin(&pending);
        env.ledger().set_sequence_number(4_000_000);
        let ttl_with_pending = env.as_contract(&contract_id, || env.storage().instance().get_ttl());
        assert!(ttl_with_pending < storage::INSTANCE_TTL_THRESHOLD);
        client.get_pending_admin();
        let ttl_refreshed = env.as_contract(&contract_id, || env.storage().instance().get_ttl());
        assert!(ttl_refreshed >= storage::INSTANCE_TTL_TARGET - 1);
    }

    #[test]
    fn is_paused_requires_initialization() {
        let (env, contract_id, _admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        assert_eq!(
            client.try_is_paused(),
            Err(Ok(ContractError::NotInitialized))
        );
    }

    #[test]
    fn is_paused_returns_false_after_initialization() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        assert!(!client.is_paused());
    }

    #[test]
    fn is_paused_returns_true_after_pausing() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        client.set_paused(&true);
        assert!(client.is_paused());
    }

    #[test]
    fn is_paused_returns_false_after_unpausing() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        client.set_paused(&true);
        client.set_paused(&false);
        assert!(!client.is_paused());
    }

    #[test]
    fn is_paused_requires_no_authorization() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        client.set_paused(&true);
        env.set_auths(&[]);
        assert!(client.is_paused());
    }

    #[test]
    fn is_paused_remains_available_while_paused() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        client.set_paused(&true);
        env.set_auths(&[]);
        assert!(client.is_paused());
    }

    #[test]
    fn is_paused_does_not_modify_state_or_publish_events() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        client.set_paused(&true);
        let before = env.as_contract(&contract_id, || storage::is_paused(&env));
        client.is_paused();
        let after = env.as_contract(&contract_id, || storage::is_paused(&env));
        assert_eq!(before, after);
        assert_eq!(env.events().all().events().len(), 0);
    }

    #[test]
    fn is_paused_does_not_cause_unintended_ttl_changes() {
        let (env, contract_id, admin) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        env.ledger().set_sequence_number(2_000_000);
        let ttl_before = env.as_contract(&contract_id, || env.storage().instance().get_ttl());
        assert!(ttl_before < storage::INSTANCE_TTL_THRESHOLD);
        client.is_paused();
        let ttl_after = env.as_contract(&contract_id, || env.storage().instance().get_ttl());
        assert!(ttl_after >= storage::INSTANCE_TTL_TARGET - 1);
    }
}
