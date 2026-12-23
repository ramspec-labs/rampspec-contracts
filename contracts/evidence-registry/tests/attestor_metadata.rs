use evidence_registry::{
    AttestorMetadataCommitted, AttestorSet, EvidenceRegistry, EvidenceRegistryClient,
};
use rampspec_shared_types::{
    ContractError, MAX_ATTESTOR_METADATA_VERSION, PersistentKeyV1, SCHEMA_VERSION,
};
use soroban_sdk::{
    Address, Bytes, BytesN, Env, IntoVal, Symbol, Val, Vec,
    events::Event,
    testutils::{Address as _, Events as _, Ledger as _, storage::Persistent as _},
};

fn setup() -> (Env, Address, Address) {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(EvidenceRegistry, ());
    let client = EvidenceRegistryClient::new(&env, &contract_id);
    client.initialize(&Address::generate(&env), &SCHEMA_VERSION);
    let attestor = Address::generate(&env);
    client.register_attestor(&attestor, &hash(&env, 9));
    (env, contract_id, attestor)
}

fn hash(env: &Env, marker: u8) -> BytesN<32> {
    BytesN::from_array(env, &[marker; 32])
}

/// Attestor record and metadata entry, each with its TTL.
fn state(
    env: &Env,
    contract_id: &Address,
    attestor: &Address,
) -> impl PartialEq + core::fmt::Debug {
    env.as_contract(contract_id, || {
        let storage = env.storage().persistent();
        [
            PersistentKeyV1::Attestor(attestor.clone()),
            PersistentKeyV1::AttestorMetadata(attestor.clone()),
        ]
        .map(|key| {
            storage
                .has(&key)
                .then(|| (storage.get::<_, Val>(&key).is_some(), storage.get_ttl(&key)))
        })
    })
}

#[test]
fn first_commit_updates_the_record_and_publishes_both_events() {
    let (env, contract_id, attestor) = setup();
    let client = EvidenceRegistryClient::new(&env, &contract_id);
    env.ledger().set_sequence_number(500);

    client.commit_attestor_metadata(&attestor, &1, &hash(&env, 1));

    let set = AttestorSet {
        attestor: attestor.clone(),
        enabled: true,
        metadata_hash: hash(&env, 1),
    };
    let committed = AttestorMetadataCommitted {
        attestor: attestor.clone(),
        version: 1,
        commitment: hash(&env, 1),
    };
    assert_eq!(
        env.events().all(),
        [
            set.to_xdr(&env, &contract_id),
            committed.to_xdr(&env, &contract_id)
        ]
    );

    let metadata = client.get_attestor_metadata(&attestor).unwrap();
    assert_eq!(
        (
            metadata.version,
            metadata.commitment,
            metadata.committed_ledger
        ),
        (1, hash(&env, 1), 500)
    );
    let record = client.get_attestor(&attestor).unwrap();
    assert_eq!(record.metadata_hash, hash(&env, 1));
    assert_eq!(record.updated_ledger, 500);
    assert_eq!(record.registered_ledger, 0);
}

#[test]
fn committing_the_registered_hash_publishes_only_the_commit_event() {
    let (env, contract_id, attestor) = setup();
    let client = EvidenceRegistryClient::new(&env, &contract_id);

    client.commit_attestor_metadata(&attestor, &1, &hash(&env, 9));

    let committed = AttestorMetadataCommitted {
        attestor,
        version: 1,
        commitment: hash(&env, 9),
    };
    assert_eq!(env.events().all(), [committed.to_xdr(&env, &contract_id)]);
}

#[test]
fn duplicate_and_stale_versions_change_nothing() {
    let (env, contract_id, attestor) = setup();
    let client = EvidenceRegistryClient::new(&env, &contract_id);
    client.commit_attestor_metadata(&attestor, &1, &hash(&env, 1));
    client.commit_attestor_metadata(&attestor, &2, &hash(&env, 2));
    env.ledger().set_sequence_number(3_000_000);
    let before = state(&env, &contract_id, &attestor);

    client.commit_attestor_metadata(&attestor, &2, &hash(&env, 2));
    assert_eq!(env.events().all().events().len(), 0);
    assert_eq!(state(&env, &contract_id, &attestor), before);

    for (version, marker) in [(1, 1), (2, 3), (4, 3)] {
        assert_eq!(
            client.try_commit_attestor_metadata(&attestor, &version, &hash(&env, marker)),
            Err(Ok(ContractError::StaleMetadataVersion)),
            "version {version}"
        );
        assert_eq!(env.events().all().events().len(), 0);
    }
    assert_eq!(state(&env, &contract_id, &attestor), before);
}

#[test]
fn invalid_inputs_are_rejected_without_changes() {
    let (env, contract_id, attestor) = setup();
    let client = EvidenceRegistryClient::new(&env, &contract_id);
    let before = state(&env, &contract_id, &attestor);

    for version in [0, MAX_ATTESTOR_METADATA_VERSION + 1, u32::MAX] {
        assert_eq!(
            client.try_commit_attestor_metadata(&attestor, &version, &hash(&env, 1)),
            Err(Ok(ContractError::InvalidMetadataVersion))
        );
    }
    assert_eq!(
        client.try_commit_attestor_metadata(&attestor, &1, &hash(&env, 0)),
        Err(Ok(ContractError::InvalidHash))
    );
    assert_eq!(
        client.try_commit_attestor_metadata(&Address::generate(&env), &1, &hash(&env, 1)),
        Err(Ok(ContractError::AttestorNotRegistered))
    );
    assert_eq!(env.events().all().events().len(), 0);
    assert_eq!(state(&env, &contract_id, &attestor), before);
}

#[test]
fn commitments_must_be_exactly_32_bytes() {
    let (env, contract_id, attestor) = setup();
    let before = state(&env, &contract_id, &attestor);

    for length in [0_u32, 31, 33, 1_024] {
        let mut commitment = Bytes::new(&env);
        for _ in 0..length {
            commitment.push_back(1);
        }
        let args: Vec<Val> = (attestor.clone(), 1_u32, commitment).into_val(&env);
        let result = env.try_invoke_contract::<(), ContractError>(
            &contract_id,
            &Symbol::new(&env, "commit_attestor_metadata"),
            args,
        );
        assert!(result.is_err(), "{length} bytes");
        assert_eq!(state(&env, &contract_id, &attestor), before);
    }
}

#[test]
fn only_the_administrator_can_commit() {
    let (env, contract_id, attestor) = setup();
    let client = EvidenceRegistryClient::new(&env, &contract_id);
    let before = state(&env, &contract_id, &attestor);
    env.set_auths(&[]);

    assert!(
        client
            .try_commit_attestor_metadata(&attestor, &1, &hash(&env, 1))
            .is_err()
    );
    assert_eq!(env.events().all().events().len(), 0);
    assert_eq!(state(&env, &contract_id, &attestor), before);
}

#[test]
fn register_attestor_supersedes_a_commitment_without_resetting_the_version() {
    let (env, contract_id, attestor) = setup();
    let client = EvidenceRegistryClient::new(&env, &contract_id);
    client.commit_attestor_metadata(&attestor, &1, &hash(&env, 1));
    client.register_attestor(&attestor, &hash(&env, 5));

    let metadata = client.get_attestor_metadata(&attestor).unwrap();
    assert_ne!(
        metadata.commitment,
        client.get_attestor(&attestor).unwrap().metadata_hash
    );
    assert_eq!(
        client.try_commit_attestor_metadata(&attestor, &1, &hash(&env, 1)),
        Err(Ok(ContractError::StaleMetadataVersion))
    );

    client.commit_attestor_metadata(&attestor, &2, &hash(&env, 1));
    assert_eq!(
        client.get_attestor(&attestor).unwrap().metadata_hash,
        hash(&env, 1)
    );
}

#[test]
fn commit_keeps_a_disabled_attestor_disabled_and_works_while_paused() {
    let (env, contract_id, attestor) = setup();
    let client = EvidenceRegistryClient::new(&env, &contract_id);
    client.set_attestor_enabled(&attestor, &false);
    client.set_paused(&true);

    client.commit_attestor_metadata(&attestor, &1, &hash(&env, 1));

    assert!(!client.get_attestor(&attestor).unwrap().enabled);
}

#[test]
fn maintenance_extends_the_metadata_entry() {
    let (env, contract_id, attestor) = setup();
    let client = EvidenceRegistryClient::new(&env, &contract_id);
    client.commit_attestor_metadata(&attestor, &1, &hash(&env, 1));
    env.ledger().set_sequence_number(3_000_000);
    let ttl = || {
        env.as_contract(&contract_id, || {
            env.storage()
                .persistent()
                .get_ttl(&PersistentKeyV1::AttestorMetadata(attestor.clone()))
        })
    };
    let before = ttl();

    client.maintain_attestor(&attestor);

    assert!(ttl() > before);
}

#[test]
fn unknown_attestor_has_no_metadata() {
    let (env, contract_id, _attestor) = setup();
    let client = EvidenceRegistryClient::new(&env, &contract_id);
    assert_eq!(client.get_attestor_metadata(&Address::generate(&env)), None);
}
