//! Checks the published revocation reason vectors with the host's SHA-256 and
//! against `revoke_evidence`, independently of the Node reference derivation.

use evidence_registry::{EvidenceRegistry, EvidenceRegistryClient, EvidenceRevoked};
use rampspec_shared_types::{
    ContractError, EvidenceInput, EvidenceStatus, NetworkKind, SCHEMA_VERSION,
};
use serde_json::Value;
use soroban_sdk::{
    Address, Bytes, BytesN, Env,
    events::Event as _,
    testutils::{Address as _, Events as _},
};

fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../fixtures/revocation-reason-vectors.json"
    ))
    .expect("valid revocation reason vectors")
}

fn hex_bytes(value: &Value) -> Vec<u8> {
    let hex = value.as_str().expect("hex string");
    assert!(hex.len().is_multiple_of(2));
    (0..hex.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&hex[start..start + 2], 16).expect("hex digit"))
        .collect()
}

#[test]
fn commitments_match_the_host_hash() {
    let env = Env::default();
    let fixture = fixture();
    let domain = fixture["domain"].as_str().unwrap().as_bytes();
    let vectors = fixture["vectors"].as_array().unwrap();
    assert!(!vectors.is_empty());

    for vector in vectors {
        let reason = vector["reason"].as_str().unwrap().as_bytes();
        assert_eq!(reason, hex_bytes(&vector["reasonUtf8Hex"]));
        let mut preimage = Bytes::from_slice(&env, domain);
        preimage.extend_from_slice(reason);
        assert_eq!(
            env.crypto().sha256(&preimage).to_array().to_vec(),
            hex_bytes(&vector["commitmentHex"]),
            "{}",
            vector["name"]
        );
    }
}

#[test]
fn every_commitment_revokes_evidence_and_is_emitted_unchanged() {
    for vector in fixture()["vectors"].as_array().unwrap() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(EvidenceRegistry, ());
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let publisher = Address::generate(&env);
        client.initialize(&Address::generate(&env), &SCHEMA_VERSION);
        client.register_attestor(&publisher, &BytesN::from_array(&env, &[9; 32]));
        let id = client.publish_evidence(&EvidenceInput {
            publisher: publisher.clone(),
            report_hash: BytesN::from_array(&env, &[1; 32]),
            target_hash: BytesN::from_array(&env, &[2; 32]),
            suite_hash: BytesN::from_array(&env, &[3; 32]),
            specs_hash: BytesN::from_array(&env, &[4; 32]),
            artifact_root: BytesN::from_array(&env, &[5; 32]),
            network: NetworkKind::Testnet,
            protocol_bitmap: 1,
            score_bps: 10_000,
            passed: 1,
            failed: 0,
            warnings: 0,
            skipped: 0,
        });
        let commitment: [u8; 32] = hex_bytes(&vector["commitmentHex"]).try_into().unwrap();
        let reason_hash = BytesN::from_array(&env, &commitment);

        client.revoke_evidence(&id, &reason_hash, &publisher);

        let expected = EvidenceRevoked {
            id: id.clone(),
            revoker: publisher.clone(),
            reason_hash: reason_hash.clone(),
        };
        assert_eq!(
            env.events().all().events(),
            &[expected.to_xdr(&env, &contract_id)]
        );
        assert_eq!(
            client.try_revoke_evidence(&id, &reason_hash, &publisher),
            Err(Ok(ContractError::EvidenceNotActive))
        );
        assert_eq!(env.events().all().events().len(), 0);
        assert_eq!(
            client.get_evidence(&id).unwrap().status,
            EvidenceStatus::Revoked
        );
    }
}
