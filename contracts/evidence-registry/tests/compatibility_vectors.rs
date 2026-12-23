//! Published serialized examples. Regenerate after a reviewed change with
//! `RAMPSPEC_WRITE_VECTORS=1 cargo test -p evidence-registry --test compatibility_vectors`.

use evidence_registry::{
    EvidenceRegistry, EvidenceRegistryClient, PauseChanged, evidence_metadata_commitment,
};
use rampspec_shared_types::{
    ContractError, EVIDENCE_METADATA_DOMAIN, EvidenceInput, InstanceKeyV1, NetworkKind,
    SCHEMA_VERSION,
};
use serde_json::{Value, json};
use soroban_sdk::{
    Address, Bytes, BytesN, Env, IntoVal, Val, events::Event, testutils::Events as _, xdr::ToXdr,
};
use std::fmt::Write as _;

const ADMIN: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

fn hex(bytes: &Bytes) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

fn xdr_hex(env: &Env, value: &impl IntoVal<Env, Val>) -> String {
    let value: Val = value.into_val(env);
    hex(&value.to_xdr(env))
}

fn check(name: &str, actual: &Value) {
    let path = format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let rendered = format!("{}\n", serde_json::to_string_pretty(actual).unwrap());
    if std::env::var_os("RAMPSPEC_WRITE_VECTORS").is_some() {
        std::fs::write(&path, &rendered).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        rendered,
        "{name} is stale"
    );
}

#[test]
fn paused_and_active_read_state_vectors_are_stable() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(EvidenceRegistry, ());
    let client = EvidenceRegistryClient::new(&env, &contract_id);
    let admin = Address::from_str(&env, ADMIN);

    assert_eq!(
        client.try_is_paused(),
        Err(Ok(ContractError::NotInitialized))
    );
    client.initialize(&admin, &SCHEMA_VERSION);

    let state = |name: &str, paused: bool, event: Option<bool>| {
        let event = event.map(|paused| {
            let event = PauseChanged {
                admin: admin.clone(),
                paused,
            };
            json!({
                "topicsXdrHex": xdr_hex(&env, &event.topics(&env)),
                "dataXdrHex": xdr_hex(&env, &event.data(&env)),
            })
        });
        json!({
            "name": name,
            "isPaused": paused,
            "isPausedResultXdrHex": xdr_hex(&env, &paused),
            "pauseChangedEvent": event,
        })
    };

    let mut states = Vec::new();
    for (name, paused, event) in [
        ("initialized-active", false, None),
        ("paused", true, Some(true)),
        ("paused-again", true, None),
        ("resumed", false, Some(false)),
    ] {
        if name != "initialized-active" {
            client.set_paused(&paused);
            assert_eq!(
                env.events().all().events().len(),
                usize::from(event.is_some()),
                "{name}"
            );
        }
        assert_eq!(client.is_paused(), paused, "{name}");
        states.push(state(name, paused, event));
    }

    check(
        "registry-state-vectors.json",
        &json!({
            "schemaVersion": 1,
            "contract": "evidence-registry",
            "encoding": "lowercase hex of ScVal XDR",
            "admin": ADMIN,
            "pausedStorageKey": {
                "durability": "instance",
                "xdrHex": xdr_hex(&env, &InstanceKeyV1::Paused),
            },
            "uninitialized": {
                "isPausedErrorCode": ContractError::NotInitialized as u32,
            },
            "pausedWriteErrorCode": ContractError::Paused as u32,
            "states": states,
        }),
    );
}

#[test]
fn evidence_metadata_commitment_vectors_are_stable() {
    let env = Env::default();
    let hash = |marker| BytesN::from_array(&env, &[marker; 32]);
    let mut vectors = Vec::new();
    for (name, network, discriminant_name, score_bps) in [
        ("testnet", NetworkKind::Testnet, "Testnet", 10_000),
        ("pubnet-zero-score", NetworkKind::Pubnet, "Pubnet", 0),
    ] {
        let input = EvidenceInput {
            publisher: Address::from_str(&env, ADMIN),
            report_hash: hash(0x11),
            target_hash: hash(0x22),
            suite_hash: hash(0x33),
            specs_hash: hash(0x44),
            artifact_root: hash(0x55),
            network,
            protocol_bitmap: 1,
            score_bps,
            passed: 3,
            failed: 2,
            warnings: 1,
            skipped: 0,
        };
        let commitment = evidence_metadata_commitment(&env, &input).unwrap();
        vectors.push(json!({
            "name": name,
            "publisher": ADMIN,
            "network": discriminant_name,
            "scoreBps": score_bps,
            "inputXdrHex": hex(&input.to_xdr(&env)),
            "commitmentHex": hex(&commitment.into()),
        }));
    }

    check(
        "evidence-metadata-vectors.json",
        &json!({
            "schemaVersion": 1,
            "hashAlgorithm": "sha256",
            "domain": core::str::from_utf8(EVIDENCE_METADATA_DOMAIN).unwrap(),
            "preimage": "domain bytes followed by inputXdrHex",
            "vectors": vectors,
        }),
    );
}
