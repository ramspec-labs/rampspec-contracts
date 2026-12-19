use evidence_registry::{
    AdminChanged, AdminProposalCancelled, AdminProposed, AttestorSet, EvidencePublished,
    EvidenceRevoked, EvidenceSuperseded, Initialized, PauseChanged, Upgraded,
};
use soroban_sdk::{
    Address, BytesN, Env, FromVal, Map, Symbol, TryFromVal, Val, events::Event,
    testutils::Address as _,
};

use proptest::prelude::*;
use rampspec_shared_types::ContractError;
use serde_json::Value;
use soroban_sdk::xdr::{ContractEventBody, Limits, ScSymbol, ScVal, WriteXdr};
use std::collections::{BTreeMap, BTreeSet};

fn assert_schema<E: Event>(
    env: &Env,
    event: &E,
    name: &str,
    topic_count: u32,
    data_fields: &[&str],
) {
    let topics = event.topics(env);
    assert_eq!(topics.len(), topic_count);
    assert_eq!(
        Symbol::from_val(env, &topics.get(0).unwrap()),
        Symbol::new(env, name)
    );
    let data = Map::<Symbol, Val>::try_from_val(env, &event.data(env)).unwrap();
    assert_eq!(data.len(), u32::try_from(data_fields.len()).unwrap());
    for field in data_fields {
        assert!(data.contains_key(Symbol::new(env, field)));
    }
}

fn assert_only_allowed_data_fields<E: Event>(env: &Env, event: &E, allowed_fields: &[&str]) {
    let data = Map::<Symbol, Val>::try_from_val(env, &event.data(env)).unwrap();
    for key in data.keys() {
        let field_name = key.to_string();
        assert!(
            allowed_fields.contains(&field_name.as_str()),
            "Unexpected field '{field_name}' in event data. Only allowed: {allowed_fields:?}"
        );
    }
}

const PROHIBITED_FIELDS: &[&str] = &[
    "report",
    "report_body",
    "report_content",
    "report_data",
    "url",
    "domain",
    "api_key",
    "password",
    "token",
    "access_token",
    "credential",
    "secret",
    "customer_id",
    "customer_name",
    "customer_email",
    "customer_data",
    "kyc_data",
    "personal_information",
    "pii",
];

fn assert_no_prohibited_fields<E: Event>(env: &Env, event: &E) {
    let data = Map::<Symbol, Val>::try_from_val(env, &event.data(env)).unwrap();
    for key in data.keys() {
        let field_name = key.to_string();
        // A `*_hash` field is a fixed-size commitment, never the content itself.
        if field_name.ends_with("_hash") {
            continue;
        }
        for prohibited in PROHIBITED_FIELDS {
            assert!(
                !field_name.contains(prohibited),
                "Event contains prohibited field pattern '{prohibited}' in field '{field_name}'"
            );
        }
    }
}

#[test]
fn contract_error_discriminants_match_canonical_spec_snapshot() {
    let raw = std::fs::read_to_string("../../artifacts/specs/evidence_registry.json")
        .expect("artifacts/specs/evidence_registry.json must exist");
    let spec: Value = serde_json::from_str(&raw).expect("valid evidence_registry.json");

    let spec_errors: BTreeMap<String, u32> = spec
        .as_array()
        .expect("spec must be an array of entries")
        .iter()
        .map(|entry| &entry["udt_error_enum_v0"])
        .find(|entry| entry["name"].as_str() == Some("ContractError"))
        .and_then(|entry| entry["cases"].as_array())
        .expect("ContractError cases must be present in evidence_registry.json")
        .iter()
        .map(|case| {
            let name = case["name"].as_str().expect("error case name").to_string();
            let value = case["value"].as_u64().expect("error case value");
            (name, u32::try_from(value).expect("error case u32 value"))
        })
        .collect();

    let mut seen_codes = BTreeSet::new();
    let mut rust_errors = BTreeMap::new();
    for &(name, code) in ContractError::SNAPSHOT_DISCRIMINANTS {
        assert!(
            seen_codes.insert(code),
            "duplicate ContractError discriminant {code} for {name}"
        );
        rust_errors.insert(name.to_string(), code);
    }

    assert_eq!(
        rust_errors, spec_errors,
        "ContractError discriminants drifted from artifacts/specs/evidence_registry.json"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn administrative_event_schemas_are_stable() {
    let env = Env::default();
    let admin = Address::generate(&env);
    let next_admin = Address::generate(&env);
    let hash = BytesN::from_array(&env, &[1; 32]);

    assert_schema(
        &env,
        &Initialized {
            admin: admin.clone(),
            schema_version: 1,
        },
        "initialized",
        2,
        &["schema_version"],
    );
    assert_only_allowed_data_fields(
        &env,
        &Initialized {
            admin: admin.clone(),
            schema_version: 1,
        },
        &["schema_version"],
    );

    assert_schema(
        &env,
        &PauseChanged {
            admin: admin.clone(),
            paused: true,
        },
        "pause_changed",
        2,
        &["paused"],
    );
    assert_only_allowed_data_fields(
        &env,
        &PauseChanged {
            admin: admin.clone(),
            paused: true,
        },
        &["paused"],
    );

    assert_schema(
        &env,
        &AdminProposed {
            current_admin: admin.clone(),
            pending_admin: next_admin.clone(),
        },
        "admin_proposed",
        3,
        &[],
    );
    assert_only_allowed_data_fields(
        &env,
        &AdminProposed {
            current_admin: admin.clone(),
            pending_admin: next_admin.clone(),
        },
        &[],
    );

    assert_schema(
        &env,
        &AdminChanged {
            old_admin: admin.clone(),
            new_admin: next_admin.clone(),
        },
        "admin_changed",
        3,
        &[],
    );
    assert_only_allowed_data_fields(
        &env,
        &AdminChanged {
            old_admin: admin.clone(),
            new_admin: next_admin.clone(),
        },
        &[],
    );

    assert_schema(
        &env,
        &AdminProposalCancelled {
            current_admin: admin.clone(),
            cancelled_admin: next_admin.clone(),
        },
        "admin_proposal_cancelled",
        3,
        &[],
    );
    assert_only_allowed_data_fields(
        &env,
        &AdminProposalCancelled {
            current_admin: admin,
            cancelled_admin: next_admin,
        },
        &[],
    );

    assert_schema(
        &env,
        &Upgraded {
            old_wasm_hash: BytesN::from_array(&env, &[0; 32]),
            new_wasm_hash: hash.clone(),
        },
        "upgraded",
        2,
        &["old_wasm_hash"],
    );
    assert_only_allowed_data_fields(
        &env,
        &Upgraded {
            old_wasm_hash: BytesN::from_array(&env, &[0; 32]),
            new_wasm_hash: hash,
        },
        &["old_wasm_hash"],
    );
}

#[test]
fn evidence_event_schemas_are_stable() {
    let env = Env::default();
    let publisher = Address::generate(&env);
    let id = BytesN::from_array(&env, &[1; 32]);
    let next_id = BytesN::from_array(&env, &[2; 32]);
    let hash = BytesN::from_array(&env, &[3; 32]);

    assert_schema(
        &env,
        &AttestorSet {
            attestor: publisher.clone(),
            enabled: true,
            metadata_hash: hash.clone(),
        },
        "attestor_set",
        2,
        &["enabled", "metadata_hash"],
    );
    assert_only_allowed_data_fields(
        &env,
        &AttestorSet {
            attestor: publisher.clone(),
            enabled: true,
            metadata_hash: hash.clone(),
        },
        &["enabled", "metadata_hash"],
    );

    let evidence_published = EvidencePublished {
        id: id.clone(),
        publisher: publisher.clone(),
        report_hash: hash.clone(),
        target_hash: hash.clone(),
        suite_hash: hash.clone(),
    };
    assert_schema(
        &env,
        &evidence_published,
        "evidence_published",
        3,
        &["report_hash", "target_hash", "suite_hash"],
    );
    assert_only_allowed_data_fields(
        &env,
        &evidence_published,
        &["report_hash", "target_hash", "suite_hash"],
    );
    assert_no_prohibited_fields(&env, &evidence_published);

    let evidence_revoked = EvidenceRevoked {
        id: id.clone(),
        revoker: publisher.clone(),
        reason_hash: hash.clone(),
    };
    assert_schema(
        &env,
        &evidence_revoked,
        "evidence_revoked",
        3,
        &["reason_hash"],
    );
    assert_only_allowed_data_fields(&env, &evidence_revoked, &["reason_hash"]);
    assert_no_prohibited_fields(&env, &evidence_revoked);

    let evidence_superseded = EvidenceSuperseded {
        old_id: id,
        new_id: next_id,
        authorizer: publisher,
    };
    assert_schema(
        &env,
        &evidence_superseded,
        "evidence_superseded",
        3,
        &["authorizer"],
    );
    assert_only_allowed_data_fields(&env, &evidence_superseded, &["authorizer"]);
    assert_no_prohibited_fields(&env, &evidence_superseded);
}

#[test]
fn events_contain_only_approved_public_information() {
    let env = Env::default();
    let publisher = Address::generate(&env);
    let id = BytesN::from_array(&env, &[1; 32]);
    let hash = BytesN::from_array(&env, &[3; 32]);

    let evidence_published = EvidencePublished {
        id: id.clone(),
        publisher: publisher.clone(),
        report_hash: hash.clone(),
        target_hash: hash.clone(),
        suite_hash: hash.clone(),
    };
    assert_no_prohibited_fields(&env, &evidence_published);

    let evidence_revoked = EvidenceRevoked {
        id,
        revoker: publisher,
        reason_hash: hash,
    };
    assert_no_prohibited_fields(&env, &evidence_revoked);
}

#[path = "../../../fuzz/shared/evidence_event_xdr.rs"]
mod evidence_event_xdr;

/// The field names the committed spec gives `event`, split into topics and data.
fn spec_fields(spec: &Value, event: &str) -> (String, Vec<String>, Vec<String>) {
    let entry = spec
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| &entry["event_v0"])
        .find(|entry| entry["name"] == event)
        .unwrap_or_else(|| panic!("{event} missing from the spec"));
    let fields = |location: &str| {
        entry["params"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|param| param["location"] == location)
            .map(|param| param["name"].as_str().unwrap().to_string())
            .collect()
    };
    let prefix = entry["prefix_topics"][0].as_str().unwrap().to_string();
    (prefix, fields("topic_list"), fields("data"))
}

#[test]
fn evidence_event_xdr_matches_the_committed_spec() {
    let spec: Value = serde_json::from_str(include_str!(
        "../../../artifacts/specs/evidence_registry.json"
    ))
    .unwrap();
    let env = Env::default();
    let events = evidence_event_xdr::evidence_events(&env, &[7; 256]);

    for (event, name) in
        events
            .iter()
            .zip(["EvidencePublished", "EvidenceRevoked", "EvidenceSuperseded"])
    {
        let (prefix, topics, mut data) = spec_fields(&spec, name);
        let ContractEventBody::V0(body) = &event.body;
        assert_eq!(body.topics.len(), topics.len() + 1, "{name}");
        assert_eq!(
            body.topics[0],
            ScVal::Symbol(ScSymbol(prefix.try_into().unwrap()))
        );
        let ScVal::Map(Some(map)) = &body.data else {
            panic!("{name} data must be a map");
        };
        let keys: Vec<String> = map
            .iter()
            .map(|entry| match &entry.key {
                ScVal::Symbol(key) => key.to_utf8_string().unwrap(),
                other => panic!("{name} has a non-symbol key {other:?}"),
            })
            .collect();
        data.sort();
        assert_eq!(keys, data, "{name}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn evidence_event_xdr_round_trips(data in prop::collection::vec(any::<u8>(), 0..512)) {
        evidence_event_xdr::check_decode(&data);
        let _ = evidence_event_xdr::evidence_events(&Env::default(), &data);
    }

    /// Corrupting one byte of a valid event must never yield a second
    /// encoding of any event.
    #[test]
    fn mutated_evidence_event_xdr_stays_canonical(
        event_idx in 0usize..3,
        position in any::<prop::sample::Index>(),
        flip in 1u8..=255,
    ) {
        let env = Env::default();
        let events = evidence_event_xdr::evidence_events(&env, &[7; 256]);
        let mut bytes = events[event_idx].to_xdr(Limits::none()).unwrap();
        let position = position.index(bytes.len());
        bytes[position] ^= flip;
        evidence_event_xdr::check_decode(&bytes);
    }
}
