use evidence_registry::{
    AdminChanged, AdminProposalCancelled, AdminProposed, AttestorSet, EvidencePublished,
    EvidenceRegistry, EvidenceRegistryClient, EvidenceRevoked, EvidenceSuperseded, Initialized,
    PauseChanged, Upgraded,
};
use proptest::prelude::*;
use rampspec_shared_types::{ContractError, SCHEMA_VERSION};
use serde_json::Value;
use soroban_sdk::{
    Address, BytesN, Env, FromVal, Map, Symbol, TryFromVal, Val,
    events::Event,
    testutils::{Address as _, Events as _, Ledger as _, storage::Instance as _},
};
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
        // `*_hash` fields are commitments, never the material they commit to.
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
        .expect("spec must be a list of entries")
        .iter()
        .map(|entry| &entry["udt_error_enum_v0"])
        .find(|entry| entry["name"].as_str() == Some("ContractError"))
        .and_then(|entry| entry["cases"].as_array())
        .expect("ContractError cases must be present in evidence_registry.json")
        .iter()
        .map(|case| {
            let name = case["name"].as_str().expect("error case name").to_string();
            let value = case["value"].as_u64().expect("error case u32 value");
            (name, u32::try_from(value).expect("error code fits in u32"))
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

struct PauseFixture {
    env: Env,
    contract_id: Address,
    admin: Address,
}

impl PauseFixture {
    fn new() -> Self {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(EvidenceRegistry, ());
        let admin = Address::generate(&env);
        EvidenceRegistryClient::new(&env, &contract_id).initialize(&admin, &SCHEMA_VERSION);
        Self {
            env,
            contract_id,
            admin,
        }
    }

    fn client(&self) -> EvidenceRegistryClient<'_> {
        EvidenceRegistryClient::new(&self.env, &self.contract_id)
    }

    /// Asserts the events of the latest invocation; call before any other one.
    fn assert_latest_events(&self, expected: Option<bool>) {
        let expected: Vec<_> = expected
            .map(|paused| {
                PauseChanged {
                    admin: self.admin.clone(),
                    paused,
                }
                .to_xdr(&self.env, &self.contract_id)
            })
            .into_iter()
            .collect();
        assert_eq!(self.env.events().all().events(), expected.as_slice());
    }

    fn instance_ttl(&self) -> u32 {
        self.env.as_contract(&self.contract_id, || {
            self.env.storage().instance().get_ttl()
        })
    }
}

#[test]
fn pause_sequence_emits_one_event_per_change_and_none_for_no_ops() {
    let fixture = PauseFixture::new();
    let steps = [
        (false, None),
        (true, Some(true)),
        (true, None),
        (false, Some(false)),
        (false, None),
        (true, Some(true)),
        (false, Some(false)),
    ];
    for (paused, event) in steps {
        fixture.client().set_paused(&paused);
        fixture.assert_latest_events(event);
        assert_eq!(fixture.client().is_paused(), paused);
    }
}

#[test]
fn unauthorized_pause_changes_emit_nothing_and_keep_state_and_ttl() {
    for paused in [false, true] {
        let fixture = PauseFixture::new();
        fixture.client().set_paused(&paused);
        fixture.env.ledger().set_sequence_number(2_000_000);
        let ttl = fixture.instance_ttl();
        fixture.env.set_auths(&[]);

        for requested in [!paused, paused] {
            assert!(fixture.client().try_set_paused(&requested).is_err());
            fixture.assert_latest_events(None);
            assert_eq!(fixture.instance_ttl(), ttl);
        }
        assert_eq!(fixture.client().is_paused(), paused);
    }
}

#[test]
fn no_op_pause_calls_do_not_extend_the_instance_ttl() {
    for paused in [false, true] {
        let fixture = PauseFixture::new();
        fixture.client().set_paused(&paused);
        fixture.env.ledger().set_sequence_number(2_000_000);
        let ttl = fixture.instance_ttl();

        fixture.client().set_paused(&paused);
        fixture.assert_latest_events(None);
        assert_eq!(fixture.instance_ttl(), ttl);
    }
}

#[test]
fn pause_before_initialization_fails_without_events() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(EvidenceRegistry, ());
    let client = EvidenceRegistryClient::new(&env, &contract_id);
    for paused in [true, false] {
        assert_eq!(
            client.try_set_paused(&paused),
            Err(Ok(ContractError::NotInitialized))
        );
        assert_eq!(env.events().all().events().len(), 0);
    }
}

#[test]
fn committed_spec_declares_the_pause_event_layout() {
    let raw = std::fs::read_to_string("../../artifacts/specs/evidence_registry.json")
        .expect("artifacts/specs/evidence_registry.json must exist");
    let spec: Value = serde_json::from_str(&raw).expect("valid evidence_registry.json");
    let event = spec
        .as_array()
        .expect("spec must be a list of entries")
        .iter()
        .map(|entry| &entry["event_v0"])
        .find(|entry| entry["name"].as_str() == Some("PauseChanged"))
        .expect("PauseChanged must be declared");

    assert_eq!(event["prefix_topics"], serde_json::json!(["pause_changed"]));
    let params: Vec<_> = event["params"]
        .as_array()
        .expect("event parameters")
        .iter()
        .map(|param| (param["name"].as_str(), param["location"].as_str()))
        .collect();
    assert_eq!(
        params,
        [
            (Some("admin"), Some("topic_list")),
            (Some("paused"), Some("data"))
        ]
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn arbitrary_pause_sequences_emit_exactly_the_state_changes(
        requests in prop::collection::vec(any::<bool>(), 1..24),
    ) {
        let fixture = PauseFixture::new();
        let mut model = false;
        for paused in requests {
            fixture.client().set_paused(&paused);
            fixture.assert_latest_events((paused != model).then_some(paused));
            model = paused;
            prop_assert_eq!(fixture.client().is_paused(), model);
        }
    }
}
