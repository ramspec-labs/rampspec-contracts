use serde_json::Value;
use soroban_sdk::{
    Address, BytesN, Env, String, Symbol,
    address_payload::AddressPayload,
    testutils::{Address as _, Events as _, Ledger as _, storage::Instance as _},
};
use web_auth_fixture::{
    FixtureConfig, FixtureMode, WebAuthError, WebAuthFixture, WebAuthFixtureClient,
};

const CURRENT_LEDGER: u32 = 100;

fn setup() -> (Env, Address) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_sequence_number(CURRENT_LEDGER);
    let contract_id = env.register(WebAuthFixture, ());
    let admin = Address::generate(&env);
    let client = WebAuthFixtureClient::new(&env, &contract_id);
    client.initialize(
        &admin,
        &FixtureMode::Accept,
        &(CURRENT_LEDGER - 1),
        &(CURRENT_LEDGER + 1),
    );
    (env, contract_id)
}

fn assert_budget(env: &Env, cpu_max: u64, memory_max: u64) {
    let budget = env.cost_estimate().budget();
    let cpu = budget.cpu_instruction_cost();
    let memory = budget.memory_bytes_cost();
    assert!(cpu <= cpu_max, "CPU cost {cpu} exceeds {cpu_max}");
    assert!(
        memory <= memory_max,
        "memory cost {memory} exceeds {memory_max}"
    );
}

#[test]
fn nonce_reset_stays_within_reviewed_budget() {
    let (env, contract_id) = setup();
    let client = WebAuthFixtureClient::new(&env, &contract_id);
    let account = Address::generate(&env);
    let server = AddressPayload::AccountIdPublicKeyEd25519(BytesN::from_array(&env, &[1; 32]))
        .to_address(&env);
    let mut values = soroban_sdk::Map::new(&env);
    values.set(Symbol::new(&env, "account"), account.to_string());
    values.set(
        Symbol::new(&env, "home_domain"),
        String::from_str(&env, "example.com"),
    );
    values.set(
        Symbol::new(&env, "web_auth_domain"),
        String::from_str(&env, "auth.example.com"),
    );
    values.set(
        Symbol::new(&env, "web_auth_domain_account"),
        server.to_string(),
    );
    values.set(
        Symbol::new(&env, "nonce"),
        String::from_str(&env, "budget-nonce"),
    );
    client.web_auth_verify(&values);

    env.cost_estimate().budget().reset_tracker();
    client.reset_nonce(&String::from_str(&env, "budget-nonce"));
    assert_budget(&env, 15_000_000, 12_000_000);
}

#[test]
fn rejected_nonce_reset_stays_within_budget_without_writes() {
    let (env, contract_id) = setup();
    let client = WebAuthFixtureClient::new(&env, &contract_id);
    env.cost_estimate().budget().reset_tracker();
    let _ = client.try_reset_nonce(&String::from_str(&env, "absent"));
    assert_budget(&env, 15_000_000, 12_000_000);
    assert_eq!(env.events().all().events().len(), 0);
    assert!(!client.is_nonce_consumed(&String::from_str(&env, "absent")));
}

/// Asserts the last invocation against `webAuthConfigurationScenarios`.
/// `signatures` is the number of authorizations the host recorded a nonce for.
fn assert_scenario(env: &Env, scenario: &str, signatures: u32) {
    // Read events first: they belong to the most recent invocation.
    let events = env.events().all().events().len();
    let resources = env.cost_estimate().resources();
    let baseline: Value = serde_json::from_str(include_str!(
        "../../../tests/resource-budgets/baselines.json"
    ))
    .unwrap();
    let limits = &baseline["webAuthConfigurationScenarios"][scenario];
    let limit = |field: &str| {
        limits[field]
            .as_i64()
            .unwrap_or_else(|| panic!("{scenario} has no {field}"))
    };

    assert!(
        resources.instructions <= limit("cpuMax"),
        "{scenario} CPU {}",
        resources.instructions
    );
    assert!(
        resources.mem_bytes <= limit("memoryMax"),
        "{scenario} memory {}",
        resources.mem_bytes
    );
    let writes = i64::from(resources.write_entries);
    assert!(
        writes <= limit("storageWritesMax") + i64::from(signatures),
        "{scenario} writes {writes}"
    );
    assert_eq!(
        i64::try_from(events).unwrap(),
        limit("eventsMax"),
        "{scenario} events"
    );
}

fn configuration(env: &Env, contract_id: &Address) -> (FixtureConfig, u32, u32) {
    let client = WebAuthFixtureClient::new(env, contract_id);
    let ttl = env.as_contract(contract_id, || env.storage().instance().get_ttl());
    (client.config(), client.config_generation(), ttl)
}

#[test]
fn configuration_mutations_stay_within_reviewed_budgets_at_maximum_inputs() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(WebAuthFixture, ());
    let client = WebAuthFixtureClient::new(&env, &contract_id);
    let admin = Address::generate(&env);

    client.initialize(&admin, &FixtureMode::Reject, &u32::MAX, &u32::MAX);
    assert_scenario(&env, "initialize_max", 1);

    // Every field changes, spanning the widest valid window.
    client.configure(&FixtureMode::Accept, &0, &u32::MAX);
    assert_scenario(&env, "configure_change_max", 1);
    assert_eq!(client.config_generation(), 2);

    let before = configuration(&env, &contract_id);
    client.configure(&FixtureMode::Accept, &0, &u32::MAX);
    assert_scenario(&env, "configure_idempotent", 1);
    assert_eq!(configuration(&env, &contract_id), before);

    assert_eq!(
        client.try_configure(&FixtureMode::Reject, &u32::MAX, &0),
        Err(Ok(WebAuthError::InvalidTimeWindow))
    );
    assert_scenario(&env, "configure_invalid_window", 0);
    assert_eq!(configuration(&env, &contract_id), before);

    assert_eq!(
        client.try_initialize(&admin, &FixtureMode::Reject, &0, &u32::MAX),
        Err(Ok(WebAuthError::AlreadyInitialized))
    );
    assert_scenario(&env, "initialize_repeated", 0);
    assert_eq!(configuration(&env, &contract_id), before);

    env.set_auths(&[]);
    assert!(
        client
            .try_configure(&FixtureMode::Reject, &0, &u32::MAX)
            .is_err()
    );
    assert_scenario(&env, "configure_unauthorized", 0);
    assert_eq!(configuration(&env, &contract_id), before);
}

#[test]
fn unauthorized_initialization_leaves_the_fixture_uninitialized() {
    let env = Env::default();
    let contract_id = env.register(WebAuthFixture, ());
    let client = WebAuthFixtureClient::new(&env, &contract_id);
    let admin = Address::generate(&env);

    assert!(
        client
            .try_initialize(&admin, &FixtureMode::Accept, &0, &u32::MAX)
            .is_err()
    );
    assert_eq!(env.events().all().events().len(), 0);
    assert_eq!(client.try_config(), Err(Ok(WebAuthError::NotInitialized)));
    assert_eq!(client.config_generation(), 0);
}
