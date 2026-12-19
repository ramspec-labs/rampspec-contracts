//! Hostile-input coverage for the `web_auth_verify` argument map.

#[path = "../../../fuzz/shared/web_auth_arguments.rs"]
mod web_auth_arguments;

use proptest::prelude::*;
use soroban_sdk::{
    Address, BytesN, Env, IntoVal, Map, String, Symbol, Val,
    address_payload::AddressPayload,
    testutils::{Address as _, Events as _, Ledger as _},
};
use web_auth_fixture::{FixtureMode, WebAuthError, WebAuthFixture, WebAuthFixtureClient};

struct Fixture {
    env: Env,
    contract_id: Address,
    account: Address,
}

fn setup() -> Fixture {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_sequence_number(100);
    let contract_id = env.register(WebAuthFixture, ());
    WebAuthFixtureClient::new(&env, &contract_id).initialize(
        &Address::generate(&env),
        &FixtureMode::Accept,
        &0,
        &u32::MAX,
    );
    let account = Address::generate(&env);
    Fixture {
        env,
        contract_id,
        account,
    }
}

impl Fixture {
    fn strkey(&self, seed: u8) -> String {
        AddressPayload::AccountIdPublicKeyEd25519(BytesN::from_array(&self.env, &[seed; 32]))
            .to_address(&self.env)
            .to_string()
    }

    fn args(&self) -> Map<Symbol, Val> {
        let env = &self.env;
        let mut values = Map::new(env);
        for (key, value) in [
            ("account", self.account.to_string()),
            ("home_domain", String::from_str(env, "anchor.example")),
            (
                "web_auth_domain",
                String::from_str(env, "auth.anchor.example"),
            ),
            ("web_auth_domain_account", self.strkey(1)),
            ("nonce", String::from_str(env, "decode")),
            ("client_domain", String::from_str(env, "wallet.example")),
            ("client_domain_account", self.strkey(2)),
        ] {
            values.set(Symbol::new(env, key), value.into_val(env));
        }
        values
    }

    fn verify(&self, values: &Map<Symbol, Val>) -> Result<(), WebAuthError> {
        match self.env.try_invoke_contract::<(), WebAuthError>(
            &self.contract_id,
            &Symbol::new(&self.env, "web_auth_verify"),
            soroban_sdk::vec![&self.env, values.to_val()],
        ) {
            Ok(Ok(())) => Ok(()),
            Err(Ok(error)) => Err(error),
            other => panic!("argument map escaped contract error handling: {other:?}"),
        }
    }

    /// Refusal must happen with no signature available and leave nothing behind.
    fn assert_refused(&self, values: &Map<Symbol, Val>, expected: WebAuthError) {
        self.env.set_auths(&[]);
        assert_eq!(self.verify(values), Err(expected));
        assert_eq!(self.env.events().all().events().len(), 0);
        let client = WebAuthFixtureClient::new(&self.env, &self.contract_id);
        assert!(!client.is_nonce_consumed(&String::from_str(&self.env, "decode")));
    }
}

#[test]
fn well_formed_map_is_accepted() {
    let fixture = setup();
    assert_eq!(fixture.verify(&fixture.args()), Ok(()));
}

#[test]
fn non_string_values_are_malformed_for_every_argument() {
    for key in [
        "account",
        "home_domain",
        "web_auth_domain",
        "web_auth_domain_account",
        "nonce",
        "client_domain",
        "client_domain_account",
    ] {
        let fixture = setup();
        let mut values = fixture.args();
        values.set(Symbol::new(&fixture.env, key), 7_u32.into_val(&fixture.env));
        fixture.assert_refused(&values, WebAuthError::MalformedArgument);
    }
}

#[test]
fn addresses_with_a_broken_strkey_are_malformed() {
    for key in [
        "account",
        "web_auth_domain_account",
        "client_domain_account",
    ] {
        // Last character (checksum), a middle character (payload), the second
        // character (version bits) and a character outside the alphabet.
        for (position, replacement) in [(55, None), (20, None), (1, Some(b'7')), (30, Some(b'1'))] {
            let fixture = setup();
            let env = &fixture.env;
            let mut values = fixture.args();
            let original: String = values
                .get(Symbol::new(env, key))
                .map(|value| soroban_sdk::FromVal::from_val(env, &value))
                .unwrap();
            let mut raw = [0_u8; 56];
            original.copy_into_slice(&mut raw);
            raw[position] = replacement.unwrap_or(if raw[position] == b'A' { b'B' } else { b'A' });
            values.set(
                Symbol::new(env, key),
                String::from_bytes(env, &raw).into_val(env),
            );
            fixture.assert_refused(&values, WebAuthError::MalformedArgument);
        }
    }
}

#[test]
fn map_size_is_bounded_before_any_value_is_decoded() {
    let fixture = setup();
    let env = &fixture.env;
    let mut values = fixture.args();
    values.set(Symbol::new(env, "unexpected"), 1_u32.into_val(env));
    fixture.assert_refused(&values, WebAuthError::MalformedArgument);
}

#[test]
fn oversized_text_is_malformed() {
    let fixture = setup();
    let env = &fixture.env;
    let mut values = fixture.args();
    values.set(
        Symbol::new(env, "nonce"),
        String::from_bytes(env, &[b'n'; 4096]).into_val(env),
    );
    fixture.assert_refused(&values, WebAuthError::MalformedArgument);
}

#[test]
fn committed_regression_inputs_still_hold() {
    let directory = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fuzz/regression-fixtures/web_auth_arguments"
    );
    let mut replayed = 0;
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|value| value == "bin") {
            web_auth_arguments::run(&std::fs::read(path).unwrap(), true);
            replayed += 1;
        }
    }
    assert!(replayed >= 2, "regression inputs are missing");
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_argument_maps_hold_the_decoding_invariants(
        data in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        web_auth_arguments::run(&data, true);
    }
}
