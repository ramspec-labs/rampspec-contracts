//! Numeric compatibility of `WebAuthError`, and the guarantee that every refusal
//! leaves no trace.

use serde_json::Value;
use soroban_sdk::{
    Address, BytesN, Env, Map, String, Symbol,
    address_payload::AddressPayload,
    testutils::{
        Address as _, Events as _, Ledger as _,
        storage::{Instance as _, Temporary as _},
    },
};
use web_auth_fixture::{FixtureMode, WebAuthError, WebAuthFixture, WebAuthFixtureClient};

const VARIANTS: [WebAuthError; 10] = [
    WebAuthError::MissingArgument,
    WebAuthError::MalformedArgument,
    WebAuthError::NotInitialized,
    WebAuthError::AlreadyInitialized,
    WebAuthError::InvalidTimeWindow,
    WebAuthError::NotYetValid,
    WebAuthError::Expired,
    WebAuthError::Replay,
    WebAuthError::Rejected,
    WebAuthError::UnknownNonce,
];

/// No wildcard arm: a new variant does not compile until it is added here, to
/// `VARIANTS` and to the fixture.
fn name(error: WebAuthError) -> &'static str {
    match error {
        WebAuthError::MissingArgument => "MissingArgument",
        WebAuthError::MalformedArgument => "MalformedArgument",
        WebAuthError::NotInitialized => "NotInitialized",
        WebAuthError::AlreadyInitialized => "AlreadyInitialized",
        WebAuthError::InvalidTimeWindow => "InvalidTimeWindow",
        WebAuthError::NotYetValid => "NotYetValid",
        WebAuthError::Expired => "Expired",
        WebAuthError::Replay => "Replay",
        WebAuthError::Rejected => "Rejected",
        WebAuthError::UnknownNonce => "UnknownNonce",
    }
}

fn snapshot_entries() -> Vec<(u64, std::string::String)> {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../fixtures/web-auth-error-discriminants.json"
    ))
    .unwrap();
    fixture["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["code"].as_u64().unwrap(),
                entry["name"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[test]
fn discriminants_match_the_published_snapshot() {
    let actual: Vec<_> = VARIANTS
        .iter()
        .map(|error| (u64::from(*error as u32), name(*error).to_owned()))
        .collect();
    assert_eq!(actual, snapshot_entries());
}

struct Fixture {
    env: Env,
    contract_id: Address,
    account: Address,
    server: Address,
}

impl Fixture {
    fn new() -> Self {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_sequence_number(100);
        let contract_id = env.register(WebAuthFixture, ());
        let account = Address::generate(&env);
        let server = AddressPayload::AccountIdPublicKeyEd25519(BytesN::from_array(&env, &[1; 32]))
            .to_address(&env);
        Self {
            env,
            contract_id,
            account,
            server,
        }
    }

    fn client(&self) -> WebAuthFixtureClient<'_> {
        WebAuthFixtureClient::new(&self.env, &self.contract_id)
    }

    fn initialized(mode: FixtureMode) -> Self {
        let fixture = Self::new();
        fixture
            .client()
            .initialize(&Address::generate(&fixture.env), &mode, &50, &150);
        fixture
    }

    fn args(&self, nonce: &str) -> Map<Symbol, String> {
        let env = &self.env;
        let mut values = Map::new(env);
        for (key, value) in [
            ("account", self.account.to_string()),
            ("home_domain", String::from_str(env, "example.com")),
            ("web_auth_domain", String::from_str(env, "auth.example.com")),
            ("web_auth_domain_account", self.server.to_string()),
            ("nonce", String::from_str(env, nonce)),
        ] {
            values.set(Symbol::new(env, key), value);
        }
        values
    }

    /// Everything a refused call must leave untouched.
    fn state(&self) -> impl PartialEq + std::fmt::Debug + use<> {
        let client = self.client();
        let config = client.try_config().ok().and_then(Result::ok);
        let generation = client.config_generation();
        let storage = self.env.as_contract(&self.contract_id, || {
            let storage = self.env.storage();
            (
                storage.instance().get_ttl(),
                storage.temporary().all().len(),
            )
        });
        (config, generation, storage)
    }

    fn assert_refused<T: std::fmt::Debug, C: std::fmt::Debug, I: std::fmt::Debug>(
        &self,
        expected: WebAuthError,
        call: impl FnOnce(&WebAuthFixtureClient<'_>) -> Result<Result<T, C>, Result<WebAuthError, I>>,
    ) {
        let before = self.state();
        let result = call(&self.client());
        // Read events before any other invocation replaces them.
        assert_eq!(self.env.events().all().events().len(), 0);
        assert!(
            matches!(result, Err(Ok(error)) if error == expected),
            "expected {expected:?}, got {result:?}"
        );
        assert_eq!(self.state(), before);
    }
}

fn trigger(error: WebAuthError) {
    let accepting = || Fixture::initialized(FixtureMode::Accept);
    match error {
        WebAuthError::MissingArgument => {
            let fixture = accepting();
            let empty = Map::new(&fixture.env);
            fixture.assert_refused(error, |client| client.try_web_auth_verify(&empty));
        }
        WebAuthError::MalformedArgument => {
            let fixture = accepting();
            let values = fixture.args("");
            fixture.assert_refused(error, |client| client.try_web_auth_verify(&values));
        }
        WebAuthError::NotInitialized => {
            let fixture = Fixture::new();
            let values = fixture.args("nonce");
            fixture.assert_refused(error, |client| client.try_web_auth_verify(&values));
        }
        WebAuthError::AlreadyInitialized => {
            let fixture = accepting();
            let admin = Address::generate(&fixture.env);
            fixture.assert_refused(error, |client| {
                client.try_initialize(&admin, &FixtureMode::Reject, &1, &2)
            });
        }
        WebAuthError::InvalidTimeWindow => {
            accepting().assert_refused(error, |client| {
                client.try_configure(&FixtureMode::Accept, &5, &4)
            });
        }
        WebAuthError::NotYetValid | WebAuthError::Expired => {
            let fixture = accepting();
            let ledger = if error == WebAuthError::Expired {
                151
            } else {
                49
            };
            fixture.env.ledger().set_sequence_number(ledger);
            let values = fixture.args("nonce");
            fixture.assert_refused(error, |client| client.try_web_auth_verify(&values));
        }
        WebAuthError::Replay => {
            let fixture = accepting();
            let values = fixture.args("nonce");
            fixture.client().web_auth_verify(&values);
            fixture.assert_refused(error, |client| client.try_web_auth_verify(&values));
        }
        WebAuthError::Rejected => {
            let fixture = Fixture::initialized(FixtureMode::Reject);
            let values = fixture.args("nonce");
            fixture.assert_refused(error, |client| client.try_web_auth_verify(&values));
        }
        WebAuthError::UnknownNonce => {
            let fixture = accepting();
            let nonce = String::from_str(&fixture.env, "absent");
            fixture.assert_refused(error, |client| client.try_reset_nonce(&nonce));
        }
    }
}

#[test]
fn every_error_is_reachable_and_leaves_no_trace() {
    for error in VARIANTS {
        trigger(error);
    }
}
