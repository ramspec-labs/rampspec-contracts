//! Shared helpers for the web-auth-fixture integration tests.
#![allow(dead_code, clippy::needless_pass_by_value)]

use soroban_sdk::{
    Address, Bytes, BytesN, Env, IntoVal, Map, String, Symbol, Val, Vec,
    address_payload::AddressPayload,
    testutils::{Address as _, Ledger as _, MockAuth, MockAuthInvoke, storage::Temporary as _},
    vec,
};
use web_auth_fixture::{FixtureMode, WebAuthFixture, WebAuthFixtureClient};

pub const START_LEDGER: u32 = 100;
pub const VALID_FROM: u32 = START_LEDGER - 1;
pub const EXPIRES_AT: u32 = START_LEDGER + 1;

pub struct Fixture {
    pub env: Env,
    pub contract_id: Address,
    pub admin: Address,
    pub account: Address,
    pub server: Address,
}

impl Fixture {
    /// Registers and initializes the fixture with all authorizations mocked.
    pub fn new(mode: FixtureMode) -> Self {
        let fixture = Self::uninitialized();
        fixture
            .client()
            .initialize(&fixture.admin, &mode, &VALID_FROM, &EXPIRES_AT);
        fixture
    }

    /// Registers the contract without calling `initialize`.
    pub fn uninitialized() -> Self {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_sequence_number(START_LEDGER);
        let contract_id = env.register(WebAuthFixture, ());
        let admin = Address::generate(&env);
        let account = Address::generate(&env);
        let server = AddressPayload::AccountIdPublicKeyEd25519(BytesN::from_array(&env, &[1; 32]))
            .to_address(&env);
        Self {
            env,
            contract_id,
            admin,
            account,
            server,
        }
    }

    pub fn client(&self) -> WebAuthFixtureClient<'_> {
        WebAuthFixtureClient::new(&self.env, &self.contract_id)
    }

    pub fn text(&self, value: &str) -> String {
        String::from_str(&self.env, value)
    }

    pub fn args(&self, nonce: &str) -> Map<Symbol, String> {
        let env = &self.env;
        let mut values = Map::new(env);
        values.set(Symbol::new(env, "account"), self.account.to_string());
        values.set(
            Symbol::new(env, "home_domain"),
            String::from_str(env, "example.com"),
        );
        values.set(
            Symbol::new(env, "web_auth_domain"),
            String::from_str(env, "auth.example.com"),
        );
        values.set(
            Symbol::new(env, "web_auth_domain_account"),
            self.server.to_string(),
        );
        values.set(Symbol::new(env, "nonce"), String::from_str(env, nonce));
        values
    }

    pub fn verify(&self, nonce: &str) {
        self.client().web_auth_verify(&self.args(nonce));
    }

    pub fn set_ledger(&self, sequence: u32) {
        self.env.ledger().set_sequence_number(sequence);
    }

    /// Remaining TTL of a nonce marker, or `None` when no marker is stored.
    ///
    /// The key is rebuilt from the documented storage layout
    /// (`Nonce(sha256(nonce))`, encoded as `[Symbol("Nonce"), BytesN<32>]`), so
    /// these tests also pin that layout.
    pub fn nonce_ttl(&self, nonce: &str) -> Option<u32> {
        let env = &self.env;
        let hash = env
            .crypto()
            .sha256(&Bytes::from_slice(env, nonce.as_bytes()))
            .to_bytes();
        let key: Vec<Val> = vec![
            env,
            Symbol::new(env, "Nonce").into_val(env),
            hash.into_val(env),
        ];
        env.as_contract(&self.contract_id, || {
            let temporary = env.storage().temporary();
            temporary.has(&key).then(|| temporary.get_ttl(&key))
        })
    }

    /// Events published by the most recent invocation.
    pub fn last_event_count(&self) -> usize {
        use soroban_sdk::testutils::Events as _;
        self.env.events().all().events().len()
    }

    /// Authorizes `signer` alone for `function` on the fixture contract.
    pub fn authorize_only<A: IntoVal<Env, Vec<Val>>>(
        &self,
        signer: &Address,
        function: &str,
        args: A,
    ) {
        self.env.mock_auths(&[MockAuth {
            address: signer,
            invoke: &MockAuthInvoke {
                contract: &self.contract_id,
                fn_name: function,
                args: args.into_val(&self.env),
                sub_invokes: &[],
            },
        }]);
    }

    /// Removes every mocked authorization.
    pub fn revoke_all_auths(&self) {
        self.env.mock_auths(&[]);
    }
}
