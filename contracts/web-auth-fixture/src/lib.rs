#![no_std]
#![allow(
    clippy::missing_errors_doc,
    clippy::needless_pass_by_value,
    clippy::too_many_arguments,
    clippy::fn_params_excessive_bools,
    clippy::must_use_candidate
)]

use soroban_sdk::{
    Address, BytesN, Env, Map, String, Symbol, contract, contracterror, contractevent,
    contractimpl, contracttype,
};

pub const SEP_45_VERSION: &str = "0.1.1";

// The fixture uses five-second ledgers. Replay markers remain live for one day
// and are automatically renewed to that target only on successful consumption.
const NONCE_TTL_THRESHOLD: u32 = 720;
const NONCE_TTL_TARGET: u32 = 17_280;

#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum WebAuthError {
    MissingArgument = 1,
    MalformedArgument = 2,
    NotInitialized = 3,
    AlreadyInitialized = 4,
    InvalidTimeWindow = 5,
    NotYetValid = 6,
    Expired = 7,
    Replay = 8,
    Rejected = 9,
    UnknownNonce = 10,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixtureMode {
    Accept,
    Reject,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixtureConfig {
    pub admin: Address,
    pub mode: FixtureMode,
    pub valid_from_ledger: u32,
    pub expires_at_ledger: u32,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Config,
    Nonce(BytesN<32>),
    /// Monotonic fixture configuration generation. Separate from `FixtureConfig`
    /// so the public config layout stays compatible.
    Generation,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixtureConfigured {
    #[topic]
    pub admin: Address,
    pub mode: FixtureMode,
    pub valid_from_ledger: u32,
    pub expires_at_ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticationVerified {
    #[topic]
    pub account: Address,
    #[topic]
    pub nonce_hash: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FixtureNonceReset {
    #[topic]
    pub admin: Address,
    #[topic]
    pub nonce_hash: BytesN<32>,
}

#[contract]
pub struct WebAuthFixture;

fn required(args: &Map<Symbol, String>, env: &Env, name: &str) -> Result<String, WebAuthError> {
    args.get(Symbol::new(env, name))
        .ok_or(WebAuthError::MissingArgument)
}

fn nonce_hash(env: &Env, nonce: &String) -> BytesN<32> {
    env.crypto().sha256(&nonce.to_bytes()).to_bytes()
}

fn validate_text(value: &String, max_length: u32) -> Result<(), WebAuthError> {
    if value.is_empty() || value.len() > max_length {
        return Err(WebAuthError::MalformedArgument);
    }

    let bytes = value.to_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes.get_unchecked(i);
        if byte < 0x20 || byte == 0x7f {
            return Err(WebAuthError::MalformedArgument);
        }
        if byte == 0xc2 && i + 1 < bytes.len() {
            let next = bytes.get_unchecked(i + 1);
            if (0x80..=0x9f).contains(&next) {
                return Err(WebAuthError::MalformedArgument);
            }
        }
        if i + 2 < bytes.len()
            && byte == 0xe2
            && bytes.get_unchecked(i + 1) == 0x80
            && matches!(bytes.get_unchecked(i + 2), 0xa8 | 0xa9)
        {
            return Err(WebAuthError::MalformedArgument);
        }
        i += 1;
    }
    Ok(())
}

fn validate_domain(value: &String, max_length: u32) -> Result<(), WebAuthError> {
    validate_text(value, max_length)?;
    let bytes = value.to_bytes();
    for b in bytes.iter() {
        if b > 127 {
            return Err(WebAuthError::MalformedArgument);
        }
    }
    if bytes.last() == Some(b'.') {
        return Err(WebAuthError::MalformedArgument);
    }
    Ok(())
}

fn validate_domain(value: &String) -> Result<(), WebAuthError> {
    validate_text(value, 253)?;
    let bytes = value.to_bytes();
    let mut label_len = 0u32;
    for byte in bytes.iter() {
        if byte == b'.' {
            if label_len == 0 || label_len > 63 {
                return Err(WebAuthError::MalformedArgument);
            }
            label_len = 0;
        } else {
            label_len = label_len.saturating_add(1);
        }
    }
    if label_len == 0 || label_len > 63 {
        return Err(WebAuthError::MalformedArgument);
    }
    Ok(())
}

fn validate_nonce(value: &String) -> Result<(), WebAuthError> {
    validate_text(value, 128)?;
    let bytes = value.to_bytes();
    if bytes.get(0).map(|b| b.is_ascii_whitespace()).unwrap_or(true)
        || bytes
            .get(bytes.len().saturating_sub(1))
            .map(|b| b.is_ascii_whitespace())
            .unwrap_or(true)
    {
        return Err(WebAuthError::MalformedArgument);
    }
    Ok(())
}

fn validate_domain(value: &String) -> Result<(), WebAuthError> {
    validate_text(value, 253)?;
    let bytes = value.to_bytes();
    let mut label_len = 0u32;
    for byte in bytes.iter() {
        if byte == b'.' {
            if label_len == 0 || label_len > 63 {
                return Err(WebAuthError::MalformedArgument);
            }
            label_len = 0;
        } else {
            label_len = label_len.saturating_add(1);
        }
    }
    if label_len == 0 || label_len > 63 {
        return Err(WebAuthError::MalformedArgument);
    }
    Ok(())
}

fn validate_nonce(value: &String) -> Result<(), WebAuthError> {
    validate_text(value, 128)?;
    let bytes = value.to_bytes();
    if bytes.get(0).map(|b| b.is_ascii_whitespace()).unwrap_or(true)
        || bytes
            .get(bytes.len().saturating_sub(1))
            .map(|b| b.is_ascii_whitespace())
            .unwrap_or(true)
    {
        return Err(WebAuthError::MalformedArgument);
    }
    Ok(())
}

fn validate_address(value: &String, prefix: u8) -> Result<(), WebAuthError> {
    let bytes = value.to_bytes();
    if bytes.len() != 56 || bytes.get(0).unwrap() != prefix {
        return Err(WebAuthError::MalformedArgument);
    }
    Ok(())
}

fn validate_window(valid_from_ledger: u32, expires_at_ledger: u32) -> Result<(), WebAuthError> {
    if valid_from_ledger > expires_at_ledger {
        return Err(WebAuthError::InvalidTimeWindow);
    }
    Ok(())
}

fn read_config(env: &Env) -> Result<FixtureConfig, WebAuthError> {
    env.storage()
        .instance()
        .get(&DataKey::Config)
        .ok_or(WebAuthError::NotInitialized)
}

fn read_generation(env: &Env) -> u32 {
    env.storage()
        .persistent()
        .get(&DataKey::Generation)
        .unwrap_or(0)
}

fn write_generation(env: &Env, generation: u32) {
    env.storage()
        .persistent()
        .set(&DataKey::Generation, &generation);
}

struct ParsedArgs {
    account: Address,
    server: Address,
    client_domain_account: Option<Address>,
    nonce: String,
}

fn parse_args(env: &Env, args: &Map<Symbol, String>) -> Result<ParsedArgs, WebAuthError> {
    if args.len() > 7 {
        return Err(WebAuthError::MalformedArgument);
    }
    let account = required(args, env, "account")?;
    let home_domain = required(args, env, "home_domain")?;
    let web_auth_domain = required(args, env, "web_auth_domain")?;
    let server = required(args, env, "web_auth_domain_account")?;
    let nonce = required(args, env, "nonce")?;
    let client_domain = args.get(Symbol::new(env, "client_domain"));
    let client_domain_account = args.get(Symbol::new(env, "client_domain_account"));

    validate_address(&account, b'C')?;
    validate_address(&server, b'G')?;
    validate_domain(&home_domain)?;
    validate_domain(&web_auth_domain)?;
    validate_nonce(&nonce)?;

    if client_domain.is_some() != client_domain_account.is_some() {
        return Err(WebAuthError::MalformedArgument);
    }
    if let Some(domain) = client_domain {
        validate_domain(&domain)?;
    }
    if let Some(domain_account) = &client_domain_account {
        validate_address(domain_account, b'G')?;
    }

    Ok(ParsedArgs {
        account: Address::from_string(&account),
        server: Address::from_string(&server),
        client_domain_account: client_domain_account.map(|value| Address::from_string(&value)),
        nonce,
    })
}

#[contractimpl]
impl WebAuthFixture {
    pub fn initialize(
        env: Env,
        admin: Address,
        mode: FixtureMode,
        valid_from_ledger: u32,
        expires_at_ledger: u32,
    ) -> Result<(), WebAuthError> {
        if env.storage().instance().has(&DataKey::Config) {
            return Err(WebAuthError::AlreadyInitialized);
        }
        validate_window(valid_from_ledger, expires_at_ledger)?;
        admin.require_auth();
        let config = FixtureConfig {
            admin: admin.clone(),
            mode,
            valid_from_ledger,
            expires_at_ledger,
        };
        env.storage().instance().set(&DataKey::Config, &config);
        write_generation(&env, 1);
        FixtureConfigured {
            admin,
            mode,
            valid_from_ledger,
            expires_at_ledger,
        }
        .publish(&env);
        Ok(())
    }

    pub fn configure(
        env: Env,
        mode: FixtureMode,
        valid_from_ledger: u32,
        expires_at_ledger: u32,
    ) -> Result<(), WebAuthError> {
        validate_window(valid_from_ledger, expires_at_ledger)?;
        let mut config = read_config(&env)?;
        config.admin.require_auth();
        if config.mode == mode
            && config.valid_from_ledger == valid_from_ledger
            && config.expires_at_ledger == expires_at_ledger
        {
            return Ok(());
        }
        config.mode = mode;
        config.valid_from_ledger = valid_from_ledger;
        config.expires_at_ledger = expires_at_ledger;
        env.storage().instance().set(&DataKey::Config, &config);
        write_generation(&env, read_generation(&env).saturating_add(1));
        FixtureConfigured {
            admin: config.admin,
            mode,
            valid_from_ledger,
            expires_at_ledger,
        }
        .publish(&env);
        Ok(())
    }

    pub fn config_generation(env: Env) -> u32 {
        read_generation(&env)
    }

    pub fn reset_nonce(env: Env, nonce: String) -> Result<(), WebAuthError> {
        validate_text(&nonce, 128)?;
        let config = read_config(&env)?;
        config.admin.require_auth();
        let nonce_hash = nonce_hash(&env, &nonce);
        let key = DataKey::Nonce(nonce_hash.clone());
        if !env.storage().temporary().has(&key) {
            return Err(WebAuthError::UnknownNonce);
        }
        env.storage().temporary().remove(&key);
        FixtureNonceReset {
            admin: config.admin,
            nonce_hash,
        }
        .publish(&env);
        Ok(())
    }

    pub fn config(env: Env) -> Result<FixtureConfig, WebAuthError> {
        read_config(&env)
    }

    #[must_use]
    pub fn is_nonce_consumed(env: Env, nonce: String) -> bool {
        let key = DataKey::Nonce(nonce_hash(&env, &nonce));
        env.storage().temporary().has(&key)
    }

    #[must_use]
    pub fn schema_version(_env: Env) -> u32 {
        rampspec_shared_types::SCHEMA_VERSION
    }

    #[must_use]
    pub fn is_test_only(_env: Env) -> bool {
        true
    }

    #[must_use]
    pub fn sep_version(env: Env) -> String {
        String::from_str(&env, SEP_45_VERSION)
    }

    pub fn web_auth_verify(env: Env, args: Map<Symbol, String>) -> Result<(), WebAuthError> {
        let parsed = parse_args(&env, &args)?;
        let config = read_config(&env)?;
        let current_ledger = env.ledger().sequence();
        if current_ledger < config.valid_from_ledger {
            return Err(WebAuthError::NotYetValid);
        }
        if current_ledger > config.expires_at_ledger {
            return Err(WebAuthError::Expired);
        }
        if config.mode == FixtureMode::Reject {
            return Err(WebAuthError::Rejected);
        }
        let nonce_hash = nonce_hash(&env, &parsed.nonce);
        let nonce_key = DataKey::Nonce(nonce_hash.clone());
        if env.storage().temporary().has(&nonce_key) {
            return Err(WebAuthError::Replay);
        }

        parsed.account.require_auth();
        parsed.server.require_auth();
        if let Some(client_domain_account) = parsed.client_domain_account {
            client_domain_account.require_auth();
        }

        env.storage().temporary().set(&nonce_key, &true);
        env.storage()
            .temporary()
            .extend_ttl(&nonce_key, NONCE_TTL_THRESHOLD, NONCE_TTL_TARGET);
        AuthenticationVerified {
            account: parsed.account,
            nonce_hash,
        }
        .publish(&env);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::{
        DataKey, FixtureMode, NONCE_TTL_TARGET, SEP_45_VERSION, WebAuthError, WebAuthFixture,
        WebAuthFixtureClient, nonce_hash,
    };
    use proptest::prelude::*;
    use soroban_sdk::{
        Address, BytesN, Env, IntoVal, Map, String, Symbol,
        address_payload::AddressPayload,
        testutils::{
            Address as _, AuthorizedFunction, Events as _, Ledger as _, storage::Temporary,
        },
    };

    const CURRENT_LEDGER: u32 = 100;

    fn account_address(env: &Env, seed: u8) -> Address {
        AddressPayload::AccountIdPublicKeyEd25519(BytesN::from_array(env, &[seed; 32]))
            .to_address(env)
    }

    fn args(
        env: &Env,
        account: &Address,
        server: &Address,
        client_domain: Option<&Address>,
        nonce: &str,
    ) -> Map<Symbol, String> {
        let mut args = Map::new(env);
        args.set(Symbol::new(env, "account"), account.to_string());
        args.set(
            Symbol::new(env, "home_domain"),
            String::from_str(env, "anchor.example"),
        );
        args.set(
            Symbol::new(env, "web_auth_domain"),
            String::from_str(env, "auth.anchor.example"),
        );
        args.set(
            Symbol::new(env, "web_auth_domain_account"),
            server.to_string(),
        );
        args.set(Symbol::new(env, "nonce"), String::from_str(env, nonce));
        if let Some(client_domain) = client_domain {
            args.set(
                Symbol::new(env, "client_domain"),
                String::from_str(env, "wallet.example"),
            );
            args.set(
                Symbol::new(env, "client_domain_account"),
                client_domain.to_string(),
            );
        }
        args
    }

    fn setup(mode: FixtureMode) -> (Env, Address, Address, Address) {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().set_sequence_number(CURRENT_LEDGER);
        let contract_id = env.register(WebAuthFixture, ());
        let admin = Address::generate(&env);
        let account = Address::generate(&env);
        let server = account_address(&env, 1);
        WebAuthFixtureClient::new(&env, &contract_id).initialize(
            &admin,
            &mode,
            &(CURRENT_LEDGER - 1),
            &(CURRENT_LEDGER + 1),
        );
        (env, contract_id, account, server)
    }

    #[test]
    fn nonce_hash_separates_boundary_and_structured_corpus() {
        let env = Env::default();
        let nonce_corpus = [
            String::from_str(&env, ""),
            String::from_str(&env, "a"),
            String::from_str(&env, "ab"),
            String::from_str(&env, "prefix-a"),
            String::from_str(&env, "prefix-b"),
            String::from_str(&env, "nonce-ñ"),
            String::from_str(&env, "nonce-東京"),
            String::from_str(&env, &"x".repeat(128)),
        ];

        let mut derived = std::vec::Vec::new();
        for nonce in &nonce_corpus {
            derived.push(nonce_hash(&env, nonce));
        }

        for left in 0..derived.len() {
            for right in (left + 1)..derived.len() {
                assert_ne!(derived[left], derived[right]);
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 32, ..ProptestConfig::default() })]

        #[test]
        fn distinct_nonce_hashes_remain_separated(
            left in "[^\\n]{0,128}",
            right in "[^\\n]{0,128}",
        ) {
            prop_assume!(left != right);
            let env = Env::default();
            let left_nonce = String::from_str(&env, &left);
            let right_nonce = String::from_str(&env, &right);
            prop_assert_ne!(nonce_hash(&env, &left_nonce), nonce_hash(&env, &right_nonce));
        }
    }

    #[test]
    fn exposes_test_only_pinned_interface_metadata() {
        let env = Env::default();
        let contract_id = env.register(WebAuthFixture, ());
        let client = WebAuthFixtureClient::new(&env, &contract_id);

        assert!(client.is_test_only());
        assert_eq!(client.sep_version(), String::from_str(&env, SEP_45_VERSION));
    }

    #[test]
    fn requires_every_mandatory_argument() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(WebAuthFixture, ());
        let account = Address::generate(&env);
        let server = account_address(&env, 1);
        let client = WebAuthFixtureClient::new(&env, &contract_id);
        for name in [
            "account",
            "home_domain",
            "web_auth_domain",
            "web_auth_domain_account",
            "nonce",
        ] {
            let mut values = args(&env, &account, &server, None, "nonce");
            values.remove(Symbol::new(&env, name));
            assert_eq!(
                client.try_web_auth_verify(&values),
                Err(Ok(WebAuthError::MissingArgument))
            );
        }
    }

    #[test]
    fn authorization_roots_have_no_sub_invocations() {
        let (env, contract_id, account, server) = setup(FixtureMode::Accept);
        let client_domain = account_address(&env, 2);
        let values = args(&env, &account, &server, Some(&client_domain), "nonce");
        let client = WebAuthFixtureClient::new(&env, &contract_id);

        env.cost_estimate().budget().reset_tracker();
        client.web_auth_verify(&values);
        assert!(env.cost_estimate().budget().cpu_instruction_cost() <= 20_000_000);
        assert!(env.cost_estimate().budget().memory_bytes_cost() <= 16_000_000);

        let auths = env.auths();
        assert_eq!(auths.len(), 3);
        for (authorizer, invocation) in auths {
            assert!(authorizer == account || authorizer == server || authorizer == client_domain);
            assert!(invocation.sub_invocations.is_empty());
            assert_eq!(
                invocation.function,
                AuthorizedFunction::Contract((
                    contract_id.clone(),
                    Symbol::new(&env, "web_auth_verify"),
                    (values.clone(),).into_val(&env),
                ))
            );
        }
    }

    #[test]
    fn consumes_nonce_once_and_allows_admin_reset() {
        let (env, contract_id, account, server) = setup(FixtureMode::Accept);
        let client = WebAuthFixtureClient::new(&env, &contract_id);
        let nonce = String::from_str(&env, "one-time");
        let values = args(&env, &account, &server, None, "one-time");

        client.web_auth_verify(&values);
        assert!(client.is_nonce_consumed(&nonce));
        assert_eq!(
            client.try_web_auth_verify(&values),
            Err(Ok(WebAuthError::Replay))
        );

        client.reset_nonce(&nonce);
        assert!(!client.is_nonce_consumed(&nonce));
        client.web_auth_verify(&values);
        assert_eq!(env.events().all().events().len(), 1);
    }

    #[test]
    fn nonce_ttl_is_set_once_and_reset_clears_marker() {
        let (env, contract_id, account, server) = setup(FixtureMode::Accept);
        let client = WebAuthFixtureClient::new(&env, &contract_id);
        let nonce = String::from_str(&env, "ttl-boundary");
        let values = args(&env, &account, &server, None, "ttl-boundary");

        client.web_auth_verify(&values);
        let nonce_key = DataKey::Nonce(nonce_hash(&env, &nonce));
        let ttl = env.as_contract(&contract_id, || {
            env.storage().temporary().get_ttl(&nonce_key)
        });
        assert_eq!(ttl, NONCE_TTL_TARGET);

        assert_eq!(
            client.try_web_auth_verify(&values),
            Err(Ok(WebAuthError::Replay))
        );
        let ttl_after_replay = env.as_contract(&contract_id, || {
            env.storage().temporary().get_ttl(&nonce_key)
        });
        assert_eq!(ttl_after_replay, ttl);

        client.reset_nonce(&nonce);
        assert!(!client.is_nonce_consumed(&nonce));

        env.ledger().set_sequence_number(CURRENT_LEDGER + 20_000);
        assert!(!client.is_nonce_consumed(&nonce));
    }

    #[test]
    fn failed_verification_does_not_create_or_extend_nonce_ttl() {
        let (env, contract_id, account, server) = setup(FixtureMode::Reject);
        let client = WebAuthFixtureClient::new(&env, &contract_id);
        let nonce = String::from_str(&env, "failed");
        let values = args(&env, &account, &server, None, "failed");

        assert_eq!(
            client.try_web_auth_verify(&values),
            Err(Ok(WebAuthError::Rejected))
        );
        assert!(!client.is_nonce_consumed(&nonce));

        assert_eq!(
            client.try_reset_nonce(&nonce),
            Err(Ok(WebAuthError::UnknownNonce))
        );
        assert!(!client.is_nonce_consumed(&nonce));
    }

    #[test]
    fn configurable_rejection_and_time_bounds_are_stable() {
        let (env, contract_id, account, server) = setup(FixtureMode::Reject);
        let client = WebAuthFixtureClient::new(&env, &contract_id);
        let values = args(&env, &account, &server, None, "bounded");
        assert_eq!(
            client.try_web_auth_verify(&values),
            Err(Ok(WebAuthError::Rejected))
        );

        client.configure(
            &FixtureMode::Accept,
            &(CURRENT_LEDGER + 1),
            &(CURRENT_LEDGER + 2),
        );
        assert_eq!(
            client.try_web_auth_verify(&values),
            Err(Ok(WebAuthError::NotYetValid))
        );

        env.ledger().set_sequence_number(CURRENT_LEDGER + 3);
        assert_eq!(
            client.try_web_auth_verify(&values),
            Err(Ok(WebAuthError::Expired))
        );
    }

    #[test]
    fn control_characters_are_rejected_for_every_text_argument() {
        let (env, contract_id, account, server) = setup(FixtureMode::Accept);
        let client = WebAuthFixtureClient::new(&env, &contract_id);
        let client_domain = account_address(&env, 2);

        for (field, value) in [
            ("home_domain", "anchor.example\u{0000}"),
            ("web_auth_domain", "auth.example\n"),
            ("nonce", "nonce\r"),
            ("client_domain", "wallet.example\u{007f}"),
        ] {
            let mut values = args(&env, &account, &server, Some(&client_domain), "safe-nonce");
            values.set(Symbol::new(&env, field), String::from_str(&env, value));
            assert_eq!(
                client.try_web_auth_verify(&values),
                Err(Ok(WebAuthError::MalformedArgument))
            );
            assert!(!client.is_nonce_consumed(&String::from_str(&env, "safe-nonce")));
        }

        assert_eq!(
            client.try_reset_nonce(&String::from_str(&env, "reset\u{0000}nonce")),
            Err(Ok(WebAuthError::MalformedArgument))
        );
        assert_eq!(env.events().all().events().len(), 0);
    }

    #[test]
    fn text_length_boundaries_remain_exact() {
        let env = Env::default();
        assert!(super::validate_text(&String::from_str(&env, &"a".repeat(253)), 253).is_ok());
        assert_eq!(
            super::validate_text(&String::from_str(&env, &"a".repeat(254)), 253),
            Err(WebAuthError::MalformedArgument)
        );
        assert!(super::validate_text(&String::from_str(&env, &"n".repeat(128)), 128).is_ok());
        assert_eq!(
            super::validate_text(&String::from_str(&env, &"n".repeat(129)), 128),
            Err(WebAuthError::MalformedArgument)
        );
    }

    #[test]
    fn malformed_arguments_fail_before_authorization() {
        let (env, contract_id, account, server) = setup(FixtureMode::Accept);
        let client = WebAuthFixtureClient::new(&env, &contract_id);

        let mut empty_nonce = args(&env, &account, &server, None, "nonce");
        empty_nonce.set(Symbol::new(&env, "nonce"), String::from_str(&env, ""));
        assert_eq!(
            client.try_web_auth_verify(&empty_nonce),
            Err(Ok(WebAuthError::MalformedArgument))
        );

        let mut unpaired_domain = args(&env, &account, &server, None, "nonce");
        unpaired_domain.set(
            Symbol::new(&env, "client_domain"),
            String::from_str(&env, "wallet.example"),
        );
        assert_eq!(
            client.try_web_auth_verify(&unpaired_domain),
            Err(Ok(WebAuthError::MalformedArgument))
        );

        let mut wrong_account_kind = args(&env, &account, &server, None, "nonce");
        wrong_account_kind.set(Symbol::new(&env, "account"), server.to_string());
        assert_eq!(
            client.try_web_auth_verify(&wrong_account_kind),
            Err(Ok(WebAuthError::MalformedArgument))
        );
    }

    #[test]
    fn configuration_generation_is_idempotent_and_fail_closed() {
        let (env, contract_id, _, _) = setup(FixtureMode::Accept);
        let client = WebAuthFixtureClient::new(&env, &contract_id);
        assert_eq!(client.config_generation(), 1);

        // `events().all()` reports the most recent invocation, so each check
        // runs immediately after the call it describes.
        client.configure(
            &FixtureMode::Accept,
            &(CURRENT_LEDGER - 1),
            &(CURRENT_LEDGER + 1),
        );
        assert_eq!(env.events().all().events().len(), 0);
        assert_eq!(client.config_generation(), 1);

        assert_eq!(
            client.try_configure(&FixtureMode::Accept, &5, &1),
            Err(Ok(WebAuthError::InvalidTimeWindow))
        );
        assert_eq!(env.events().all().events().len(), 0);
        assert_eq!(client.config_generation(), 1);

        client.configure(
            &FixtureMode::Reject,
            &(CURRENT_LEDGER - 1),
            &(CURRENT_LEDGER + 1),
        );
        assert_eq!(env.events().all().events().len(), 1);
        assert_eq!(client.config_generation(), 2);
    }

    #[test]
    fn rejected_nonce_reset_does_not_emit_or_consume() {
        let (env, contract_id, account, server) = setup(FixtureMode::Accept);
        let client = WebAuthFixtureClient::new(&env, &contract_id);
        let nonce = String::from_str(&env, "missing-nonce");
        assert_eq!(
            client.try_reset_nonce(&nonce),
            Err(Ok(WebAuthError::UnknownNonce))
        );
        assert_eq!(env.events().all().events().len(), 0);
        assert!(!client.is_nonce_consumed(&nonce));
        assert_eq!(client.config_generation(), 1);

        client.web_auth_verify(&args(&env, &account, &server, None, "once"));
        env.cost_estimate().budget().reset_tracker();
        client.reset_nonce(&String::from_str(&env, "once"));
        let budget = env.cost_estimate().budget();
        assert!(budget.cpu_instruction_cost() <= 15_000_000);
        assert!(budget.memory_bytes_cost() <= 12_000_000);
    }

    #[test]
    fn rejects_excess_argument_map_entries_before_parsing() {
        let (env, contract_id, account, server) = setup(FixtureMode::Accept);
        let client = WebAuthFixtureClient::new(&env, &contract_id);
        let mut excess_args = args(&env, &account, &server, None, "nonce");
        excess_args.set(
            Symbol::new(&env, "extra_field1"),
            String::from_str(&env, "value"),
        );
        excess_args.set(
            Symbol::new(&env, "extra_field2"),
            String::from_str(&env, "value"),
        );
        excess_args.set(
            Symbol::new(&env, "extra_field3"),
            String::from_str(&env, "value"),
        );
        assert_eq!(
            client.try_web_auth_verify(&excess_args),
            Err(Ok(WebAuthError::MalformedArgument))
        );
    }

    #[test]
    fn domain_validation_accepts_ascii_and_punycode() {
        let (env, contract_id, account, server) = setup(FixtureMode::Accept);
        let client = WebAuthFixtureClient::new(&env, &contract_id);

        let test_cases = [
            (
                "ANCHOR.EXAMPLE",
                "AUTH.ANCHOR.EXAMPLE",
                "WALLET.EXAMPLE",
                "nonce-0",
            ),
            (
                "xn--anchor-9ua.example",
                "xn--auth-7ua.anchor.example",
                "xn--wallet-8ua.example",
                "nonce-1",
            ),
            (
                "example.com",
                "auth.example.com",
                "wallet.example",
                "nonce-2",
            ),
            (
                "sub.domain.example",
                "auth.sub.domain.example",
                "wallet.sub.domain.example",
                "nonce-3",
            ),
        ];
        for (home_domain, web_auth_domain, client_domain, nonce) in test_cases {
            let mut values = args(&env, &account, &server, None, nonce);
            values.set(
                Symbol::new(&env, "home_domain"),
                String::from_str(&env, home_domain),
            );
            values.set(
                Symbol::new(&env, "web_auth_domain"),
                String::from_str(&env, web_auth_domain),
            );
            values.set(
                Symbol::new(&env, "client_domain"),
                String::from_str(&env, client_domain),
            );
            values.set(
                Symbol::new(&env, "client_domain_account"),
                server.to_string(),
            );
            client.web_auth_verify(&values);
        }
    }

    #[test]
    fn domain_validation_rejects_unicode() {
        let (env, contract_id, account, server) = setup(FixtureMode::Accept);
        let client = WebAuthFixtureClient::new(&env, &contract_id);

        for (home_domain, web_auth_domain, client_domain) in [
            (
                "anc\u{00e9}hor.example",
                "auth.anchor.example",
                "wallet.example",
            ),
            ("anchor.example", "\u{00e9}xample.com", "wallet.example"),
            (
                "anchor.example",
                "auth.anchor.example",
                "wall\u{00e9}t.example",
            ),
        ] {
            let mut values = args(&env, &account, &server, None, "nonce");
            values.set(
                Symbol::new(&env, "home_domain"),
                String::from_str(&env, home_domain),
            );
            values.set(
                Symbol::new(&env, "web_auth_domain"),
                String::from_str(&env, web_auth_domain),
            );
            values.set(
                Symbol::new(&env, "client_domain"),
                String::from_str(&env, client_domain),
            );
            values.set(
                Symbol::new(&env, "client_domain_account"),
                server.to_string(),
            );
            assert_eq!(
                client.try_web_auth_verify(&values),
                Err(Ok(WebAuthError::MalformedArgument))
            );
        }
    }

    #[test]
    fn domain_validation_rejects_trailing_dot() {
        let (env, contract_id, account, server) = setup(FixtureMode::Accept);
        let client = WebAuthFixtureClient::new(&env, &contract_id);

        for (home_domain, web_auth_domain, client_domain) in [
            ("anchor.example.", "auth.anchor.example", "wallet.example"),
            ("anchor.example", "auth.anchor.example.", "wallet.example"),
            ("anchor.example", "auth.anchor.example", "wallet.example."),
        ] {
            let mut values = args(&env, &account, &server, None, "nonce");
            values.set(
                Symbol::new(&env, "home_domain"),
                String::from_str(&env, home_domain),
            );
            values.set(
                Symbol::new(&env, "web_auth_domain"),
                String::from_str(&env, web_auth_domain),
            );
            values.set(
                Symbol::new(&env, "client_domain"),
                String::from_str(&env, client_domain),
            );
            values.set(
                Symbol::new(&env, "client_domain_account"),
                server.to_string(),
            );
            assert_eq!(
                client.try_web_auth_verify(&values),
                Err(Ok(WebAuthError::MalformedArgument))
            );
        }
    }

    #[test]
    fn domain_validation_enforces_length_boundary() {
        let (env, contract_id, account, server) = setup(FixtureMode::Accept);
        let client = WebAuthFixtureClient::new(&env, &contract_id);

        let max_domain = "a".repeat(253);
        let over_domain = "a".repeat(254);

        let mut values = args(&env, &account, &server, None, "nonce");
        values.set(
            Symbol::new(&env, "home_domain"),
            String::from_str(&env, &max_domain),
        );
        values.set(
            Symbol::new(&env, "web_auth_domain"),
            String::from_str(&env, "auth.example"),
        );
        values.set(
            Symbol::new(&env, "client_domain"),
            String::from_str(&env, "wallet.example"),
        );
        values.set(
            Symbol::new(&env, "client_domain_account"),
            server.to_string(),
        );
        client.web_auth_verify(&values);

        values.set(
            Symbol::new(&env, "home_domain"),
            String::from_str(&env, &over_domain),
        );
        assert_eq!(
            client.try_web_auth_verify(&values),
            Err(Ok(WebAuthError::MalformedArgument))
        );
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerWindow {
    pub valid_from: u32,
    pub expires_at: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthError {
    OutsideLedgerWindow,
    InvalidClientDomainCombo,
    UnauthorizedAccount,
    ModeRejected,
}

pub fn is_within_ledger_window(window: &LedgerWindow, current_ledger: u32) -> bool {
    window.valid_from <= current_ledger && current_ledger <= window.expires_at
}

pub fn validate_client_domain_combo(
    has_client_domain_account: bool,
    has_client_domain_signature: bool,
    accounts_match: bool,
    has_duplicate_domain: bool,
) -> Result<(), AuthError> {
    if has_duplicate_domain {
        return Err(AuthError::InvalidClientDomainCombo);
    }

    match (has_client_domain_account, has_client_domain_signature) {
        (false, false) => Ok(()),
        (true, true) if accounts_match => Ok(()),
        _ => Err(AuthError::InvalidClientDomainCombo),
    }
}

pub fn evaluate_fixture_auth(
    mode: FixtureMode,
    window: &LedgerWindow,
    current_ledger: u32,
    is_authorized: bool,
    has_client_domain_account: bool,
    has_client_domain_signature: bool,
    accounts_match: bool,
    has_duplicate_domain: bool,
) -> Result<(), AuthError> {
    if !is_authorized {
        return Err(AuthError::UnauthorizedAccount);
    }
    if !is_within_ledger_window(window, current_ledger) {
        return Err(AuthError::OutsideLedgerWindow);
    }
    validate_client_domain_combo(
        has_client_domain_account,
        has_client_domain_signature,
        accounts_match,
        has_duplicate_domain,
    )?;
    if mode == FixtureMode::Reject {
        return Err(AuthError::ModeRejected);
    }
    Ok(())
}

/// Exact SEP-45 allowlisted keys.
// Not yet wired into `parse_args`: enabling strict key validation changes which
// requests are rejected and needs its own reviewed change. Kept so that work is
// not lost, and allowed here so `clippy -D warnings` stays green.
#[allow(dead_code)]
fn is_allowed_web_auth_key(env: &Env, key: &Symbol) -> bool {
    *key == Symbol::new(env, "account")
        || *key == Symbol::new(env, "home_domain")
        || *key == Symbol::new(env, "web_auth_domain")
        || *key == Symbol::new(env, "web_auth_domain_account")
        || *key == Symbol::new(env, "nonce")
        || *key == Symbol::new(env, "client_domain")
        || *key == Symbol::new(env, "client_domain_account")
}

#[allow(dead_code)]
fn validate_arg_keys_strict(env: &Env, args: &Map<Symbol, String>) -> Result<(), WebAuthError> {
    // 1. Reject any unknown/misspelled key deterministically before auth or nonce mutation
    for (key, _) in args.iter() {
        if !is_allowed_web_auth_key(env, &key) {
            return Err(WebAuthError::MalformedArgument);
        }
    }

    // 2. Enforce exact mandatory key set
    let mandatory = [
        "account",
        "home_domain",
        "web_auth_domain",
        "web_auth_domain_account",
        "nonce",
    ];
    for name in mandatory {
        let sym = Symbol::new(env, name);
        match args.get(sym) {
            Some(val) if !val.is_empty() => {}
            _ => return Err(WebAuthError::MalformedArgument),
        }
    }

    // 3. Enforce paired optional client_domain / client_domain_account presence
    let has_client_domain = args.contains_key(Symbol::new(env, "client_domain"));
    let has_client_domain_acct = args.contains_key(Symbol::new(env, "client_domain_account"));
    if has_client_domain != has_client_domain_acct {
        return Err(WebAuthError::MalformedArgument);
    }

    Ok(())
}
