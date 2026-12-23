// Shared by the `web_auth_arguments` fuzz target and the stable property test in
// `contracts/web-auth-fixture/tests/argument_decoding.rs`.
//
// The input bytes drive a hostile `web_auth_verify` argument map: a well formed
// map followed by removals, replacements and additions, including keys and
// values of the wrong host type.

use soroban_sdk::{
    Address, Bytes, BytesN, Env, IntoVal, Map, String, Symbol, Val, Vec,
    address_payload::AddressPayload,
    testutils::{
        Address as _, EnvTestConfig, Events as _, Ledger as _,
        storage::{Instance as _, Temporary as _},
    },
};
use web_auth_fixture::{FixtureMode, WebAuthError, WebAuthFixture, WebAuthFixtureClient};

const CPU_MAX: u64 = 20_000_000;
const MEMORY_MAX: u64 = 16_000_000;

const KEYS: [&str; 7] = [
    "account",
    "home_domain",
    "web_auth_domain",
    "web_auth_domain_account",
    "nonce",
    "client_domain",
    "client_domain_account",
];
const MANDATORY: usize = 5;

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let Some((first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        *first
    }

    fn length(&mut self) -> u32 {
        u32::from(u16::from_le_bytes([self.byte(), self.byte()]))
    }
}

fn strkey_address(env: &Env, seed: u8) -> Address {
    AddressPayload::AccountIdPublicKeyEd25519(BytesN::from_array(env, &[seed; 32])).to_address(env)
}

fn valid_value(env: &Env, key: usize, account: &Address) -> String {
    match key {
        0 => account.to_string(),
        1 => String::from_str(env, "anchor.example"),
        2 => String::from_str(env, "auth.anchor.example"),
        3 => strkey_address(env, 1).to_string(),
        4 => String::from_str(env, "fuzz-nonce"),
        5 => String::from_str(env, "wallet.example"),
        _ => strkey_address(env, 2).to_string(),
    }
}

fn hostile_value(env: &Env, input: &mut Input<'_>, key: usize, account: &Address) -> Val {
    match input.byte() % 9 {
        0 => valid_value(env, key, account).into_val(env),
        // Arbitrary bytes, including non UTF-8 and control characters.
        1 => {
            let mut raw = [0_u8; 300];
            let length = input.length() as usize % (raw.len() + 1);
            for slot in raw.iter_mut().take(length) {
                *slot = input.byte();
            }
            String::from_bytes(env, &raw[..length]).into_val(env)
        }
        // Text far beyond every documented bound.
        2 => {
            let raw = [b'a'; 4096];
            let length = input.length() as usize % (raw.len() + 1);
            String::from_bytes(env, &raw[..length]).into_val(env)
        }
        // A real address with one character replaced: right length and often the
        // right prefix, but a broken checksum or alphabet.
        3 => {
            let mut raw = [0_u8; 56];
            let source = if key == 0 {
                account.to_string()
            } else {
                strkey_address(env, 1).to_string()
            };
            source.copy_into_slice(&mut raw);
            raw[usize::from(input.byte()) % raw.len()] = input.byte();
            String::from_bytes(env, &raw).into_val(env)
        }
        4 => u32::from(input.byte()).into_val(env),
        5 => Symbol::new(env, "not_a_string").into_val(env),
        6 => Bytes::from_array(env, &[input.byte(); 8]).into_val(env),
        7 => account.clone().into_val(env),
        _ => Vec::<u32>::new(env).into_val(env),
    }
}

fn argument_map(env: &Env, input: &mut Input<'_>, account: &Address) -> (Map<Val, Val>, bool) {
    let mut values = Map::<Val, Val>::new(env);
    let flags = input.byte();
    let base = match flags % 3 {
        0 => 0,
        1 => MANDATORY,
        _ => KEYS.len(),
    };
    for (index, key) in KEYS.iter().enumerate().take(base) {
        values.set(
            Symbol::new(env, key).into_val(env),
            valid_value(env, index, account).into_val(env),
        );
    }

    let mutations = input.byte() % 12;
    for _ in 0..mutations {
        let operation = input.byte() % 6;
        let key = usize::from(input.byte()) % KEYS.len();
        let name: Val = Symbol::new(env, KEYS[key]).into_val(env);
        match operation {
            0 => {
                values.remove(name);
            }
            1..=3 => values.set(name, hostile_value(env, input, key, account)),
            // Keys that are not part of the interface, of several host types.
            4 => {
                let unknown: Val = match input.byte() % 3 {
                    0 => Symbol::new(env, "unexpected").into_val(env),
                    1 => u32::from(input.byte()).into_val(env),
                    _ => String::from_str(env, KEYS[key]).into_val(env),
                };
                values.set(unknown, hostile_value(env, input, key, account));
            }
            _ => {
                for extra in 0..u32::from(input.byte() % 32) {
                    values.set(extra.into_val(env), extra.into_val(env));
                }
            }
        }
    }
    (values, base != 0 && mutations == 0)
}

/// Runs one hostile argument map and checks the decoding invariants.
///
/// `check_authorization` also proves that a refused map is refused without any
/// signature. It is off under libFuzzer, whose panic hook would abort on the
/// authorization failure raised for a map that decodes successfully.
pub fn run(data: &[u8], check_authorization: bool) {
    let mut input = Input(data);
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.mock_all_auths();
    env.ledger().set_sequence_number(100);
    let contract_id = env.register(WebAuthFixture, ());
    let client = WebAuthFixtureClient::new(&env, &contract_id);
    client.initialize(
        &Address::generate(&env),
        &FixtureMode::Accept,
        &0,
        &u32::MAX,
    );
    let account = Address::generate(&env);
    let (values, well_formed) = argument_map(&env, &mut input, &account);

    let snapshot = || {
        let config = client.config();
        let generation = client.config_generation();
        let (instance_ttl, markers) = env.as_contract(&contract_id, || {
            (
                env.storage().instance().get_ttl(),
                env.storage().temporary().all().len(),
            )
        });
        (config, generation, instance_ttl, markers)
    };
    let before = snapshot();

    let invoke = || {
        env.try_invoke_contract::<(), WebAuthError>(
            &contract_id,
            &Symbol::new(&env, "web_auth_verify"),
            soroban_sdk::vec![&env, values.to_val()],
        )
    };

    env.cost_estimate().budget().reset_tracker();
    let outcome = invoke();
    let cpu = env.cost_estimate().budget().cpu_instruction_cost();
    let memory = env.cost_estimate().budget().memory_bytes_cost();
    let events = env.events().all().events().len();
    assert!(cpu <= CPU_MAX, "CPU cost {cpu} exceeds {CPU_MAX}");
    assert!(
        memory <= MEMORY_MAX,
        "memory cost {memory} exceeds {MEMORY_MAX}"
    );

    match outcome {
        Ok(Ok(())) => {
            assert!(values.len() <= 7, "oversized map accepted");
            assert_eq!(events, 1);
            assert_eq!(snapshot().3, before.3 + 1);
        }
        Err(Ok(error)) => {
            assert!(!well_formed, "well formed map refused: {error:?}");
            assert_eq!(events, 0, "refused map emitted an event");
            assert_eq!(snapshot(), before, "refused map changed state");
            if check_authorization {
                env.set_auths(&[]);
                assert_eq!(invoke(), Err(Ok(error)), "authorization was reached");
            }
        }
        other => panic!("argument map escaped contract error handling: {other:?}"),
    }
}
