//! Sequence invariants for nonce consumption and administrator reset.

use proptest::prelude::*;
use rampspec_test_support::{NonceOp, ResetIntruder, nonce_op_strategy};
use soroban_sdk::{
    Address, BytesN, Env, Event as _, IntoVal, Map, String, Symbol, Val,
    address_payload::AddressPayload,
    testutils::{
        Address as _, EnvTestConfig, Events as _, Ledger as _, MockAuth, MockAuthInvoke,
        storage::{Instance as _, Temporary as _},
    },
};
use web_auth_fixture::{
    AuthenticationVerified, FixtureMode, FixtureNonceReset, WebAuthError, WebAuthFixture,
    WebAuthFixtureClient,
};

const START_LEDGER: u32 = 100;
const MARKER_TTL: u32 = 17_280;
// Prefixes and extensions of one another, so a key mix-up is visible.
const NONCES: [&str; 5] = ["n", "nonce", "nonce-1", "nonce-10", "nonce-2"];

struct Harness {
    env: Env,
    contract_id: Address,
    admin: Address,
    account: Address,
    server: Address,
    /// Ledger at which each live marker was written.
    consumed_at: [Option<u32>; NONCES.len()],
}

#[derive(Debug, PartialEq)]
struct Snapshot {
    marker_ttls: [Option<u32>; NONCES.len()],
    instance_ttl: u32,
    generation: u32,
}

impl Harness {
    fn new() -> Self {
        // A sequence makes hundreds of calls, so skip the snapshot file.
        let env = Env::new_with_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        });
        env.mock_all_auths();
        env.ledger().set_sequence_number(START_LEDGER);
        // Keep the contract itself live across every ledger advance.
        env.ledger().set_min_persistent_entry_ttl(5_000_000);
        let contract_id = env.register(WebAuthFixture, ());
        let admin = Address::generate(&env);
        WebAuthFixtureClient::new(&env, &contract_id).initialize(
            &admin,
            &FixtureMode::Accept,
            &0,
            &u32::MAX,
        );
        let account = Address::generate(&env);
        let server = AddressPayload::AccountIdPublicKeyEd25519(BytesN::from_array(&env, &[1; 32]))
            .to_address(&env);
        Self {
            env,
            contract_id,
            admin,
            account,
            server,
            consumed_at: [None; NONCES.len()],
        }
    }

    fn client(&self) -> WebAuthFixtureClient<'_> {
        WebAuthFixtureClient::new(&self.env, &self.contract_id)
    }

    fn nonce(&self, index: usize) -> String {
        String::from_str(&self.env, NONCES[index])
    }

    fn hash(&self, index: usize) -> BytesN<32> {
        self.env
            .crypto()
            .sha256(&self.nonce(index).to_bytes())
            .to_bytes()
    }

    fn args(&self, index: usize) -> Map<Symbol, String> {
        let env = &self.env;
        let mut values = Map::new(env);
        for (key, value) in [
            ("account", self.account.to_string()),
            ("home_domain", String::from_str(env, "example.com")),
            ("web_auth_domain", String::from_str(env, "auth.example.com")),
            ("web_auth_domain_account", self.server.to_string()),
            ("nonce", self.nonce(index)),
        ] {
            values.set(Symbol::new(env, key), value);
        }
        values
    }

    fn live(&self, index: usize) -> bool {
        self.consumed_at[index].is_some_and(|at| self.env.ledger().sequence() <= at + MARKER_TTL)
    }

    fn snapshot(&self) -> Snapshot {
        let generation = self.client().config_generation();
        let (marker_ttls, instance_ttl) = self.env.as_contract(&self.contract_id, || {
            let storage = self.env.storage();
            let mut ttls = [None; NONCES.len()];
            for (index, ttl) in ttls.iter_mut().enumerate() {
                // The persisted key layout: `DataKey::Nonce(sha256(nonce))`.
                let key: (Symbol, BytesN<32>) = (Symbol::new(&self.env, "Nonce"), self.hash(index));
                let key: Val = key.into_val(&self.env);
                *ttl = storage
                    .temporary()
                    .has(&key)
                    .then(|| storage.temporary().get_ttl(&key));
            }
            (ttls, storage.instance().get_ttl())
        });
        Snapshot {
            marker_ttls,
            instance_ttl,
            generation,
        }
    }

    /// The contract's markers, their lifetimes and the public view match the model.
    fn assert_matches_model(&self) {
        let now = self.env.ledger().sequence();
        let snapshot = self.snapshot();
        for (index, name) in NONCES.iter().enumerate() {
            let expected = self.consumed_at[index]
                .filter(|_| self.live(index))
                .map(|at| at + MARKER_TTL - now);
            assert_eq!(snapshot.marker_ttls[index], expected, "{name}");
            assert_eq!(
                self.client().is_nonce_consumed(&self.nonce(index)),
                self.live(index)
            );
        }
    }

    fn assert_no_events(&self) {
        assert_eq!(self.env.events().all().events().len(), 0);
    }

    fn apply(&mut self, op: &NonceOp) {
        self.env.mock_all_auths();
        let before = self.snapshot();
        match *op {
            NonceOp::Verify { nonce_idx } => {
                let replay = self.live(nonce_idx);
                let result = self.client().try_web_auth_verify(&self.args(nonce_idx));
                if replay {
                    assert_eq!(result, Err(Ok(WebAuthError::Replay)));
                    self.assert_no_events();
                    assert_eq!(self.snapshot(), before);
                } else {
                    assert_eq!(result, Ok(Ok(())));
                    let event = AuthenticationVerified {
                        account: self.account.clone(),
                        nonce_hash: self.hash(nonce_idx),
                    };
                    assert_eq!(
                        self.env.events().all(),
                        [event.to_xdr(&self.env, &self.contract_id)]
                    );
                    self.consumed_at[nonce_idx] = Some(self.env.ledger().sequence());
                }
            }
            NonceOp::UnsignedVerify { nonce_idx } => {
                self.env.set_auths(&[]);
                let result = self.client().try_web_auth_verify(&self.args(nonce_idx));
                assert!(result.is_err());
                self.assert_no_events();
                assert_eq!(self.snapshot(), before);
            }
            NonceOp::RejectedVerify { nonce_idx } => {
                self.client().configure(&FixtureMode::Reject, &0, &u32::MAX);
                let rejecting = self.snapshot();
                assert_eq!(
                    self.client().try_web_auth_verify(&self.args(nonce_idx)),
                    Err(Ok(WebAuthError::Rejected))
                );
                self.assert_no_events();
                assert_eq!(self.snapshot(), rejecting);
                assert_eq!(rejecting.marker_ttls, before.marker_ttls);
                self.client().configure(&FixtureMode::Accept, &0, &u32::MAX);
            }
            NonceOp::MalformedVerify { nonce_idx } => {
                let mut values = self.args(nonce_idx);
                values.set(
                    Symbol::new(&self.env, "home_domain"),
                    String::from_str(&self.env, ""),
                );
                assert_eq!(
                    self.client().try_web_auth_verify(&values),
                    Err(Ok(WebAuthError::MalformedArgument))
                );
                self.assert_no_events();
                assert_eq!(self.snapshot(), before);
            }
            NonceOp::Reset { nonce_idx } => {
                let known = self.live(nonce_idx);
                let result = self.client().try_reset_nonce(&self.nonce(nonce_idx));
                if known {
                    assert_eq!(result, Ok(Ok(())));
                    let event = FixtureNonceReset {
                        admin: self.admin.clone(),
                        nonce_hash: self.hash(nonce_idx),
                    };
                    assert_eq!(
                        self.env.events().all(),
                        [event.to_xdr(&self.env, &self.contract_id)]
                    );
                    self.consumed_at[nonce_idx] = None;
                } else {
                    assert_eq!(result, Err(Ok(WebAuthError::UnknownNonce)));
                    self.assert_no_events();
                    assert_eq!(self.snapshot(), before);
                }
            }
            NonceOp::UnauthorizedReset {
                nonce_idx,
                intruder,
            } => {
                self.unauthorized_reset(nonce_idx, intruder);
                self.assert_no_events();
                assert_eq!(self.snapshot(), before);
            }
            NonceOp::Advance { ledgers } => {
                let next = self.env.ledger().sequence() + ledgers;
                self.env.ledger().set_sequence_number(next);
            }
        }
        self.assert_matches_model();
    }

    fn unauthorized_reset(&self, nonce_idx: usize, intruder: ResetIntruder) {
        let stranger = Address::generate(&self.env);
        let (signer, approved) = match intruder {
            ResetIntruder::NoSignature => {
                self.env.set_auths(&[]);
                let result = self.client().try_reset_nonce(&self.nonce(nonce_idx));
                assert!(matches!(result, Err(Err(_))), "{result:?}");
                return;
            }
            ResetIntruder::Stranger => (&stranger, nonce_idx),
            ResetIntruder::AdminApprovedAnotherNonce => {
                (&self.admin, (nonce_idx + 1) % NONCES.len())
            }
        };
        let result = self
            .client()
            .mock_auths(&[MockAuth {
                address: signer,
                invoke: &MockAuthInvoke {
                    contract: &self.contract_id,
                    fn_name: "reset_nonce",
                    args: (self.nonce(approved),).into_val(&self.env),
                    sub_invokes: &[],
                },
            }])
            .try_reset_nonce(&self.nonce(nonce_idx));
        assert!(matches!(result, Err(Err(_))), "{result:?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 32, ..ProptestConfig::default() })]

    #[test]
    fn nonce_sequences_preserve_one_time_use_and_explicit_reset(
        ops in proptest::collection::vec(nonce_op_strategy(NONCES.len(), MARKER_TTL), 1..24),
    ) {
        let mut harness = Harness::new();
        for op in &ops {
            harness.apply(op);
        }
    }
}

#[test]
fn marker_lifetime_boundary_governs_replay_and_reset() {
    let mut harness = Harness::new();
    harness.apply(&NonceOp::Verify { nonce_idx: 1 });
    harness.apply(&NonceOp::Advance {
        ledgers: MARKER_TTL,
    });
    assert!(harness.live(1));
    harness.apply(&NonceOp::Verify { nonce_idx: 1 });
    harness.apply(&NonceOp::Advance { ledgers: 1 });
    assert!(!harness.live(1));
    harness.apply(&NonceOp::Reset { nonce_idx: 1 });
    harness.apply(&NonceOp::Verify { nonce_idx: 1 });
    assert!(harness.live(1));
}

#[test]
fn every_intruder_leaves_a_consumed_nonce_in_place() {
    let mut harness = Harness::new();
    harness.apply(&NonceOp::Verify { nonce_idx: 0 });
    harness.apply(&NonceOp::Verify { nonce_idx: 1 });
    for intruder in [
        ResetIntruder::NoSignature,
        ResetIntruder::Stranger,
        ResetIntruder::AdminApprovedAnotherNonce,
    ] {
        harness.apply(&NonceOp::UnauthorizedReset {
            nonce_idx: 0,
            intruder,
        });
        assert!(harness.live(0));
    }
    harness.apply(&NonceOp::Reset { nonce_idx: 0 });
    assert!(!harness.live(0));
    assert!(harness.live(1));
}
