//! Fixture mode transitions produce documented, deterministic verification
//! results, and refused transitions leave all state untouched.
//!
//! Documented `web_auth_verify` precedence once arguments are well formed:
//! initialization, then the ledger window (`NotYetValid`, `Expired`), then the
//! fixture mode (`Rejected`), then replay protection, then authorization.

mod common;

use common::{EXPIRES_AT, Fixture, START_LEDGER, VALID_FROM};
use proptest::prelude::*;
use soroban_sdk::{Address, testutils::Address as _};
use web_auth_fixture::{FixtureConfig, FixtureMode, WebAuthError};

const MODES: [FixtureMode; 2] = [FixtureMode::Accept, FixtureMode::Reject];

fn expected_for(mode: FixtureMode) -> Result<(), WebAuthError> {
    match mode {
        FixtureMode::Accept => Ok(()),
        FixtureMode::Reject => Err(WebAuthError::Rejected),
    }
}

fn outcome(fixture: &Fixture, nonce: &str) -> Result<(), WebAuthError> {
    match fixture.client().try_web_auth_verify(&fixture.args(nonce)) {
        Ok(Ok(())) => Ok(()),
        Err(Ok(error)) => Err(error),
        other => panic!("unexpected host-level result: {other:?}"),
    }
}

fn config_of(
    mode: FixtureMode,
    valid_from: u32,
    expires_at: u32,
    admin: &Address,
) -> FixtureConfig {
    FixtureConfig {
        admin: admin.clone(),
        mode,
        valid_from_ledger: valid_from,
        expires_at_ledger: expires_at,
    }
}

#[test]
fn every_mode_transition_yields_the_documented_verification_result() {
    for from in MODES {
        for to in MODES {
            let fixture = Fixture::new(from);
            assert_eq!(outcome(&fixture, "before"), expected_for(from), "{from:?}");

            fixture.client().configure(&to, &VALID_FROM, &EXPIRES_AT);

            assert_eq!(fixture.client().config().mode, to);
            let expected_generation = if from == to { 1 } else { 2 };
            assert_eq!(fixture.client().config_generation(), expected_generation);
            assert_eq!(
                outcome(&fixture, "after"),
                expected_for(to),
                "{from:?}->{to:?}"
            );
            // Repeating a decision is deterministic.
            if to == FixtureMode::Reject {
                assert_eq!(outcome(&fixture, "after"), Err(WebAuthError::Rejected));
            }
        }
    }
}

#[test]
fn only_a_real_change_advances_generation_and_emits_an_event() {
    for mode in MODES {
        let fixture = Fixture::new(mode);

        fixture.client().configure(&mode, &VALID_FROM, &EXPIRES_AT);
        assert_eq!(
            fixture.last_event_count(),
            0,
            "identical configure is a no-op"
        );
        assert_eq!(fixture.client().config_generation(), 1);

        let other = if mode == FixtureMode::Accept {
            FixtureMode::Reject
        } else {
            FixtureMode::Accept
        };
        fixture.client().configure(&other, &VALID_FROM, &EXPIRES_AT);
        assert_eq!(fixture.last_event_count(), 1);
        assert_eq!(fixture.client().config_generation(), 2);

        // Same mode, different window is also an effective change.
        fixture
            .client()
            .configure(&other, &VALID_FROM, &(EXPIRES_AT + 5));
        assert_eq!(fixture.last_event_count(), 1);
        assert_eq!(fixture.client().config_generation(), 3);
    }
}

#[test]
fn ledger_window_takes_precedence_over_mode_at_every_boundary() {
    // (ledger, expected window result); `None` means the window is open.
    let cases = [
        (VALID_FROM - 1, Some(WebAuthError::NotYetValid)),
        (VALID_FROM, None),
        (START_LEDGER, None),
        (EXPIRES_AT, None),
        (EXPIRES_AT + 1, Some(WebAuthError::Expired)),
    ];
    for mode in MODES {
        for (ledger, window_error) in cases {
            let fixture = Fixture::new(mode);
            fixture.set_ledger(ledger);
            let expected = match window_error {
                Some(error) => Err(error),
                None => expected_for(mode),
            };
            assert_eq!(
                outcome(&fixture, "boundary"),
                expected,
                "{mode:?} at ledger {ledger}"
            );
            assert_eq!(fixture.last_event_count(), usize::from(expected.is_ok()));
            assert_eq!(
                fixture.nonce_ttl("boundary").is_some(),
                expected.is_ok(),
                "{mode:?} at ledger {ledger}"
            );
        }
    }
}

#[test]
fn rejected_verification_never_consumes_a_nonce_and_accept_later_does() {
    let fixture = Fixture::new(FixtureMode::Reject);
    assert_eq!(outcome(&fixture, "pending"), Err(WebAuthError::Rejected));
    assert_eq!(fixture.last_event_count(), 0);
    assert_eq!(fixture.nonce_ttl("pending"), None);
    assert!(!fixture.client().is_nonce_consumed(&fixture.text("pending")));

    fixture
        .client()
        .configure(&FixtureMode::Accept, &VALID_FROM, &EXPIRES_AT);
    assert_eq!(outcome(&fixture, "pending"), Ok(()));
    assert!(fixture.client().is_nonce_consumed(&fixture.text("pending")));
}

#[test]
fn switching_modes_never_touches_existing_nonce_state() {
    let fixture = Fixture::new(FixtureMode::Accept);
    fixture.verify("consumed");
    let ttl = fixture.nonce_ttl("consumed");

    fixture
        .client()
        .configure(&FixtureMode::Reject, &VALID_FROM, &EXPIRES_AT);
    assert_eq!(fixture.nonce_ttl("consumed"), ttl);
    // Mode is evaluated before replay, so a consumed nonce reads as Rejected.
    assert_eq!(outcome(&fixture, "consumed"), Err(WebAuthError::Rejected));
    assert_eq!(fixture.nonce_ttl("consumed"), ttl);

    fixture
        .client()
        .configure(&FixtureMode::Accept, &VALID_FROM, &EXPIRES_AT);
    assert_eq!(fixture.nonce_ttl("consumed"), ttl);
    assert_eq!(outcome(&fixture, "consumed"), Err(WebAuthError::Replay));
    assert_eq!(
        fixture.nonce_ttl("consumed"),
        ttl,
        "replay must not renew TTL"
    );
}

#[test]
fn unauthorized_transitions_leave_mode_events_nonces_and_ttl_unchanged() {
    for from in MODES {
        let to = if from == FixtureMode::Accept {
            FixtureMode::Reject
        } else {
            FixtureMode::Accept
        };
        let fixture = Fixture::new(from);
        if from == FixtureMode::Accept {
            fixture.verify("kept");
        }
        let ttl = fixture.nonce_ttl("kept");
        let stranger = Address::generate(&fixture.env);

        fixture.revoke_all_auths();
        assert!(!matches!(
            fixture
                .client()
                .try_configure(&to, &VALID_FROM, &EXPIRES_AT),
            Ok(Ok(()))
        ));
        fixture.authorize_only(&stranger, "configure", (to, VALID_FROM, EXPIRES_AT));
        assert!(!matches!(
            fixture
                .client()
                .try_configure(&to, &VALID_FROM, &EXPIRES_AT),
            Ok(Ok(()))
        ));

        assert_eq!(fixture.last_event_count(), 0);
        assert_eq!(
            fixture.client().config(),
            config_of(from, VALID_FROM, EXPIRES_AT, &fixture.admin)
        );
        assert_eq!(fixture.client().config_generation(), 1);
        assert_eq!(fixture.nonce_ttl("kept"), ttl);
    }
}

#[test]
fn unauthorized_no_op_configure_is_still_refused() {
    // Authorization is checked before the no-op shortcut, so an outsider cannot
    // probe the current configuration through success or failure.
    let fixture = Fixture::new(FixtureMode::Accept);
    fixture.revoke_all_auths();
    assert!(!matches!(
        fixture
            .client()
            .try_configure(&FixtureMode::Accept, &VALID_FROM, &EXPIRES_AT),
        Ok(Ok(()))
    ));
}

#[test]
fn invalid_windows_are_refused_for_every_mode_without_side_effects() {
    for from in MODES {
        for to in MODES {
            let fixture = Fixture::new(from);
            if from == FixtureMode::Accept {
                fixture.verify("kept");
            }
            let ttl = fixture.nonce_ttl("kept");

            assert_eq!(
                fixture
                    .client()
                    .try_configure(&to, &(EXPIRES_AT + 1), &VALID_FROM),
                Err(Ok(WebAuthError::InvalidTimeWindow))
            );

            assert_eq!(fixture.last_event_count(), 0);
            assert_eq!(
                fixture.client().config(),
                config_of(from, VALID_FROM, EXPIRES_AT, &fixture.admin)
            );
            assert_eq!(fixture.client().config_generation(), 1);
            assert_eq!(fixture.nonce_ttl("kept"), ttl);
        }
    }
}

#[test]
fn degenerate_single_ledger_window_is_a_valid_transition() {
    let fixture = Fixture::new(FixtureMode::Reject);
    fixture
        .client()
        .configure(&FixtureMode::Accept, &START_LEDGER, &START_LEDGER);
    assert_eq!(outcome(&fixture, "single"), Ok(()));
    fixture.set_ledger(START_LEDGER + 1);
    assert_eq!(outcome(&fixture, "later"), Err(WebAuthError::Expired));
}

#[test]
fn configure_before_initialization_fails_closed() {
    let fixture = Fixture::uninitialized();
    assert_eq!(
        fixture
            .client()
            .try_configure(&FixtureMode::Accept, &VALID_FROM, &EXPIRES_AT),
        Err(Ok(WebAuthError::NotInitialized))
    );
    // An invalid window is reported before initialization state is consulted.
    assert_eq!(
        fixture
            .client()
            .try_configure(&FixtureMode::Accept, &EXPIRES_AT, &VALID_FROM),
        Err(Ok(WebAuthError::InvalidTimeWindow))
    );
    assert_eq!(fixture.last_event_count(), 0);
    assert_eq!(
        fixture.client().try_config(),
        Err(Ok(WebAuthError::NotInitialized))
    );
    assert_eq!(fixture.client().config_generation(), 0);
    assert_eq!(
        outcome(&fixture, "early"),
        Err(WebAuthError::NotInitialized)
    );
}

#[test]
fn reinitialization_cannot_change_the_mode() {
    for from in MODES {
        for attempted in MODES {
            let fixture = Fixture::new(from);
            let other_admin = Address::generate(&fixture.env);
            assert_eq!(
                fixture.client().try_initialize(
                    &other_admin,
                    &attempted,
                    &VALID_FROM,
                    &(EXPIRES_AT + 50)
                ),
                Err(Ok(WebAuthError::AlreadyInitialized))
            );
            assert_eq!(fixture.last_event_count(), 0);
            assert_eq!(
                fixture.client().config(),
                config_of(from, VALID_FROM, EXPIRES_AT, &fixture.admin)
            );
            assert_eq!(fixture.client().config_generation(), 1);
        }
    }
}

#[test]
fn initialization_with_an_invalid_window_leaves_the_fixture_uninitialized() {
    for mode in MODES {
        let fixture = Fixture::uninitialized();
        assert_eq!(
            fixture
                .client()
                .try_initialize(&fixture.admin, &mode, &EXPIRES_AT, &VALID_FROM),
            Err(Ok(WebAuthError::InvalidTimeWindow))
        );
        assert_eq!(fixture.last_event_count(), 0);
        assert_eq!(fixture.client().config_generation(), 0);
        assert_eq!(
            fixture.client().try_config(),
            Err(Ok(WebAuthError::NotInitialized))
        );
    }
}

#[derive(Clone, Debug)]
enum Step {
    Configure(bool),
    Verify(u8),
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    /// Random sequences of configure/verify calls agree with a small model.
    #[test]
    fn random_transition_sequences_match_the_model(
        steps in proptest::collection::vec(
            prop_oneof![
                any::<bool>().prop_map(Step::Configure),
                (0u8..4).prop_map(Step::Verify),
            ],
            1..24,
        )
    ) {
        let fixture = Fixture::new(FixtureMode::Accept);
        let mut accepting = true;
        let mut generation = 1u32;
        let mut consumed = [false; 4];

        for step in steps {
            match step {
                Step::Configure(accept) => {
                    let mode = if accept { FixtureMode::Accept } else { FixtureMode::Reject };
                    fixture.client().configure(&mode, &VALID_FROM, &EXPIRES_AT);
                    if accept != accepting {
                        accepting = accept;
                        generation += 1;
                    }
                }
                Step::Verify(index) => {
                    let nonce = format!("nonce-{index}");
                    let expected = if !accepting {
                        Err(WebAuthError::Rejected)
                    } else if consumed[usize::from(index)] {
                        Err(WebAuthError::Replay)
                    } else {
                        consumed[usize::from(index)] = true;
                        Ok(())
                    };
                    prop_assert_eq!(outcome(&fixture, &nonce), expected);
                }
            }
            prop_assert_eq!(fixture.client().config_generation(), generation);
            prop_assert_eq!(
                fixture.client().config().mode,
                if accepting { FixtureMode::Accept } else { FixtureMode::Reject }
            );
        }
        for (index, was_consumed) in consumed.iter().enumerate() {
            prop_assert_eq!(
                fixture.client().is_nonce_consumed(&fixture.text(&format!("nonce-{index}"))),
                *was_consumed
            );
        }
    }
}
