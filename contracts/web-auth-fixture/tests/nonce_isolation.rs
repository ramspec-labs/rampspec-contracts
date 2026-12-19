//! Resetting one consumed nonce must change only that nonce record.

mod common;

use common::{EXPIRES_AT, Fixture, START_LEDGER, VALID_FROM};
use proptest::prelude::*;
use soroban_sdk::{Address, testutils::Address as _};
use web_auth_fixture::{FixtureConfig, FixtureMode, WebAuthError};

const NONCE_TTL_TARGET: u32 = 17_280;

fn assert_configuration_unchanged(fixture: &Fixture, generation: u32) {
    assert_eq!(
        fixture.client().config(),
        FixtureConfig {
            admin: fixture.admin.clone(),
            mode: FixtureMode::Accept,
            valid_from_ledger: VALID_FROM,
            expires_at_ledger: EXPIRES_AT,
        }
    );
    assert_eq!(fixture.client().config_generation(), generation);
}

#[test]
fn reset_removes_only_the_named_nonce() {
    let fixture = Fixture::new(FixtureMode::Accept);
    for nonce in ["alpha", "bravo", "charlie"] {
        fixture.verify(nonce);
    }
    let alpha_ttl = fixture.nonce_ttl("alpha");
    let charlie_ttl = fixture.nonce_ttl("charlie");
    assert_eq!(alpha_ttl, Some(NONCE_TTL_TARGET));
    assert_eq!(charlie_ttl, Some(NONCE_TTL_TARGET));

    fixture.client().reset_nonce(&fixture.text("bravo"));

    assert_eq!(fixture.last_event_count(), 1);
    assert!(!fixture.client().is_nonce_consumed(&fixture.text("bravo")));
    assert_eq!(fixture.nonce_ttl("bravo"), None);
    assert!(fixture.client().is_nonce_consumed(&fixture.text("alpha")));
    assert!(fixture.client().is_nonce_consumed(&fixture.text("charlie")));
    assert_eq!(fixture.nonce_ttl("alpha"), alpha_ttl);
    assert_eq!(fixture.nonce_ttl("charlie"), charlie_ttl);
    assert_configuration_unchanged(&fixture, 1);
}

#[test]
fn reset_does_not_renew_or_age_other_nonce_ttls() {
    let fixture = Fixture::new(FixtureMode::Accept);
    fixture.verify("older");
    fixture.set_ledger(START_LEDGER + 10);
    fixture.client().configure(
        &FixtureMode::Accept,
        &(START_LEDGER + 9),
        &(START_LEDGER + 11),
    );
    fixture.verify("newer");
    let older_before = fixture.nonce_ttl("older");
    let newer_before = fixture.nonce_ttl("newer");
    assert_eq!(older_before, Some(NONCE_TTL_TARGET - 10));
    assert_eq!(newer_before, Some(NONCE_TTL_TARGET));

    fixture.client().reset_nonce(&fixture.text("newer"));

    assert_eq!(fixture.nonce_ttl("older"), older_before);
    assert_eq!(fixture.nonce_ttl("newer"), None);
}

#[test]
fn reset_nonce_can_be_consumed_again_while_others_stay_replays() {
    let fixture = Fixture::new(FixtureMode::Accept);
    fixture.verify("one");
    fixture.verify("two");
    fixture.client().reset_nonce(&fixture.text("one"));

    fixture.verify("one");
    assert_eq!(fixture.nonce_ttl("one"), Some(NONCE_TTL_TARGET));
    assert_eq!(
        fixture.client().try_web_auth_verify(&fixture.args("two")),
        Err(Ok(WebAuthError::Replay))
    );
}

#[test]
fn nonces_sharing_a_prefix_are_independent_records() {
    let fixture = Fixture::new(FixtureMode::Accept);
    for nonce in ["a", "ab", "abc", "A"] {
        fixture.verify(nonce);
    }

    fixture.client().reset_nonce(&fixture.text("ab"));

    for kept in ["a", "abc", "A"] {
        assert!(fixture.client().is_nonce_consumed(&fixture.text(kept)));
    }
    assert!(!fixture.client().is_nonce_consumed(&fixture.text("ab")));
}

#[test]
fn unknown_nonce_reset_changes_nothing() {
    let fixture = Fixture::new(FixtureMode::Accept);
    fixture.verify("kept");
    let ttl = fixture.nonce_ttl("kept");

    assert_eq!(
        fixture
            .client()
            .try_reset_nonce(&fixture.text("never-used")),
        Err(Ok(WebAuthError::UnknownNonce))
    );

    assert_eq!(fixture.last_event_count(), 0);
    assert_eq!(fixture.nonce_ttl("never-used"), None);
    assert_eq!(fixture.nonce_ttl("kept"), ttl);
    assert_configuration_unchanged(&fixture, 1);
}

#[test]
fn second_reset_of_the_same_nonce_fails_without_side_effects() {
    let fixture = Fixture::new(FixtureMode::Accept);
    fixture.verify("once");
    fixture.verify("other");
    fixture.client().reset_nonce(&fixture.text("once"));
    let other_ttl = fixture.nonce_ttl("other");

    assert_eq!(
        fixture.client().try_reset_nonce(&fixture.text("once")),
        Err(Ok(WebAuthError::UnknownNonce))
    );

    assert_eq!(fixture.last_event_count(), 0);
    assert_eq!(fixture.nonce_ttl("other"), other_ttl);
}

#[test]
fn expired_nonce_reset_is_unknown_and_leaves_fresh_nonces_alone() {
    let fixture = Fixture::new(FixtureMode::Accept);
    fixture.verify("stale");

    // Let the temporary marker expire, then open a fresh window and consume
    // another nonce.
    let later = START_LEDGER + NONCE_TTL_TARGET + 10;
    fixture.set_ledger(later);
    assert_eq!(fixture.nonce_ttl("stale"), None);
    fixture
        .client()
        .configure(&FixtureMode::Accept, &(later - 1), &(later + 1));
    fixture.verify("fresh");
    let fresh_ttl = fixture.nonce_ttl("fresh");

    assert_eq!(
        fixture.client().try_reset_nonce(&fixture.text("stale")),
        Err(Ok(WebAuthError::UnknownNonce))
    );

    assert_eq!(fixture.last_event_count(), 0);
    assert!(fixture.client().is_nonce_consumed(&fixture.text("fresh")));
    assert_eq!(fixture.nonce_ttl("fresh"), fresh_ttl);
}

#[test]
fn malformed_nonce_reset_is_rejected_before_touching_state() {
    let fixture = Fixture::new(FixtureMode::Accept);
    fixture.verify("kept");
    let ttl = fixture.nonce_ttl("kept");
    let too_long = "n".repeat(129);

    for malformed in ["", "bad\nnonce", "bad\u{7f}nonce", too_long.as_str()] {
        assert_eq!(
            fixture.client().try_reset_nonce(&fixture.text(malformed)),
            Err(Ok(WebAuthError::MalformedArgument)),
            "{malformed:?}"
        );
        assert_eq!(fixture.last_event_count(), 0);
        assert_eq!(fixture.nonce_ttl("kept"), ttl);
    }
    assert_configuration_unchanged(&fixture, 1);
}

#[test]
fn longest_valid_nonce_resets_without_affecting_a_shorter_prefix() {
    let fixture = Fixture::new(FixtureMode::Accept);
    let longest = "n".repeat(128);
    let shorter = "n".repeat(127);
    fixture.verify(&longest);
    fixture.verify(&shorter);

    fixture.client().reset_nonce(&fixture.text(&longest));

    assert_eq!(fixture.nonce_ttl(&longest), None);
    assert_eq!(fixture.nonce_ttl(&shorter), Some(NONCE_TTL_TARGET));
}

#[test]
fn reset_before_initialization_fails_closed() {
    let fixture = Fixture::uninitialized();
    assert_eq!(
        fixture.client().try_reset_nonce(&fixture.text("anything")),
        Err(Ok(WebAuthError::NotInitialized))
    );
    assert_eq!(fixture.last_event_count(), 0);
    assert_eq!(fixture.nonce_ttl("anything"), None);
}

#[test]
fn only_the_administrator_may_reset_a_nonce() {
    let fixture = Fixture::new(FixtureMode::Accept);
    fixture.verify("target");
    fixture.verify("bystander");
    let target_ttl = fixture.nonce_ttl("target");
    let bystander_ttl = fixture.nonce_ttl("bystander");
    let nonce = fixture.text("target");
    let stranger = Address::generate(&fixture.env);

    // No authorization at all.
    fixture.revoke_all_auths();
    assert!(!matches!(
        fixture.client().try_reset_nonce(&nonce),
        Ok(Ok(()))
    ));
    // Authorization from an account that is not the administrator.
    fixture.authorize_only(&stranger, "reset_nonce", (nonce.clone(),));
    assert!(!matches!(
        fixture.client().try_reset_nonce(&nonce),
        Ok(Ok(()))
    ));

    assert_eq!(fixture.last_event_count(), 0);
    assert_eq!(fixture.nonce_ttl("target"), target_ttl);
    assert_eq!(fixture.nonce_ttl("bystander"), bystander_ttl);
    assert_configuration_unchanged(&fixture, 1);

    // The administrator authorized for exactly this call succeeds.
    fixture.authorize_only(&fixture.admin, "reset_nonce", (nonce.clone(),));
    fixture.client().reset_nonce(&nonce);
    assert_eq!(fixture.nonce_ttl("target"), None);
    assert_eq!(fixture.nonce_ttl("bystander"), bystander_ttl);
}

#[test]
fn administrator_authorization_for_another_nonce_does_not_cover_a_reset() {
    let fixture = Fixture::new(FixtureMode::Accept);
    fixture.verify("authorized");
    fixture.verify("other");

    fixture.authorize_only(&fixture.admin, "reset_nonce", (fixture.text("authorized"),));
    assert!(!matches!(
        fixture.client().try_reset_nonce(&fixture.text("other")),
        Ok(Ok(()))
    ));
    assert!(fixture.client().is_nonce_consumed(&fixture.text("other")));
    assert_eq!(fixture.nonce_ttl("other"), Some(NONCE_TTL_TARGET));
}

#[test]
fn reset_event_carries_only_the_hash_of_the_reset_nonce() {
    use soroban_sdk::testutils::Events as _;
    let fixture = Fixture::new(FixtureMode::Accept);
    fixture.verify("alpha");
    fixture.verify("bravo");
    fixture.client().reset_nonce(&fixture.text("alpha"));

    let rendered = format!("{:?}", fixture.env.events().all());
    assert_eq!(fixture.last_event_count(), 1);
    assert!(!rendered.contains("alpha"));
    assert!(!rendered.contains("bravo"));
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    /// Resetting any subset of consumed nonces removes exactly that subset.
    #[test]
    fn reset_subset_leaves_every_other_record_untouched(
        nonces in proptest::collection::btree_set("[a-z0-9]{1,12}", 1..8),
        reset_mask in proptest::collection::vec(any::<bool>(), 8),
    ) {
        let fixture = Fixture::new(FixtureMode::Accept);
        let nonces: Vec<String> = nonces.into_iter().collect();
        for nonce in &nonces {
            fixture.verify(nonce);
        }
        let ttls: Vec<Option<u32>> = nonces.iter().map(|nonce| fixture.nonce_ttl(nonce)).collect();

        for (index, nonce) in nonces.iter().enumerate() {
            if reset_mask[index] {
                fixture.client().reset_nonce(&fixture.text(nonce));
            }
        }

        for (index, nonce) in nonces.iter().enumerate() {
            if reset_mask[index] {
                prop_assert_eq!(fixture.nonce_ttl(nonce), None);
                prop_assert!(!fixture.client().is_nonce_consumed(&fixture.text(nonce)));
            } else {
                prop_assert_eq!(fixture.nonce_ttl(nonce), ttls[index]);
                prop_assert!(fixture.client().is_nonce_consumed(&fixture.text(nonce)));
            }
        }
        assert_configuration_unchanged(&fixture, 1);
    }
}
