use evidence_registry::{
    EvidencePublished, EvidenceRegistry, EvidenceRegistryClient, EvidenceRevoked,
};
use proptest::prelude::*;
use rampspec_shared_types::SUPPORTED_PROTOCOL_BITMAP;
use rampspec_shared_types::{
    ContractError, EvidenceInput, EvidenceRecord, EvidenceStatus, NetworkKind, PersistentKeyV1,
    SCHEMA_VERSION,
};
use rampspec_test_support::{
    AdminOp, AttestorOp, EvidenceIndexOp, LifecycleOp, Revoker, admin_op_strategy,
    attestor_op_strategy, evidence_index_op_strategy, lifecycle_op_strategy,
};
use soroban_sdk::{
    Address, BytesN, Env, testutils::Address as _, testutils::Events as _, testutils::Ledger as _,
    testutils::storage::Persistent as _,
};
use soroban_sdk::{
    IntoVal,
    events::Event as _,
    testutils::{MockAuth, MockAuthInvoke, storage::Instance as _},
};
use std::collections::BTreeMap;
const PERSISTENT_TTL_TARGET: u32 = 3_110_400;

fn setup() -> (Env, Address, Address, Address) {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(EvidenceRegistry, ());
    let admin = Address::generate(&env);
    let publisher = Address::generate(&env);
    let client = EvidenceRegistryClient::new(&env, &contract_id);
    client.initialize(&admin, &SCHEMA_VERSION);
    client.register_attestor(&publisher, &BytesN::from_array(&env, &[9; 32]));
    (env, contract_id, admin, publisher)
}

#[allow(clippy::too_many_arguments)]
fn input(
    env: &Env,
    publisher: &Address,
    report_byte: u8,
    target_byte: u8,
    score_bps: u32,
    passed: u32,
    bitmap: u64,
    network: NetworkKind,
) -> EvidenceInput {
    EvidenceInput {
        publisher: publisher.clone(),
        report_hash: BytesN::from_array(env, &[report_byte; 32]),
        target_hash: BytesN::from_array(env, &[target_byte; 32]),
        suite_hash: BytesN::from_array(env, &[3; 32]),
        specs_hash: BytesN::from_array(env, &[4; 32]),
        artifact_root: BytesN::from_array(env, &[5; 32]),
        network,
        protocol_bitmap: bitmap,
        score_bps,
        passed,
        failed: 0,
        warnings: 0,
        skipped: 0,
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 32, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_evidence_ids_are_deterministic_across_equivalent_inputs(
        report_byte in 1u8..=255,
        other_report_byte in 1u8..=255,
        network_variant in 0u8..=3,
        other_network_variant in 0u8..=3,
        use_other_publisher in any::<bool>(),
    ) {
        let network = match network_variant {
            0 => NetworkKind::Testnet,
            1 => NetworkKind::Futurenet,
            2 => NetworkKind::Pubnet,
            _ => NetworkKind::Standalone,
        };
        let other_network = match other_network_variant {
            0 => NetworkKind::Testnet,
            1 => NetworkKind::Futurenet,
            2 => NetworkKind::Pubnet,
            _ => NetworkKind::Standalone,
        };
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(EvidenceRegistry, ());
        let admin = Address::generate(&env);
        let publisher = Address::from_str(
            &env,
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
        );
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        client.initialize(&admin, &SCHEMA_VERSION);
        client.register_attestor(&publisher, &BytesN::from_array(&env, &[9; 32]));

        let baseline = input(
            &env,
            &publisher,
            report_byte,
            2,
            5_000,
            1,
            1,
            network.clone(),
        );
        let baseline_id = client.publish_evidence(&baseline);
        prop_assert_eq!(
            client.try_publish_evidence(&baseline),
            Err(Ok(ContractError::EvidenceAlreadyExists))
        );

        let equivalent_env = Env::default();
        equivalent_env.mock_all_auths();
        let equivalent_contract = equivalent_env.register(EvidenceRegistry, ());
        let equivalent_admin = Address::generate(&equivalent_env);
        let equivalent_publisher = Address::from_str(
            &equivalent_env,
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
        );
        let equivalent_client = EvidenceRegistryClient::new(
            &equivalent_env,
            &equivalent_contract,
        );
        equivalent_client.initialize(&equivalent_admin, &SCHEMA_VERSION);
        equivalent_client.register_attestor(
            &equivalent_publisher,
            &BytesN::from_array(&equivalent_env, &[9; 32]),
        );
        let equivalent = input(
            &equivalent_env,
            &equivalent_publisher,
            report_byte,
            2,
            5_000,
            1,
            1,
            match network_variant {
                0 => NetworkKind::Testnet,
                1 => NetworkKind::Futurenet,
                2 => NetworkKind::Pubnet,
                _ => NetworkKind::Standalone,
            },
        );
        prop_assert_eq!(
            equivalent_client.publish_evidence(&equivalent),
            baseline_id.clone()
        );

        if other_report_byte != report_byte {
            let changed_report = input(
                &env,
                &publisher,
                other_report_byte,
                2,
                5_000,
                1,
                1,
                network.clone(),
            );
            let changed_report_id = client.publish_evidence(&changed_report);
            prop_assert_ne!(changed_report_id, baseline_id.clone());
        }

        if other_network_variant != network_variant {
            let changed_network = input(
                &env,
                &publisher,
                report_byte,
                2,
                5_000,
                1,
                1,
                other_network,
            );
            let changed_network_id = client.publish_evidence(&changed_network);
            prop_assert_ne!(changed_network_id, baseline_id.clone());
        }

        if use_other_publisher {
            let other_publisher = Address::generate(&env);
            client.register_attestor(
                &other_publisher,
                &BytesN::from_array(&env, &[10; 32]),
            );
            let changed_publisher = input(
                &env,
                &other_publisher,
                report_byte,
                2,
                5_000,
                1,
                1,
                network.clone(),
            );
            let changed_publisher_id = client.publish_evidence(&changed_publisher);
            prop_assert_ne!(changed_publisher_id, baseline_id);
        }
    }

    #[test]
    fn arbitrary_valid_records_remain_unique(
        report_byte in 1u8..=250,
        target_byte in 1u8..=250,
        replacement_target in 1u8..=250,
        score_bps in 0u32..=10_000,
        passed in 1u32..=10_000,
        bitmap in 1u64..=255,
    ) {
        let (env, contract_id, _admin, publisher) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let original = input(
            &env,
            &publisher,
            report_byte,
            target_byte,
            score_bps,
            passed,
            bitmap,
            NetworkKind::Testnet,
        );
        let id = client.publish_evidence(&original);
        let mut duplicate = original.clone();
        duplicate.target_hash = BytesN::from_array(&env, &[replacement_target; 32]);

        prop_assert_eq!(
            client.try_publish_evidence(&duplicate),
            Err(Ok(ContractError::EvidenceAlreadyExists))
        );
        let stored = client.get_evidence(&id).unwrap();
        prop_assert_eq!(stored.target_hash, original.target_hash);
        prop_assert_eq!(stored.status, EvidenceStatus::Active);
    }

    #[test]
    fn arbitrary_replacement_chains_are_acyclic(
        start in 1u8..=200,
        chain_length in 1u8..=12,
    ) {
        let (env, contract_id, _admin, publisher) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let first = input(
            &env,
            &publisher,
            start,
            2,
            5_000,
            1,
            1,
            NetworkKind::Testnet,
        );
        let mut current_id = client.publish_evidence(&first);

        for offset in 1..=chain_length {
            let replacement = input(
                &env,
                &publisher,
                start + offset,
                offset,
                5_000,
                u32::from(offset),
                1,
                NetworkKind::Testnet,
            );
            let next_id = client.supersede_evidence(&current_id, &replacement, &publisher);
            prop_assert_ne!(next_id.clone(), current_id.clone());
            prop_assert_eq!(
                client.get_evidence(&current_id).unwrap().status,
                EvidenceStatus::Superseded
            );
            prop_assert_eq!(
                client.get_evidence(&next_id).unwrap().supersedes,
                Some(current_id)
            );
            current_id = next_id;
        }
        prop_assert!(client.is_active(&current_id));
    }

    #[test]
    fn arbitrary_supersession_chains_are_maintained_to_target(
        start in 1u8..=200,
        chain_length in 1u8..=12,
    ) {
        let (env, contract_id, _admin, publisher) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let first = input(
            &env,
            &publisher,
            start,
            2,
            5_000,
            1,
            1,
            NetworkKind::Testnet,
        );
        let first_id = client.publish_evidence(&first);
        let mut current_id = first_id.clone();
        let mut ids = vec![first_id];

        for offset in 1..=chain_length {
            env.ledger()
                .set_sequence_number(env.ledger().sequence() + 100_000);
            let replacement = input(
                &env,
                &publisher,
                start + offset,
                offset,
                5_000,
                u32::from(offset),
                1,
                NetworkKind::Testnet,
            );
            current_id = client.supersede_evidence(&current_id, &replacement, &publisher);
            ids.push(current_id.clone());
        }

        env.ledger()
            .set_sequence_number(env.ledger().sequence() + 1_800_000);
        let before = env.as_contract(&contract_id, || {
            ids.iter()
                .enumerate()
                .map(|(index, id)| {
                    let evidence_ttl = env
                        .storage()
                        .persistent()
                        .get_ttl(&PersistentKeyV1::Evidence(id.clone()));
                    let link_ttl = (index + 1 < ids.len()).then(|| {
                        env.storage()
                            .persistent()
                            .get_ttl(&PersistentKeyV1::SupersededBy(id.clone()))
                    });
                    (evidence_ttl, link_ttl)
                })
                .collect::<Vec<_>>()
        });
        let all_ttls_below_target = before.iter().all(|(evidence_ttl, link_ttl)| {
            *evidence_ttl < PERSISTENT_TTL_TARGET
                && link_ttl.is_none_or(|ttl| ttl < PERSISTENT_TTL_TARGET)
        });
        prop_assert!(all_ttls_below_target);
        prop_assert!(before.windows(2).any(|window| window[0] != window[1]));
        let event_count = env.events().all().events().len();

        client.maintain_supersession_chain(&ids[0]);
        prop_assert_eq!(env.events().all().events().len(), event_count);

        let after = env.as_contract(&contract_id, || {
            ids.iter()
                .enumerate()
                .map(|(index, id)| {
                    let evidence_ttl = env
                        .storage()
                        .persistent()
                        .get_ttl(&PersistentKeyV1::Evidence(id.clone()));
                    let link_ttl = (index + 1 < ids.len()).then(|| {
                        env.storage()
                            .persistent()
                            .get_ttl(&PersistentKeyV1::SupersededBy(id.clone()))
                    });
                    (evidence_ttl, link_ttl)
                })
                .collect::<Vec<_>>()
        });
        let all_ttls_at_target = after.iter().all(|(evidence_ttl, link_ttl)| {
            *evidence_ttl >= PERSISTENT_TTL_TARGET - 1
                && link_ttl.is_none_or(|ttl| ttl >= PERSISTENT_TTL_TARGET - 1)
        });
        prop_assert!(all_ttls_at_target);
    }

    #[test]
    fn revocation_is_terminal_for_arbitrary_valid_records(
        report_byte in 1u8..=250,
        reason_byte in 1u8..=250,
        by_admin in any::<bool>(),
    ) {
        let (env, contract_id, admin, publisher) = setup();
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let evidence = input(
            &env,
            &publisher,
            report_byte,
            2,
            5_000,
            1,
            1,
            NetworkKind::Testnet,
        );
        let id = client.publish_evidence(&evidence);
        let revoker = if by_admin { admin } else { publisher };
        let reason = BytesN::from_array(&env, &[reason_byte; 32]);
        client.revoke_evidence(&id, &reason, &revoker);

        prop_assert!(!client.is_active(&id));
        let event_count = env.events().all().events().len();
        client.maintain_evidence(&id);
        prop_assert_eq!(
            client.get_evidence(&id).unwrap().status,
            EvidenceStatus::Revoked
        );
        prop_assert_eq!(env.events().all().events().len(), event_count);
        prop_assert_eq!(
            client.try_revoke_evidence(&id, &reason, &revoker),
            Err(Ok(ContractError::EvidenceNotActive))
        );
    }
}

fn make_evidence_input(env: &Env, publisher: &Address, report_marker: u8) -> EvidenceInput {
    EvidenceInput {
        publisher: publisher.clone(),
        report_hash: BytesN::from_array(env, &[report_marker; 32]),
        target_hash: BytesN::from_array(env, &[2; 32]),
        suite_hash: BytesN::from_array(env, &[3; 32]),
        specs_hash: BytesN::from_array(env, &[4; 32]),
        artifact_root: BytesN::from_array(env, &[5; 32]),
        network: NetworkKind::Testnet,
        protocol_bitmap: SUPPORTED_PROTOCOL_BITMAP,
        score_bps: 10_000,
        passed: 10,
        failed: 0,
        warnings: 0,
        skipped: 0,
    }
}

// ============================================================================
// #62 — Attestor Lifecycle State-Machine Property Tests
// ============================================================================
proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn attestor_lifecycle_preserves_state_machine_and_no_ghost_effects(
        ops in prop::collection::vec(attestor_op_strategy(4), 1..30)
    ) {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(EvidenceRegistry, ());
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let admin = Address::generate(&env);
        client.initialize(&admin, &SCHEMA_VERSION);

        let pool: Vec<Address> = (0..4).map(|_| Address::generate(&env)).collect();
        // Model: actor_idx -> (enabled, metadata_marker)
        let mut model: BTreeMap<usize, (bool, u8)> = BTreeMap::new();

        for op in ops {
            let instance_ttl_before = env.as_contract(&contract_id, || env.storage().instance().get_ttl());

            match op {
                AttestorOp::Register { actor_idx, meta_marker } => {
                    let addr = &pool[actor_idx];
                    let meta = BytesN::from_array(&env, &[meta_marker; 32]);
                    let res = client.try_register_attestor(addr, &meta);

                    prop_assert!(res.is_ok(), "registration by the administrator must succeed");
                    // Re-registering with the same commitment while enabled is a silent no-op.
                    if model.get(&actor_idx) == Some(&(true, meta_marker)) {
                        prop_assert_eq!(env.events().all().events().len(), 0);
                        let ttl_after = env.as_contract(&contract_id, || env.storage().instance().get_ttl());
                        prop_assert_eq!(ttl_after, instance_ttl_before);
                    }
                    model.insert(actor_idx, (true, meta_marker));
                }
                AttestorOp::SetEnabled { actor_idx, enabled } => {
                    let addr = &pool[actor_idx];
                    let res = client.try_set_attestor_enabled(addr, &enabled);

                    match model.get_mut(&actor_idx) {
                        None => {
                            prop_assert!(res.is_err(), "unregistered attestor toggle must fail");
                            prop_assert_eq!(env.events().all().events().len(), 0);
                        }
                        Some((current_enabled, _)) => {
                            prop_assert!(res.is_ok());
                            let was_noop = *current_enabled == enabled;
                            *current_enabled = enabled;
                            if was_noop {
                                // Idempotent toggle must not emit ghost events
                                prop_assert_eq!(env.events().all().events().len(), 0);
                            }
                        }
                    }
                }
                AttestorOp::UnauthorizedSetEnabled { actor_idx, enabled } => {
                    let addr = &pool[actor_idx];
                    let outsider = Address::generate(&env);
                    let res = client
                        .mock_auths(&[MockAuth {
                            address: &outsider,
                            invoke: &MockAuthInvoke {
                                contract: &contract_id,
                                fn_name: "set_attestor_enabled",
                                args: (addr.clone(), enabled).into_val(&env),
                                sub_invokes: &[],
                            },
                        }])
                        .try_set_attestor_enabled(addr, &enabled);
                    prop_assert!(res.is_err(), "unauthorized toggle must fail");
                    prop_assert_eq!(env.events().all().events().len(), 0);
                }
                AttestorOp::Maintain { actor_idx } => {
                    let addr = &pool[actor_idx];
                    let res = client.try_maintain_attestor(addr);
                    if model.contains_key(&actor_idx) {
                        prop_assert!(res.is_ok());
                    } else {
                        prop_assert!(res.is_err());
                        prop_assert_eq!(env.events().all().events().len(), 0);
                    }
                }
            }

            // Reconcile contract state against reference model after every step
            for (idx, addr) in pool.iter().enumerate() {
                let on_chain = client.get_attestor(addr);
                match model.get(&idx) {
                    None => prop_assert!(on_chain.is_none()),
                    Some((expected_enabled, _)) => {
                        let rec = on_chain.expect("registered attestor must exist");
                        prop_assert_eq!(rec.enabled, *expected_enabled);
                    }
                }
            }
        }
    }
}

// ============================================================================
// #64 — Active Index Bijection Invariants
// ============================================================================
proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    #[allow(clippy::map_entry)]
    fn active_index_maintains_strict_bijection_across_transitions(
        ops in prop::collection::vec(evidence_index_op_strategy(3), 1..25)
    ) {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(EvidenceRegistry, ());
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let admin = Address::generate(&env);
        client.initialize(&admin, &SCHEMA_VERSION);

        let publishers: Vec<Address> = (0..3_u8)
            .map(|i| {
                let p = Address::generate(&env);
                client.register_attestor(&p, &BytesN::from_array(&env, &[10 + i; 32]));
                p
            })
            .collect();

        // Track all created evidence IDs and expected active mapping: (publisher_idx, report_marker) -> id
        let mut all_ids: Vec<(BytesN<32>, usize, u8)> = Vec::new();
        let mut active_by_key: BTreeMap<(usize, u8), BytesN<32>> = BTreeMap::new();

        for op in ops {

            match op {
                EvidenceIndexOp::Publish { publisher_idx, report_marker } => {
                    let inp = make_evidence_input(&env, &publishers[publisher_idx], report_marker);
                    let res = client.try_publish_evidence(&inp);
                    if active_by_key.contains_key(&(publisher_idx, report_marker)) {
                        prop_assert!(res.is_err(), "duplicate active publication must fail");
                        prop_assert_eq!(env.events().all().events().len(), 0);
                    } else if let Ok(Ok(id)) = res {
                        active_by_key.insert((publisher_idx, report_marker), id.clone());
                        all_ids.push((id, publisher_idx, report_marker));
                    }
                }
                EvidenceIndexOp::Revoke { record_idx, authorized } => {
                    if all_ids.is_empty() { continue; }
                    let (id, pub_idx, marker) = all_ids[record_idx % all_ids.len()].clone();
                    let caller = if authorized { publishers[pub_idx].clone() } else { Address::generate(&env) };
                    let reason = BytesN::from_array(&env, &[9; 32]);
                    let res = client.try_revoke_evidence(&id, &reason, &caller);

                    let was_active = active_by_key.get(&(pub_idx, marker)) == Some(&id);
                    if authorized && was_active {
                        prop_assert!(res.is_ok());
                        active_by_key.remove(&(pub_idx, marker));
                    } else {
                        prop_assert!(res.is_err());
                        prop_assert_eq!(env.events().all().events().len(), 0);
                    }
                }
                EvidenceIndexOp::Supersede { record_idx, replacement_marker, authorized } => {
                    if all_ids.is_empty() { continue; }
                    let (id, pub_idx, marker) = all_ids[record_idx % all_ids.len()].clone();
                    let caller = if authorized { publishers[pub_idx].clone() } else { Address::generate(&env) };
                    let replacement = make_evidence_input(&env, &publishers[pub_idx], replacement_marker);
                    let res = client.try_supersede_evidence(&id, &replacement, &caller);

                    let was_active = active_by_key.get(&(pub_idx, marker)) == Some(&id);
                    let target_taken = active_by_key.contains_key(&(pub_idx, replacement_marker))
                        && replacement_marker != marker;

                    if authorized && was_active && !target_taken {
                        if let Ok(Ok(new_id)) = res {
                            active_by_key.remove(&(pub_idx, marker));
                            active_by_key.insert((pub_idx, replacement_marker), new_id.clone());
                            all_ids.push((new_id, pub_idx, replacement_marker));
                        }
                    } else {
                        prop_assert!(res.is_err());
                        prop_assert_eq!(env.events().all().events().len(), 0);
                    }
                }
            }

            // Bijection check: every known ID's `is_active` must agree 1:1 with `active_by_key`
            for (id, pub_idx, marker) in &all_ids {
                let expected_active = active_by_key.get(&(*pub_idx, *marker)) == Some(id);
                prop_assert_eq!(client.is_active(id), expected_active);
            }
        }
    }
}

// ============================================================================
// #65 — Randomized Administrator Lifecycle Transitions
// ============================================================================
proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn administrator_lifecycle_preserves_single_admin_and_pending_proposal_invariant(
        ops in prop::collection::vec(admin_op_strategy(4), 1..30)
    ) {
        let env = Env::default();
        let contract_id = env.register(EvidenceRegistry, ());
        let client = EvidenceRegistryClient::new(&env, &contract_id);

        let pool: Vec<Address> = (0..4).map(|_| Address::generate(&env)).collect();
        let mut current_admin_idx = 0usize;
        let mut pending_admin_idx: Option<usize> = None;

        env.mock_all_auths();
        client.initialize(&pool[current_admin_idx], &SCHEMA_VERSION);

        for op in ops {
            let ttl_before = env.as_contract(&contract_id, || env.storage().instance().get_ttl());

            match op {
                AdminOp::Propose { candidate_idx, by_admin } => {
                    let caller_idx = if by_admin { current_admin_idx } else { (current_admin_idx + 1) % pool.len() };
                    let candidate = &pool[candidate_idx];
                    let res = client
                        .mock_auths(&[MockAuth {
                            address: &pool[caller_idx],
                            invoke: &MockAuthInvoke {
                                contract: &contract_id,
                                fn_name: "propose_admin",
                                args: (candidate.clone(),).into_val(&env),
                                sub_invokes: &[],
                            },
                        }])
                        .try_propose_admin(candidate);

                    if by_admin && candidate_idx != current_admin_idx {
                        prop_assert!(res.is_ok(), "admin proposing distinct candidate must succeed");
                        pending_admin_idx = Some(candidate_idx);
                    } else {
                        prop_assert!(res.is_err(), "unauthorized or self-proposal must fail");
                        prop_assert_eq!(env.events().all().events().len(), 0);
                        let ttl_after = env.as_contract(&contract_id, || env.storage().instance().get_ttl());
                        prop_assert_eq!(ttl_after, ttl_before);
                    }
                }
                AdminOp::Cancel { by_admin } => {
                    let caller_idx = if by_admin { current_admin_idx } else { (current_admin_idx + 1) % pool.len() };
                    let res = client
                        .mock_auths(&[MockAuth {
                            address: &pool[caller_idx],
                            invoke: &MockAuthInvoke {
                                contract: &contract_id,
                                fn_name: "cancel_admin_transfer",
                                args: ().into_val(&env),
                                sub_invokes: &[],
                            },
                        }])
                        .try_cancel_admin_transfer();

                    if by_admin && pending_admin_idx.is_some() {
                        prop_assert!(res.is_ok());
                        pending_admin_idx = None;
                    } else {
                        prop_assert!(res.is_err());
                        prop_assert_eq!(env.events().all().events().len(), 0);
                        let ttl_after = env.as_contract(&contract_id, || env.storage().instance().get_ttl());
                        prop_assert_eq!(ttl_after, ttl_before);
                    }
                }
                AdminOp::Accept { caller_idx } => {
                    let res = client
                        .mock_auths(&[MockAuth {
                            address: &pool[caller_idx],
                            invoke: &MockAuthInvoke {
                                contract: &contract_id,
                                fn_name: "accept_admin",
                                args: ().into_val(&env),
                                sub_invokes: &[],
                            },
                        }])
                        .try_accept_admin();

                    if pending_admin_idx == Some(caller_idx) {
                        prop_assert!(res.is_ok(), "pending admin accepting must succeed");
                        current_admin_idx = caller_idx;
                        pending_admin_idx = None;
                    } else {
                        prop_assert!(res.is_err(), "non-pending caller accepting must fail");
                        prop_assert_eq!(env.events().all().events().len(), 0);
                        let ttl_after = env.as_contract(&contract_id, || env.storage().instance().get_ttl());
                        prop_assert_eq!(ttl_after, ttl_before);
                    }
                }
            }
        }
    }
}

// ============================================================================
// #133 Publish and revoke interleavings
// ============================================================================

struct Lifecycle {
    env: Env,
    contract_id: Address,
    admin: Address,
    publishers: [Address; 2],
    /// Published records in order: ID, publisher index, report marker, revoked.
    records: Vec<(BytesN<32>, usize, u8, bool)>,
    paused: bool,
}

/// Status, active index and TTLs of one record, then the instance TTL.
type LifecycleSnapshot = (
    Vec<(EvidenceStatus, Option<BytesN<32>>, u32, Option<u32>)>,
    u32,
);

impl Lifecycle {
    fn new() -> Self {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(EvidenceRegistry, ());
        let client = EvidenceRegistryClient::new(&env, &contract_id);
        let admin = Address::generate(&env);
        client.initialize(&admin, &SCHEMA_VERSION);
        let publishers = [Address::generate(&env), Address::generate(&env)];
        for publisher in &publishers {
            client.register_attestor(publisher, &BytesN::from_array(&env, &[9; 32]));
        }
        Self {
            env,
            contract_id,
            admin,
            publishers,
            records: Vec::new(),
            paused: false,
        }
    }

    fn client(&self) -> EvidenceRegistryClient<'_> {
        EvidenceRegistryClient::new(&self.env, &self.contract_id)
    }

    /// Reads storage directly, so observing the state never extends a TTL.
    fn snapshot(&self) -> LifecycleSnapshot {
        self.env.as_contract(&self.contract_id, || {
            let storage = self.env.storage().persistent();
            let records = self
                .records
                .iter()
                .map(|(id, publisher_idx, marker, _)| {
                    let key = PersistentKeyV1::Evidence(id.clone());
                    let record: EvidenceRecord = storage.get(&key).unwrap();
                    let index = PersistentKeyV1::ActiveReport(
                        self.publishers[*publisher_idx].clone(),
                        BytesN::from_array(&self.env, &[*marker; 32]),
                        NetworkKind::Testnet,
                    );
                    (
                        record.status,
                        storage.get(&index),
                        storage.get_ttl(&key),
                        storage.has(&index).then(|| storage.get_ttl(&index)),
                    )
                })
                .collect();
            (records, self.env.storage().instance().get_ttl())
        })
    }

    /// The latest invocation must have published exactly `expected`.
    fn assert_events(&self, expected: &[soroban_sdk::xdr::ContractEvent]) {
        assert_eq!(self.env.events().all().events(), expected);
    }

    fn assert_rejected(&self, before: &LifecycleSnapshot) {
        // Events first: `snapshot` runs its own frame.
        self.assert_events(&[]);
        assert_eq!(&self.snapshot(), before);
    }

    fn publish(&mut self, publisher_idx: usize, report_marker: u8, signed: bool) {
        let publisher = self.publishers[publisher_idx].clone();
        let input = make_evidence_input(&self.env, &publisher, report_marker);
        let known = self
            .records
            .iter()
            .any(|record| record.1 == publisher_idx && record.2 == report_marker);
        let before = self.snapshot();
        if signed {
            self.env.mock_all_auths();
        } else {
            self.env.set_auths(&[]);
        }

        let result = self.client().try_publish_evidence(&input);

        if self.paused {
            assert_eq!(result, Err(Ok(ContractError::Paused)));
        } else if !signed {
            assert!(
                matches!(result, Err(Err(_))),
                "unsigned publish: {result:?}"
            );
        } else if known {
            // Revocation is terminal: the same identity can never return.
            assert_eq!(result, Err(Ok(ContractError::EvidenceAlreadyExists)));
        } else {
            let id = result.unwrap().unwrap();
            let event = EvidencePublished {
                id: id.clone(),
                publisher,
                report_hash: input.report_hash,
                target_hash: input.target_hash,
                suite_hash: input.suite_hash,
            };
            self.assert_events(&[event.to_xdr(&self.env, &self.contract_id)]);
            self.records.push((id, publisher_idx, report_marker, false));
            return;
        }
        self.assert_rejected(&before);
    }

    fn revoke(&mut self, record_idx: usize, signer: Revoker, zero_reason: bool) {
        if self.records.is_empty() {
            return;
        }
        let index = record_idx % self.records.len();
        let (id, owner, _, revoked) = self.records[index].clone();
        let caller = match signer {
            Revoker::Publisher | Revoker::Unsigned => self.publishers[owner].clone(),
            Revoker::Admin => self.admin.clone(),
            Revoker::Stranger => Address::generate(&self.env),
        };
        let reason = BytesN::from_array(&self.env, &[u8::from(!zero_reason); 32]);
        let before = self.snapshot();
        let invoke = MockAuthInvoke {
            contract: &self.contract_id,
            fn_name: "revoke_evidence",
            args: (id.clone(), reason.clone(), caller.clone()).into_val(&self.env),
            sub_invokes: &[],
        };
        let auth = [MockAuth {
            address: &caller,
            invoke: &invoke,
        }];
        let client = self.client();
        if signer == Revoker::Unsigned {
            self.env.set_auths(&[]);
        } else {
            client.env.mock_auths(&auth);
        }

        let result = client.try_revoke_evidence(&id, &reason, &caller);

        if zero_reason {
            assert_eq!(result, Err(Ok(ContractError::InvalidHash)));
        } else if revoked {
            assert_eq!(result, Err(Ok(ContractError::EvidenceNotActive)));
        } else if signer == Revoker::Stranger {
            assert_eq!(result, Err(Ok(ContractError::Unauthorized)));
        } else if signer == Revoker::Unsigned {
            assert!(matches!(result, Err(Err(_))), "unsigned revoke: {result:?}");
        } else {
            assert_eq!(result, Ok(Ok(())));
            let event = EvidenceRevoked {
                id,
                revoker: caller,
                reason_hash: reason,
            };
            self.assert_events(&[event.to_xdr(&self.env, &self.contract_id)]);
            self.records[index].3 = true;
            return;
        }
        self.assert_rejected(&before);
    }

    fn apply(&mut self, op: &LifecycleOp) {
        match *op {
            LifecycleOp::Publish {
                publisher_idx,
                report_marker,
                signed,
            } => self.publish(publisher_idx, report_marker, signed),
            LifecycleOp::Revoke {
                record_idx,
                revoker,
                zero_reason,
            } => self.revoke(record_idx, revoker, zero_reason),
            LifecycleOp::RevokeUnknown => {
                let before = self.snapshot();
                self.env.mock_all_auths();
                let result = self.client().try_revoke_evidence(
                    &BytesN::from_array(&self.env, &[0xEE; 32]),
                    &BytesN::from_array(&self.env, &[1; 32]),
                    &self.admin,
                );
                assert_eq!(result, Err(Ok(ContractError::EvidenceNotFound)));
                self.assert_rejected(&before);
            }
            LifecycleOp::SetPaused(paused) => {
                self.env.mock_all_auths();
                self.client().set_paused(&paused);
                self.paused = paused;
            }
            LifecycleOp::AdvanceLedger(ledgers) => {
                let sequence = self.env.ledger().sequence();
                self.env.ledger().set_sequence_number(sequence + ledgers);
            }
        }
    }

    /// Every record matches the model, and only active ones are indexed.
    fn assert_invariants(&self) {
        let (records, _) = self.snapshot();
        assert_eq!(records.len(), self.records.len());
        for ((status, indexed, _, _), (id, _, _, revoked)) in records.iter().zip(&self.records) {
            if *revoked {
                assert_eq!(*status, EvidenceStatus::Revoked);
                assert_eq!(*indexed, None);
            } else {
                assert_eq!(*status, EvidenceStatus::Active);
                assert_eq!(indexed.as_ref(), Some(id));
            }
        }
    }
}

proptest! {
    // At most 20 steps of 100,000 ledgers keeps every entry live.
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn publish_and_revoke_interleavings_preserve_indexes_events_and_terminal_states(
        ops in prop::collection::vec(lifecycle_op_strategy(2), 1..20)
    ) {
        let mut model = Lifecycle::new();
        for op in ops {
            model.apply(&op);
            model.assert_invariants();
        }
    }
}
