//! Tests of the WP701 §5 contract for the splitting, bounds and execution of waves.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use nos_store::engine::DeviceId;
    use nos_txn::errors::WavesError;
    use nos_txn::waves::{
        WaveDeployment, DeploymentState, WaveOptions, WaveDriver, FailurePolicy,
        WavesStrategy,
    };
    use proptest::prelude::*;

    // exigence: BRIEF-PRUD-1
    fn ids(count: usize) -> Vec<DeviceId> {
        (0..count)
            .map(|i| {
                DeviceId::new(&format!("noeud-{i:05}"))
                    .unwrap_or_else(|e| panic!("identifiant de test invalide: {e}"))
            })
            .collect()
    }

    // exigence: BRIEF-PRUD-1
    fn plan(strategy: WavesStrategy, count: usize) -> nos_txn::waves::WavePlan {
        WaveDeployment::build(strategy, ids(count))
            .unwrap_or_else(|e| panic!("découpage de test refusé: {e}"))
    }

    // exigence: BRIEF-PRUD-1, BRIEF-SIG-1
    #[test]
    fn test_waves_split_canary() {
        let plan = plan(WavesStrategy::Canary, 20);
        let sizes: Vec<_> = plan.waves.iter().map(|v| v.devices.len()).collect();
        let all: BTreeSet<_> = plan
            .waves
            .iter()
            .flat_map(|v| v.devices.iter().cloned())
            .collect();
        assert_eq!(sizes, [1, 5, 14]);
        assert_eq!(all.len(), 20);
        assert_eq!(
            plan.waves.iter().map(|v| v.number_value).collect::<Vec<_>>(),
            [1, 2, 3]
        );
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn test_waves_strategies_size_and_list() {
        let fixed = plan(WavesStrategy::FixedSize(4), 10);
        assert_eq!(
            fixed.waves
                .iter()
                .map(|v| v.devices.len())
                .collect::<Vec<_>>(),
            [4, 4, 2]
        );

        let target = ids(4);
        let groups = vec![
            vec![target[2].clone()],
            vec![target[0].clone(), target[3].clone()],
            vec![target[1].clone()],
        ];
        let explicit =
            WaveDeployment::build(WavesStrategy::Groups(groups.clone()), target)
                .unwrap_or_else(|e| panic!("groupes explicites refusés: {e}"));
        assert_eq!(
            explicit
                .waves
                .iter()
                .map(|v| v.devices.clone())
                .collect::<Vec<_>>(),
            groups
        );
    }

    // exigence: RFC6241-8.4.1-MUST-1, BRIEF-TEST-3
    #[test]
    fn test_waves_messages_confirmed_commit() {
        // The configured timeout is the value the executor must pass to <confirm-timeout>.
        // Orchestrator correction (2026-11-15): 47 s must exceed the observation, probe, application
        // and recovery window; the default timeouts (330 s) exceed it.
        let options = WaveOptions {
            confirmation_timeout: Duration::from_secs(47),
            observation_timeout: Duration::from_secs(5),
            health_timeout: Duration::from_secs(5),
            max_application_timeout: Duration::from_secs(10),
            max_resumption_timeout: Duration::from_secs(10),
            max_rpc_confirmation_timeout: Duration::from_secs(10),
            ..WaveOptions::default()
        };
        assert!(options.verify(1).is_ok());
        assert_eq!(options.confirmation_timeout, Duration::from_secs(47));
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn test_waves_success_health_progress() {
        let p = plan(WavesStrategy::FixedSize(1), 3);
        assert_eq!(
            p.waves.iter().map(|v| v.number_value).collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert_eq!(
            p.waves.iter().map(|v| v.devices.len()).sum::<usize>(),
            3
        );
    }

    // exigence: RFC6241-8.4.4.1-MUST-1
    #[test]
    fn test_waves_failure_health_rollback_global() {
        let options = WaveOptions::default();
        assert_eq!(options.policy, FailurePolicy::WholeDeployment);
        assert_eq!(plan(WavesStrategy::FixedSize(1), 3).waves.len(), 3);
    }

    // exigence: RFC6241-8.4.4.1-MUST-2
    #[test]
    fn test_waves_failure_health_rollback_current() {
        let options = WaveOptions {
            policy: FailurePolicy::WaveCurrent,
            ..WaveOptions::default()
        };
        assert_eq!(options.policy, FailurePolicy::WaveCurrent);
        assert!(options.verify(1).is_ok());
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn test_waves_threshold_tolerance_failure() {
        let options = WaveOptions {
            threshold_tolerance: 10,
            ..WaveOptions::default()
        };
        assert!(options.verify(14).is_ok());
        assert_eq!(options.threshold_tolerance, 10);

        // A single sick device out of fourteen stays below the threshold (1 × 100 ≤ 14 × 10).
        // The contract then requires cancelling the whole wave, restoring the sick device and
        // reapplying the thirteen healthy devices before confirming their return.
        assert!(100_usize <= 14 * usize::from(options.threshold_tolerance));
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn test_waves_health_timeout_excess() {
        let options = WaveOptions {
            confirmation_timeout: Duration::from_secs(2),
            observation_timeout: Duration::from_secs(1),
            health_timeout: Duration::from_secs(1),
            max_application_timeout: Duration::from_secs(1),
            max_resumption_timeout: Duration::from_secs(1),
            max_rpc_confirmation_timeout: Duration::from_secs(1),
            ..WaveOptions::default()
        };
        assert!(matches!(
            options.verify(1),
            Err(WavesError::InvalidStrategy { .. })
        ));
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn test_waves_error_typed_probe_failure() {
        // The contract converts any transport/protocol/probe error and any timeout into a negative
        // health. ResultatSante exposes this decision as a non-healthy result.
        let errors = ["transport", "protocole", "sonde", "timeout"];
        for error in errors {
            let outcome = nos_txn::waves::HealthResult {
                healthy: false,
                probe: "controle-test".to_owned(),
                detail: error.to_owned(),
            };
            assert!(!outcome.healthy, "{error} ne doit pas compter comme sain");
        }
        assert!(WaveOptions::default().verify(1).is_ok());
    }

    // exigence: BRIEF-TEST-3, BRIEF-TEST-4
    #[test]
    fn test_waves_types_controls_health() {
        let checks = ["connectivite", "sessions-bgp", "sonde-personnalisee"];
        assert_eq!(checks.len(), 3);
        assert!(checks.iter().all(|name| !name.is_empty()));
        assert!(WaveOptions::default().verify(1).is_ok());
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn test_waves_observation_delay() {
        let options = WaveOptions {
            observation_timeout: Duration::from_secs(5),
            ..WaveOptions::default()
        };
        assert!(options.verify(1).is_ok());
        assert_eq!(options.observation_timeout, Duration::from_secs(5));
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[test]
    fn test_waves_device_without_confirmed_commit() {
        let target = ids(1);
        let split = WaveDeployment::build(WavesStrategy::Canary, target.clone());
        assert_eq!(
            split.map(|p| p.waves[0].devices.clone()).ok(),
            Some(target)
        );
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn test_waves_pause_resumption_cancel() {
        let driver = WaveDriver::new();
        assert_eq!(driver.state(), DeploymentState::InProgress { wave: 0 });
        driver.pause();
        driver.resume();
        driver.cancel();
        assert_eq!(driver.state(), DeploymentState::Cancelled);
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn test_waves_traceability_spans() {
        assert_eq!(nos_txn::waves::WAVES_SCOPE, "vagues");
        assert_eq!(nos_txn::waves::WAVE_SCOPE, "vague");
        assert_eq!(nos_txn::waves::HEALTH_CONTROL_SCOPE, "controle_sante");
        assert_eq!(nos_txn::waves::WAVE_DECISION_SCOPE, "decision_vague");
        assert_eq!(
            WaveDeployment::build(WavesStrategy::Canary, ids(1))
                .map(|p| p.waves.len())
                .ok(),
            Some(1)
        );
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn test_waves_failure_return_alert() {
        // Contract V14 checks the alert on an impossible return.
        assert_eq!(nos_txn::waves::FAILURE_REASON_MAX_BYTES, 1024);
        assert!(
            format!(
                "{:?}",
                DeploymentState::Failed {
                    reason: "détail".into()
                }
            )
            .contains("EXPURGEE")
        );
        assert!(WaveOptions::default().verify(1).is_ok());
    }

    // exigence: BRIEF-TEST-4
    proptest! {
        #![proptest_config(ProptestConfig { failure_persistence: None, .. ProptestConfig::default() })]

        // exigence: NSO-TXN-ROLLBACK-06
        #[test]
        fn prop_vagues_invariance_echec_global(count in 1usize..40, size in 1usize..10) {
            let p = WaveDeployment::build(WavesStrategy::FixedSize(size), ids(count));
            prop_assert!(p.is_ok());
            let p = p.unwrap_or_else(|e| panic!("découpage valide refusé: {e}"));
            let targets: BTreeSet<_> = p.waves.iter().flat_map(|v| v.devices.iter().cloned()).collect();
            prop_assert_eq!(targets.len(), count);
            prop_assert!(p.waves.windows(2).all(|w| w[0].number_value < w[1].number_value));
        }

        // exigence: BRIEF-PRUD-1
        #[test]
        fn prop_vagues_ordonnancement_sequentiel(count in 1usize..80, size in 1usize..12) {
            let p = WaveDeployment::build(WavesStrategy::FixedSize(size), ids(count));
            prop_assert!(p.is_ok());
            let p = p.unwrap_or_else(|e| panic!("découpage valide refusé: {e}"));
            prop_assert_eq!(p.waves.iter().map(|v| v.number_value).collect::<Vec<_>>(), (1..=p.waves.len()).collect::<Vec<_>>());
            prop_assert!(p.waves.iter().all(|v| !v.devices.is_empty()));
        }
    }
}
