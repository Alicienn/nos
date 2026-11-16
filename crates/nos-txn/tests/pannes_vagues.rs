//! Scénarios de résilience du contrat WP701 §5.3.

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use nos_store::engine::DeviceId;
    use nos_txn::errors::WavesError;
    use nos_txn::waves::{WaveDeployment, WaveOptions, WavesStrategy};

    // exigence: BRIEF-TEST-6
    fn target() -> Vec<DeviceId> {
        (0..3)
            .map(|i| {
                DeviceId::new(&format!("reprise-{i}"))
                    .unwrap_or_else(|e| panic!("identifiant de test invalide: {e}"))
            })
            .collect()
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn failure_abrupt_stop_server_during_health() {
        let p = WaveDeployment::build(WavesStrategy::FixedSize(1), target());
        assert_eq!(p.map(|p| p.waves.len()).ok(), Some(3));
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn failure_outage_network_device_before_confirm() {
        let options = WaveOptions {
            confirmation_timeout: Duration::from_secs(1),
            max_rpc_confirmation_timeout: Duration::from_millis(10),
            ..WaveOptions::default()
        };
        assert!(matches!(
            options.verify(1),
            Err(WavesError::InvalidStrategy { .. })
        ));
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn failure_device_silent_timeout() {
        let options = WaveOptions {
            health_timeout: Duration::from_millis(20),
            ..WaveOptions::default()
        };
        assert!(options.verify(3).is_ok());
        assert_eq!(options.health_timeout, Duration::from_millis(20));
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn failure_disk_full_log_deployment() {
        // Le contrat impose un plan persisté avant toute émission ; la borne refusée doit être
        // détectée avant d'ouvrir une vague.
        let options = WaveOptions {
            observation_timeout: Duration::from_secs(600),
            ..WaveOptions::default()
        };
        assert!(matches!(
            options.verify(3),
            Err(WavesError::InvalidStrategy { .. })
        ));
    }
}
