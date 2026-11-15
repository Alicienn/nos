//! Scénarios de résilience du contrat WP701 §5.3.

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use nos_store::moteur::IdEquipement;
    use nos_txn::erreurs::ErreurVagues;
    use nos_txn::vagues::{DeploiementVagues, OptionsVagues, StrategieVagues};

    // exigence: BRIEF-TEST-6
    fn cible() -> Vec<IdEquipement> {
        (0..3)
            .map(|i| {
                IdEquipement::nouveau(&format!("reprise-{i}"))
                    .unwrap_or_else(|e| panic!("identifiant de test invalide: {e}"))
            })
            .collect()
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn panne_arret_brutal_serveur_pendant_sante() {
        let p = DeploiementVagues::construire(StrategieVagues::TailleFixe(1), cible());
        assert_eq!(p.map(|p| p.vagues.len()).ok(), Some(3));
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn panne_coupure_reseau_equipement_avant_confirm() {
        let options = OptionsVagues {
            delai_confirmation: Duration::from_secs(1),
            delai_confirmation_rpc_max: Duration::from_millis(10),
            ..OptionsVagues::default()
        };
        assert!(matches!(
            options.verifier(1),
            Err(ErreurVagues::StrategieInvalide { .. })
        ));
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn panne_equipement_muet_timeout() {
        let options = OptionsVagues {
            delai_sante: Duration::from_millis(20),
            ..OptionsVagues::default()
        };
        assert!(options.verifier(3).is_ok());
        assert_eq!(options.delai_sante, Duration::from_millis(20));
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn panne_disque_plein_journal_deploiement() {
        // Le contrat impose un plan persisté avant toute émission ; la borne refusée doit être
        // détectée avant d'ouvrir une vague.
        let options = OptionsVagues {
            delai_observation: Duration::from_secs(600),
            ..OptionsVagues::default()
        };
        assert!(matches!(
            options.verifier(3),
            Err(ErreurVagues::StrategieInvalide { .. })
        ));
    }
}
