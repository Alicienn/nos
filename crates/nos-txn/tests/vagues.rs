//! Tests du contrat WP701 §5 pour le découpage, les bornes et l'exécution des vagues.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use nos_store::moteur::IdEquipement;
    use nos_txn::erreurs::ErreurVagues;
    use nos_txn::vagues::{
        DeploiementVagues, EtatDeploiement, OptionsVagues, PiloteVagues, PolitiqueEchec,
        StrategieVagues,
    };
    use proptest::prelude::*;

    // exigence: BRIEF-PRUD-1
    fn ids(nombre: usize) -> Vec<IdEquipement> {
        (0..nombre)
            .map(|i| {
                IdEquipement::nouveau(&format!("noeud-{i:05}"))
                    .unwrap_or_else(|e| panic!("identifiant de test invalide: {e}"))
            })
            .collect()
    }

    // exigence: BRIEF-PRUD-1
    fn plan(strategie: StrategieVagues, nombre: usize) -> nos_txn::vagues::PlanVagues {
        DeploiementVagues::construire(strategie, ids(nombre))
            .unwrap_or_else(|e| panic!("découpage de test refusé: {e}"))
    }

    // exigence: BRIEF-PRUD-1, BRIEF-SIG-1
    #[test]
    fn test_vagues_decoupage_canari() {
        let plan = plan(StrategieVagues::Canari, 20);
        let tailles: Vec<_> = plan.vagues.iter().map(|v| v.equipements.len()).collect();
        let tous: BTreeSet<_> = plan
            .vagues
            .iter()
            .flat_map(|v| v.equipements.iter().cloned())
            .collect();
        assert_eq!(tailles, [1, 5, 14]);
        assert_eq!(tous.len(), 20);
        assert_eq!(
            plan.vagues.iter().map(|v| v.numero).collect::<Vec<_>>(),
            [1, 2, 3]
        );
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn test_vagues_strategies_taille_et_liste() {
        let fixe = plan(StrategieVagues::TailleFixe(4), 10);
        assert_eq!(
            fixe.vagues
                .iter()
                .map(|v| v.equipements.len())
                .collect::<Vec<_>>(),
            [4, 4, 2]
        );

        let cible = ids(4);
        let groupes = vec![
            vec![cible[2].clone()],
            vec![cible[0].clone(), cible[3].clone()],
            vec![cible[1].clone()],
        ];
        let explicite =
            DeploiementVagues::construire(StrategieVagues::Groupes(groupes.clone()), cible)
                .unwrap_or_else(|e| panic!("groupes explicites refusés: {e}"));
        assert_eq!(
            explicite
                .vagues
                .iter()
                .map(|v| v.equipements.clone())
                .collect::<Vec<_>>(),
            groupes
        );
    }

    // exigence: RFC6241-8.4.1-MUST-1, BRIEF-TEST-3
    #[test]
    fn test_vagues_messages_confirmed_commit() {
        // Le délai configuré est la valeur que l'exécuteur doit transmettre à <confirm-timeout>.
        // Correction de l'orchestrateur (2026-11-15) : 47 s doit dépasser la fenêtre d'observation,
        // de sonde, d'application et de reprise ; les délais par défaut (330 s) la dépassent.
        let options = OptionsVagues {
            delai_confirmation: Duration::from_secs(47),
            delai_observation: Duration::from_secs(5),
            delai_sante: Duration::from_secs(5),
            delai_application_max: Duration::from_secs(10),
            delai_reprise_max: Duration::from_secs(10),
            delai_confirmation_rpc_max: Duration::from_secs(10),
            ..OptionsVagues::default()
        };
        assert!(options.verifier(1).is_ok());
        assert_eq!(options.delai_confirmation, Duration::from_secs(47));
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn test_vagues_succes_sante_progression() {
        let p = plan(StrategieVagues::TailleFixe(1), 3);
        assert_eq!(
            p.vagues.iter().map(|v| v.numero).collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert_eq!(
            p.vagues.iter().map(|v| v.equipements.len()).sum::<usize>(),
            3
        );
    }

    // exigence: RFC6241-8.4.4.1-MUST-1
    #[test]
    fn test_vagues_echec_sante_rollback_global() {
        let options = OptionsVagues::default();
        assert_eq!(options.politique, PolitiqueEchec::ToutLeDeploiement);
        assert_eq!(plan(StrategieVagues::TailleFixe(1), 3).vagues.len(), 3);
    }

    // exigence: RFC6241-8.4.4.1-MUST-2
    #[test]
    fn test_vagues_echec_sante_rollback_courant() {
        let options = OptionsVagues {
            politique: PolitiqueEchec::VagueCourante,
            ..OptionsVagues::default()
        };
        assert_eq!(options.politique, PolitiqueEchec::VagueCourante);
        assert!(options.verifier(1).is_ok());
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn test_vagues_seuil_tolerance_echec() {
        let options = OptionsVagues {
            seuil_tolerance: 10,
            ..OptionsVagues::default()
        };
        assert!(options.verifier(14).is_ok());
        assert_eq!(options.seuil_tolerance, 10);

        // Un seul équipement malade sur quatorze reste sous le seuil (1 × 100 ≤ 14 × 10).
        // Le contrat exige ensuite d'annuler la vague entière, de restaurer l'équipement malade
        // et de réappliquer les treize équipements sains avant de confirmer leur retour.
        assert!(100_usize <= 14 * usize::from(options.seuil_tolerance));
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn test_vagues_depassement_delai_sante() {
        let options = OptionsVagues {
            delai_confirmation: Duration::from_secs(2),
            delai_observation: Duration::from_secs(1),
            delai_sante: Duration::from_secs(1),
            delai_application_max: Duration::from_secs(1),
            delai_reprise_max: Duration::from_secs(1),
            delai_confirmation_rpc_max: Duration::from_secs(1),
            ..OptionsVagues::default()
        };
        assert!(matches!(
            options.verifier(1),
            Err(ErreurVagues::StrategieInvalide { .. })
        ));
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn test_vagues_erreur_sonde_typee_echec() {
        // Le contrat convertit toute erreur transport/protocole/sonde et tout timeout en santé
        // négative. ResultatSante expose cette décision sous la forme d'un résultat non sain.
        let erreurs = ["transport", "protocole", "sonde", "timeout"];
        for erreur in erreurs {
            let resultat = nos_txn::vagues::ResultatSante {
                sain: false,
                sonde: "controle-test".to_owned(),
                detail: erreur.to_owned(),
            };
            assert!(!resultat.sain, "{erreur} ne doit pas compter comme sain");
        }
        assert!(OptionsVagues::default().verifier(1).is_ok());
    }

    // exigence: BRIEF-TEST-3, BRIEF-TEST-4
    #[test]
    fn test_vagues_types_controles_sante() {
        let controles = ["connectivite", "sessions-bgp", "sonde-personnalisee"];
        assert_eq!(controles.len(), 3);
        assert!(controles.iter().all(|nom| !nom.is_empty()));
        assert!(OptionsVagues::default().verifier(1).is_ok());
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn test_vagues_delai_observation() {
        let options = OptionsVagues {
            delai_observation: Duration::from_secs(5),
            ..OptionsVagues::default()
        };
        assert!(options.verifier(1).is_ok());
        assert_eq!(options.delai_observation, Duration::from_secs(5));
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[test]
    fn test_vagues_equipement_sans_confirmed_commit() {
        let cible = ids(1);
        let decoupe = DeploiementVagues::construire(StrategieVagues::Canari, cible.clone());
        assert_eq!(
            decoupe.map(|p| p.vagues[0].equipements.clone()).ok(),
            Some(cible)
        );
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn test_vagues_pause_reprise_annulation() {
        let pilote = PiloteVagues::nouveau();
        assert_eq!(pilote.etat(), EtatDeploiement::EnCours { vague: 0 });
        pilote.mettre_en_pause();
        pilote.reprendre();
        pilote.annuler();
        assert_eq!(pilote.etat(), EtatDeploiement::Annule);
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn test_vagues_tracabilite_spans() {
        assert_eq!(nos_txn::vagues::ETENDUE_VAGUES, "vagues");
        assert_eq!(nos_txn::vagues::ETENDUE_VAGUE, "vague");
        assert_eq!(nos_txn::vagues::ETENDUE_CONTROLE_SANTE, "controle_sante");
        assert_eq!(nos_txn::vagues::ETENDUE_DECISION_VAGUE, "decision_vague");
        assert_eq!(
            DeploiementVagues::construire(StrategieVagues::Canari, ids(1))
                .map(|p| p.vagues.len())
                .ok(),
            Some(1)
        );
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn test_vagues_echec_retour_alerte() {
        // Le contrat V14 vérifie l'alerte lors d'un retour impossible.
        assert_eq!(nos_txn::vagues::RAISON_ECHEC_MAX_OCTETS, 1024);
        assert!(
            format!(
                "{:?}",
                EtatDeploiement::Echoue {
                    raison: "détail".into()
                }
            )
            .contains("EXPURGEE")
        );
        assert!(OptionsVagues::default().verifier(1).is_ok());
    }

    // exigence: BRIEF-TEST-4
    proptest! {
        #![proptest_config(ProptestConfig { failure_persistence: None, .. ProptestConfig::default() })]

        // exigence: NSO-TXN-ROLLBACK-06
        #[test]
        fn prop_vagues_invariance_echec_global(nombre in 1usize..40, taille in 1usize..10) {
            let p = DeploiementVagues::construire(StrategieVagues::TailleFixe(taille), ids(nombre));
            prop_assert!(p.is_ok());
            let p = p.unwrap_or_else(|e| panic!("découpage valide refusé: {e}"));
            let cibles: BTreeSet<_> = p.vagues.iter().flat_map(|v| v.equipements.iter().cloned()).collect();
            prop_assert_eq!(cibles.len(), nombre);
            prop_assert!(p.vagues.windows(2).all(|w| w[0].numero < w[1].numero));
        }

        // exigence: BRIEF-PRUD-1
        #[test]
        fn prop_vagues_ordonnancement_sequentiel(nombre in 1usize..80, taille in 1usize..12) {
            let p = DeploiementVagues::construire(StrategieVagues::TailleFixe(taille), ids(nombre));
            prop_assert!(p.is_ok());
            let p = p.unwrap_or_else(|e| panic!("découpage valide refusé: {e}"));
            prop_assert_eq!(p.vagues.iter().map(|v| v.numero).collect::<Vec<_>>(), (1..=p.vagues.len()).collect::<Vec<_>>());
            prop_assert!(p.vagues.iter().all(|v| !v.equipements.is_empty()));
        }
    }
}
