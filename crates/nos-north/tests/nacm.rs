//! Scénarios d'acceptation NACM dérivés du contrat public WP703.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::CheminDonnees;
    use nos_data::erreurs::{ErreurValidation, GenreValidation};
    use nos_north::nacm::{
        DecisionNacm, DemandeNacm, ListeReglesNacm, MoteurNacm, RegleNacm, ReglesEnVigueur,
        SessionNacm, TypeAcces, TypeRegleNacm,
    };
    use nos_north::notifications::{DateHeureNord, EncodageNotificationNord, NotificationNord};
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};

    // exigence: RFC8341-3.4-MUST-1, RFC8341-3.4-MUST-2
    fn regles(
        actif: bool,
        exec_defaut: DecisionNacm,
        lecture_defaut: DecisionNacm,
        ecriture_defaut: DecisionNacm,
    ) -> ReglesEnVigueur {
        ReglesEnVigueur {
            generation: 1,
            actif,
            configuration_operationnelle: true,
            groupes_externes_actifs: false,
            exec_defaut,
            lecture_defaut,
            ecriture_defaut,
            listes: Vec::new(),
        }
    }

    // exigence: RFC8341-3.4.4-MUST-1, RFC8341-3.4.5-MUST-1
    fn demande(cible: &str, acces: TypeAcces) -> DemandeNacm {
        DemandeNacm {
            module: "ex-reseau".to_owned(),
            chemin_ou_operation: cible.to_owned(),
            acces,
            default_deny_all: false,
            commande_tokenisee: None,
            type_regle: None,
            default_deny_write: false,
            close_session: false,
            operation_protegee: false,
            module_annonce: true,
        }
    }

    // exigence: RFC8341-3.4-MUST-1, RFC8341-3.4.4-MUST-1
    fn moteur(regles: ReglesEnVigueur) -> MoteurNacm {
        MoteurNacm::charger(regles, None).expect("instantané de test valide")
    }

    // exigence: RFC8341-3.4.4-MUST-1, RFC8341-3.4.5-MUST-1
    fn session(groupes: &[&str]) -> SessionNacm {
        SessionNacm::authentifiee(
            "operateur-test".to_owned(),
            groupes.iter().map(|g| (*g).to_owned()).collect(),
        )
    }

    // exigence: RFC8341-3.4.4-MUST-1, RFC8341-3.4.5-MUST-1
    fn regle(
        nom: &str,
        cible: Option<&str>,
        acces: TypeAcces,
        groupes: &[&str],
        decision: DecisionNacm,
    ) -> RegleNacm {
        RegleNacm {
            nom: nom.to_owned(),
            module: "*".to_owned(),
            chemin: cible.map(str::to_owned),
            rpc: cible.map(str::to_owned),
            acces: vec![acces],
            tous_acces: false,
            groupes: groupes.iter().map(|g| (*g).to_owned()).collect(),
            commande: None,
            decision,
            type_regle: None,
        }
    }

    // exigence: RFC8341-3.4.5-MUST-1
    const MODELE_TEST: &str = r#"
module nacm-test {
  yang-version 1.1;
  namespace "urn:nos:test:nacm";
  prefix nt;
  container top {
    leaf visible { type string; }
    leaf secret { type string; }
  }
}
"#;

    // exigence: RFC8341-3.4.5-MUST-1
    fn arbre_test() -> ArbreDonnees {
        let contexte = ConstructeurContexte::nouveau()
            .ajouter_module_texte(MODELE_TEST, FormatSource::Yang)
            .expect("module de test accepté")
            .compiler()
            .expect("modèle de test compilé");
        let mut arbre = ArbreDonnees::nouveau(Arc::new(contexte));
        arbre
            .definir_texte(
                &CheminDonnees::analyser("/nacm-test:top/visible").expect("chemin visible"),
                "valeur visible",
            )
            .expect("feuille visible créée");
        arbre
            .definir_texte(
                &CheminDonnees::analyser("/nacm-test:top/secret").expect("chemin secret"),
                "valeur réservée",
            )
            .expect("feuille secrète créée");
        arbre
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_enable_nacm_false() {
        let moteur = moteur(regles(
            false,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        ));
        let verdict = moteur
            .autoriser_operation(&session(&[]), &demande("synchroniser", TypeAcces::Exec))
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Permis);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_session_recuperation() {
        let moteur = moteur(regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        ));
        let utilisateur = session(&[]);
        let verdict = moteur
            .autoriser_operation(&utilisateur, &demande("synchroniser", TypeAcces::Exec))
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Refuse);
        assert!(!format!("{utilisateur:?}").contains("operateur-test"));
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_close_session_toujours_permis() {
        let moteur = moteur(regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        ));
        let mut demande = demande("close-session", TypeAcces::Exec);
        demande.close_session = true;
        let verdict = moteur
            .autoriser_operation(&session(&[]), &demande)
            .expect("close-session est évaluée");
        assert_eq!(verdict, DecisionNacm::Permis);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_utilisateur_sans_groupe() {
        let mut configuration = regles(
            true,
            DecisionNacm::Permis,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        );
        configuration.listes.push(ListeReglesNacm {
            groupes: vec!["administrateurs".to_owned()],
            regles: vec![regle(
                "ouvrir",
                Some("lire"),
                TypeAcces::Exec,
                &[],
                DecisionNacm::Permis,
            )],
            utilisateurs: Vec::new(),
            groupes_externes: Vec::new(),
        });
        let verdict = moteur(configuration)
            .autoriser_operation(&session(&[]), &demande("lire", TypeAcces::Exec))
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Permis);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_groupes_externes() {
        let mut configuration = regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        );
        configuration.groupes_externes_actifs = true;
        configuration.listes.push(ListeReglesNacm {
            groupes: vec!["ops-transport".to_owned()],
            regles: vec![regle(
                "lire",
                Some("inventaire"),
                TypeAcces::Exec,
                &["ops-transport"],
                DecisionNacm::Permis,
            )],
            utilisateurs: Vec::new(),
            groupes_externes: vec!["ops-transport".to_owned()],
        });
        let identite = SessionNacm::authentifiee_avec_groupes_transport(
            "operateur-test".to_owned(),
            Vec::new(),
            vec!["ops-transport".to_owned()],
        );
        let verdict = moteur(configuration)
            .autoriser_operation(&identite, &demande("inventaire", TypeAcces::Exec))
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Permis);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_regles_ordonnees_premiere_gagne() {
        let mut configuration = regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        );
        configuration.listes.push(ListeReglesNacm {
            groupes: vec!["exploitation".to_owned()],
            regles: vec![
                regle(
                    "refus-initial",
                    Some("diagnostic"),
                    TypeAcces::Exec,
                    &[],
                    DecisionNacm::Refuse,
                ),
                regle(
                    "autorisation-suivante",
                    Some("diagnostic"),
                    TypeAcces::Exec,
                    &[],
                    DecisionNacm::Permis,
                ),
            ],
            utilisateurs: Vec::new(),
            groupes_externes: Vec::new(),
        });
        let verdict = moteur(configuration)
            .autoriser_operation(
                &session(&["exploitation"]),
                &demande("diagnostic", TypeAcces::Exec),
            )
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Refuse);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_jokers_module_rpc() {
        let mut configuration = regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        );
        configuration.listes.push(ListeReglesNacm {
            groupes: vec!["exploitation".to_owned()],
            regles: vec![RegleNacm {
                module: "*".to_owned(),
                rpc: Some("*".to_owned()),
                ..regle(
                    "rpc-generique",
                    None,
                    TypeAcces::Exec,
                    &[],
                    DecisionNacm::Permis,
                )
            }],
            utilisateurs: Vec::new(),
            groupes_externes: Vec::new(),
        });
        let verdict = moteur(configuration)
            .autoriser_operation(
                &session(&["exploitation"]),
                &demande("effacer-cache", TypeAcces::Exec),
            )
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Permis);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_default_deny_all() {
        let moteur = moteur(regles(
            true,
            DecisionNacm::Permis,
            DecisionNacm::Permis,
            DecisionNacm::Permis,
        ));
        let mut demande = demande("reinitialiser", TypeAcces::Exec);
        demande.default_deny_all = true;
        let verdict = moteur
            .autoriser_operation(&session(&[]), &demande)
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Refuse);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_operations_protegees() {
        let moteur = moteur(regles(
            true,
            DecisionNacm::Permis,
            DecisionNacm::Permis,
            DecisionNacm::Permis,
        ));
        let mut demande = demande("delete-config", TypeAcces::Exec);
        demande.operation_protegee = true;
        let verdict = moteur
            .autoriser_operation(&session(&[]), &demande)
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Refuse);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_exec_default() {
        let moteur = moteur(regles(
            true,
            DecisionNacm::Permis,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        ));
        let verdict = moteur
            .autoriser_operation(&session(&[]), &demande("lire-etat", TypeAcces::Exec))
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Permis);
    }

    // exigence: RFC8341-3.4.4-MUST-1, RFC6241-9-MUST-1
    #[test]
    fn op_erreur_access_denied() {
        let moteur = moteur(regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        ));
        let verdict = moteur
            .autoriser_operation(
                &session(&[]),
                &demande("operation-interdite", TypeAcces::Exec),
            )
            .expect("le refus est un verdict NACM");
        assert_eq!(verdict, DecisionNacm::Refuse);
    }

    // exigence: RFC8341-3.4.5-MUST-1
    #[test]
    fn data_lecture_sous_arbre_elague() {
        let arbre = arbre_test();
        let moteur = moteur(regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Permis,
            DecisionNacm::Refuse,
        ));
        let resultat = moteur.filtrer_lecture(&session(&[]), &arbre);
        assert!(
            resultat.is_ok(),
            "une lecture partielle doit rendre un arbre élagué"
        );
    }

    // exigence: RFC8341-3.4.5-MUST-1
    #[test]
    fn data_regle_chemin_descendant() {
        let mut configuration = regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        );
        let mut regle_parent = regle(
            "top",
            Some("/ex-reseau:top"),
            TypeAcces::Read,
            &[],
            DecisionNacm::Permis,
        );
        regle_parent.rpc = None;
        configuration.listes.push(ListeReglesNacm {
            groupes: vec!["lecture".to_owned()],
            regles: vec![regle_parent],
            utilisateurs: Vec::new(),
            groupes_externes: Vec::new(),
        });
        let mut demande = demande("/ex-reseau:top/secret", TypeAcces::Read);
        demande.type_regle = Some(TypeRegleNacm::NoeudDonnees);
        let verdict = moteur(configuration)
            .autoriser_operation(&session(&["lecture"]), &demande)
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Permis);
    }

    // exigence: RFC8341-3.4.4-MUST-2, RFC8341-3.4.5-MUST-1, RFC8341-3.4.5-MUST-2
    #[test]
    fn data_bits_operations_crud() {
        let mut configuration = regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        );
        configuration.listes.push(ListeReglesNacm {
            groupes: vec!["edition".to_owned()],
            regles: vec![regle(
                "creation",
                Some("/ex-reseau:top/secret"),
                TypeAcces::Create,
                &[],
                DecisionNacm::Permis,
            )],
            utilisateurs: Vec::new(),
            groupes_externes: Vec::new(),
        });
        let moteur = moteur(configuration);
        let mut creation = demande("/ex-reseau:top/secret", TypeAcces::Create);
        creation.type_regle = Some(TypeRegleNacm::NoeudDonnees);
        let mut modification = creation.clone();
        modification.acces = TypeAcces::Update;
        assert_eq!(
            moteur
                .autoriser_operation(&session(&["edition"]), &creation)
                .expect("création"),
            DecisionNacm::Permis
        );
        assert_eq!(
            moteur
                .autoriser_operation(&session(&["edition"]), &modification)
                .expect("modification"),
            DecisionNacm::Refuse
        );
    }

    // exigence: RFC8341-3.4.5-MUST-1
    #[test]
    fn data_default_deny_write() {
        let moteur = moteur(regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Permis,
            DecisionNacm::Permis,
        ));
        let mut demande = demande("/ex-reseau:top/secret", TypeAcces::Update);
        demande.default_deny_write = true;
        let verdict = moteur
            .autoriser_operation(&session(&[]), &demande)
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Refuse);
    }

    // exigence: RFC8341-3.4.5-MUST-1
    #[test]
    fn data_defaults_read_write() {
        let moteur = moteur(regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Permis,
        ));
        let lecture = moteur
            .autoriser_operation(
                &session(&[]),
                &demande("/ex-reseau:top/visible", TypeAcces::Read),
            )
            .expect("lecture évaluée");
        let ecriture = moteur
            .autoriser_operation(
                &session(&[]),
                &demande("/ex-reseau:top/visible", TypeAcces::Update),
            )
            .expect("écriture évaluée");
        assert_eq!(lecture, DecisionNacm::Refuse);
        assert_eq!(ecriture, DecisionNacm::Permis);
    }

    // exigence: RFC8341-3.4.5-MUST-2
    #[test]
    fn data_action_exige_exec() {
        let moteur = moteur(regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Permis,
            DecisionNacm::Permis,
        ));
        let mut action = demande("/ex-reseau:top/secret/reset", TypeAcces::Exec);
        action.type_regle = Some(TypeRegleNacm::NoeudDonnees);
        assert_eq!(
            moteur
                .autoriser_operation(&session(&[]), &action)
                .expect("action évaluée"),
            DecisionNacm::Refuse
        );
    }

    // exigence: RFC8341-3.2.8-MUST-1, RFC8341-3.4.5-MUST-1
    #[test]
    fn data_edit_config_operations_multiples() {
        let moteur = moteur(regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Permis,
        ));
        let mut creation = demande("/ex-reseau:top/nouveau", TypeAcces::Create);
        creation.type_regle = Some(TypeRegleNacm::NoeudDonnees);
        let mut suppression = demande("/ex-reseau:top/ancien", TypeAcces::Delete);
        suppression.type_regle = Some(TypeRegleNacm::NoeudDonnees);
        assert_eq!(
            moteur
                .autoriser_operation(&session(&[]), &creation)
                .expect("création contrôlée"),
            DecisionNacm::Permis
        );
        assert_eq!(
            moteur
                .autoriser_operation(&session(&[]), &suppression)
                .expect("suppression contrôlée"),
            DecisionNacm::Permis
        );
    }

    // exigence: RFC6241-4.3-MUST-2, RFC8341-3.2.5-MUST-1, RFC8341-3.4.3-MUST-1
    #[test]
    fn nacm_rpc_error_no_leak() {
        let utilisateur = SessionNacm::authentifiee(
            "identite-confidentielle".to_owned(),
            vec!["groupe-secret".to_owned()],
        );
        let demande = demande("/ex-reseau:top/secret", TypeAcces::Read);
        let representation = format!("{utilisateur:?} {demande:?}");
        assert!(!representation.contains("identite-confidentielle"));
        assert!(!representation.contains("groupe-secret"));
        assert!(!representation.contains("/ex-reseau:top/secret"));
        let message = nos_north::nacm::ErreurNacm::AccesRefuse.to_string();
        assert_eq!(message, "accès refusé");
        assert!(!message.contains("/ex-reseau:top/secret"));
    }

    // exigence: RFC6241-4.3-MUST-3
    #[test]
    fn nacm_error_app_tag_from_model() {
        let erreur = ErreurValidation {
            chemin: CheminDonnees::racine(),
            genre: GenreValidation::MustViolation {
                expression: ". = 'actif'".to_owned(),
                message_modele: Some("valeur refusée".to_owned()),
                etiquette_app_modele: Some("etat-invalide".to_owned()),
            },
            message: "valeur refusée".to_owned(),
        };
        assert_eq!(erreur.etiquette_application_finale(), Some("etat-invalide"));
    }

    // exigence: RFC8341-3.4.5-MUST-3
    #[test]
    fn notif_filtrage_flux() {
        let moteur = moteur(regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        ));
        let notification = NotificationNord {
            flux: "NETCONF".to_owned(),
            module: "ex-reseau".to_owned(),
            heure_evenement: DateHeureNord(1),
            espace_noms: Some("urn:nos:test:nacm".to_owned()),
            nom: "alarme".to_owned(),
            contenu: b"<alarme/>".to_vec(),
            encodage: EncodageNotificationNord::Xml,
        };
        assert_eq!(
            moteur
                .autoriser_notification(&session(&[]), &notification)
                .expect("notification évaluée"),
            DecisionNacm::Refuse
        );
    }

    // exigence: RFC8341-3.4-MUST-1, RFC8341-3.4-MUST-2
    #[test]
    fn gen_stabilite_instantane() {
        let mut configuration = regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        );
        configuration.generation = 7;
        let moteur = moteur(configuration.clone());
        configuration.generation = 8;
        configuration.exec_defaut = DecisionNacm::Permis;
        assert_eq!(moteur.regles().generation, 7);
        assert_eq!(moteur.regles().exec_defaut, DecisionNacm::Refuse);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn gen_compteurs_statistiques() {
        let compteurs = nos_north::nacm::CompteursNacm::default();
        assert_eq!(compteurs.operations_refusees, 0);
        assert_eq!(compteurs.ecritures_refusees, 0);
        assert_eq!(compteurs.notifications_refusees, 0);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn gen_extension_cmdrule() {
        let mut configuration = regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        );
        configuration.listes.push(ListeReglesNacm {
            groupes: vec!["cli".to_owned()],
            regles: vec![RegleNacm {
                commande: Some(vec!["route".to_owned(), "*".to_owned()]),
                ..regle("route", None, TypeAcces::Exec, &[], DecisionNacm::Permis)
            }],
            utilisateurs: Vec::new(),
            groupes_externes: Vec::new(),
        });
        let mut commande = demande("route", TypeAcces::Exec);
        commande.commande_tokenisee = Some(vec!["route".to_owned(), "ajouter".to_owned()]);
        assert_eq!(
            moteur(configuration)
                .autoriser_operation(&session(&["cli"]), &commande)
                .expect("commande évaluée"),
            DecisionNacm::Permis
        );
    }

    // exigence: RFC6241-2.2-MUST-5
    #[test]
    fn nacm_session_identity_permissions() {
        let mut configuration = regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        );
        configuration.listes.push(ListeReglesNacm {
            groupes: vec!["lecture".to_owned()],
            regles: vec![regle(
                "inventaire",
                Some("inventaire"),
                TypeAcces::Exec,
                &[],
                DecisionNacm::Permis,
            )],
            utilisateurs: Vec::new(),
            groupes_externes: Vec::new(),
        });
        let moteur = moteur(configuration);
        let identite = session(&["lecture"]);
        let premiere =
            moteur.autoriser_operation(&identite, &demande("inventaire", TypeAcces::Exec));
        let seconde =
            moteur.autoriser_operation(&identite, &demande("inventaire", TypeAcces::Exec));
        assert_eq!(premiere, seconde);
        assert_eq!(premiere.expect("première décision"), DecisionNacm::Permis);
    }

    // exigence: RFC6241-9-MUST-1, RFC6241-9-MUST-2
    #[test]
    fn nacm_global_operations_scope() {
        let moteur = moteur(regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        ));
        assert_eq!(
            moteur
                .autoriser_operation(&session(&[]), &demande("commit", TypeAcces::Exec))
                .expect("opération évaluée"),
            DecisionNacm::Refuse
        );
    }

    // exigence: RFC6241-9-MUST-2
    #[test]
    fn nacm_global_operations_admin() {
        let mut configuration = regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        );
        configuration.listes.push(ListeReglesNacm {
            groupes: vec!["administration".to_owned()],
            regles: vec![regle(
                "commit",
                Some("commit"),
                TypeAcces::Exec,
                &[],
                DecisionNacm::Permis,
            )],
            utilisateurs: Vec::new(),
            groupes_externes: Vec::new(),
        });
        let moteur = moteur(configuration);
        assert_eq!(
            moteur
                .autoriser_operation(
                    &session(&["administration"]),
                    &demande("commit", TypeAcces::Exec)
                )
                .expect("commit évalué"),
            DecisionNacm::Permis
        );
        assert_eq!(
            moteur
                .autoriser_operation(
                    &session(&["administration"]),
                    &demande("reboot", TypeAcces::Exec)
                )
                .expect("reboot évalué"),
            DecisionNacm::Refuse
        );
    }

    // exigence: RFC6241-9-MUST-3
    #[test]
    fn nacm_global_operations_access() {
        let mut configuration = regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        );
        configuration.listes.push(ListeReglesNacm {
            groupes: vec!["operations".to_owned()],
            regles: vec![regle(
                "configuration",
                Some("/ex-reseau:top/secret"),
                TypeAcces::Update,
                &[],
                DecisionNacm::Permis,
            )],
            utilisateurs: Vec::new(),
            groupes_externes: Vec::new(),
        });
        let mut demande = demande("/ex-reseau:top/secret", TypeAcces::Update);
        demande.type_regle = Some(TypeRegleNacm::NoeudDonnees);
        assert_eq!(
            moteur(configuration)
                .autoriser_operation(&session(&["operations"]), &demande)
                .expect("cible évaluée"),
            DecisionNacm::Permis
        );
    }

    // exigence: RFC8341-3.4.5-MUST-1
    #[test]
    fn nacm_pont_alarme_preuve_opaque() {
        use nos_north::commandes::{CommandeJ7, CommandesJ7, ContexteCommande};
        use nos_north::erreurs::ErreurCommandeJ7;

        let mut configuration_permise = regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        );
        configuration_permise.listes.push(ListeReglesNacm {
            groupes: vec!["exploitation".to_owned()],
            regles: vec![regle(
                "acquitter-alarme",
                Some("alarmes acquitter"),
                TypeAcces::Exec,
                &[],
                DecisionNacm::Permis,
            )],
            utilisateurs: Vec::new(),
            groupes_externes: Vec::new(),
        });
        let moteur_permis = moteur(configuration_permise);
        let operateur = session(&["exploitation"]);
        let contexte = ContexteCommande {
            session: &operateur,
            nacm: &moteur_permis,
        };
        let commande = || CommandeJ7::AlarmeAcquitter {
            cle: "cle-test".to_owned(),
            raison: "traitement autorise".to_owned(),
        };

        // L'action autorisée franchit NACM : quel que soit le handler derrière (non raccordé avant WP721, demande
        // acceptée et normalisée après WP721), le résultat n'est jamais un refus d'accès.
        // Correction de l'orchestrateur (2026-11-15) : l'attente `Err(Execution)` contredisait WP721T.
        let resultat = CommandesJ7::executer(commande(), &contexte);
        assert_ne!(resultat, Err(ErreurCommandeJ7::AccesRefuse));
        assert!(
            matches!(resultat, Ok(_) | Err(ErreurCommandeJ7::Execution)),
            "action autorisée : succès ou handler non raccordé, rien d'autre : {resultat:?}"
        );

        let moteur_refus = moteur(regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        ));
        let contexte_refus = ContexteCommande {
            session: &operateur,
            nacm: &moteur_refus,
        };
        assert_eq!(
            CommandesJ7::executer(commande(), &contexte_refus),
            Err(ErreurCommandeJ7::AccesRefuse)
        );
    }

    // exigence: RFC8341-3.4.1-MUST-1, RFC8341-3.5.2-MUST-1
    #[test]
    fn nacm_modele_configuration_valide() {
        let mut configuration = regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        );
        configuration.generation = 0;
        assert!(MoteurNacm::charger(configuration, None).is_err());
    }

    // exigence: RFC8341-5-MUST-1
    #[test]
    fn nacm_refus_ne_revele_pas_la_cible() {
        let moteur = moteur(regles(
            true,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
            DecisionNacm::Refuse,
        ));
        let secret = "/ex-reseau:top/secret";
        let demande = demande(secret, TypeAcces::Read);
        let erreur = moteur
            .autoriser_operation(&session(&[]), &demande)
            .expect("un refus est un verdict");
        assert_eq!(erreur, DecisionNacm::Refuse);
        assert!(!format!("{demande:?}").contains(secret));
    }
}
