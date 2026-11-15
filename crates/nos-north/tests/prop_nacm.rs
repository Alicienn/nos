//! Propriétés NACM testées à travers l'API publique du moteur WP703.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::CheminDonnees;
    use nos_north::nacm::{
        DecisionNacm, DemandeNacm, ListeReglesNacm, MoteurNacm, RegleNacm, ReglesEnVigueur,
        SessionNacm, TypeAcces, TypeRegleNacm,
    };
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};
    use proptest::prelude::{ProptestConfig, any, prop_assert, prop_assert_eq, proptest};

    // exigence: RFC8341-3.4.4-MUST-1, RFC8341-3.4.5-MUST-1
    fn regles(actif: bool, exec: DecisionNacm, lecture: DecisionNacm) -> ReglesEnVigueur {
        ReglesEnVigueur {
            generation: 1,
            actif,
            configuration_operationnelle: true,
            groupes_externes_actifs: false,
            exec_defaut: exec,
            lecture_defaut: lecture,
            ecriture_defaut: DecisionNacm::Refuse,
            listes: Vec::new(),
        }
    }

    // exigence: RFC8341-3.4.4-MUST-1, RFC8341-3.4.5-MUST-1
    fn demande(cible: &str, acces: TypeAcces) -> DemandeNacm {
        DemandeNacm {
            module: "ex-propriete".to_owned(),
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

    // exigence: RFC8341-3.4-MUST-1
    fn moteur(regles: ReglesEnVigueur) -> MoteurNacm {
        MoteurNacm::charger(regles, None).expect("instantané valide")
    }

    // exigence: RFC8341-3.4.4-MUST-1, RFC8341-3.4.5-MUST-1
    fn session() -> SessionNacm {
        SessionNacm::authentifiee(
            "testeur-propriete".to_owned(),
            vec!["groupe-test".to_owned()],
        )
    }

    // exigence: RFC8341-3.4.4-MUST-1
    fn regle_deny(cible: &str) -> RegleNacm {
        RegleNacm {
            nom: "refus-cible".to_owned(),
            module: "*".to_owned(),
            chemin: Some(cible.to_owned()),
            rpc: Some(cible.to_owned()),
            acces: vec![TypeAcces::Exec],
            tous_acces: false,
            groupes: Vec::new(),
            commande: None,
            decision: DecisionNacm::Refuse,
            type_regle: None,
        }
    }

    // exigence: RFC8341-3.4.5-MUST-1
    const MODELE: &str = r#"
module nacm-propriete {
  yang-version 1.1;
  namespace "urn:nos:test:nacm-propriete";
  prefix np;
  container top {
    leaf public { type string; }
    leaf secret { type string; }
  }
}
"#;

    // exigence: RFC8341-3.4.5-MUST-1
    fn arbre(secret: &str) -> ArbreDonnees {
        let contexte = ConstructeurContexte::nouveau()
            .ajouter_module_texte(MODELE, FormatSource::Yang)
            .expect("module valide")
            .compiler()
            .expect("modèle compilé");
        let mut arbre = ArbreDonnees::nouveau(Arc::new(contexte));
        arbre
            .definir_texte(
                &CheminDonnees::analyser("/nacm-propriete:top/public").expect("chemin public"),
                "visible",
            )
            .expect("feuille publique créée");
        arbre
            .definir_texte(
                &CheminDonnees::analyser("/nacm-propriete:top/secret").expect("chemin secret"),
                secret,
            )
            .expect("feuille secrète créée");
        arbre
    }

    // exigence: BRIEF-TEST-1, BRIEF-TEST-3, RFC8341-3.4.4-MUST-1
    proptest! {
        #![proptest_config(ProptestConfig {
            failure_persistence: None,
            .. ProptestConfig::default()
        })]

        // exigence: BRIEF-TEST-1, BRIEF-TEST-3, RFC8341-3.4.4-MUST-1
        #[test]
        fn prop_enable_false_omnipresent(cible in "[a-z][a-z0-9-]{0,24}", indice in 0u8..5) {
            let acces = [TypeAcces::Read, TypeAcces::Create, TypeAcces::Update, TypeAcces::Delete, TypeAcces::Exec][usize::from(indice)];
            let moteur = moteur(regles(false, DecisionNacm::Refuse, DecisionNacm::Refuse));
            let verdict = moteur.autoriser_operation(&session(), &demande(&cible, acces));
            prop_assert_eq!(verdict, Ok(DecisionNacm::Permis));
        }

        // exigence: BRIEF-TEST-1, BRIEF-TEST-3, RFC8341-3.4.4-MUST-1
        #[test]
        fn prop_monotonie_deny(cible in "[a-z][a-z0-9-]{0,24}", base_permis in any::<bool>()) {
            let decision_base = if base_permis { DecisionNacm::Permis } else { DecisionNacm::Refuse };
            let mut configuration = regles(true, decision_base, DecisionNacm::Refuse);
            let demande = demande(&cible, TypeAcces::Exec);
            let avant = moteur(configuration.clone()).autoriser_operation(&session(), &demande)
                .expect("verdict initial");
            configuration.listes.push(ListeReglesNacm {
                groupes: vec!["groupe-test".to_owned()],
                regles: vec![regle_deny(&cible)],
                utilisateurs: Vec::new(),
                groupes_externes: Vec::new(),
            });
            let apres = moteur(configuration).autoriser_operation(&session(), &demande)
                .expect("verdict après ajout de refus");
            prop_assert!(avant != DecisionNacm::Refuse || apres != DecisionNacm::Permis);
            prop_assert_eq!(apres, DecisionNacm::Refuse);
        }

        // exigence: BRIEF-TEST-1, BRIEF-TEST-3, RFC8341-3.4.5-MUST-1
        #[test]
        fn prop_filtrage_sous_ensemble(secret in "[a-z]{1,23}") {
            let arbre_initial = arbre(&secret);
            let mut configuration = regles(true, DecisionNacm::Refuse, DecisionNacm::Refuse);
            configuration.listes.push(ListeReglesNacm {
                groupes: vec!["groupe-test".to_owned()],
                regles: vec![
                    RegleNacm {
                        nom: "autoriser-public".to_owned(), module: "*".to_owned(),
                        chemin: Some("/nacm-propriete:top/public".to_owned()), rpc: None,
                        acces: vec![TypeAcces::Read], tous_acces: false,
                        groupes: Vec::new(), commande: None,
                        decision: DecisionNacm::Permis,
                        type_regle: Some(TypeRegleNacm::NoeudDonnees),
                    },
                ],
                utilisateurs: Vec::new(), groupes_externes: Vec::new(),
            });
            let sortie = moteur(configuration).filtrer_lecture(&session(), &arbre_initial);
            prop_assert!(sortie.is_ok(), "un utilisateur doit recevoir l'arbre expurgé");
            let sortie = sortie.expect("arbre filtré attendu");
            let public = CheminDonnees::analyser("/nacm-propriete:top/public").expect("chemin public");
            let secret = CheminDonnees::analyser("/nacm-propriete:top/secret").expect("chemin secret");
            prop_assert!(sortie.obtenir(&public).is_some());
            prop_assert!(sortie.obtenir(&secret).is_none());
            prop_assert!(sortie.taille() < arbre_initial.taille());
        }

        // exigence: BRIEF-TEST-1, BRIEF-TEST-3, RFC8341-3.4.4-MUST-1
        #[test]
        fn prop_determinisme(cible in "[a-z][a-z0-9-]{0,24}", indice in 0u8..5) {
            let acces = [TypeAcces::Read, TypeAcces::Create, TypeAcces::Update, TypeAcces::Delete, TypeAcces::Exec][usize::from(indice)];
            let moteur = moteur(regles(true, DecisionNacm::Permis, DecisionNacm::Refuse));
            let demande = demande(&cible, acces);
            let premier = moteur.autoriser_operation(&session(), &demande);
            let second = moteur.autoriser_operation(&session(), &demande);
            prop_assert_eq!(premier, second);
        }
    }
}
