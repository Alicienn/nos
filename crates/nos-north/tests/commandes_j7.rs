//! Tests d'acceptation des commandes d'exploitation J7 de `nos-north`.

use nos_north::commandes::{
    CommandeJ7, CommandesJ7, ContexteCommande, FiltreAlarmesJ7, FiltreAuditJ7, PaginationJ7,
};
use nos_north::erreurs::ErreurCommandeJ7;
use nos_north::nacm::{
    DecisionNacm, ListeReglesNacm, MoteurNacm, RegleNacm, ReglesEnVigueur, SessionNacm, TypeAcces,
    TypeRegleNacm,
};

fn contexte(exec_defaut: DecisionNacm) -> Option<(SessionNacm, MoteurNacm)> {
    let session = SessionNacm::authentifiee("operateur-j7".to_owned(), Vec::new());
    let moteur = MoteurNacm::charger(
        ReglesEnVigueur {
            generation: 1,
            actif: true,
            configuration_operationnelle: true,
            groupes_externes_actifs: false,
            exec_defaut,
            lecture_defaut: DecisionNacm::Refuse,
            ecriture_defaut: DecisionNacm::Refuse,
            listes: Vec::new(),
        },
        None,
    )
    .ok()?;
    Some((session, moteur))
}

fn contexte_commande<'a>(session: &'a SessionNacm, moteur: &'a MoteurNacm) -> ContexteCommande<'a> {
    ContexteCommande {
        session,
        nacm: moteur,
    }
}

// exigence: NSO-OPS-ALARME-06
// exigence: BRIEF-SIG-3
// exigence: BRIEF-TEST-3
#[test]
fn commande_alarm_list() {
    let fixture = contexte(DecisionNacm::Permis);
    assert!(
        fixture.is_some(),
        "les règles NACM de test doivent être valides"
    );
    let Some((session, moteur)) = fixture else {
        return;
    };
    let contexte = contexte_commande(&session, &moteur);
    let commande = CommandeJ7::AlarmesLister {
        filtre: FiltreAlarmesJ7 {
            actives: Some(true),
            gravite: Some("majeure".to_owned()),
            equipement: Some("routeur-lac-17".to_owned()),
            type_alarme: Some("lien-instables".to_owned()),
            page: PaginationJ7 {
                debut: 0,
                limite: 25,
            },
        },
        json: true,
    };

    let resultat = CommandesJ7::executer(commande, &contexte);
    assert!(
        resultat.is_ok(),
        "la liste filtrée autorisée doit être rendue"
    );
    if let Ok(sortie) = resultat {
        assert!(
            sortie.json.is_some(),
            "--json doit produire une sortie structurée"
        );
    }
}

// exigence: NSO-OPS-ALARME-07
// exigence: BRIEF-TEST-3
#[test]
fn commande_alarm_ack() {
    let fixture = contexte(DecisionNacm::Permis);
    assert!(
        fixture.is_some(),
        "les règles NACM de test doivent être valides"
    );
    let Some((session, moteur)) = fixture else {
        return;
    };
    let contexte_autorise = contexte_commande(&session, &moteur);
    let acquittement = CommandesJ7::executer(
        CommandeJ7::AlarmeAcquitter {
            cle: "alarme-bleu-204".to_owned(),
            raison: "vérification terrain terminée".to_owned(),
        },
        &contexte_autorise,
    );
    assert!(acquittement.is_ok(), "l'acquittement autorisé doit réussir");

    let fixture_refuse = contexte(DecisionNacm::Refuse);
    assert!(
        fixture_refuse.is_some(),
        "les règles NACM de test doivent être valides"
    );
    let Some((session_refusee, moteur_refuse)) = fixture_refuse else {
        return;
    };
    let contexte_interdit = contexte_commande(&session_refusee, &moteur_refuse);
    let refus = CommandesJ7::executer(
        CommandeJ7::AlarmeAcquitter {
            cle: "alarme-bleu-204".to_owned(),
            raison: "raison de test".to_owned(),
        },
        &contexte_interdit,
    );
    assert_eq!(refus, Err(ErreurCommandeJ7::AccesRefuse));
}

// exigence: NSO-OPS-AUDIT-02
// exigence: BRIEF-SIG-3
// exigence: BRIEF-TEST-3
#[test]
fn commande_audit_history() {
    let fixture = contexte(DecisionNacm::Permis);
    assert!(
        fixture.is_some(),
        "les règles NACM de test doivent être valides"
    );
    let Some((session, moteur)) = fixture else {
        return;
    };
    let contexte = contexte_commande(&session, &moteur);
    let commande = CommandeJ7::AuditLister {
        filtre: FiltreAuditJ7 {
            depuis: Some("2026-05-01T00:00:00Z".to_owned()),
            jusqua: Some("2026-05-03T12:00:00Z".to_owned()),
            utilisateur: Some("operateur-j7".to_owned()),
            equipement: Some("routeur-lac-17".to_owned()),
            porte: Some("cli".to_owned()),
            page: PaginationJ7 {
                debut: 10,
                limite: 20,
            },
        },
    };

    let resultat = CommandesJ7::executer(commande, &contexte);
    assert!(
        resultat.is_ok(),
        "l'historique autorisé et borné doit être rendu"
    );
    if let Ok(sortie) = resultat {
        assert!(
            !sortie.texte.is_empty(),
            "la page d'audit doit contenir ses résultats"
        );
    }
}

// exigence: BRIEF-PRUD-1
// exigence: BRIEF-PRUD-2
// exigence: BRIEF-TEST-3
#[test]
fn commande_wave_pause_resume() {
    let fixture = contexte(DecisionNacm::Permis);
    assert!(
        fixture.is_some(),
        "les règles NACM de test doivent être valides"
    );
    let Some((session, moteur)) = fixture else {
        return;
    };
    let contexte = contexte_commande(&session, &moteur);
    let pause = CommandesJ7::executer(
        CommandeJ7::VaguePause {
            identifiant: "vague-littoral-8".to_owned(),
        },
        &contexte,
    );
    assert!(
        pause.is_ok(),
        "la mise en pause autorisée doit rendre le nouvel état"
    );

    let reprise = CommandesJ7::executer(
        CommandeJ7::VagueReprendre {
            identifiant: "vague-littoral-8".to_owned(),
        },
        &contexte,
    );
    assert!(
        reprise.is_ok(),
        "la reprise autorisée doit rendre le nouvel état"
    );
    if let (Ok(pause), Ok(reprise)) = (pause, reprise) {
        assert_ne!(
            pause.texte, reprise.texte,
            "les états après pause et reprise diffèrent"
        );
    }

    let regles = CommandesJ7::executer(
        CommandeJ7::ReglesTester {
            fichier: "plan-lac-17.json".to_owned(),
        },
        &contexte,
    );
    assert!(
        regles.is_ok(),
        "l'évaluation hors ligne des règles doit être disponible"
    );
}

// exigence: BRIEF-SIG-3
// exigence: BRIEF-SIG-1
// exigence: NSO-OPS-CONFORMITE-06
// exigence: NSO-OPS-CONFORMITE-07
// exigence: BRIEF-TEST-3
#[test]
fn commande_proposal_approve() {
    let fixture = contexte(DecisionNacm::Permis);
    assert!(
        fixture.is_some(),
        "les règles NACM de test doivent être valides"
    );
    let Some((session, moteur)) = fixture else {
        return;
    };
    let contexte = contexte_commande(&session, &moteur);
    let resultat = CommandesJ7::executer(
        CommandeJ7::PropositionApprouver {
            identifiant: "proposition-ambre-52".to_owned(),
        },
        &contexte,
    );
    assert!(
        resultat.is_ok(),
        "l'approbation autorisée par un tiers doit réussir"
    );
    if let Ok(sortie) = resultat {
        assert!(
            !sortie.texte.is_empty(),
            "la réponse doit confirmer l'approbation"
        );
    }
}

// exigence: RFC8341-3.4.4-MUST-1
// exigence: NSO-OPS-NACM-03
// exigence: BRIEF-TEST-3
#[test]
fn commande_nacm_denied() {
    let session = SessionNacm::authentifiee("operateur-j7".to_owned(), Vec::new());
    let moteur = MoteurNacm::charger(
        ReglesEnVigueur {
            generation: 1,
            actif: true,
            configuration_operationnelle: true,
            groupes_externes_actifs: false,
            exec_defaut: DecisionNacm::Permis,
            lecture_defaut: DecisionNacm::Refuse,
            ecriture_defaut: DecisionNacm::Refuse,
            listes: vec![ListeReglesNacm {
                groupes: Vec::new(),
                regles: vec![RegleNacm {
                    nom: "refus-audit-verifier".to_owned(),
                    module: "nos-north".to_owned(),
                    chemin: None,
                    rpc: Some("audit verifier".to_owned()),
                    acces: vec![TypeAcces::Exec],
                    tous_acces: false,
                    groupes: Vec::new(),
                    commande: None,
                    decision: DecisionNacm::Refuse,
                    type_regle: Some(TypeRegleNacm::OperationProtocole),
                }],
                utilisateurs: vec!["operateur-j7".to_owned()],
                groupes_externes: Vec::new(),
            }],
        },
        None,
    );
    assert!(moteur.is_ok(), "la règle ciblée doit être valide");
    let Ok(moteur) = moteur else {
        return;
    };
    let contexte = contexte_commande(&session, &moteur);
    let resultat = CommandesJ7::executer(CommandeJ7::AuditVerifier, &contexte);

    assert_eq!(resultat, Err(ErreurCommandeJ7::AccesRefuse));
    if let Err(erreur) = resultat {
        assert_eq!(erreur.to_string(), "accès refusé");
    }
}
