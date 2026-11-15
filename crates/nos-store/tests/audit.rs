//! Tests verrouillés du journal d'audit J7 (contrat WP701 §2).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nos_store::audit::{
    ConfigAudit, EvenementAudit, FiltreAudit, GenreEvenement, IdentiteActeur, JournalAudit,
    PorteEntree, Resultat, cle_annexe_entree,
};
use nos_store::erreurs::ErreurAudit;
use nos_store::moteur::{
    ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit, OptionsMagasin,
};

// exigence: BRIEF-SIG-3
fn magasin() -> Arc<Magasin> {
    Arc::new(Magasin::en_memoire().unwrap_or_else(|e| panic!("magasin mémoire : {e:?}")))
}

// exigence: BRIEF-SIG-3
fn acteur(nom: &str) -> IdentiteActeur {
    IdentiteActeur::nouvelle(nom, PorteEntree::Restconf)
        .unwrap_or_else(|e| panic!("identité {nom} : {e:?}"))
}

// exigence: BRIEF-SIG-3
fn journal(m: &Arc<Magasin>) -> JournalAudit {
    JournalAudit::ouvrir(Arc::clone(m), ConfigAudit::default())
        .unwrap_or_else(|e| panic!("journal audit : {e:?}"))
}

// exigence: BRIEF-SIG-3
fn evenement(nom: &str, temps: u64, genre: GenreEvenement) -> EvenementAudit {
    EvenementAudit::nouveau(Horodatage(temps), acteur(nom), genre)
}

// exigence: BRIEF-SIG-4
fn commit_vide(auteur: &str, temps: u64) -> NouveauCommit {
    NouveauCommit {
        auteur: auteur.to_owned(),
        message: "commit de test".to_owned(),
        horodatage: Horodatage(temps),
        changements: Vec::new(),
    }
}

// exigence: NSO-OPS-AUDIT-06
#[test]
fn audit_redacts_unfiltered_ned_trace() {
    let m = magasin();
    let j = journal(&m);
    let secret = "valeur-test-ned-72d4";
    let mut e = evenement("operateur", 10, GenreEvenement::Action);
    e.details = vec![format!("réponse équipement password {secret}\nétat normal")];

    let preuve = j.enregistrer(&e);
    assert!(preuve.is_ok(), "l'événement doit être accepté");
    let entrees = j.lister(&FiltreAudit::page(10));
    assert!(entrees.is_ok(), "la consultation doit réussir");
    let rendu = format!("{:?}", entrees);
    assert!(
        !rendu.contains(secret),
        "la trace brute ne doit pas être rendue"
    );
    let lignes = entrees.unwrap_or_default();
    assert_eq!(lignes.len(), 1);
    assert!(
        !lignes[0].evenement.details[0].contains(secret),
        "la trace stockée doit être masquée"
    );
    assert!(lignes[0].evenement.details[0].contains("password ***"));
}

// exigence: BRIEF-SIG-4
#[test]
fn test_audit_ecriture_complete() {
    let m = magasin();
    let j = journal(&m);
    let mut e = evenement("alice", 1_801_234_567_890, GenreEvenement::Commit);
    e.transaction = Some("txn-test-01".to_owned());
    e.trace = Some("0123456789abcdef0123456789abcdef".to_owned());
    e.acteur = e
        .acteur
        .avec_adresse(Some(
            "192.0.2.17"
                .parse::<IpAddr>()
                .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        ))
        .avec_session("session-test-7")
        .unwrap_or_else(|err| panic!("session : {err:?}"));
    e.chemins.push(nos_store::audit::CheminTouche {
        equipement: Some(
            IdEquipement::nouveau("edge-7").unwrap_or_else(|err| panic!("id : {err:?}")),
        ),
        chemin: "/lab:systeme/nom".to_owned(),
        operation: nos_store::audit::OperationChemin::Modifier,
        valeur: Some("routeur-test".to_owned()),
    });

    let ajoute = j.enregistrer(&e);
    assert!(ajoute.is_ok(), "l'écriture complète doit réussir");
    let trouve = j.lister(&FiltreAudit::page(10));
    assert!(trouve.is_ok(), "la relecture doit réussir");
    let lignes = trouve.unwrap_or_default();
    assert_eq!(lignes.len(), 1);
    let lu = &lignes[0].evenement;
    assert_eq!(lu.horodatage, e.horodatage);
    assert_eq!(lu.acteur.utilisateur, "alice");
    assert_eq!(lu.acteur.porte, PorteEntree::Restconf);
    assert_eq!(lu.acteur.adresse_source, e.acteur.adresse_source);
    assert_eq!(lu.acteur.session.as_deref(), Some("session-test-7"));
    assert_eq!(lu.transaction.as_deref(), Some("txn-test-01"));
    assert_eq!(lu.trace.as_deref(), e.trace.as_deref());
    assert_eq!(lu.chemins[0].chemin, "/lab:systeme/nom");
    assert_eq!(lu.resultat, Resultat::Succes);
}

// exigence: BRIEF-SIG-3
#[test]
fn test_audit_evenements_sessions() {
    let m = magasin();
    let j = journal(&m);
    let mut echec = evenement("inconnu", 3, GenreEvenement::EchecAuthentification);
    echec.resultat = Resultat::Echec {
        cause: "identifiants invalides".to_owned(),
    };
    let lot = [
        evenement("alice", 1, GenreEvenement::Connexion),
        evenement("alice", 2, GenreEvenement::Deconnexion),
        echec,
    ];
    let resultat = j.enregistrer_lot(&lot);
    assert!(
        resultat.is_ok(),
        "les événements de session doivent être écrits"
    );
    let liste = j.lister(&FiltreAudit::page(10)).unwrap_or_default();
    assert_eq!(
        liste.iter().map(|x| x.evenement.genre).collect::<Vec<_>>(),
        vec![
            GenreEvenement::Connexion,
            GenreEvenement::Deconnexion,
            GenreEvenement::EchecAuthentification
        ]
    );
    assert!(matches!(
        liste[2].evenement.resultat,
        Resultat::Echec { .. }
    ));
}

// exigence: BRIEF-SIG-3
#[test]
fn test_audit_filtres_multiples() {
    let m = magasin();
    let j = journal(&m);
    for (u, t, g, p) in [
        ("alice", 10, "/lab:interfaces/if", PorteEntree::Restconf),
        ("bob", 20, "/lab:systeme/nom", PorteEntree::Cli),
        ("alice", 30, "/lab:interfaces/if", PorteEntree::Restconf),
    ] {
        let mut e = evenement(u, t, GenreEvenement::Commit);
        e.acteur.porte = p;
        e.chemins.push(nos_store::audit::CheminTouche {
            equipement: Some(
                IdEquipement::nouveau("edge-1").unwrap_or_else(|err| panic!("id : {err:?}")),
            ),
            chemin: g.to_owned(),
            operation: nos_store::audit::OperationChemin::Modifier,
            valeur: None,
        });
        assert!(j.enregistrer(&e).is_ok(), "chaque entrée doit être ajoutée");
    }
    let mut filtre = FiltreAudit::page(1);
    filtre.depuis = Some(Horodatage(10));
    filtre.jusqu_a = Some(Horodatage(30));
    filtre.utilisateur = Some("alice".to_owned());
    filtre.equipement =
        Some(IdEquipement::nouveau("edge-1").unwrap_or_else(|err| panic!("id : {err:?}")));
    filtre.prefixe_chemin = Some("/lab:interfaces".to_owned());
    filtre.porte = Some(PorteEntree::Restconf);
    let resultats = j.lister(&filtre);
    assert!(resultats.is_ok(), "le filtre combiné doit être accepté");
    let page = resultats.unwrap_or_default();
    assert_eq!(page.len(), 1, "la page respecte sa limite");
    assert_eq!(page[0].evenement.horodatage, Horodatage(10));
}

// exigence: BRIEF-SIG-3
#[test]
fn test_audit_correlation_historique() {
    let m = magasin();
    let j = journal(&m);
    let mut e = evenement("alice", 77, GenreEvenement::Commit);
    e.transaction = Some("txn-historique-77".to_owned());
    let r = j.valider_commit_audite(commit_vide("alice", 77), &[e]);
    assert!(r.is_ok(), "commit et audit doivent être atomiques");
    let (numero, _) = r.unwrap_or_else(|err| panic!("commit audité : {err:?}"));
    let lignes = j.lister(&FiltreAudit::page(10)).unwrap_or_default();
    assert_eq!(lignes.len(), 1);
    assert_eq!(lignes[0].evenement.commit, Some(numero));
    assert_eq!(
        lignes[0].evenement.transaction.as_deref(),
        Some("txn-historique-77")
    );
}

// exigence: BRIEF-SEC-5
#[test]
fn test_audit_masquage_secrets() {
    let m = magasin();
    let j = journal(&m);
    let secret = "cle-privee-test-9081";
    let mut e = evenement("alice", 1, GenreEvenement::Commit);
    e.chemins.push(nos_store::audit::CheminTouche {
        equipement: None,
        chemin: "/lab:systeme/password".to_owned(),
        operation: nos_store::audit::OperationChemin::Modifier,
        valeur: Some(secret.to_owned()),
    });
    e.details.push(format!("token {secret}"));
    assert!(
        j.enregistrer(&e).is_ok(),
        "l'entrée doit être enregistrée après masquage"
    );
    let texte = format!("{:?}", j.lister(&FiltreAudit::page(10)));
    assert!(
        !texte.contains(secret),
        "aucune valeur sensible en clair ne doit sortir"
    );
    let lu = j.lister(&FiltreAudit::page(10)).unwrap_or_default();
    assert_eq!(lu[0].evenement.chemins[0].valeur.as_deref(), Some("***"));
    assert!(lu[0].evenement.details[0].ends_with("***"));
}

// exigence: BRIEF-SIG-3
#[test]
fn test_audit_chaine_integrite_valide() {
    let m = magasin();
    let j = journal(&m);
    for n in 0..1_000 {
        assert!(
            j.enregistrer(&evenement("robot", n, GenreEvenement::Action))
                .is_ok()
        );
    }
    let preuve = j.verifier_chaine(None);
    assert!(preuve.is_ok(), "la chaîne sans altération doit être valide");
    assert_eq!(preuve.map(|p| p.nombre).unwrap_or_default(), 1_000);
}

// exigence: BRIEF-SIG-3
// exigence: BRIEF-TEST-3
#[test]
fn test_audit_chaine_tampering_detecte() {
    let m = magasin();
    let j = journal(&m);
    assert!(
        j.enregistrer(&evenement("robot", 1, GenreEvenement::Action))
            .is_ok()
    );
    let cle = cle_annexe_entree(1);
    let mut octets = m
        .lire_annexe(&cle)
        .unwrap_or_else(|e| panic!("lecture annexe : {e:?}"))
        .unwrap_or_default();
    assert!(!octets.is_empty(), "l'entrée encodée doit exister");
    octets[0] ^= 0x01;
    let mut tx = m
        .ecriture()
        .unwrap_or_else(|e| panic!("écriture annexe : {e:?}"));
    assert!(
        tx.ajouter(ChangementEquipement::Annexe {
            cle,
            octets: Some(octets)
        })
        .is_ok()
    );
    assert!(
        tx.valider(
            "auditeur".to_owned(),
            "altération de test".to_owned(),
            Horodatage(2)
        )
        .is_ok()
    );
    let erreur = j.verifier_chaine(None);
    assert!(
        matches!(erreur, Err(ErreurAudit::ChaineAlteree { index: 1, .. })),
        "la première entrée altérée doit être signalée"
    );
}

// exigence: BRIEF-SIG-4
#[test]
fn test_audit_atomicite_avec_commit() {
    let m = magasin();
    let j = journal(&m);
    let evt = [evenement("alice", 1, GenreEvenement::Commit)];
    let echec_commit = NouveauCommit {
        auteur: String::new(),
        ..commit_vide("alice", 1)
    };
    let resultat = j.valider_commit_audite(echec_commit, &evt);
    assert!(
        matches!(resultat, Err(ErreurAudit::Stockage(_))),
        "un commit refusé doit être propagé"
    );
    assert!(
        j.lister(&FiltreAudit::page(10))
            .unwrap_or_default()
            .is_empty(),
        "aucun audit de succès ne doit survivre au commit refusé"
    );
    let limite = ConfigAudit {
        quota_octets: Some(1),
        ..ConfigAudit::default()
    };
    let j_plein = JournalAudit::ouvrir(Arc::clone(&m), limite)
        .unwrap_or_else(|e| panic!("journal quota : {e:?}"));
    let resultat = j_plein.valider_commit_audite(commit_vide("alice", 2), &evt);
    assert!(
        matches!(resultat, Err(ErreurAudit::DisquePlein { .. })),
        "un audit refusé doit annuler le commit"
    );
    assert!(
        m.dernier_commit().unwrap_or(None).is_none(),
        "le commit refusé ne doit pas être écrit"
    );
}

// exigence: BRIEF-TEST-6
#[test]
fn test_audit_panne_disque_plein() {
    let m = magasin();
    assert!(
        journal(&m)
            .enregistrer(&evenement("alice", 0, GenreEvenement::Action))
            .is_ok(),
        "une entrée initiale doit être présente avant la saturation"
    );
    let config = ConfigAudit {
        quota_octets: Some(1),
        ..ConfigAudit::default()
    };
    let j = JournalAudit::ouvrir(Arc::clone(&m), config)
        .unwrap_or_else(|e| panic!("journal quota : {e:?}"));
    let resultat = j.enregistrer(&evenement("alice", 1, GenreEvenement::Action));
    assert!(
        matches!(resultat, Err(ErreurAudit::DisquePlein { .. })),
        "le quota doit refuser l'écriture"
    );
    let lignes = j
        .lister(&FiltreAudit::page(10))
        .unwrap_or_else(|e| panic!("lecture après refus par quota : {e:?}"));
    assert_eq!(lignes.len(), 1, "l'entrée initiale doit rester seule");
    assert_eq!(
        lignes[0].evenement,
        evenement("alice", 0, GenreEvenement::Action),
        "l'entrée initiale d'alice numéro 0 doit rester intacte"
    );
    assert!(
        j.verifier_chaine(None).is_ok(),
        "la chaîne antérieure reste intègre"
    );
    let reprise = journal(&m);
    assert!(
        reprise
            .enregistrer(&evenement("alice", 2, GenreEvenement::Action))
            .is_ok(),
        "le magasin reste utilisable après quota simulé"
    );
}

// exigence: BRIEF-TEST-6
#[test]
fn test_audit_panne_arret_brutal() {
    let dossier =
        std::env::temp_dir().join(format!("nos-store-audit-reprise-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dossier);
    assert!(
        std::fs::create_dir_all(&dossier).is_ok(),
        "le dossier de test doit être créé"
    );
    let chemin = dossier.join("audit.redb");
    let m = Arc::new(
        Magasin::ouvrir(&chemin, OptionsMagasin::default())
            .unwrap_or_else(|e| panic!("ouverture : {e:?}")),
    );
    let j = journal(&m);
    assert!(
        j.enregistrer(&evenement("alice", 1, GenreEvenement::Commit))
            .is_ok()
    );
    drop(j);
    drop(m);
    let m2 = Arc::new(
        Magasin::ouvrir(&chemin, OptionsMagasin::default())
            .unwrap_or_else(|e| panic!("réouverture : {e:?}")),
    );
    let j2 = journal(&m2);
    let preuve = j2.verifier_chaine(None);
    assert!(
        preuve.is_ok(),
        "après réouverture la chaîne doit être complète ou sans la dernière entrée"
    );
    assert!(matches!(preuve.map(|p| p.nombre), Ok(1) | Ok(0)));
    drop(j2);
    drop(m2);
    assert!(
        std::fs::remove_dir_all(&dossier).is_ok(),
        "nettoyage du dossier de test"
    );
}

// exigence: BRIEF-PERF-8
#[test]
fn test_audit_politique_retention() {
    let m = magasin();
    let j = journal(&m);
    for n in 0..5 {
        assert!(
            j.enregistrer(&evenement("alice", n * 100, GenreEvenement::Action))
                .is_ok()
        );
    }
    let purges = j.purger_avant(Horodatage(250), &acteur("admin"));
    assert_eq!(
        purges.unwrap_or_default(),
        3,
        "les entrées antérieures à l'instant sont purgées"
    );
    let restantes = j.lister(&FiltreAudit::page(10)).unwrap_or_default();
    assert!(
        restantes
            .iter()
            .all(|e| e.evenement.horodatage.0 >= 250 || e.evenement.genre == GenreEvenement::Purge)
    );
    assert!(
        j.verifier_chaine(None).is_ok(),
        "la chaîne reste vérifiable depuis son ancre"
    );
}

// exigence: BRIEF-PERF-8
#[test]
fn test_audit_performance_volume() {
    let m = magasin();
    let j = journal(&m);
    for lot in 0..10 {
        let evenements = (0..10_000)
            .map(|i| evenement("robot", lot * 10_000 + i, GenreEvenement::Action))
            .collect::<Vec<_>>();
        assert!(
            j.enregistrer_lot(&evenements).is_ok(),
            "chaque lot de 10 000 entrées doit réussir"
        );
    }
    let mut filtre = FiltreAudit::page(100);
    filtre.utilisateur = Some("robot".to_owned());
    let debut = Instant::now();
    let page = j.lister(&filtre);
    let duree = debut.elapsed();
    assert!(page.is_ok(), "la page filtrée doit être obtenue");
    assert_eq!(page.map(|p| p.len()).unwrap_or_default(), 100);
    assert!(
        duree < Duration::from_millis(200),
        "une page de 100 sur 100 000 doit rester sous 200 ms; durée={duree:?}"
    );
}

// exigence: BRIEF-SIG-3
#[test]
fn test_audit_concurrence_ecritures() {
    let m = magasin();
    let j = Arc::new(journal(&m));
    let fils = (0..16)
        .map(|n| {
            let j = Arc::clone(&j);
            std::thread::spawn(move || {
                (0..8)
                    .map(|i| j.enregistrer(&evenement("robot", n * 8 + i, GenreEvenement::Action)))
                    .collect::<Vec<_>>()
            })
        })
        .collect::<Vec<_>>();
    let resultats = fils.into_iter().map(|f| f.join()).collect::<Vec<_>>();
    assert_eq!(resultats.len(), 16);
    assert!(
        resultats
            .iter()
            .all(|r| r.as_ref().is_ok_and(|x| x.iter().all(Result::is_ok))),
        "toutes les écritures concurrentes doivent réussir"
    );
    let chaine = j.verifier_chaine(None);
    assert!(
        chaine.is_ok(),
        "les écritures concurrentes doivent former une chaîne unique"
    );
    assert_eq!(chaine.map(|p| p.nombre).unwrap_or_default(), 128);
    let liste = j.lister(&FiltreAudit::page(128)).unwrap_or_default();
    assert_eq!(liste.len(), 128);
    assert!(
        liste.windows(2).all(|w| w[0].index < w[1].index),
        "l'ordre d'index doit être total et croissant"
    );
}

// exigence: BRIEF-PERF-8
#[test]
fn test_audit_pages_et_utilisateurs_bornes() {
    let m = magasin();
    let j = journal(&m);
    for (nom, temps) in [("zoe", 10), ("alice", 20), ("zoe", 30)] {
        assert!(
            j.enregistrer(&evenement(nom, temps, GenreEvenement::Action))
                .is_ok(),
            "chaque entrée doit être écrite"
        );
    }

    let erreur_zero = j.lister(&FiltreAudit::page(0));
    assert!(
        matches!(erreur_zero, Err(ErreurAudit::FiltreInvalide { .. })),
        "une page de taille zéro doit être refusée typiquement"
    );

    let premiere = j
        .lister(&FiltreAudit::page(1))
        .unwrap_or_else(|erreur| panic!("première page : {erreur:?}"));
    assert_eq!(premiere.len(), 1);
    assert_eq!(premiere[0].evenement.acteur.utilisateur, "zoe");

    let mut suivante = FiltreAudit::page(1);
    suivante.apres_index = Some(premiere[0].index);
    let seconde = j
        .lister(&suivante)
        .unwrap_or_else(|erreur| panic!("page après curseur : {erreur:?}"));
    assert_eq!(seconde.len(), 1);
    assert_eq!(seconde[0].evenement.acteur.utilisateur, "alice");
    assert!(seconde[0].index > premiere[0].index);

    let page_max = j
        .lister(&FiltreAudit::page(1_000))
        .unwrap_or_else(|erreur| panic!("page maximale : {erreur:?}"));
    assert_eq!(page_max.len(), 3);
    assert!(page_max.windows(2).all(|w| w[0].index < w[1].index));

    let erreur_trop_grand = j.lister(&FiltreAudit::page(1_001));
    assert!(
        matches!(erreur_trop_grand, Err(ErreurAudit::FiltreInvalide { .. })),
        "une page au-dessus de 1 000 doit être refusée typiquement"
    );

    // Correction de l'orchestrateur (2026-11-15) : signature du contrat WP701 (3e passe), paginée par curseur.
    let utilisateurs = j
        .utilisateurs(None, 1_000)
        .unwrap_or_else(|erreur| panic!("utilisateurs : {erreur:?}"));
    assert_eq!(
        utilisateurs.into_iter().collect::<Vec<_>>(),
        vec!["alice".to_owned(), "zoe".to_owned()],
        "les utilisateurs doivent être distincts et ordonnés de façon déterministe"
    );
    let suite = j
        .utilisateurs(Some("alice"), 1_000)
        .unwrap_or_else(|erreur| panic!("utilisateurs après alice : {erreur:?}"));
    assert_eq!(
        suite,
        vec!["zoe".to_owned()],
        "le curseur reprend strictement après l'utilisateur donné"
    );
}
