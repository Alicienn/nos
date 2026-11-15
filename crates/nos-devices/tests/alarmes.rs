//! Tests d'acceptation du cycle de vie des alarmes J7.

use std::sync::Arc;
use std::time::{Duration, Instant};

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::notifications::DateHeure;
use nos_data::chemin::CheminDonnees;
use nos_devices::alarmes::{
    Alarme, AutorisationTraitementAlarme, CleAlarme, CriteresPurge, EvenementAlarme, FiltreAlarmes,
    GenreEvenementAlarme, GraviteAlarme, ObjetGere, ReglagesAlarmes, ResultatLevee, SignalAlarme,
    TableAlarmes, TypeAlarme, cle_equipement, signal_abonnement_perdu, signal_connexion_perdue,
    signal_hors_synchro,
};
use nos_devices::ecarts_direct::{EcartDirectDetecte, SourceChangements};
use nos_devices::erreurs::ErreurAlarme;
use nos_store::moteur::{IdEquipement, Magasin};

macro_rules! assert_result_eq {
    ($resultat:expr, Ok($attendu:expr)) => {
        match $resultat {
            Ok(valeur) => assert_eq!(valeur, $attendu),
            Err(erreur) => panic!("résultat en erreur: {erreur}"),
        }
    };
}

// exigence: BRIEF-PROD-10
fn id(nom: &str) -> IdEquipement {
    IdEquipement::nouveau(nom).unwrap_or_else(|e| panic!("identifiant de test invalide: {e}"))
}

// exigence: BRIEF-PROD-10
fn cle(nom: &str, probleme: &str) -> CleAlarme {
    CleAlarme {
        equipement: id(nom),
        objet_gere: ObjetGere::Texte(format!("ressource-{nom}")),
        type_alarme: TypeAlarme::Autre("ex-test:incident".to_owned()),
        probleme_specifique: probleme.to_owned(),
    }
}

// exigence: BRIEF-PROD-10
fn signal(cle: CleAlarme, gravite: GraviteAlarme, texte: &str, heure: i64) -> SignalAlarme {
    SignalAlarme {
        cle,
        gravite,
        texte: texte.to_owned(),
        heure_evenement: DateHeure::depuis_nanos(heure),
    }
}

// exigence: BRIEF-PROD-10
fn table() -> TableAlarmes {
    TableAlarmes::en_memoire(ReglagesAlarmes::par_defaut())
}

// La signature compile uniquement avec une preuve NACM ; sa construction reste opaque pour
// cette crate d'intégration et est vérifiée par les tests du contrôle d'accès.
// exigence: BRIEF-SEC-1
fn _verifier_signature_traitement_nacm() {
    let _: fn(
        &TableAlarmes,
        CleAlarme,
        String,
        AutorisationTraitementAlarme,
    ) -> Result<Alarme, ErreurAlarme> = TableAlarmes::acquitter;
}

// exigence: BRIEF-PROD-10
// exigence: BRIEF-JUR-2
#[test]
fn test_alarme_lever_nouvelle() {
    let t = table();
    let k = cle("routeur-a", "perte-lien-7");
    let resultat = t.lever(signal(
        k.clone(),
        GraviteAlarme::Mineure,
        "lien indisponible",
        10,
    ));
    assert_result_eq!(resultat, Ok(ResultatLevee::Nouvelle));
    let alarme = t.obtenir(&k).expect("alarme créée");
    assert!(!alarme.est_effacee);
    assert_eq!(alarme.derniere_gravite, GraviteAlarme::Mineure);
    assert_eq!(alarme.historique.len(), 1);
    assert_eq!(
        alarme.historique[0].heure_evenement,
        DateHeure::depuis_nanos(10)
    );
    assert!(alarme.historique[0].heure_reception.nanos() >= 0);
}

// exigence: BRIEF-PROD-10
// exigence: BRIEF-TEST-3
#[test]
fn test_alarme_transition_gravite() {
    let t = table();
    let k = cle("routeur-b", "temperature");
    assert_result_eq!(
        t.lever(signal(k.clone(), GraviteAlarme::Mineure, "chaud", 1)),
        Ok(ResultatLevee::Nouvelle)
    );
    assert_result_eq!(
        t.lever(signal(k.clone(), GraviteAlarme::Majeure, "très chaud", 2)),
        Ok(ResultatLevee::GraviteModifiee)
    );
    let alarme = t.obtenir(&k).expect("alarme conservée");
    assert_eq!(alarme.derniere_gravite, GraviteAlarme::Majeure);
    assert_eq!(alarme.historique.len(), 2);
    assert!(alarme.historique[0].heure_evenement < alarme.historique[1].heure_evenement);
}

// exigence: BRIEF-PROD-10
// exigence: NSO-OPS-ALARME-03
#[test]
fn test_alarme_probleme_specifique_distinct() {
    let t = table();
    let a = cle("routeur-c", "port-1");
    let b = cle("routeur-c", "port-2");
    assert_result_eq!(
        t.lever(signal(a.clone(), GraviteAlarme::Majeure, "panne", 1)),
        Ok(ResultatLevee::Nouvelle)
    );
    assert_result_eq!(
        t.lever(signal(b.clone(), GraviteAlarme::Majeure, "panne", 2)),
        Ok(ResultatLevee::Nouvelle)
    );
    let liste = t
        .lister(FiltreAlarmes::default())
        .expect("liste disponible");
    assert_eq!(liste.len(), 2);
    assert_ne!(liste[0].cle, liste[1].cle);
    assert!(t.obtenir(&a).is_some() && t.obtenir(&b).is_some());
}

// exigence: BRIEF-PROD-10
// exigence: NSO-OPS-ALARME-02
// exigence: NSO-OPS-ALARME-04
#[test]
fn test_alarme_effacer() {
    let t = table();
    let k = cle("routeur-d", "perte-paquet");
    assert_result_eq!(
        t.lever(signal(k.clone(), GraviteAlarme::Critique, "perte", 3)),
        Ok(ResultatLevee::Nouvelle)
    );
    assert_result_eq!(
        t.effacer(&k, DateHeure::depuis_nanos(4), "service rétabli"),
        Ok(true)
    );
    let alarme = t.obtenir(&k).expect("alarme effacée gardée");
    assert!(alarme.est_effacee);
    assert_eq!(alarme.derniere_gravite, GraviteAlarme::Critique);
    assert_eq!(
        alarme.historique.back().map(|h| h.gravite),
        Some(GraviteAlarme::Effacee)
    );
    assert_eq!(
        t.lister(FiltreAlarmes::default())
            .expect("liste disponible")
            .len(),
        1
    );
}

// exigence: BRIEF-PROD-10
// exigence: NSO-OPS-ALARME-02
#[test]
fn test_alarme_reapparition_apres_effacement() {
    let t = table();
    let k = cle("routeur-e", "tunnel");
    assert_result_eq!(
        t.lever(signal(k.clone(), GraviteAlarme::Mineure, "perte", 1)),
        Ok(ResultatLevee::Nouvelle)
    );
    assert_result_eq!(
        t.effacer(&k, DateHeure::depuis_nanos(2), "rétabli"),
        Ok(true)
    );
    assert_result_eq!(
        t.lever(signal(
            k.clone(),
            GraviteAlarme::Majeure,
            "nouvelle perte",
            3
        )),
        Ok(ResultatLevee::Reapparue)
    );
    let alarme = t.obtenir(&k).expect("alarme réapparue conservée");
    assert!(!alarme.est_effacee);
    assert_eq!(alarme.derniere_gravite, GraviteAlarme::Majeure);
    assert_eq!(alarme.historique.len(), 3);
}

// exigence: BRIEF-PROD-10
// exigence: NSO-OPS-ALARME-06
// exigence: BRIEF-SEC-1
#[test]
fn test_alarme_traitement_operateur() {
    let t = table();
    let k = cle("routeur-f", "batterie");
    assert_result_eq!(
        t.lever(signal(
            k.clone(),
            GraviteAlarme::Majeure,
            "batterie faible",
            1
        )),
        Ok(ResultatLevee::Nouvelle)
    );
    assert_result_eq!(
        t.effacer(&k, DateHeure::depuis_nanos(2), "source rétablie"),
        Ok(true)
    );
    let alarme = t.obtenir(&k).expect("alarme disponible");
    assert!(alarme.est_effacee);
    assert_eq!(alarme.derniere_gravite, GraviteAlarme::Majeure);
    assert!(alarme.traitement.is_none());
    // Une opération de ressource ne doit ni acquitter ni modifier l'état opérateur. Le chemin
    // autorisé et le refus NACM sont exercés par la crate de contrôle, seule capable d'émettre
    // la preuve opaque.
}

// exigence: BRIEF-PROD-10
// exigence: BRIEF-TEST-3
#[test]
fn test_alarme_purger_criteres() {
    let t = table();
    let ancienne = cle("routeur-g", "ancienne");
    let recente = cle("routeur-g", "recente");
    let active = cle("routeur-g", "active");
    assert_result_eq!(
        t.lever(signal(ancienne.clone(), GraviteAlarme::Mineure, "a", 10)),
        Ok(ResultatLevee::Nouvelle)
    );
    assert_result_eq!(
        t.lever(signal(recente.clone(), GraviteAlarme::Majeure, "b", 30)),
        Ok(ResultatLevee::Nouvelle)
    );
    assert_result_eq!(
        t.lever(signal(active.clone(), GraviteAlarme::Critique, "c", 5)),
        Ok(ResultatLevee::Nouvelle)
    );
    assert_result_eq!(
        t.effacer(&ancienne, DateHeure::depuis_nanos(11), "fin"),
        Ok(true)
    );
    assert_result_eq!(
        t.effacer(&recente, DateHeure::depuis_nanos(31), "fin"),
        Ok(true)
    );
    let criteres = CriteresPurge {
        effacees_seulement: true,
        avant: Some(DateHeure::depuis_nanos(20)),
        filtre: FiltreAlarmes::default(),
    };
    assert_result_eq!(t.purger(criteres), Ok(1));
    assert!(t.obtenir(&ancienne).is_none());
    assert!(t.obtenir(&recente).is_some() && t.obtenir(&active).is_some());
}

// exigence: BRIEF-PERF-8
#[test]
fn test_alarme_compresser_historique() {
    let t = TableAlarmes::en_memoire(ReglagesAlarmes {
        historique_max: 8,
        ..ReglagesAlarmes::par_defaut()
    });
    let k = cle("routeur-h", "charge");
    for n in 0..4 {
        let gravite = if n % 2 == 0 {
            GraviteAlarme::Mineure
        } else {
            GraviteAlarme::Majeure
        };
        assert!(
            t.lever(signal(k.clone(), gravite, &format!("état-{n}"), n))
                .is_ok()
        );
    }
    assert_result_eq!(t.compresser(FiltreAlarmes::default()), Ok(3));
    let alarme = t.obtenir(&k).expect("alarme conservée");
    assert_eq!(alarme.historique.len(), 1);
    assert_eq!(
        alarme.historique[0].heure_evenement,
        DateHeure::depuis_nanos(3)
    );
}

// exigence: BRIEF-PROD-10
#[test]
fn test_alarme_filtrer_xpath() {
    let t = table();
    let k1 = cle("routeur-i", "incident-1");
    let k2 = cle("routeur-j", "incident-2");
    assert!(
        t.lever(signal(k1, GraviteAlarme::Critique, "critique", 1))
            .is_ok()
    );
    assert!(
        t.lever(signal(k2, GraviteAlarme::Mineure, "mineure", 2))
            .is_ok()
    );
    // Le contrat exige le schéma de projection XPath, absent du dépôt dans ce clone.
    // Sans ce schéma, le contrat doit refuser explicitement le prédicat XPath.
    let filtre = FiltreAlarmes {
        xpath: Some("//*".to_owned()),
        ..FiltreAlarmes::default()
    };
    assert!(matches!(
        t.lister(filtre),
        Err(nos_devices::erreurs::ErreurAlarme::FiltreInvalide { .. })
    ));
}

// exigence: BRIEF-PROD-10
#[tokio::test]
async fn test_alarme_filter_types_silence() {
    let t = table();
    t.regler_types_silencieux(vec![TypeAlarme::AbonnementPerdu]);
    let mut rx = t.abonner().expect("abonnement créé");
    let k = cle("routeur-k", "flux");
    assert_result_eq!(
        t.lever(signal(
            CleAlarme {
                type_alarme: TypeAlarme::AbonnementPerdu,
                ..k.clone()
            },
            GraviteAlarme::Avertissement,
            "flux perdu",
            1
        )),
        Ok(ResultatLevee::Nouvelle)
    );
    assert!(
        t.obtenir(&CleAlarme {
            type_alarme: TypeAlarme::AbonnementPerdu,
            ..k
        })
        .is_some()
    );
    let resultat = tokio::time::timeout(Duration::from_secs(3), rx.recevoir()).await;
    assert!(
        resultat.is_err(),
        "un type silencieux ne doit pas notifier l'abonné"
    );
}

// exigence: BRIEF-PROD-10
// exigence: NSO-OPS-ALARME-17
#[test]
fn test_alarme_source_connection_failure() {
    let equipement = id("routeur-l");
    let source = signal_connexion_perdue(
        &equipement,
        &ErreurConnexion::SessionFermee,
        DateHeure::depuis_nanos(7),
    );
    assert_eq!(
        source.cle,
        cle_equipement(&equipement, TypeAlarme::ConnexionPerdue)
    );
    assert_eq!(source.gravite, GraviteAlarme::Majeure);
    let t = table();
    assert_result_eq!(t.lever(source), Ok(ResultatLevee::Nouvelle));
    let k = cle_equipement(&equipement, TypeAlarme::ConnexionPerdue);
    assert!(t.obtenir(&k).is_some_and(|a| !a.est_effacee));
    assert_result_eq!(
        t.effacer(&k, DateHeure::depuis_nanos(8), "connexion rétablie"),
        Ok(true)
    );
    assert!(t.obtenir(&k).is_some_and(|a| a.est_effacee));
}

// exigence: BRIEF-PROD-10
// exigence: NSO-OPS-ALARME-17
#[test]
fn test_alarme_source_out_of_sync() {
    let equipement = id("routeur-m");
    let ecart = EcartDirectDetecte {
        equipement: equipement.clone(),
        chemin: CheminDonnees::analyser("/ex-test:systeme/nom").unwrap_or_default(),
        attendu: None,
        observe: None,
        premier_vu: DateHeure::depuis_nanos(9),
        confirme: DateHeure::depuis_nanos(10),
        source: SourceChangements::Sondage {
            periode: Duration::from_secs(30),
        },
    };
    let source = signal_hors_synchro(&ecart);
    assert_eq!(
        source.cle,
        cle_equipement(&equipement, TypeAlarme::HorsSynchro)
    );
    assert_eq!(source.gravite, GraviteAlarme::Majeure);
    let t = table();
    assert_result_eq!(t.lever(source), Ok(ResultatLevee::Nouvelle));
    let k = cle_equipement(&equipement, TypeAlarme::HorsSynchro);
    assert!(t.obtenir(&k).is_some_and(|a| !a.est_effacee));
    assert_result_eq!(
        t.effacer(&k, DateHeure::depuis_nanos(11), "aligné"),
        Ok(true)
    );
}

// exigence: BRIEF-PROD-10
#[test]
fn test_alarme_source_abonnement_perdu() {
    let equipement = id("routeur-n");
    let source =
        signal_abonnement_perdu(&equipement, "flux interrompu", DateHeure::depuis_nanos(12));
    assert_eq!(
        source.cle,
        cle_equipement(&equipement, TypeAlarme::AbonnementPerdu)
    );
    assert_eq!(source.gravite, GraviteAlarme::Avertissement);
    assert_eq!(source.texte, "flux interrompu");
    assert_result_eq!(table().lever(source), Ok(ResultatLevee::Nouvelle));
}

// exigence: BRIEF-PERF-8
#[test]
fn test_alarme_historique_borne() {
    let t = TableAlarmes::en_memoire(ReglagesAlarmes {
        historique_max: 5,
        ..ReglagesAlarmes::par_defaut()
    });
    let k = cle("routeur-o", "rafale");
    for n in 0..1000 {
        let gravite = if n % 2 == 0 {
            GraviteAlarme::Mineure
        } else {
            GraviteAlarme::Majeure
        };
        assert!(
            t.lever(signal(k.clone(), gravite, &format!("transition-{n}"), n))
                .is_ok()
        );
    }
    let historique = &t.obtenir(&k).expect("alarme conservée").historique;
    assert_eq!(historique.len(), 5);
    assert_eq!(
        historique.back().map(|h| h.heure_evenement.nanos()),
        Some(999)
    );
}

// exigence: BRIEF-TEST-6
#[test]
fn test_alarme_persistance_redemarrage() {
    let magasin = Arc::new(Magasin::en_memoire().expect("magasin mémoire créé"));
    let t = TableAlarmes::ouvrir(Arc::clone(&magasin), ReglagesAlarmes::par_defaut())
        .expect("table ouverte");
    let k = cle("routeur-p", "redemarrage");
    assert_result_eq!(
        t.lever(signal(k.clone(), GraviteAlarme::Majeure, "alerte", 21)),
        Ok(ResultatLevee::Nouvelle)
    );
    assert_result_eq!(
        t.effacer(&k, DateHeure::depuis_nanos(22), "résolu"),
        Ok(true)
    );
    assert_result_eq!(t.persister(), Ok(1));
    let reprise = TableAlarmes::ouvrir(magasin, ReglagesAlarmes::par_defaut())
        .expect("table relue après redémarrage");
    let relue = reprise.obtenir(&k).expect("alarme persistée relue");
    assert!(relue.est_effacee);
    assert_eq!(relue.derniere_gravite, GraviteAlarme::Majeure);
    assert_eq!(relue.historique.len(), 2);
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn test_alarme_persistance_reprise_delai() {
    let magasin = Arc::new(Magasin::en_memoire().expect("magasin mémoire créé"));
    let table = Arc::new(
        TableAlarmes::ouvrir(Arc::clone(&magasin), ReglagesAlarmes::par_defaut())
            .expect("table ouverte"),
    );
    let k = cle("routeur-r", "reprise-delai");
    assert_result_eq!(
        table.lever(signal(
            k.clone(),
            GraviteAlarme::Majeure,
            "changement à persister",
            41,
        )),
        Ok(ResultatLevee::Nouvelle)
    );

    let table_pour_persistance = Arc::clone(&table);
    let persistance = tokio::task::spawn_blocking(move || table_pour_persistance.persister());
    let resultat = tokio::time::timeout(Duration::from_secs(1), persistance)
        .await
        .expect("la persistance répond dans la seconde")
        .expect("tâche de persistance terminée");
    assert_result_eq!(resultat, Ok(1));

    let reprise = TableAlarmes::ouvrir(magasin, ReglagesAlarmes::par_defaut())
        .expect("table relue après persistance");
    assert!(
        reprise
            .obtenir(&k)
            .is_some_and(|alarme| !alarme.est_effacee)
    );
}

// exigence: BRIEF-PROD-10
// exigence: NSO-OPS-ALARME-16
#[tokio::test]
async fn test_alarme_flux_evenements_ordre() {
    let t = table();
    let mut rx = t.abonner().expect("abonnement créé");
    let k = cle("routeur-q", "ordre");
    assert_result_eq!(
        t.lever(signal(k.clone(), GraviteAlarme::Mineure, "initial", 30)),
        Ok(ResultatLevee::Nouvelle)
    );
    assert_result_eq!(
        t.lever(signal(k.clone(), GraviteAlarme::Majeure, "aggravé", 31)),
        Ok(ResultatLevee::GraviteModifiee)
    );
    assert_result_eq!(
        t.effacer(&k, DateHeure::depuis_nanos(32), "résolu"),
        Ok(true)
    );
    let mut numeros = Vec::new();
    let mut genres = Vec::new();
    for _ in 0..3 {
        match tokio::time::timeout(Duration::from_secs(3), rx.recevoir())
            .await
            .expect("événement avant délai")
        {
            Some(EvenementAlarme::Changement { numero, genre, .. }) => {
                numeros.push(numero);
                genres.push(genre);
            }
            autre => panic!("changement d'alarme attendu, reçu {autre:?}"),
        }
    }
    assert!(numeros.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(
        genres,
        vec![
            GenreEvenementAlarme::Levee,
            GenreEvenementAlarme::GraviteModifiee,
            GenreEvenementAlarme::Effacee
        ]
    );
}

// exigence: BRIEF-PERF-8
#[test]
fn test_alarme_tempete_10k_equipements() {
    let t = table();
    let debut = Instant::now();
    for n in 0..10_000 {
        let nom = format!("equipement-{n:05}");
        assert_result_eq!(
            t.lever(signal(
                cle(&nom, "connexion"),
                GraviteAlarme::Majeure,
                "hors ligne",
                n
            )),
            Ok(ResultatLevee::Nouvelle)
        );
    }
    assert!(
        debut.elapsed() < Duration::from_secs(5),
        "la tempête doit rester sous cinq secondes"
    );
    assert_eq!(
        t.lister(FiltreAlarmes::default())
            .expect("table lisible")
            .len(),
        10_000
    );
}
