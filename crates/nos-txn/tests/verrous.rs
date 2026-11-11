//! Tests d'acceptation (WP214T) des verrous fins par équipement (contrat WP203, `verrous.rs`).
//!
//! Écrits contre l'API publique du squelette (`GestionnaireVerrous`, `GardeVerrous`, `EtatVerrous`,
//! `AttenteVerrou`, `ErreurTxn::{VerrouNonObtenu, VerrouDejaTenu}`), sans lire d'implémentation.
//! Les délais sont en temps `tokio` **en pause** (`start_paused`, `advance`) : aucune attente réelle. Les
//! tâches concurrentes sont des tâches `tokio` sur un runtime à un fil ; `laisser_courir` leur donne
//! la main pour qu'elles avancent jusqu'à leur prochain point d'attente.
//!
//! Choix du contrat repris ici : file FIFO par clé (une demande plus récente ne dépasse pas une
//! demande plus ancienne qui attend une de ses clés, même si celle-ci ne tient encore rien) ;
//! ré-entrance refusée tout de suite (`VerrouDejaTenu`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use nos_store::moteur::IdEquipement;
use nos_txn::erreurs::ErreurTxn;
use nos_txn::suivi::IdTransaction;
use nos_txn::verrous::{AttenteVerrou, GardeVerrous, GestionnaireVerrous};
use tokio::task::JoinHandle;
use tokio::time::Instant;

type Resultat = Result<GardeVerrous, ErreurTxn>;

// ---------------------------------------------------------------------------------------
// Aides (aucune assertion de comportement ici)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

fn eq(nom: &str) -> IdEquipement {
    ok(IdEquipement::nouveau(nom), "identifiant d'équipement")
}

fn cles(noms: &[&str]) -> BTreeSet<IdEquipement> {
    noms.iter().map(|n| eq(n)).collect()
}

fn t(n: u64) -> IdTransaction {
    IdTransaction::depuis_valeur(n)
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// Donne la main aux autres tâches jusqu'à ce qu'elles soient bloquées.
async fn laisser_courir() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

/// Lance une demande d'acquisition dans une tâche séparée.
fn demander(
    v: &GestionnaireVerrous,
    noms: &[&str],
    n: u64,
    delai: Option<Duration>,
) -> JoinHandle<Resultat> {
    let v = v.clone();
    let c = cles(noms);
    tokio::spawn(async move { v.acquerir(&c, t(n), delai).await })
}

/// Acquisition qui doit réussir tout de suite ; l'échec ou un blocage fait échouer le test.
async fn acquerir_vite(v: &GestionnaireVerrous, noms: &[&str], n: u64) -> GardeVerrous {
    let c = cles(noms);
    let avant = Instant::now();
    let r = tokio::time::timeout(
        Duration::from_secs(1),
        v.acquerir(&c, t(n), Some(Duration::ZERO)),
    )
    .await;
    let vite = avant.elapsed() < ms(1);
    let garde = ok(ok(r, "acquisition bloquée"), "acquisition refusée");
    assert!(vite, "l'acquisition aurait dû être immédiate");
    garde
}

/// Récupère la garde d'une tâche d'acquisition terminée.
async fn garde_de(h: JoinHandle<Resultat>) -> GardeVerrous {
    ok(ok(h.await, "tâche"), "acquisition")
}

fn detenteur(v: &GestionnaireVerrous, nom: &str) -> Option<IdTransaction> {
    v.etat().detenteurs.get(&eq(nom)).copied()
}

fn noms_attentes(v: &GestionnaireVerrous) -> Vec<u64> {
    v.etat()
        .attentes
        .iter()
        .map(|a| a.proprietaire.valeur())
        .collect()
}

// ---------------------------------------------------------------------------------------
// Cas d'acceptation
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn verrou_acquerir_puis_liberer() {
    let v = GestionnaireVerrous::nouveau();
    let g = acquerir_vite(&v, &["A"], 1).await;
    assert_eq!(g.cles(), &cles(&["A"]));
    assert_eq!(g.proprietaire(), t(1));
    assert_eq!(detenteur(&v, "A"), Some(t(1)));
    drop(g);
    let g2 = acquerir_vite(&v, &["A"], 2).await;
    assert_eq!(detenteur(&v, "A"), Some(t(2)));
    drop(g2);
}

// exigence: RFC6241-7.5-MUST-1
#[tokio::test(start_paused = true)]
async fn verrou_delai_depasse_nomme_equipement_et_detenteur() {
    let v = GestionnaireVerrous::nouveau();
    let _g1 = acquerir_vite(&v, &["A"], 1).await;
    let h = demander(&v, &["A"], 2, Some(ms(100)));
    laisser_courir().await;
    tokio::time::advance(ms(99)).await;
    laisser_courir().await;
    assert!(!h.is_finished(), "pas d'abandon avant la fin du délai");
    assert_eq!(noms_attentes(&v), vec![2]);
    tokio::time::advance(ms(2)).await;
    laisser_courir().await;
    assert!(h.is_finished());
    let r = ok(h.await, "tâche");
    let Err(ErreurTxn::VerrouNonObtenu {
        equipement,
        detenteur: tient,
        devant,
        delai,
    }) = r
    else {
        panic!("VerrouNonObtenu attendu, obtenu {r:?}");
    };
    assert_eq!(equipement, eq("A"));
    assert_eq!(tient, Some(t(1)));
    assert_eq!(devant, None);
    assert_eq!(delai, ms(100));
    assert!(v.etat().attentes.is_empty(), "T2 n'est plus dans la file");
    assert_eq!(detenteur(&v, "A"), Some(t(1)));
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn verrou_attente_puis_obtention() {
    let v = GestionnaireVerrous::nouveau();
    let g1 = acquerir_vite(&v, &["A"], 1).await;
    let h = demander(&v, &["A"], 2, None);
    laisser_courir().await;
    assert!(!h.is_finished(), "T2 doit attendre tant que T1 tient A");
    drop(g1);
    laisser_courir().await;
    assert!(h.is_finished(), "T2 doit être réveillée par la libération");
    let g2 = garde_de(h).await;
    assert_eq!(g2.cles(), &cles(&["A"]));
    assert_eq!(g2.proprietaire(), t(2));
    assert_eq!(detenteur(&v, "A"), Some(t(2)));
}

// exigence: NSO-TXN-CONCURRENCE-06
#[tokio::test(start_paused = true)]
async fn verrou_acquisition_atomique_ne_tient_pas_une_partie() {
    let v = GestionnaireVerrous::nouveau();
    let g1 = acquerir_vite(&v, &["B"], 1).await;
    let h2 = demander(&v, &["A", "B"], 2, None);
    laisser_courir().await;
    assert!(!h2.is_finished());
    let etat = v.etat();
    assert_eq!(
        etat.detenteurs.get(&eq("A")),
        None,
        "A ne doit pas être tenue par T2 pendant l'attente"
    );
    assert_eq!(etat.detenteurs.get(&eq("B")), Some(&t(1)));
    // une demande sur une autre clé passe tout de suite
    let g3 = acquerir_vite(&v, &["C"], 3).await;
    drop(g3);
    drop(g1);
    laisser_courir().await;
    assert!(h2.is_finished());
    let g2 = garde_de(h2).await;
    assert_eq!(g2.cles(), &cles(&["A", "B"]));
    let attendu: BTreeMap<IdEquipement, IdTransaction> = [(eq("A"), t(2)), (eq("B"), t(2))].into();
    assert_eq!(v.etat().detenteurs, attendu);
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn verrou_equite_fifo_par_cle() {
    let v = GestionnaireVerrous::nouveau();
    let g1 = acquerir_vite(&v, &["A"], 1).await;
    let h2 = demander(&v, &["A"], 2, None);
    laisser_courir().await;
    let h3 = demander(&v, &["A"], 3, None);
    laisser_courir().await;
    assert_eq!(noms_attentes(&v), vec![2, 3]);
    drop(g1);
    laisser_courir().await;
    assert!(
        h2.is_finished(),
        "T2, arrivée la première, passe la première"
    );
    assert!(!h3.is_finished(), "T3 attend T2");
    assert_eq!(detenteur(&v, "A"), Some(t(2)));
    let g2 = garde_de(h2).await;
    drop(g2);
    laisser_courir().await;
    assert!(h3.is_finished());
    assert_eq!(detenteur(&v, "A"), Some(t(3)));
}

// exigence: NSO-TXN-CONCURRENCE-06
#[tokio::test(start_paused = true)]
async fn verrou_pas_de_depassement_d_une_demande_multi_cles() {
    let v = GestionnaireVerrous::nouveau();
    let g1 = acquerir_vite(&v, &["B"], 1).await;
    let h2 = demander(&v, &["A", "B"], 2, None);
    laisser_courir().await;
    let h3 = demander(&v, &["A"], 3, None);
    laisser_courir().await;
    assert!(
        !h3.is_finished(),
        "T3 ne doit pas dépasser T2 sur A, même si A est libre"
    );
    assert_eq!(detenteur(&v, "A"), None);
    assert_eq!(noms_attentes(&v), vec![2, 3]);
    drop(g1);
    laisser_courir().await;
    assert!(h2.is_finished());
    assert!(!h3.is_finished(), "T3 passe après T2");
    let g2 = garde_de(h2).await;
    drop(g2);
    laisser_courir().await;
    assert!(h3.is_finished());
    assert_eq!(detenteur(&v, "A"), Some(t(3)));
}

// exigence: NSO-TXN-CONCURRENCE-06
#[tokio::test(start_paused = true)]
async fn verrou_demande_abandonnee_libere_la_file() {
    let v = GestionnaireVerrous::nouveau();
    let _g1 = acquerir_vite(&v, &["B"], 1).await;
    let h2 = demander(&v, &["A", "B"], 2, Some(ms(100)));
    laisser_courir().await;
    let h3 = demander(&v, &["A"], 3, None);
    laisser_courir().await;
    assert!(!h3.is_finished());
    tokio::time::advance(ms(101)).await;
    laisser_courir().await;
    assert!(h2.is_finished());
    assert!(matches!(
        ok(h2.await, "tâche"),
        Err(ErreurTxn::VerrouNonObtenu { .. })
    ));
    assert!(h3.is_finished(), "T3 obtient A dès que T2 a abandonné");
    let g3 = garde_de(h3).await;
    assert_eq!(g3.cles(), &cles(&["A"]));
    assert!(v.etat().attentes.is_empty());
    assert_eq!(detenteur(&v, "B"), Some(t(1)));
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn verrou_garde_detruite_libere() {
    let v = GestionnaireVerrous::nouveau();
    {
        let g = acquerir_vite(&v, &["A", "B"], 1).await;
        assert_eq!(v.etat().detenteurs.len(), 2);
        assert_eq!(g.cles().len(), 2);
    }
    assert!(v.etat().est_vide());
    let g = acquerir_vite(&v, &["A", "B"], 2).await;
    assert_eq!(g.proprietaire(), t(2));
}

// exigence: BRIEF-TEST-6
#[tokio::test(start_paused = true)]
async fn verrou_tache_annulee_en_tenant_libere() {
    let v = GestionnaireVerrous::nouveau();
    let v2 = v.clone();
    let tache = tokio::spawn(async move {
        let _g = v2.acquerir(&cles(&["A", "B"]), t(1), None).await;
        std::future::pending::<()>().await;
    });
    laisser_courir().await;
    assert_eq!(v.etat().detenteurs.len(), 2, "la tâche tient A et B");
    tache.abort();
    let fin = tache.await;
    assert!(fin.is_err_and(|e| e.is_cancelled()));
    laisser_courir().await;
    assert!(v.etat().est_vide(), "l'annulation libère tout");
    let _g = acquerir_vite(&v, &["A", "B"], 2).await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(start_paused = true)]
async fn verrou_tache_annulee_en_attente_sort_de_la_file() {
    let v = GestionnaireVerrous::nouveau();
    let g1 = acquerir_vite(&v, &["A"], 1).await;
    let h2 = demander(&v, &["A"], 2, None);
    laisser_courir().await;
    let h3 = demander(&v, &["A"], 3, None);
    laisser_courir().await;
    assert_eq!(noms_attentes(&v), vec![2, 3]);
    h2.abort();
    let fin = h2.await;
    assert!(fin.is_err_and(|e| e.is_cancelled()));
    laisser_courir().await;
    assert_eq!(noms_attentes(&v), vec![3], "T2 est sortie de la file");
    drop(g1);
    laisser_courir().await;
    assert!(h3.is_finished(), "T3 passe, T2 ne bloque plus personne");
    assert_eq!(detenteur(&v, "A"), Some(t(3)));
}

// exigence: BRIEF-TEST-6
#[tokio::test(start_paused = true)]
async fn verrou_panique_libere() {
    let v = GestionnaireVerrous::nouveau();
    let v2 = v.clone();
    let tache = tokio::spawn(async move {
        let _g = v2.acquerir(&cles(&["A", "B"]), t(1), None).await;
        panic!("panique volontaire du test, garde tenue");
    });
    let fin = tache.await;
    assert!(fin.is_err_and(|e| e.is_panic()));
    assert!(v.etat().est_vide(), "la panique libère tout");
    let g = acquerir_vite(&v, &["A", "B"], 2).await;
    assert_eq!(g.cles().len(), 2, "le gestionnaire reste utilisable");
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn verrou_ensemble_vide() {
    let v = GestionnaireVerrous::nouveau();
    let g = acquerir_vite(&v, &[], 1).await;
    assert!(g.cles().is_empty());
    assert_eq!(g.proprietaire(), t(1));
    assert!(v.etat().est_vide());
    // même quand une clé est tenue par un autre
    let _autre = acquerir_vite(&v, &["A"], 2).await;
    let g2 = acquerir_vite(&v, &[], 3).await;
    assert!(g2.cles().is_empty());
    assert_eq!(v.etat().detenteurs.len(), 1);
    drop(g);
    drop(g2);
    assert_eq!(
        v.etat().detenteurs.len(),
        1,
        "libérer une garde vide ne touche à rien"
    );
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn verrou_cles_en_double() {
    let v = GestionnaireVerrous::nouveau();
    let liste = vec![eq("A"), eq("A"), eq("B"), eq("A")];
    let ensemble: BTreeSet<IdEquipement> = liste.into_iter().collect();
    assert_eq!(ensemble.len(), 2);
    let g = ok(
        v.acquerir(&ensemble, t(1), Some(Duration::ZERO)).await,
        "acquisition",
    );
    assert_eq!(g.cles().len(), 2);
    assert_eq!(v.etat().detenteurs.len(), 2);
    let doublon: BTreeSet<IdEquipement> = vec![eq("A"), eq("A")].into_iter().collect();
    assert_eq!(doublon.len(), 1);
    let r = v.acquerir(&doublon, t(2), Some(Duration::ZERO)).await;
    assert!(
        matches!(r, Err(ErreurTxn::VerrouNonObtenu { .. })),
        "A est tenue par T1 : {r:?}"
    );
    drop(g);
    let g2 = ok(
        v.acquerir(&doublon, t(2), Some(Duration::ZERO)).await,
        "acquisition de A",
    );
    assert_eq!(g2.cles().len(), 1);
    assert_eq!(v.etat().detenteurs.len(), 1);
    drop(g2);
    assert!(v.etat().est_vide(), "une seule libération rend la clé");
    let _g3 = acquerir_vite(&v, &["A"], 3).await;
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn verrou_etat_detenteurs_et_attentes() {
    let v = GestionnaireVerrous::nouveau();
    let _g1 = acquerir_vite(&v, &["A"], 1).await;
    let _h2 = demander(&v, &["A", "B"], 2, None);
    laisser_courir().await;
    let _h3 = demander(&v, &["A"], 3, None);
    laisser_courir().await;
    let etat = v.etat();
    let detenteurs: BTreeMap<IdEquipement, IdTransaction> = [(eq("A"), t(1))].into();
    assert_eq!(etat.detenteurs, detenteurs);
    assert_eq!(
        etat.attentes,
        vec![
            AttenteVerrou {
                proprietaire: t(2),
                cles: cles(&["A", "B"])
            },
            AttenteVerrou {
                proprietaire: t(3),
                cles: cles(&["A"])
            },
        ]
    );
    assert!(!etat.est_vide());
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn verrou_delai_zero_echoue_tout_de_suite() {
    let v = GestionnaireVerrous::nouveau();
    let _g1 = acquerir_vite(&v, &["A"], 1).await;
    let avant = Instant::now();
    let r = tokio::time::timeout(
        Duration::from_secs(1),
        v.acquerir(&cles(&["A"]), t(2), Some(Duration::ZERO)),
    )
    .await;
    assert!(
        avant.elapsed() < ms(1),
        "aucune attente avec un délai de zéro"
    );
    let r = ok(r, "un délai de zéro n'est pas « sans délai »");
    let Err(ErreurTxn::VerrouNonObtenu {
        equipement,
        detenteur: tient,
        delai,
        ..
    }) = r
    else {
        panic!("VerrouNonObtenu attendu, obtenu {r:?}");
    };
    assert_eq!(equipement, eq("A"));
    assert_eq!(tient, Some(t(1)));
    assert_eq!(delai, Duration::ZERO);
    assert!(v.etat().attentes.is_empty());
    // clé libre : succès
    let g = ok(
        v.acquerir(&cles(&["B"]), t(2), Some(Duration::ZERO)).await,
        "clé libre avec un délai de zéro",
    );
    assert_eq!(g.cles(), &cles(&["B"]));
}

// exigence: NSO-TXN-CONCURRENCE-06
#[tokio::test(start_paused = true)]
async fn verrou_liberation_reveille_les_bons_suivants() {
    let v = GestionnaireVerrous::nouveau();
    let g1 = acquerir_vite(&v, &["A", "B"], 1).await;
    let h2 = demander(&v, &["A"], 2, None);
    laisser_courir().await;
    let h3 = demander(&v, &["B"], 3, None);
    laisser_courir().await;
    let h4 = demander(&v, &["A", "B"], 4, None);
    laisser_courir().await;
    assert_eq!(noms_attentes(&v), vec![2, 3, 4]);
    drop(g1);
    laisser_courir().await;
    assert!(
        h2.is_finished() && h3.is_finished(),
        "T2 et T3 passent ensemble"
    );
    assert!(!h4.is_finished(), "T4 attend les deux");
    assert_eq!(detenteur(&v, "A"), Some(t(2)));
    assert_eq!(detenteur(&v, "B"), Some(t(3)));
    let g2 = garde_de(h2).await;
    let g3 = garde_de(h3).await;
    drop(g2);
    laisser_courir().await;
    assert!(!h4.is_finished(), "B est encore tenue par T3");
    drop(g3);
    laisser_courir().await;
    assert!(h4.is_finished());
    let g4 = garde_de(h4).await;
    assert_eq!(g4.cles(), &cles(&["A", "B"]));
}

// exigence: BRIEF-PERF-3
#[tokio::test]
async fn verrou_beaucoup_de_cles() {
    let v = GestionnaireVerrous::nouveau();
    let toutes: BTreeSet<IdEquipement> = (0..1000)
        .map(|i| eq(&format!("equipement-{i:04}")))
        .collect();
    assert_eq!(toutes.len(), 1000);
    let debut = std::time::Instant::now();
    let g = ok(
        v.acquerir(&toutes, t(1), Some(Duration::ZERO)).await,
        "acquisition de 1000 clés",
    );
    drop(g);
    let duree = debut.elapsed();
    assert!(
        duree < ms(100),
        "acquisition et libération de 1000 clés : {duree:?}"
    );
    assert!(v.etat().est_vide(), "aucune clé ne reste tenue");
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verrou_mutex_empoisonne_sans_effet() {
    let v = GestionnaireVerrous::nouveau();
    // un fil système qui panique en tenant une garde
    let v2 = v.clone();
    let fil = std::thread::spawn(move || {
        let rt = ok(
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build(),
            "runtime du fil",
        );
        rt.block_on(async {
            let _g = v2.acquerir(&cles(&["A"]), t(1), None).await;
            panic!("panique volontaire du fil, garde tenue");
        });
    });
    assert!(fil.join().is_err());
    // une tâche qui panique pendant que d'autres acquièrent
    let v3 = v.clone();
    let panique = tokio::spawn(async move {
        let _g = v3.acquerir(&cles(&["B"]), t(2), None).await;
        panic!("panique volontaire de la tâche, garde tenue");
    });
    let v4 = v.clone();
    let autre = tokio::spawn(async move {
        let g = v4.acquerir(&cles(&["C"]), t(3), None).await;
        g.map(|g| g.cles().len())
    });
    assert!(panique.await.is_err_and(|e| e.is_panic()));
    assert_eq!(ok(ok(autre.await, "tâche"), "acquisition de C"), 1);
    assert!(
        v.etat().est_vide(),
        "aucune clé ne reste tenue après les paniques"
    );
    let g = ok(
        v.acquerir(&cles(&["A", "B", "C"]), t(4), Some(Duration::ZERO))
            .await,
        "le gestionnaire reste utilisable",
    );
    assert_eq!(g.cles().len(), 3);
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn verrou_reentrance_refusee_tout_de_suite() {
    let v = GestionnaireVerrous::nouveau();
    let _g1 = acquerir_vite(&v, &["A", "B"], 1).await;
    for delai in [None, Some(ms(100))] {
        let avant = Instant::now();
        let r = tokio::time::timeout(
            Duration::from_secs(1),
            v.acquerir(&cles(&["B", "C"]), t(1), delai),
        )
        .await;
        assert!(avant.elapsed() < ms(1), "le refus est immédiat");
        let r = ok(r, "ré-entrance : attente au lieu d'un refus");
        let Err(ErreurTxn::VerrouDejaTenu {
            equipement,
            proprietaire,
        }) = r
        else {
            panic!("VerrouDejaTenu attendu, obtenu {r:?}");
        };
        assert_eq!(equipement, eq("B"));
        assert_eq!(proprietaire, t(1));
    }
    let etat = v.etat();
    assert!(
        etat.attentes.is_empty(),
        "la demande refusée n'entre pas dans la file"
    );
    assert_eq!(etat.detenteurs.len(), 2, "C n'est pas prise");
}

// exigence: NSO-TXN-VERROU-05
#[tokio::test(start_paused = true)]
async fn verrou_meme_transaction_en_attente_redemande() {
    let v = GestionnaireVerrous::nouveau();
    let g1 = acquerir_vite(&v, &["A"], 1).await;
    let h2 = demander(&v, &["A"], 2, None);
    laisser_courir().await;
    assert_eq!(noms_attentes(&v), vec![2]);
    // la transaction 2 redemande pendant que sa première demande attend
    let avant = Instant::now();
    let r = tokio::time::timeout(
        Duration::from_secs(1),
        v.acquerir(&cles(&["A"]), t(2), None),
    )
    .await;
    assert!(avant.elapsed() < ms(1), "le refus est immédiat");
    let r = ok(r, "double demande : attente au lieu d'un refus");
    let Err(ErreurTxn::VerrouDejaTenu {
        equipement,
        proprietaire,
    }) = r
    else {
        panic!("VerrouDejaTenu attendu, obtenu {r:?}");
    };
    assert_eq!(equipement, eq("A"));
    assert_eq!(proprietaire, t(2));
    assert_eq!(
        noms_attentes(&v),
        vec![2],
        "la première demande reste seule dans la file"
    );
    drop(g1);
    laisser_courir().await;
    assert!(h2.is_finished(), "la première demande aboutit normalement");
    let g2 = garde_de(h2).await;
    assert_eq!(g2.proprietaire(), t(2));
}

// exigence: NSO-TXN-CONCURRENCE-06
#[tokio::test(start_paused = true)]
async fn verrou_sortie_par_delai_reveille_une_demande_multi_cles() {
    let v = GestionnaireVerrous::nouveau();
    let _g1 = acquerir_vite(&v, &["B"], 1).await;
    let h2 = demander(&v, &["A", "B"], 2, Some(ms(100)));
    laisser_courir().await;
    // T3 veut A et C (C libre) : bloquée seulement par T2 sur A
    let h3 = demander(&v, &["A", "C"], 3, None);
    laisser_courir().await;
    assert!(!h3.is_finished());
    assert_eq!(detenteur(&v, "C"), None);
    tokio::time::advance(ms(101)).await;
    laisser_courir().await;
    assert!(matches!(
        ok(h2.await, "tâche"),
        Err(ErreurTxn::VerrouNonObtenu { .. })
    ));
    assert!(h3.is_finished(), "la sortie de T2 par délai réveille T3");
    let g3 = garde_de(h3).await;
    assert_eq!(g3.cles(), &cles(&["A", "C"]));
}

// exigence: RFC6241-7.5-MUST-1
#[tokio::test(start_paused = true)]
async fn verrou_delai_nomme_celui_qui_est_devant() {
    let v = GestionnaireVerrous::nouveau();
    let _g1 = acquerir_vite(&v, &["A"], 1).await;
    let _h2 = demander(&v, &["A"], 2, None);
    laisser_courir().await;
    let h3 = demander(&v, &["A"], 3, Some(ms(100)));
    laisser_courir().await;
    tokio::time::advance(ms(101)).await;
    laisser_courir().await;
    assert!(h3.is_finished());
    let r = ok(h3.await, "tâche");
    let Err(ErreurTxn::VerrouNonObtenu {
        equipement,
        detenteur: tient,
        devant,
        delai,
    }) = r
    else {
        panic!("VerrouNonObtenu attendu, obtenu {r:?}");
    };
    assert_eq!(equipement, eq("A"));
    assert_eq!(tient, Some(t(1)));
    assert_eq!(devant, Some(t(2)));
    assert_eq!(delai, ms(100));
    assert_eq!(
        noms_attentes(&v),
        vec![2],
        "T3 est sortie de la file, T2 reste"
    );
}

// exigence: RFC6241-7.5-MUST-1
#[tokio::test(start_paused = true)]
async fn verrou_delai_nomme_la_premiere_cle_qui_bloque() {
    let v = GestionnaireVerrous::nouveau();
    let _g1 = acquerir_vite(&v, &["B"], 1).await;
    let _g2 = acquerir_vite(&v, &["C"], 2).await;
    let h = demander(&v, &["A", "B", "C"], 3, Some(ms(100)));
    laisser_courir().await;
    tokio::time::advance(ms(101)).await;
    laisser_courir().await;
    let r = ok(h.await, "tâche");
    let Err(ErreurTxn::VerrouNonObtenu {
        equipement,
        detenteur: tient,
        devant,
        ..
    }) = r
    else {
        panic!("VerrouNonObtenu attendu, obtenu {r:?}");
    };
    assert_eq!(
        equipement,
        eq("B"),
        "A est libre : la première clé qui bloque est B"
    );
    assert_eq!(tient, Some(t(1)));
    assert_eq!(devant, None);
}
