//! Propriétés (`proptest`, WP214T) des verrous fins : équipements disjoints jamais bloqués,
//! exclusion mutuelle, absence d'interblocage et de famine, état vide au repos.
//!
//! Runtime `tokio` **multi-fil** (un par cas). « Tenir un temps borné » = rendre la main quelques
//! fois (`yield_now`) : aucune horloge réelle n'est lue pour tenir un verrou. Les bornes de temps
//! (`timeout`) ne servent qu'à transformer un interblocage en échec du test.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use nos_store::moteur::IdEquipement;
use nos_txn::erreurs::ErreurTxn;
use nos_txn::suivi::IdTransaction;
use nos_txn::verrous::GestionnaireVerrous;
use proptest::prelude::*;
use proptest::test_runner::TestCaseError;

const NB_CLES: usize = 5;
const BORNE: Duration = Duration::from_secs(10);

fn echec<E: std::fmt::Debug>(e: E) -> TestCaseError {
    TestCaseError::fail(format!("{e:?}"))
}

fn runtime() -> Result<tokio::runtime::Runtime, TestCaseError> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_time()
        .build()
        .map_err(echec)
}

fn cle(i: usize) -> Result<IdEquipement, TestCaseError> {
    IdEquipement::nouveau(&format!("k{i}")).map_err(echec)
}

/// Indices des clés décrites par un masque de bits (bit `i` : clé `ki`).
fn indices(masque: u8) -> Vec<usize> {
    (0..NB_CLES).filter(|i| masque & (1 << i) != 0).collect()
}

/// Ensemble de clés décrit par un masque de bits.
fn ensemble(masque: u8) -> Result<BTreeSet<IdEquipement>, TestCaseError> {
    indices(masque).into_iter().map(cle).collect()
}

fn t(n: u64) -> IdTransaction {
    IdTransaction::depuis_valeur(n)
}

async fn tenir(yields: usize) {
    for _ in 0..yields {
        tokio::task::yield_now().await;
    }
}

/// Une tâche : acquiert `cles` (sans délai), vérifie l'exclusion sur `compteurs`, tient `yields`
/// tours, libère.
fn tache_exclusion(
    v: GestionnaireVerrous,
    cles: BTreeSet<IdEquipement>,
    idx: Vec<usize>,
    id: u64,
    yields: usize,
    compteurs: Arc<Vec<AtomicUsize>>,
    violation: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<Result<(), ErreurTxn>> {
    tokio::spawn(async move {
        let garde = v.acquerir(&cles, t(id), None).await?;
        for i in &idx {
            if compteurs[*i].fetch_add(1, Ordering::SeqCst) != 0 {
                violation.store(true, Ordering::SeqCst);
            }
        }
        tenir(yields).await;
        for i in &idx {
            compteurs[*i].fetch_sub(1, Ordering::SeqCst);
        }
        drop(garde);
        Ok(())
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, max_shrink_iters: 16, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, NSO-TXN-CONCURRENCE-06
    #[test]
    fn prop_equipements_differents_ne_se_bloquent_jamais(
        affectation in proptest::collection::vec(0u8..3, 1..=NB_CLES),
    ) {
        // clé i : 0 = aucune, 1 = E1, 2 = E2 (disjoints par construction)
        let mut m1 = 0u8;
        let mut m2 = 0u8;
        for (i, a) in affectation.iter().enumerate() {
            if *a == 1 { m1 |= 1 << i; }
            if *a == 2 { m2 |= 1 << i; }
        }
        let e1 = ensemble(m1)?;
        let e2 = ensemble(m2)?;
        let rt = runtime()?;
        let v = GestionnaireVerrous::nouveau();
        let resultat = rt.block_on(async {
            let g1 = v.acquerir(&e1, t(1), Some(Duration::ZERO)).await.map_err(echec)?;
            // T1 tient E1 jusqu'à la fin du test : T2 doit obtenir E2 sans attendre un instant
            let g2 = tokio::time::timeout(BORNE, v.acquerir(&e2, t(2), Some(Duration::ZERO)))
                .await
                .map_err(echec)?
                .map_err(echec)?;
            Ok::<_, TestCaseError>((g1, g2))
        });
        let (g1, g2) = resultat?;
        prop_assert_eq!(g1.cles(), &e1);
        prop_assert_eq!(g2.cles(), &e2);
        prop_assert_eq!(v.etat().detenteurs.len(), e1.len() + e2.len());
    }

    // exigence: RFC6241-7.5-MUST-1, BRIEF-TEST-2
    #[test]
    fn prop_exclusion_mutuelle(
        taches in proptest::collection::vec((0u8..32, 0usize..4), 2..=12),
    ) {
        let rt = runtime()?;
        let v = GestionnaireVerrous::nouveau();
        let compteurs: Arc<Vec<AtomicUsize>> =
            Arc::new((0..NB_CLES).map(|_| AtomicUsize::new(0)).collect());
        let violation = Arc::new(AtomicBool::new(false));
        let sorties = rt.block_on(async {
            let mut hs = Vec::new();
            for (n, (masque, yields)) in taches.iter().enumerate() {
                hs.push(tache_exclusion(
                    v.clone(),
                    ensemble(*masque)?,
                    indices(*masque),
                    n as u64 + 1,
                    *yields,
                    compteurs.clone(),
                    violation.clone(),
                ));
            }
            let mut sorties = Vec::new();
            for h in hs {
                sorties.push(tokio::time::timeout(BORNE, h).await);
            }
            Ok::<_, TestCaseError>(sorties)
        })?;
        for s in sorties {
            s.map_err(echec)?.map_err(echec)?.map_err(echec)?;
        }
        prop_assert!(!violation.load(Ordering::SeqCst), "une clé a eu deux détenteurs");
        for c in compteurs.iter() {
            prop_assert_eq!(c.load(Ordering::SeqCst), 0);
        }
    }

    // exigence: BRIEF-TEST-2, BRIEF-TEST-6
    #[test]
    fn prop_pas_d_interblocage(
        taches in proptest::collection::vec((0u8..32, 0usize..4, 0u8..32), 2..=12),
    ) {
        // chaque tâche prend un premier ensemble puis, après l'avoir rendu, un second
        let rt = runtime()?;
        let v = GestionnaireVerrous::nouveau();
        let sorties = rt.block_on(async {
            let mut hs = Vec::new();
            for (n, (m1, yields, m2)) in taches.iter().enumerate() {
                let v = v.clone();
                let c1 = ensemble(*m1)?;
                let c2 = ensemble(*m2)?;
                let (y, id) = (*yields, n as u64 + 1);
                hs.push(tokio::spawn(async move {
                    let g = v.acquerir(&c1, t(id), None).await?;
                    tenir(y).await;
                    drop(g);
                    let g = v.acquerir(&c2, t(id + 100), None).await?;
                    tenir(y).await;
                    drop(g);
                    Ok::<(), ErreurTxn>(())
                }));
            }
            let mut sorties = Vec::new();
            for h in hs {
                sorties.push(tokio::time::timeout(BORNE, h).await);
            }
            Ok::<_, TestCaseError>(sorties)
        })?;
        for s in sorties {
            s.map_err(|_| TestCaseError::fail("interblocage : borne de temps dépassée"))?
                .map_err(echec)?
                .map_err(echec)?;
        }
        prop_assert!(v.etat().est_vide());
    }

    // exigence: BRIEF-TEST-2, BRIEF-TEST-6
    #[test]
    fn prop_pas_de_famine(
        attendue in 1u8..32,
        flux in proptest::collection::vec((0u8..32, 0usize..4, 1usize..4), 0..=10),
        tenue in 0usize..6,
    ) {
        let rt = runtime()?;
        let v = GestionnaireVerrous::nouveau();
        let (rw, sorties) = rt.block_on(async {
            let s = ensemble(attendue)?;
            // un détenteur tient tout S ; la tâche attendue W se met en file derrière lui
            let h0 = v.acquerir(&s, t(1), Some(Duration::ZERO)).await.map_err(echec)?;
            let vw = v.clone();
            let w = tokio::spawn(async move {
                let g = vw.acquerir(&s, t(2), None).await?;
                tenir(1).await;
                drop(g);
                Ok::<(), ErreurTxn>(())
            });
            // attendre que W soit dans la file avant le flux (elle est « plus ancienne »)
            let debut = tokio::time::timeout(BORNE, async {
                while v.etat().attentes.is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            debut.map_err(|_| TestCaseError::fail("W n'est jamais entrée dans la file"))?;
            // flux de demandes plus récentes, qui se répètent
            let mut hs = Vec::new();
            for (n, (masque, yields, tours)) in flux.iter().enumerate() {
                let v = v.clone();
                let c = ensemble(*masque)?;
                let (y, tr, id) = (*yields, *tours, 10 + 10 * n as u64);
                hs.push(tokio::spawn(async move {
                    for k in 0..tr {
                        let g = v.acquerir(&c, t(id + k as u64), None).await?;
                        tenir(y).await;
                        drop(g);
                    }
                    Ok::<(), ErreurTxn>(())
                }));
            }
            tenir(tenue).await;
            drop(h0);
            let rw = tokio::time::timeout(BORNE, w).await;
            let mut sorties = Vec::new();
            for h in hs {
                sorties.push(tokio::time::timeout(BORNE, h).await);
            }
            Ok::<_, TestCaseError>((rw, sorties))
        })?;
        rw.map_err(|_| TestCaseError::fail("famine : W n'a jamais obtenu ses clés"))?
            .map_err(echec)?
            .map_err(echec)?;
        for s in sorties {
            s.map_err(|_| TestCaseError::fail("flux bloqué"))?
                .map_err(echec)?
                .map_err(echec)?;
        }
        prop_assert!(v.etat().est_vide());
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_etat_vide_au_repos(
        taches in proptest::collection::vec(
            (0u8..32, 0usize..4, proptest::option::of(0usize..6)),
            1..=12,
        ),
    ) {
        // certaines tâches sont annulées après un nombre quelconque de tours
        let rt = runtime()?;
        let v = GestionnaireVerrous::nouveau();
        rt.block_on(async {
            let mut hs = Vec::new();
            for (n, (masque, yields, annulation)) in taches.iter().enumerate() {
                let v = v.clone();
                let c = ensemble(*masque)?;
                let (y, id) = (*yields, n as u64 + 1);
                let h = tokio::spawn(async move {
                    let g = v.acquerir(&c, t(id), None).await?;
                    tenir(y).await;
                    drop(g);
                    Ok::<(), ErreurTxn>(())
                });
                hs.push((h, *annulation));
            }
            for (h, annulation) in hs {
                if let Some(tours) = annulation {
                    tenir(tours).await;
                    h.abort();
                    // annulée ou déjà finie : les deux sont permis
                    let _ = tokio::time::timeout(BORNE, h)
                        .await
                        .map_err(|_| TestCaseError::fail("tâche bloquée"))?;
                } else {
                    let r = tokio::time::timeout(BORNE, h)
                        .await
                        .map_err(|_| TestCaseError::fail("tâche bloquée"))?;
                    r.map_err(echec)?.map_err(echec)?;
                }
            }
            Ok::<_, TestCaseError>(())
        })?;
        prop_assert!(v.etat().est_vide(), "{:?}", v.etat());
    }
}
