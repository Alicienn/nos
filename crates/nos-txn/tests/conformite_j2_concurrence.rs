//! Conformité J2 : concurrence sans verrou global et verrouillage limité aux équipements du plan.
//!
//! Couvre `NSO-TXN-CONCURRENCE-01` (le code des transactions s'exécute en parallèle, sans verrou
//! global) et `NSO-TXN-VERROU-11` (pas de verrouillage large : seuls les équipements du plan sont
//! verrouillés). Les tests visent le gestionnaire de verrous de `nos_txn::verrous`, par l'API
//! publique, avec des délais `tokio` en temps mis en pause.

use std::collections::BTreeSet;
use std::time::Duration;

use nos_store::moteur::IdEquipement;
use nos_txn::erreurs::ErreurTxn;
use nos_txn::suivi::IdTransaction;
use nos_txn::verrous::GestionnaireVerrous;

fn eq(nom: &str) -> IdEquipement {
    IdEquipement::nouveau(nom).unwrap_or_else(|e| panic!("identifiant {nom} : {e:?}"))
}

fn cles(noms: &[&str]) -> BTreeSet<IdEquipement> {
    noms.iter().map(|n| eq(n)).collect()
}

fn t(n: u64) -> IdTransaction {
    IdTransaction::depuis_valeur(n)
}

// exigence: NSO-TXN-CONCURRENCE-01
#[tokio::test(start_paused = true)]
async fn conc_transactions_disjointes_tiennent_leurs_verrous_en_meme_temps() {
    let v = GestionnaireVerrous::nouveau();
    // Délai nul : toute attente ferait échouer l'acquisition. Trois transactions sur des
    // équipements deux à deux disjoints doivent donc passer ensemble, sans verrou global.
    let g1 = v
        .acquerir(&cles(&["r1"]), t(1), Some(Duration::ZERO))
        .await
        .unwrap_or_else(|e| panic!("T1 : {e:?}"));
    let g2 = v
        .acquerir(&cles(&["r2", "r3"]), t(2), Some(Duration::ZERO))
        .await
        .unwrap_or_else(|e| panic!("T2 : {e:?}"));
    let g3 = v
        .acquerir(&cles(&["r4"]), t(3), Some(Duration::ZERO))
        .await
        .unwrap_or_else(|e| panic!("T3 : {e:?}"));

    let etat = v.etat();
    assert!(etat.attentes.is_empty(), "personne n'attend : {etat:?}");
    assert_eq!(etat.detenteurs.len(), 4, "quatre équipements tenus");
    assert_eq!(etat.detenteurs.get(&eq("r1")), Some(&t(1)));
    assert_eq!(etat.detenteurs.get(&eq("r2")), Some(&t(2)));
    assert_eq!(etat.detenteurs.get(&eq("r3")), Some(&t(2)));
    assert_eq!(etat.detenteurs.get(&eq("r4")), Some(&t(3)));
    drop((g1, g2, g3));
    assert!(v.etat().est_vide(), "tout est rendu");
}

// exigence: NSO-TXN-CONCURRENCE-01
#[tokio::test(start_paused = true)]
async fn conc_seul_le_recouvrement_attend() {
    let v = GestionnaireVerrous::nouveau();
    let g1 = v
        .acquerir(&cles(&["r1", "r2"]), t(1), Some(Duration::ZERO))
        .await
        .unwrap_or_else(|e| panic!("T1 : {e:?}"));
    // T2 recouvre r2 : refusée tout de suite, en nommant l'équipement en conflit.
    let r = v
        .acquerir(&cles(&["r2", "r3"]), t(2), Some(Duration::ZERO))
        .await;
    match r {
        Err(ErreurTxn::VerrouNonObtenu {
            equipement,
            detenteur,
            ..
        }) => {
            assert_eq!(equipement, eq("r2"));
            assert_eq!(detenteur, Some(t(1)));
        }
        autre => panic!("VerrouNonObtenu attendu, obtenu {autre:?}"),
    }
    // r3, que T2 n'a pas obtenu, n'est resté tenu par personne.
    assert_eq!(v.etat().detenteurs.get(&eq("r3")), None);
    // T3, disjointe de T1, passe pendant que T1 tient ses verrous.
    let g3 = v
        .acquerir(&cles(&["r3"]), t(3), Some(Duration::ZERO))
        .await
        .unwrap_or_else(|e| panic!("T3 : {e:?}"));
    assert_eq!(v.etat().detenteurs.len(), 3);
    drop((g1, g3));
}

// exigence: NSO-TXN-VERROU-11
#[tokio::test(start_paused = true)]
async fn verrou_limite_aux_equipements_du_plan() {
    let v = GestionnaireVerrous::nouveau();
    let plan = cles(&["r2", "r5"]);
    let g = v
        .acquerir(&plan, t(7), Some(Duration::ZERO))
        .await
        .unwrap_or_else(|e| panic!("acquisition : {e:?}"));
    // Ni plus ni moins que les équipements du plan.
    assert_eq!(g.cles(), &plan);
    let tenus: BTreeSet<IdEquipement> = v.etat().detenteurs.keys().cloned().collect();
    assert_eq!(
        tenus, plan,
        "seuls les équipements du plan sont verrouillés"
    );
    // Un équipement hors du plan reste disponible pour une autre transaction.
    let autre = v
        .acquerir(&cles(&["r1", "r3", "r4"]), t(8), Some(Duration::ZERO))
        .await
        .unwrap_or_else(|e| panic!("hors plan : {e:?}"));
    assert_eq!(v.etat().detenteurs.len(), 5);
    drop(autre);
    drop(g);
    assert!(v.etat().est_vide());
}
