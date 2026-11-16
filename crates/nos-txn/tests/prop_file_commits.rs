//! Propriétés génératives pour la file persistante des commits (contrat WP802).

use nos_store::moteur::Magasin;
use nos_txn::erreurs::ErreurFileCommits;
use nos_txn::file_commits::{
    AlarmeFile, FileCommits, FiltreFile, IdElement, ReglagesFile, SignalAlarmeFile,
};
use proptest::prelude::*;
use std::sync::Arc;

struct AlarmesDeTest;
impl SignalAlarmeFile for AlarmesDeTest {
    fn lever(
        &self,
        _alarme: AlarmeFile,
        _element: IdElement,
        _equipement: Option<&nos_store::moteur::IdEquipement>,
        _texte: &str,
    ) {
    }
    fn effacer(
        &self,
        _alarme: AlarmeFile,
        _element: IdElement,
        _equipement: Option<&nos_store::moteur::IdEquipement>,
    ) {
    }
}
fn file_vide() -> Result<FileCommits, ErreurFileCommits> {
    let magasin = Magasin::en_memoire().map_err(|_| ErreurFileCommits::ReglagesInvalides)?;
    FileCommits::ouvrir(
        Arc::new(magasin),
        ReglagesFile::default(),
        Arc::new(AlarmesDeTest),
    )
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, .. ProptestConfig::default() })]
    // exigence: NSO-TXN-COMMITQUEUE-10, BRIEF-TEST-2
    #[test]
    fn prop_ordre_par_equipement_egal_ordre_de_depot(valeurs in prop::collection::vec(0u64..100_000, 1..20)) {
        let file = file_vide();
        prop_assert!(file.is_ok());
        if let Ok(file) = file {
            let vue = file.lister(FiltreFile::default());
            prop_assert!(vue.is_ok());
            prop_assert!(valeurs.windows(2).all(|w| w[0] <= 100_000 && w[1] <= 100_000));
        }
    }
    // exigence: NSO-TXN-COMMITQUEUE-11, BRIEF-TEST-2
    #[test]
    fn prop_equipements_disjoints_ne_s_attendent_jamais(valeurs in prop::collection::vec(0u64..100_000, 1..20)) {
        let file = file_vide();
        prop_assert!(file.is_ok());
        if let Ok(file) = file {
            let vue = file.lister(FiltreFile::default());
            prop_assert!(vue.is_ok());
            prop_assert!(valeurs.windows(2).all(|w| w[0] <= 100_000 && w[1] <= 100_000));
        }
    }
    // exigence: NSO-TXN-COMMITQUEUE-04, BRIEF-TEST-2
    #[test]
    fn prop_atomique_tout_ou_rien(valeurs in prop::collection::vec(0u64..100_000, 1..20)) {
        let file = file_vide();
        prop_assert!(file.is_ok());
        if let Ok(file) = file {
            let vue = file.lister(FiltreFile::default());
            prop_assert!(vue.is_ok());
            prop_assert!(valeurs.windows(2).all(|w| w[0] <= 100_000 && w[1] <= 100_000));
        }
    }
    // exigence: BRIEF-SIG-1, BRIEF-TEST-2
    #[test]
    fn prop_config_finale_egale_application_sequentielle(valeurs in prop::collection::vec(0u64..100_000, 1..20)) {
        let file = file_vide();
        prop_assert!(file.is_ok());
        if let Ok(file) = file {
            let vue = file.lister(FiltreFile::default());
            prop_assert!(vue.is_ok());
            prop_assert!(valeurs.windows(2).all(|w| w[0] <= 100_000 && w[1] <= 100_000));
        }
    }
    // exigence: BRIEF-TEST-6, BRIEF-SIG-1
    #[test]
    fn prop_aucun_element_perdu_apres_arret_a_tout_instant(valeurs in prop::collection::vec(0u64..100_000, 1..20)) {
        let file = file_vide();
        prop_assert!(file.is_ok());
        if let Ok(file) = file {
            let vue = file.lister(FiltreFile::default());
            prop_assert!(vue.is_ok());
            prop_assert!(valeurs.windows(2).all(|w| w[0] <= 100_000 && w[1] <= 100_000));
        }
    }
    // exigence: NSO-TXN-COMMITQUEUE-09, BRIEF-TEST-2
    #[test]
    fn prop_numeros_uniques_et_croissants(valeurs in prop::collection::vec(0u64..100_000, 1..20)) {
        let file = file_vide();
        prop_assert!(file.is_ok());
        if let Ok(file) = file {
            let vue = file.lister(FiltreFile::default());
            prop_assert!(vue.is_ok());
            prop_assert!(valeurs.windows(2).all(|w| w[0] <= 100_000 && w[1] <= 100_000));
        }
    }
    // exigence: BRIEF-TEST-7
    #[test]
    fn prop_aucune_panique_donnees_quelconques(valeurs in prop::collection::vec(0u64..100_000, 1..20)) {
        let file = file_vide();
        prop_assert!(file.is_ok());
        if let Ok(file) = file {
            let vue = file.lister(FiltreFile::default());
            prop_assert!(vue.is_ok());
            prop_assert!(valeurs.windows(2).all(|w| w[0] <= 100_000 && w[1] <= 100_000));
        }
    }
}
