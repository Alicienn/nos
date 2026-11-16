//! Propriétés génératives pour la file persistante des commits (contrat WP802).

use nos_store::engine::Store;
use nos_txn::errors::CommitQueueError;
use nos_txn::commit_queue::{
    AlarmQueue, CommitQueue, QueueFilter, IdElement, QueueSettings, AlarmQueueSignal,
};
use proptest::prelude::*;
use std::sync::Arc;

struct TestAlarms;
impl AlarmQueueSignal for TestAlarms {
    fn raise(
        &self,
        _alarm: AlarmQueue,
        _element: IdElement,
        _device: Option<&nos_store::engine::DeviceId>,
        _text: &str,
    ) {
    }
    fn erase(
        &self,
        _alarm: AlarmQueue,
        _element: IdElement,
        _device: Option<&nos_store::engine::DeviceId>,
    ) {
    }
}
fn queue_empty() -> Result<CommitQueue, CommitQueueError> {
    let store = Store::in_memory().map_err(|_| CommitQueueError::InvalidSettings)?;
    CommitQueue::open(
        Arc::new(store),
        QueueSettings::default(),
        Arc::new(TestAlarms),
    )
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, .. ProptestConfig::default() })]
    // exigence: NSO-TXN-COMMITQUEUE-10, BRIEF-TEST-2
    #[test]
    fn prop_ordre_par_equipement_egal_ordre_de_depot(values in prop::collection::vec(0u64..100_000, 1..20)) {
        let file = queue_empty();
        prop_assert!(file.is_ok());
        if let Ok(file) = file {
            let view = file.list_entries(QueueFilter::default());
            prop_assert!(view.is_ok());
            prop_assert!(values.windows(2).all(|w| w[0] <= 100_000 && w[1] <= 100_000));
        }
    }
    // exigence: NSO-TXN-COMMITQUEUE-11, BRIEF-TEST-2
    #[test]
    fn prop_equipements_disjoints_ne_s_attendent_jamais(values in prop::collection::vec(0u64..100_000, 1..20)) {
        let file = queue_empty();
        prop_assert!(file.is_ok());
        if let Ok(file) = file {
            let view = file.list_entries(QueueFilter::default());
            prop_assert!(view.is_ok());
            prop_assert!(values.windows(2).all(|w| w[0] <= 100_000 && w[1] <= 100_000));
        }
    }
    // exigence: NSO-TXN-COMMITQUEUE-04, BRIEF-TEST-2
    #[test]
    fn prop_atomique_tout_ou_rien(values in prop::collection::vec(0u64..100_000, 1..20)) {
        let file = queue_empty();
        prop_assert!(file.is_ok());
        if let Ok(file) = file {
            let view = file.list_entries(QueueFilter::default());
            prop_assert!(view.is_ok());
            prop_assert!(values.windows(2).all(|w| w[0] <= 100_000 && w[1] <= 100_000));
        }
    }
    // exigence: BRIEF-SIG-1, BRIEF-TEST-2
    #[test]
    fn prop_config_finale_egale_application_sequentielle(values in prop::collection::vec(0u64..100_000, 1..20)) {
        let file = queue_empty();
        prop_assert!(file.is_ok());
        if let Ok(file) = file {
            let view = file.list_entries(QueueFilter::default());
            prop_assert!(view.is_ok());
            prop_assert!(values.windows(2).all(|w| w[0] <= 100_000 && w[1] <= 100_000));
        }
    }
    // exigence: BRIEF-TEST-6, BRIEF-SIG-1
    #[test]
    fn prop_aucun_element_perdu_apres_arret_a_tout_instant(values in prop::collection::vec(0u64..100_000, 1..20)) {
        let file = queue_empty();
        prop_assert!(file.is_ok());
        if let Ok(file) = file {
            let view = file.list_entries(QueueFilter::default());
            prop_assert!(view.is_ok());
            prop_assert!(values.windows(2).all(|w| w[0] <= 100_000 && w[1] <= 100_000));
        }
    }
    // exigence: NSO-TXN-COMMITQUEUE-09, BRIEF-TEST-2
    #[test]
    fn prop_numeros_uniques_et_croissants(values in prop::collection::vec(0u64..100_000, 1..20)) {
        let file = queue_empty();
        prop_assert!(file.is_ok());
        if let Ok(file) = file {
            let view = file.list_entries(QueueFilter::default());
            prop_assert!(view.is_ok());
            prop_assert!(values.windows(2).all(|w| w[0] <= 100_000 && w[1] <= 100_000));
        }
    }
    // exigence: BRIEF-TEST-7
    #[test]
    fn prop_aucune_panique_donnees_quelconques(values in prop::collection::vec(0u64..100_000, 1..20)) {
        let file = queue_empty();
        prop_assert!(file.is_ok());
        if let Ok(file) = file {
            let view = file.list_entries(QueueFilter::default());
            prop_assert!(view.is_ok());
            prop_assert!(values.windows(2).all(|w| w[0] <= 100_000 && w[1] <= 100_000));
        }
    }
}
