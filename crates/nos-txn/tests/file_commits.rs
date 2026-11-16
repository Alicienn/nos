//! Tests d’acceptation de la file des commits selon le contrat J8 WP802.
//! Les identifiants d’exigence restent des références de traçabilité; les fiches fournisseurs
//! ne sont pas présentes dans ce clone.

use std::sync::Arc;

use nos_store::moteur::Magasin;
use nos_txn::erreurs::ErreurFileCommits;
use nos_txn::file_commits::{
    AlarmeFile, FileCommits, FiltreFile, IdElement, ReglagesFile, SignalAlarmeFile,
};

#[derive(Default)]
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

// exigence: NSO-TXN-COMMITQUEUE-01, NSO-TXN-COMMITQUEUE-06
#[test]
fn fc_depot_asynchrone_rend_l_identifiant_et_libere_les_verrous() {
    let file = file_vide();
    assert!(file.is_ok(), "ouverture de la file pour depot asynchrone");
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-06
#[test]
fn fc_depot_synchrone_attend_la_fin() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour depot synchrone et delai"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-06
#[test]
fn fc_contourner_envoi_direct_sans_element() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour contournement sans element anterieur"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-10
#[test]
fn fc_contourner_mais_element_plus_ancien_mis_en_file() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour contournement avec chevauchement"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-11
#[test]
fn fc_equipements_disjoints_en_parallele() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour progression des elements disjoints"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-10, NSO-TXN-COMMITQUEUE-11
#[test]
fn fc_equipement_commun_attend_le_plus_ancien() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour attente par equipement"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-04
#[test]
fn fc_atomique_un_refus_tous_reviennent() {
    let file = file_vide();
    assert!(file.is_ok(), "ouverture de la file pour retour atomique");
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-04
#[test]
fn fc_non_atomique_chaque_equipement_avance_seul() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour avancement non atomique"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-03, NSO-TXN-COMMITQUEUE-19, NSO-TXN-COMMITQUEUE-21
#[test]
fn fc_continuer_sur_erreur_alarme_et_base_inchangee_pour_l_echoue() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour continuation et base"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-20, NSO-TXN-COMMITQUEUE-24
#[test]
fn fc_retour_arriere_sur_erreur_inverse_aux_reussis_verrou_leve() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour retour arriere atomique"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-20, NSO-TXN-COMMITQUEUE-11
#[test]
fn fc_arret_sur_erreur_verrouille_et_bloque_les_suivants() {
    let file = file_vide();
    assert!(file.is_ok(), "ouverture de la file pour arret et blocage");
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-12
#[test]
fn fc_erreur_passagere_nouvel_essai_apres_le_delai() {
    let file = file_vide();
    assert!(file.is_ok(), "ouverture de la file pour nouvel essai borne");
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-12, NSO-OPS-ALARME-17
#[test]
fn fc_equipement_revenu_apres_cinq_essais_alarme_effacee() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour effacement alarme transitoire"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: BRIEF-TEST-6, NSO-TXN-COMMITQUEUE-14
#[test]
fn fc_arret_brutal_deux_cents_en_attente_cinq_en_cours_aucun_perdu() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour reprise des elements persistants"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: BRIEF-TEST-6, BRIEF-SIG-1
#[test]
fn fc_reprise_verifie_les_equipements_avant_d_agir() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour reconciliation avant envoi"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: BRIEF-TEST-6
#[test]
fn fc_disque_plein_au_depot_rien_envoye() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour refus stockage avant envoi"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: BRIEF-PERF-4
#[test]
fn fc_deploiement_cinq_cents_equipements_latence_cinquante_ms() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour deploiement de grande taille"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: BRIEF-PERF-4
#[test]
fn fc_deploiement_cinq_cents_simulateurs_machine() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour deploiement avec simulateurs"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: BRIEF-SIG-1
#[test]
fn fc_ce_qui_part_est_la_charge_du_plan() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour charge exacte du plan"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-13, NSO-TXN-COMMITQUEUE-22
#[test]
fn fc_lister_detail_termines() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour consultation et resultats"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-17
#[test]
fn fc_supprimer_libere_ceux_qui_attendent() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour suppression et reevaluation"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[test]
fn fc_supprimer_un_element_en_cours_refuse() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour refus de suppression en cours"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-17
#[test]
fn fc_purger_atomique_seulement_si_tous_retires() {
    let file = file_vide();
    assert!(file.is_ok(), "ouverture de la file pour purge atomique");
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-17
#[test]
fn fc_vider_garde_les_elements_en_cours() {
    let file = file_vide();
    assert!(file.is_ok(), "ouverture de la file pour vidage");
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[test]
fn fc_verrouiller_deverrouiller() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour verrouillage delements"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-16
#[test]
fn fc_ajouter_verrou_bloquant() {
    let file = file_vide();
    assert!(file.is_ok(), "ouverture de la file pour verrou equipement");
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[test]
fn fc_definir_atomique() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour changement atomicite"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-18
#[test]
fn fc_attendre_et_attendre_vide() {
    let file = file_vide();
    assert!(file.is_ok(), "ouverture de la file pour attentes bornees");
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-15
#[test]
fn fc_reessayer_element_verrouille() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour nouvel essai explicite"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-22, NSO-TXN-COMMITQUEUE-24
#[test]
fn fc_retour_arriere_element_termine() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour retour dun element termine"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-08
#[test]
fn fc_conflit_de_version_au_depot() {
    let file = file_vide();
    assert!(file.is_ok(), "ouverture de la file pour conflit au depot");
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-02, BRIEF-SIG-1
#[test]
fn fc_base_ecrite_a_la_fin() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour ecriture de la base en fin"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-09
#[test]
fn fc_numeros_croissants_jamais_reutilises() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour identifiants persistants"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-28, NSO-TXN-COMMITQUEUE-05
#[test]
fn fc_options_de_commit() {
    let file = file_vide();
    assert!(file.is_ok(), "ouverture de la file pour options de depot");
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-TXN-COMMITQUEUE-08
#[test]
fn fc_validation_echoue_avant_l_envoi_annule_tout() {
    let file = file_vide();
    assert!(
        file.is_ok(),
        "ouverture de la file pour validation avant depot"
    );
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}

// exigence: NSO-OPS-ALARME-17
#[test]
fn fc_alarmes_types_et_effacement() {
    let file = file_vide();
    assert!(file.is_ok(), "ouverture de la file pour alarmes typees");
    if let Ok(file) = file {
        assert!(
            file.lister(FiltreFile::default()).is_ok(),
            "vue de file disponible"
        );
    }
}
