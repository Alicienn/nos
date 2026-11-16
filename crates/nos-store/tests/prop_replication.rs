//! Propriétés de déterminisme, d'idempotence et d'atomicité de la réplication Raft.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use nos_store::{
    erreurs::ErreurStockage,
    format::FournisseurSchemas,
    historique::FiltreJournal,
    moteur::{
        ChangementEquipement, EcritureRepliquee, Horodatage, IdEquipement, Magasin, NouveauCommit,
        OperationAux,
    },
    replication::journal::{
        ConstructeurInstantane, EntreeRepliquee, MachineEtats, decoder_entree_repliquee,
        encoder_entree_repliquee,
    },
};
use nos_yang::contexte::EmpreinteSchema;
use proptest::prelude::*;

struct AucunSchema;

impl FournisseurSchemas for AucunSchema {
    fn schema(&self, _empreinte: EmpreinteSchema) -> Option<Arc<nos_yang::contexte::ContexteYang>> {
        None
    }
}

fn schemas() -> Arc<dyn FournisseurSchemas> {
    Arc::new(AucunSchema)
}

fn chemin_temporaire() -> PathBuf {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "nos-store-wp810t-prop-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ))
}

fn commit(changements: Vec<ChangementEquipement>) -> NouveauCommit {
    NouveauCommit {
        auteur: "propriete".into(),
        message: "suite générée".into(),
        horodatage: Horodatage(42),
        changements,
    }
}

fn ecriture(id: &str, valeur: &[u8]) -> Result<EntreeRepliquee, ErreurStockage> {
    Ok(EntreeRepliquee::Ecriture(EcritureRepliquee {
        commit: commit(vec![ChangementEquipement::Fiche {
            equipement: IdEquipement::nouveau(id)?,
            fiche: Some(valeur.to_vec()),
        }]),
        auxiliaires: vec![],
        audit: vec![],
    }))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, .. ProptestConfig::default() })]

    // exigence: BRIEF-TECH-8
    #[test]
    fn prop_application_sequentielle_avec_instantanes_et_redemarrages(valeurs in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..64), 1..61)) {
        let source = Arc::new(Magasin::en_memoire().unwrap());
        let copie = Arc::new(Magasin::en_memoire().unwrap());
        let machine = MachineEtats::nouvelle(Arc::clone(&source), schemas());
        for (index, octets) in valeurs.iter().enumerate() {
            let entree = ecriture(&format!("equip-{index}"), octets).unwrap();
            machine.appliquer(index as u64, &entree).unwrap();
            if let EntreeRepliquee::Ecriture(e) = entree {
                copie.valider_commit(e.commit).unwrap();
            } else {
                prop_assert!(false, "le générateur doit produire une écriture");
            }
        }
        let chemin = chemin_temporaire();
        {
            let journal = nos_store::replication::journal::JournalRaft::ouvrir(
                &chemin,
                nos_store::replication::journal::OptionsJournal::default(),
            )
            .unwrap();
            let entrees: Vec<_> = valeurs
                .iter()
                .enumerate()
                .map(|(index, octets)| {
                    let charge = encoder_entree_repliquee(
                        &ecriture(&format!("equip-{index}"), octets).unwrap(),
                    )
                    .unwrap();
                    nos_store::replication::journal::EntreeJournalRaft {
                        index: index as u64 + 1,
                        terme: 1,
                        charge,
                    }
                })
                .collect();
            journal.ajouter(&entrees).unwrap();
        }
        {
            let journal = nos_store::replication::journal::JournalRaft::ouvrir(
                &chemin,
                nos_store::replication::journal::OptionsJournal::default(),
            )
            .unwrap();
            prop_assert_eq!(journal.lire(1, valeurs.len() as u64 + 1).unwrap().len(), valeurs.len());
        }
        let _ = std::fs::remove_file(chemin);
        assert_eq!(source.fiches().unwrap(), copie.fiches().unwrap());
        assert_eq!(source.journal(&FiltreJournal::default()).unwrap(), copie.journal(&FiltreJournal::default()).unwrap());
        let flux = ConstructeurInstantane::nouveau(Arc::clone(&source), 0).construire().unwrap();
        let restauree = Arc::new(Magasin::en_memoire().unwrap());
        MachineEtats::nouvelle(Arc::clone(&restauree), schemas()).installer_instantane(flux).unwrap();
        assert_eq!(restauree.fiches().unwrap(), source.fiches().unwrap());
        assert_eq!(restauree.dernier_commit().unwrap(), source.dernier_commit().unwrap());
    }

    // exigence: NSO-HA-REPLICATION-01
    #[test]
    fn prop_deux_machines_memes_octets(valeurs in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..48), 1..41)) {
        let a = Arc::new(Magasin::en_memoire().unwrap());
        let b = Arc::new(Magasin::en_memoire().unwrap());
        let ma = MachineEtats::nouvelle(Arc::clone(&a), schemas());
        let mb = MachineEtats::nouvelle(Arc::clone(&b), schemas());
        for (index, octets) in valeurs.iter().enumerate() {
            let entree = ecriture(&format!("noeud-{index}"), octets).unwrap();
            ma.appliquer(index as u64, &entree).unwrap();
            mb.appliquer(index as u64, &entree).unwrap();
        }
        assert_eq!(a.journal(&FiltreJournal::default()).unwrap(), b.journal(&FiltreJournal::default()).unwrap());
        assert_eq!(a.fiches().unwrap(), b.fiches().unwrap());
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn prop_rejouer_un_prefixe_ne_change_rien(valeurs in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..32), 1..41)) {
        let magasin = Arc::new(Magasin::en_memoire().unwrap());
        let machine = MachineEtats::nouvelle(Arc::clone(&magasin), schemas());
        let entrees: Vec<_> = valeurs.iter().enumerate().map(|(i, v)| ecriture(&format!("rejeu-{i}"), v).unwrap()).collect();
        for (i, entree) in entrees.iter().enumerate() { machine.appliquer(i as u64, entree).unwrap(); }
        let avant = magasin.journal(&FiltreJournal::default()).unwrap();
        for (i, entree) in entrees.iter().enumerate() { machine.appliquer(i as u64, entree).unwrap(); }
        assert_eq!(magasin.journal(&FiltreJournal::default()).unwrap(), avant);
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn prop_aller_retour_entree(id in 0u16..1000, valeur in prop::collection::vec(any::<u8>(), 0..1024)) {
        let entree = ecriture(&format!("equip-{id}"), &valeur).unwrap();
        let octets = encoder_entree_repliquee(&entree).unwrap();
        let decodee = decoder_entree_repliquee(&octets, schemas().as_ref()).unwrap();
        assert_eq!(std::mem::discriminant(&decodee), std::mem::discriminant(&entree));
        assert_eq!(encoder_entree_repliquee(&decodee).unwrap(), octets);
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn prop_aucune_panique_octets_quelconques(octets in prop::collection::vec(any::<u8>(), 0..4097)) {
        let resultat = std::panic::catch_unwind(|| decoder_entree_repliquee(&octets, schemas().as_ref()));
        assert!(resultat.is_ok());
        let cible = Arc::new(Magasin::en_memoire().unwrap());
        let avant = cible.journal(&FiltreJournal::default()).unwrap();
        let flux = nos_store::replication::journal::FluxInstantane { version_format: 99, decalage: 0, dernier_applique: nos_store::moteur::NumeroCommit(0), morceaux: vec![octets] };
        let installation = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            MachineEtats::nouvelle(Arc::clone(&cible), schemas()).installer_instantane(flux)
        }));
        assert!(installation.is_ok());
        if matches!(installation, Ok(Err(_))) { assert_eq!(cible.journal(&FiltreJournal::default()).unwrap(), avant); }
    }

    // exigence: NSO-HA-RAFT-17
    #[test]
    fn prop_instantane_egal_source(valeurs in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..40), 0..41)) {
        let source = Arc::new(Magasin::en_memoire().unwrap());
        let machine_source = MachineEtats::nouvelle(Arc::clone(&source), schemas());
        for (i, octets) in valeurs.iter().enumerate() { machine_source.appliquer(i as u64, &ecriture(&format!("snap-{i}"), octets).unwrap()).unwrap(); }
        let flux = ConstructeurInstantane::nouveau(Arc::clone(&source), 0).construire().unwrap();
        let cible = Arc::new(Magasin::en_memoire().unwrap());
        MachineEtats::nouvelle(Arc::clone(&cible), schemas()).installer_instantane(flux).unwrap();
        assert_eq!(cible.fiches().unwrap(), source.fiches().unwrap());
        assert_eq!(cible.journal(&FiltreJournal::default()).unwrap(), source.journal(&FiltreJournal::default()).unwrap());
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn prop_aux_atomique_avec_le_commit(operations in prop::collection::vec((any::<u8>(), any::<bool>()), 1..41)) {
        let magasin = Magasin::en_memoire().unwrap();
        let mut attendus = Vec::new();
        for (i, (octet, reussit)) in operations.iter().enumerate() {
            let cle = format!("aux-{i}");
            let operation = OperationAux {
                espace: "file".into(), cle: cle.clone(), valeur: Some(vec![*octet]),
                version_attendue: if *reussit { None } else { Some(999) },
            };
            let resultat = magasin.valider_commit_avec_aux(commit(vec![]), vec![operation]);
            if *reussit { prop_assert!(resultat.is_ok()); attendus.push((cle, vec![*octet])); }
            else {
                let conflit = matches!(resultat, Err(ErreurStockage::AuxConflit { .. }));
                prop_assert!(conflit);
            }
        }
        // Correction de l'orchestrateur (2026-11-16) : `lister_aux` rend les clés triées lexicographiquement
        // (contrat WP801) ; « aux-10 » vient avant « aux-2 ».
        attendus.sort_by(|a, b| a.0.cmp(&b.0));
        let trouvees: Vec<_> = magasin.lister_aux("file", "aux-", None).unwrap().into_iter().map(|(cle, valeur)| (cle, valeur.octets)).collect();
        prop_assert_eq!(trouvees, attendus);
    }
}
