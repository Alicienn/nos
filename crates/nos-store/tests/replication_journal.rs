//! Tests verrouillés du journal Raft, de son application et des instantanés.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use nos_store::{
    erreurs::ErreurStockage,
    format::{FournisseurSchemas, VERSION_FORMAT},
    historique::FiltreJournal,
    moteur::{
        ChangementEquipement, EcritureRepliquee, Horodatage, IdEquipement, Magasin, NouveauCommit,
        NumeroCommit, OperationAux, PasserelleEcriture, ResultatApplication, ValeurAux,
    },
    replication::journal::{
        ConstructeurInstantane, EntreeJournalRaft, EntreeRepliquee, JournalRaft, MachineEtats,
        OptionsJournal, VotePersistant, decoder_entree_repliquee, encoder_entree_repliquee,
    },
};
use nos_yang::contexte::EmpreinteSchema;

struct AucunSchema;

impl FournisseurSchemas for AucunSchema {
    fn schema(&self, _empreinte: EmpreinteSchema) -> Option<Arc<nos_yang::contexte::ContexteYang>> {
        None
    }
}

fn schemas() -> Arc<dyn FournisseurSchemas> {
    Arc::new(AucunSchema)
}

fn commit(changements: Vec<ChangementEquipement>) -> NouveauCommit {
    NouveauCommit {
        auteur: "testeur".into(),
        message: "changement de test".into(),
        horodatage: Horodatage(123),
        changements,
    }
}

fn fiche(id: &str, octets: &[u8]) -> Result<EntreeRepliquee, ErreurStockage> {
    Ok(EntreeRepliquee::Ecriture(EcritureRepliquee {
        commit: commit(vec![ChangementEquipement::Fiche {
            equipement: IdEquipement::nouveau(id)?,
            fiche: Some(octets.to_vec()),
        }]),
        auxiliaires: Vec::new(),
        audit: Vec::new(),
    }))
}

fn entree(index: u64, terme: u64, charge: &[u8]) -> EntreeJournalRaft {
    EntreeJournalRaft {
        index,
        terme,
        charge: charge.to_vec(),
    }
}

fn chemin_temp(nom: &str) -> PathBuf {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "nos-store-wp810t-{nom}-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ))
}

fn appliquer(
    machine: &MachineEtats,
    index: u64,
    valeur: &EntreeRepliquee,
) -> Result<ResultatApplication, ErreurStockage> {
    machine.appliquer(index, valeur)
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_encodage_deterministe_et_aller_retour() {
    let entrees = [
        EntreeRepliquee::Vide,
        EntreeRepliquee::Adhesion { membres: vec![] },
        fiche("edge-a", "fiche-échantillon".as_bytes()).unwrap(),
        EntreeRepliquee::ActivationProtocole(2),
        EntreeRepliquee::LectureSeule(true),
        EntreeRepliquee::Etendue {
            version_min: 1,
            donnees: b"extension".to_vec(),
        },
    ];
    for e in entrees {
        let a = encoder_entree_repliquee(&e).unwrap();
        let b = encoder_entree_repliquee(&e).unwrap();
        assert_eq!(a, b);
        assert_eq!(u16::from_le_bytes([a[0], a[1]]), VERSION_FORMAT);
        let crc = u32::from_le_bytes(a[a.len() - 4..].try_into().unwrap());
        assert_eq!(crc, nos_store::format::somme_controle(&a[..a.len() - 4]));
        let relue = decoder_entree_repliquee(&a, schemas().as_ref()).unwrap();
        assert_eq!(std::mem::discriminant(&relue), std::mem::discriminant(&e));
        assert_eq!(encoder_entree_repliquee(&relue).unwrap(), a);
    }
}

// exigence: BRIEF-TRACE-1
// exigence: BRIEF-TEST-7
#[test]
fn rj_decodage_refuse_troncature_et_crc() {
    let octets = encoder_entree_repliquee(&EntreeRepliquee::Vide).unwrap();
    for fin in 0..octets.len() {
        assert!(matches!(
            decoder_entree_repliquee(&octets[..fin], schemas().as_ref()),
            Err(ErreurStockage::Corrompu { .. })
        ));
    }
    let mut alteres = octets.clone();
    let position = alteres.len() / 2;
    alteres[position] ^= 0x40;
    assert!(matches!(
        decoder_entree_repliquee(&alteres, schemas().as_ref()),
        Err(ErreurStockage::Corrompu { .. })
    ));
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_decodage_version_inconnue_formatinconnu() {
    let mut octets = encoder_entree_repliquee(&EntreeRepliquee::Vide).unwrap();
    octets[0..2].copy_from_slice(&99u16.to_le_bytes());
    assert!(matches!(
        decoder_entree_repliquee(&octets, schemas().as_ref()),
        Err(ErreurStockage::FormatInconnu { trouvee: 99, .. })
    ));
}

// exigence: BRIEF-TEST-7
#[test]
fn rj_decodage_longueur_enorme_sans_allocation() {
    let mut octets = vec![0u8; 40];
    octets[..2].copy_from_slice(&VERSION_FORMAT.to_le_bytes());
    octets[2..6].copy_from_slice(&u32::MAX.to_le_bytes());
    let debut = Instant::now();
    let resultat = decoder_entree_repliquee(&octets, schemas().as_ref());
    assert!(matches!(resultat, Err(ErreurStockage::Corrompu { .. })));
    assert!(debut.elapsed() < std::time::Duration::from_millis(100));
}

// exigence: NSO-HA-REPLICATION-01
#[test]
fn rj_journal_ajout_et_relecture_par_intervalle() {
    let journal = JournalRaft::en_memoire(OptionsJournal::default());
    let charge = encoder_entree_repliquee(&EntreeRepliquee::Vide).unwrap();
    let valeurs: Vec<_> = (1..=20).map(|index| entree(index, 1, &charge)).collect();
    journal.ajouter(&valeurs).unwrap();
    let relues = journal.lire(5, 12).unwrap();
    assert_eq!(
        relues.iter().map(|e| e.index).collect::<Vec<_>>(),
        (5..12).collect::<Vec<_>>()
    );
    assert!(journal.lire(30, 40).unwrap().is_empty());
}

// exigence: NSO-HA-REPLICATION-01
#[test]
fn rj_journal_troncature_apres_un_index() {
    let journal = JournalRaft::en_memoire(OptionsJournal::default());
    let charge = encoder_entree_repliquee(&EntreeRepliquee::Vide).unwrap();
    journal
        .ajouter(&(1..=10).map(|i| entree(i, 1, &charge)).collect::<Vec<_>>())
        .unwrap();
    journal.tronquer_apres(6).unwrap();
    journal
        .ajouter(&(7..=9).map(|i| entree(i, 2, &charge)).collect::<Vec<_>>())
        .unwrap();
    let relues = journal.lire(1, 10).unwrap();
    assert_eq!(
        relues
            .iter()
            .map(|e| (e.index, e.terme))
            .collect::<Vec<_>>(),
        (1..=6)
            .map(|i| (i, 1))
            .chain((7..=9).map(|i| (i, 2)))
            .collect::<Vec<_>>()
    );
}

// exigence: NSO-HA-REPLICATION-01
#[test]
fn rj_journal_purge_avant_un_index() {
    let chemin = chemin_temp("purge");
    {
        let journal = JournalRaft::ouvrir(&chemin, OptionsJournal::default()).unwrap();
        let charge = encoder_entree_repliquee(&EntreeRepliquee::Vide).unwrap();
        journal
            .ajouter(&(1..=10).map(|i| entree(i, 1, &charge)).collect::<Vec<_>>())
            .unwrap();
        journal.purger_jusqua(4).unwrap();
    }
    let journal = JournalRaft::ouvrir(&chemin, OptionsJournal::default()).unwrap();
    assert_eq!(journal.dernier_index_purge().unwrap(), Some(4));
    assert_eq!(journal.lire(1, 5).unwrap().len(), 0);
    assert_eq!(journal.lire(5, 11).unwrap().len(), 6);
    let _ = std::fs::remove_file(chemin);
}

// exigence: NSO-HA-RAFT-05
#[test]
fn rj_vote_relu_apres_reouverture() {
    let chemin = chemin_temp("vote");
    let vote = VotePersistant {
        terme: 3,
        candidat: Some(2),
    };
    {
        let journal = JournalRaft::ouvrir(&chemin, OptionsJournal::default()).unwrap();
        journal.enregistrer_vote(vote).unwrap();
    }
    let journal = JournalRaft::ouvrir(&chemin, OptionsJournal::default()).unwrap();
    assert_eq!(journal.lire_vote().unwrap(), Some(vote));
    let _ = std::fs::remove_file(chemin);
}

// exigence: BRIEF-TEST-6
#[test]
fn rj_ajout_durable_apres_arret_brutal_simule() {
    let chemin = chemin_temp("arret");
    std::thread::spawn({
        let chemin = chemin.clone();
        move || {
            let journal = JournalRaft::ouvrir(&chemin, OptionsJournal::default()).unwrap();
            let charge = encoder_entree_repliquee(&EntreeRepliquee::Vide).unwrap();
            journal
                .ajouter(&(1..=5).map(|i| entree(i, 1, &charge)).collect::<Vec<_>>())
                .unwrap();
        }
    })
    .join()
    .unwrap();
    let journal = JournalRaft::ouvrir(&chemin, OptionsJournal::default()).unwrap();
    assert_eq!(journal.lire(1, 6).unwrap().len(), 5);
    let _ = std::fs::remove_file(chemin);
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_application_un_commit_par_entree() {
    let magasin = Arc::new(Magasin::en_memoire().unwrap());
    let machine = MachineEtats::nouvelle(Arc::clone(&magasin), schemas());
    let valeurs = [
        EntreeRepliquee::Vide,
        EntreeRepliquee::Adhesion { membres: vec![] },
        fiche("rj-a", b"a").unwrap(),
        EntreeRepliquee::ActivationProtocole(1),
        EntreeRepliquee::LectureSeule(false),
        EntreeRepliquee::Etendue {
            version_min: 1,
            donnees: vec![],
        },
    ];
    for (index, valeur) in valeurs.iter().enumerate() {
        appliquer(&machine, index as u64, valeur).unwrap();
    }
    assert_eq!(magasin.dernier_commit().unwrap(), Some(NumeroCommit(6)));
    let journal = magasin.journal(&FiltreJournal::default()).unwrap();
    assert_eq!(journal.len(), 6);
    assert!(journal.iter().all(|r| r.numero.0 > 0));
}

// exigence: BRIEF-SIG-1
#[test]
fn rj_application_ecriture_identique_au_commit_local() {
    let schemas = schemas();
    let a = Arc::new(Magasin::en_memoire().unwrap());
    let b = Magasin::en_memoire().unwrap();
    let c = commit(vec![ChangementEquipement::Fiche {
        equipement: IdEquipement::nouveau("same").unwrap(),
        fiche: Some(b"identique".to_vec()),
    }]);
    let e = EcritureRepliquee {
        commit: c.clone(),
        auxiliaires: vec![],
        audit: vec![],
    };
    MachineEtats::nouvelle(Arc::clone(&a), Arc::clone(&schemas))
        .appliquer(0, &EntreeRepliquee::Ecriture(e))
        .unwrap();
    b.valider_commit(c).unwrap();
    assert_eq!(
        a.journal(&FiltreJournal::default()).unwrap(),
        b.journal(&FiltreJournal::default()).unwrap()
    );
    assert!(a.reconstruire_depuis_journal(schemas.as_ref()).is_ok());
    assert!(b.reconstruire_depuis_journal(schemas.as_ref()).is_ok());
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_application_deux_fois_idempotente() {
    let magasin = Arc::new(Magasin::en_memoire().unwrap());
    let machine = MachineEtats::nouvelle(Arc::clone(&magasin), schemas());
    let valeur = fiche("idem", b"valeur").unwrap();
    assert_eq!(
        appliquer(&machine, 0, &valeur).unwrap(),
        ResultatApplication::Appliquee
    );
    let avant = magasin.journal(&FiltreJournal::default()).unwrap();
    assert_eq!(
        appliquer(&machine, 0, &valeur).unwrap(),
        ResultatApplication::DejaApplicable
    );
    assert_eq!(magasin.journal(&FiltreJournal::default()).unwrap(), avant);
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_application_trou_refuse_rien_ecrit() {
    let magasin = Arc::new(Magasin::en_memoire().unwrap());
    let machine = MachineEtats::nouvelle(Arc::clone(&magasin), schemas());
    let resultat = appliquer(&machine, 5, &EntreeRepliquee::Vide);
    assert!(
        matches!(resultat, Err(ErreurStockage::Moteur { message }) if message.contains("trou"))
    );
    assert_eq!(magasin.dernier_commit().unwrap(), None);
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_decalage_sur_magasin_existant() {
    let magasin = Arc::new(Magasin::en_memoire().unwrap());
    for n in 0..5 {
        magasin
            .valider_commit(commit(vec![ChangementEquipement::Fiche {
                equipement: IdEquipement::nouveau(&format!("offset-{n}")).unwrap(),
                fiche: Some(vec![n as u8]),
            }]))
            .unwrap();
    }
    let machine = MachineEtats::nouvelle_avec_decalage(Arc::clone(&magasin), schemas(), 5);
    appliquer(&machine, 0, &EntreeRepliquee::Vide).unwrap();
    appliquer(&machine, 1, &EntreeRepliquee::Vide).unwrap();
    assert_eq!(magasin.dernier_commit().unwrap(), Some(NumeroCommit(7)));
    assert_eq!(magasin.journal(&FiltreJournal::default()).unwrap().len(), 7);
}

// exigence: NSO-HA-REPLICATION-01
#[test]
fn rj_auxiliaires_ecrites_avec_le_commit() {
    let magasin = Magasin::en_memoire().unwrap();
    let lecture = magasin.lecture().unwrap();
    let ops = ["42", "43"]
        .iter()
        .map(|cle| OperationAux {
            espace: "file".into(),
            cle: (*cle).into(),
            valeur: Some(format!("val-{cle}").into_bytes()),
            version_attendue: None,
        })
        .collect();
    magasin
        .valider_commit_avec_aux(commit(vec![]), ops)
        .unwrap();
    assert_eq!(
        magasin.lire_aux("file", "42").unwrap(),
        Some(ValeurAux {
            octets: b"val-42".to_vec(),
            version: 1
        })
    );
    assert_eq!(
        magasin
            .lister_aux("file", "4", None)
            .unwrap()
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>(),
        vec!["42", "43"]
    );
    assert!(lecture.dernier_commit().unwrap().is_none());
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_aux_version_attendue_conflit_rien_ecrit() {
    let magasin = Magasin::en_memoire().unwrap();
    magasin
        .valider_commit_avec_aux(
            commit(vec![]),
            vec![OperationAux {
                espace: "file".into(),
                cle: "42".into(),
                valeur: Some(vec![1]),
                version_attendue: None,
            }],
        )
        .unwrap();
    let avant = magasin.dernier_commit().unwrap();
    let resultat = magasin.valider_commit_avec_aux(
        commit(vec![]),
        vec![OperationAux {
            espace: "file".into(),
            cle: "42".into(),
            valeur: Some(vec![2]),
            version_attendue: Some(7),
        }],
    );
    assert!(
        matches!(resultat, Err(ErreurStockage::AuxConflit { espace, cle, attendue: Some(7), trouvee: Some(1) }) if espace == "file" && cle == "42")
    );
    assert_eq!(
        magasin.lire_aux("file", "42").unwrap().unwrap().octets,
        vec![1]
    );
    assert_eq!(magasin.dernier_commit().unwrap(), avant);
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_aux_suppression_et_liste_par_prefixe() {
    let magasin = Magasin::en_memoire().unwrap();
    let ajouts = (0..5)
        .map(|n| OperationAux {
            espace: "file".into(),
            cle: format!("k{n}"),
            valeur: Some(vec![n]),
            version_attendue: None,
        })
        .collect();
    magasin
        .valider_commit_avec_aux(commit(vec![]), ajouts)
        .unwrap();
    magasin
        .valider_commit_avec_aux(
            commit(vec![]),
            vec![OperationAux {
                espace: "file".into(),
                cle: "k1".into(),
                valeur: None,
                version_attendue: Some(1),
            }],
        )
        .unwrap();
    assert!(magasin.lire_aux("file", "k1").unwrap().is_none());
    let cles: Vec<_> = magasin
        .lister_aux("file", "k", Some(2))
        .unwrap()
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    assert_eq!(cles, vec!["k0", "k2"]);
}

#[derive(Debug)]
struct PasserelleTest {
    reponse: Option<NumeroCommit>,
    recues: std::sync::Mutex<Vec<EcritureRepliquee>>,
}
impl PasserelleEcriture for PasserelleTest {
    fn proposer(&self, ecriture: EcritureRepliquee) -> Result<NumeroCommit, ErreurStockage> {
        self.recues
            .lock()
            .map_err(|e| ErreurStockage::Moteur {
                message: e.to_string(),
            })?
            .push(ecriture);
        match self.reponse {
            Some(numero) => Ok(numero),
            None => Err(ErreurStockage::PasMeneur {
                meneur_connu: Some("b:7001".into()),
            }),
        }
    }
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_passerelle_valider_commit_delegue() {
    let magasin = Magasin::en_memoire().unwrap();
    let passerelle = Arc::new(PasserelleTest {
        reponse: Some(NumeroCommit(17)),
        recues: Default::default(),
    });
    magasin.brancher_replication(passerelle.clone()).unwrap();
    assert_eq!(
        magasin.valider_commit(commit(vec![])).unwrap(),
        NumeroCommit(17)
    );
    assert_eq!(passerelle.recues.lock().unwrap().len(), 1);
    assert!(magasin.dernier_commit().unwrap().is_none());
}

// exigence: NSO-HA-REPLICATION-04
#[test]
fn rj_passerelle_refus_pas_meneur_rien_ecrit() {
    let magasin = Magasin::en_memoire().unwrap();
    let passerelle = Arc::new(PasserelleTest {
        reponse: None,
        recues: Default::default(),
    });
    magasin.brancher_replication(passerelle).unwrap();
    assert!(
        matches!(magasin.valider_commit(commit(vec![])), Err(ErreurStockage::PasMeneur { meneur_connu: Some(a) }) if a == "b:7001")
    );
    assert!(magasin.dernier_commit().unwrap().is_none());
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_passerelle_transaction_tamponnee() {
    let magasin = Magasin::en_memoire().unwrap();
    let passerelle = Arc::new(PasserelleTest {
        reponse: Some(NumeroCommit(1)),
        recues: Default::default(),
    });
    magasin.brancher_replication(passerelle.clone()).unwrap();
    let mut tx = magasin.ecriture().unwrap();
    tx.ajouter(ChangementEquipement::Fiche {
        equipement: IdEquipement::nouveau("buffer").unwrap(),
        fiche: Some(b"x".to_vec()),
    })
    .unwrap();
    assert!(magasin.fiches().unwrap().is_empty());
    assert!(matches!(
        tx.ajouter(ChangementEquipement::Config {
            equipement: IdEquipement::nouveau("absent").unwrap(),
            base: None,
            difference: difference_vide().unwrap()
        }),
        Err(ErreurStockage::EquipementInconnu { .. })
    ));
    tx.valider("testeur".into(), "tampon".into(), Horodatage(1))
        .unwrap();
    assert_eq!(passerelle.recues.lock().unwrap().len(), 1);
}

fn difference_vide() -> Result<nos_data::diff::Difference, ErreurStockage> {
    // Produit une différence vide valide à partir d'un contexte de test minimal.
    let contexte = Arc::new(
        nos_yang::contexte::ConstructeurContexte::nouveau()
            .compiler()
            .map_err(|e| ErreurStockage::Moteur {
                message: e.to_string(),
            })?,
    );
    Ok(nos_data::diff::Difference::vide(contexte))
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_passerelle_brancher_deux_fois_refuse() {
    let magasin = Magasin::en_memoire().unwrap();
    let p = Arc::new(PasserelleTest {
        reponse: Some(NumeroCommit(1)),
        recues: Default::default(),
    });
    magasin.brancher_replication(p.clone()).unwrap();
    assert!(matches!(
        magasin.brancher_replication(p),
        Err(ErreurStockage::Moteur { .. })
    ));
    magasin.debrancher_replication();
    assert_eq!(
        magasin.valider_commit(commit(vec![])).unwrap(),
        NumeroCommit(1)
    );
}

// exigence: NSO-HA-REPLICATION-04
#[test]
fn rj_lecture_seule_refuse_les_ecritures() {
    let magasin = Magasin::en_memoire().unwrap();
    magasin.definir_lecture_seule(true);
    assert!(matches!(
        magasin.valider_commit(commit(vec![])),
        Err(ErreurStockage::LectureSeule)
    ));
    let contexte = Arc::new(
        nos_yang::contexte::ConstructeurContexte::nouveau()
            .compiler()
            .unwrap(),
    );
    assert!(
        magasin
            .lire_config(&IdEquipement::nouveau("read").unwrap(), &contexte)
            .is_ok()
    );
    assert!(
        magasin
            .journal(&FiltreJournal::default())
            .unwrap()
            .is_empty()
    );
    assert!(magasin.lire_aux("file", "42").unwrap().is_none());
    magasin.definir_lecture_seule(false);
    assert_eq!(
        magasin.valider_commit(commit(vec![])).unwrap(),
        NumeroCommit(1)
    );
}

// exigence: NSO-HA-RAFT-17
#[test]
fn rj_instantane_installe_sur_magasin_vide() {
    let source = Arc::new(Magasin::en_memoire().unwrap());
    for n in 0..30 {
        let op = OperationAux {
            espace: "snap".into(),
            cle: format!("{n:02}"),
            valeur: Some(vec![n]),
            version_attendue: None,
        };
        source
            .valider_commit_avec_aux(
                commit(if n % 3 == 0 {
                    vec![ChangementEquipement::Fiche {
                        equipement: IdEquipement::nouveau(&format!("snap-{n}")).unwrap(),
                        fiche: Some(vec![n]),
                    }]
                } else {
                    vec![]
                }),
                vec![op],
            )
            .unwrap();
    }
    let flux = ConstructeurInstantane::nouveau(Arc::clone(&source), 0)
        .construire()
        .unwrap();
    let cible = Arc::new(Magasin::en_memoire().unwrap());
    MachineEtats::nouvelle(Arc::clone(&cible), schemas())
        .installer_instantane(flux)
        .unwrap();
    assert_eq!(cible.fiches().unwrap(), source.fiches().unwrap());
    assert_eq!(
        cible.journal(&FiltreJournal::default()).unwrap(),
        source.journal(&FiltreJournal::default()).unwrap()
    );
    assert!(
        cible
            .reconstruire_depuis_journal(schemas().as_ref())
            .is_ok()
    );
}

// exigence: NSO-HA-RAFT-17
#[test]
fn rj_instantane_installe_sur_un_prefixe() {
    let source = Arc::new(Magasin::en_memoire().unwrap());
    for n in 0..30 {
        source
            .valider_commit(commit(vec![ChangementEquipement::Fiche {
                equipement: IdEquipement::nouveau(&format!("pre-{n}")).unwrap(),
                fiche: Some(vec![n]),
            }]))
            .unwrap();
    }
    let cible = Arc::new(Magasin::en_memoire().unwrap());
    for n in 0..20 {
        cible
            .valider_commit(commit(vec![ChangementEquipement::Fiche {
                equipement: IdEquipement::nouveau(&format!("pre-{n}")).unwrap(),
                fiche: Some(vec![n]),
            }]))
            .unwrap();
    }
    let flux = ConstructeurInstantane::nouveau(Arc::clone(&source), 0)
        .construire()
        .unwrap();
    let prefixe = cible
        .journal(&FiltreJournal {
            depuis: Some(NumeroCommit(1)),
            limite: Some(20),
            equipement: None,
        })
        .unwrap();
    MachineEtats::nouvelle(Arc::clone(&cible), schemas())
        .installer_instantane(flux)
        .unwrap();
    assert_eq!(cible.dernier_commit().unwrap(), Some(NumeroCommit(30)));
    // Correction de l'orchestrateur (2026-11-16) : `limite` rend les plus récents d'abord ; on relit tout le
    // journal et on ne garde que les commits 1 à 20 pour comparer le même intervalle.
    let apres: Vec<_> = cible
        .journal(&FiltreJournal {
            depuis: Some(NumeroCommit(1)),
            limite: None,
            equipement: None,
        })
        .unwrap()
        .into_iter()
        .filter(|r| r.numero <= NumeroCommit(20))
        .collect();
    assert_eq!(prefixe.len(), 20);
    assert_eq!(apres, prefixe);
}

// exigence: NSO-HA-RAFT-10
#[test]
fn rj_instantane_corrompu_ou_version_inconnue() {
    let source = Arc::new(Magasin::en_memoire().unwrap());
    source.valider_commit(commit(vec![])).unwrap();
    let flux = ConstructeurInstantane::nouveau(Arc::clone(&source), 0)
        .construire()
        .unwrap();
    let cible = Arc::new(Magasin::en_memoire().unwrap());
    let machine = MachineEtats::nouvelle(Arc::clone(&cible), schemas());
    let mut corrompu = flux.clone();
    if let Some(morceau) = corrompu.morceaux.first_mut()
        && let Some(octet) = morceau.first_mut()
    {
        *octet ^= 1;
    }
    assert!(matches!(
        machine.installer_instantane(corrompu),
        Err(ErreurStockage::InstantaneInvalide { .. })
    ));
    let mut inconnu = flux;
    inconnu.version_format = 99;
    assert!(matches!(
        machine.installer_instantane(inconnu),
        Err(ErreurStockage::InstantaneInvalide { .. })
    ));
    assert!(cible.dernier_commit().unwrap().is_none());
}

// exigence: NSO-HA-RAFT-10
#[test]
fn rj_instantane_magasin_divergent_refuse() {
    let source = Arc::new(Magasin::en_memoire().unwrap());
    for n in 0..6 {
        source
            .valider_commit(commit(vec![ChangementEquipement::Fiche {
                equipement: IdEquipement::nouveau(&format!("div-{n}")).unwrap(),
                fiche: Some(vec![n]),
            }]))
            .unwrap();
    }
    let flux = ConstructeurInstantane::nouveau(Arc::clone(&source), 0)
        .construire()
        .unwrap();
    let cible = Arc::new(Magasin::en_memoire().unwrap());
    for n in 0..5 {
        cible
            .valider_commit(commit(vec![ChangementEquipement::Fiche {
                equipement: IdEquipement::nouveau(&format!("div-{n}")).unwrap(),
                fiche: Some(if n == 4 { vec![99] } else { vec![n] }),
            }]))
            .unwrap();
    }
    let avant = cible.journal(&FiltreJournal::default()).unwrap();
    assert!(matches!(
        MachineEtats::nouvelle(Arc::clone(&cible), schemas()).installer_instantane(flux),
        Err(ErreurStockage::InstantaneInvalide { .. })
    ));
    assert_eq!(cible.journal(&FiltreJournal::default()).unwrap(), avant);
}

// exigence: NSO-HA-RAFT-17
#[test]
fn rj_instantane_morceaux_de_mille_entrees() {
    let source = Arc::new(Magasin::en_memoire().unwrap());
    for _ in 0..2500 {
        source.valider_commit(commit(vec![])).unwrap();
    }
    let flux = ConstructeurInstantane::nouveau(source, 0)
        .construire()
        .unwrap();
    assert_eq!(flux.morceaux.len(), 3);
    assert!(flux.morceaux.iter().all(|m| m.len() <= 8 * 1024 * 1024));
}

// exigence: BRIEF-PERF-7
#[test]
fn rj_protocole_etendue_refusee_avant_activation() {
    let magasin = Arc::new(Magasin::en_memoire().unwrap());
    let machine = MachineEtats::nouvelle(Arc::clone(&magasin), schemas());
    let etendue = EntreeRepliquee::Etendue {
        version_min: 2,
        donnees: vec![1],
    };
    assert!(matches!(
        appliquer(&machine, 0, &etendue),
        Err(ErreurStockage::VersionProtocole {
            locale: 1,
            distante: 2
        })
    ));
    assert!(magasin.dernier_commit().unwrap().is_none());
    appliquer(&machine, 0, &EntreeRepliquee::ActivationProtocole(2)).unwrap();
    appliquer(&machine, 1, &etendue).unwrap();
    assert_eq!(magasin.dernier_commit().unwrap(), Some(NumeroCommit(2)));
}

// exigence: BRIEF-PERF-7
#[test]
fn rj_activation_protocole_ne_recule_pas() {
    let magasin = Arc::new(Magasin::en_memoire().unwrap());
    let machine = MachineEtats::nouvelle(Arc::clone(&magasin), schemas());
    appliquer(&machine, 0, &EntreeRepliquee::ActivationProtocole(2)).unwrap();
    assert!(matches!(
        appliquer(&machine, 1, &EntreeRepliquee::ActivationProtocole(1)),
        Err(ErreurStockage::VersionProtocole { .. })
    ));
    assert_eq!(magasin.dernier_commit().unwrap(), Some(NumeroCommit(1)));
}

// exigence: BRIEF-TEST-6
#[test]
fn rj_plafond_journal_disque_plein() {
    let chemin = chemin_temp("plafond");
    let journal = JournalRaft::ouvrir(
        &chemin,
        OptionsJournal {
            plafond_octets: Some(4096),
        },
    )
    .unwrap();
    let charge = encoder_entree_repliquee(&EntreeRepliquee::Vide).unwrap();
    let mut confirmees = 0;
    for index in 1..1000 {
        if journal.ajouter(&[entree(index, 1, &charge)]).is_err() {
            break;
        }
        confirmees += 1;
    }
    assert!(confirmees > 0);
    assert_eq!(journal.dernier_index().unwrap(), Some(confirmees));
    journal.purger_jusqua(confirmees).unwrap();
    assert!(
        journal
            .ajouter(&[entree(confirmees + 1, 1, &charge)])
            .is_ok()
    );
    let _ = std::fs::remove_file(chemin);
}

// exigence: BRIEF-TECH-8
#[test]
fn rj_non_regression_valider_commit_sans_replication() {
    let magasin = Magasin::en_memoire().unwrap();
    let numero = magasin
        .valider_commit(commit(vec![ChangementEquipement::Fiche {
            equipement: IdEquipement::nouveau("local").unwrap(),
            fiche: Some(b"fiche".to_vec()),
        }]))
        .unwrap();
    assert_eq!(numero, NumeroCommit(1));
    assert_eq!(
        magasin
            .lire_fiche(&IdEquipement::nouveau("local").unwrap())
            .unwrap(),
        Some(b"fiche".to_vec())
    );
    assert_eq!(
        magasin.journal(&FiltreJournal::default()).unwrap()[0].numero,
        NumeroCommit(1)
    );
    let replique = Arc::new(Magasin::en_memoire().unwrap());
    let machine = MachineEtats::nouvelle(Arc::clone(&replique), schemas());
    appliquer(&machine, 0, &EntreeRepliquee::Vide).unwrap();
    let resume = replique.journal(&FiltreJournal::default()).unwrap();
    assert_eq!(resume.len(), 1);
    assert_eq!(resume[0].auteur, "raft");
    assert!(resume[0].message.starts_with("raft : "));
}
