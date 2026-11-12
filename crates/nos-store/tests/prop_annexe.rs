//! Propriétés (WP325T) : annexes du magasin (`nos-store`). Un `BTreeMap` en mémoire sert d'oracle.
//! Peu de cas par propriété : chaque cas ouvre un magasin en mémoire.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::diff;
use nos_store::erreurs::ErreurStockage;
use nos_store::format::{
    AnnexeEnregistree, CommitEnregistre, EntreeJournal, decoder_entree_avec_annexes,
    encoder_entree_avec_annexes,
};
use nos_store::moteur::{
    ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use proptest::prelude::*;

const T_STORE: &str = r#"
module t-annexe {
  yang-version 1.1; namespace "urn:nos:test:annexe"; prefix ta;
  container systeme {
    leaf nom-hote { type string; }
  }
}
"#;

const CLES: [&str; 5] = [
    "a",
    "service_memoire/a",
    "service_memoire//l3vpn:vpn[name='v1']",
    "é",
    "x y",
];

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn ctx() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = reussi(
            ConstructeurContexte::nouveau().ajouter_module_texte(T_STORE, FormatSource::Yang),
            "module de test",
        );
        Arc::new(reussi(b.compiler(), "compilation du module de test"))
    }))
}

fn id(texte: &str) -> IdEquipement {
    reussi(IdEquipement::nouveau(texte), "identifiant d'équipement")
}

fn arbre(hote: &str) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(ctx());
    let c = reussi(
        CheminDonnees::analyser("/t-annexe:systeme/nom-hote"),
        "chemin",
    );
    reussi(a.definir_texte(&c, hote), "feuille");
    a
}

fn commit(changements: Vec<ChangementEquipement>) -> NouveauCommit {
    NouveauCommit {
        auteur: "alice".to_owned(),
        message: "prop".to_owned(),
        horodatage: Horodatage(1_000),
        changements,
    }
}

/// Commit initial : la fiche et la config de `pe1`.
fn initial(m: &Magasin) -> NumeroCommit {
    let vide = ArbreDonnees::nouveau(ctx());
    reussi(
        m.valider_commit(commit(vec![
            ChangementEquipement::Fiche {
                equipement: id("pe1"),
                fiche: Some(b"f".to_vec()),
            },
            ChangementEquipement::Config {
                equipement: id("pe1"),
                base: None,
                difference: reussi(diff(&vide, &arbre("h0")), "différence"),
            },
        ])),
        "commit initial",
    )
}

fn annexe(cle: usize, octets: &Option<Vec<u8>>) -> ChangementEquipement {
    ChangementEquipement::Annexe {
        cle: CLES[cle].to_owned(),
        octets: octets.clone(),
    }
}

fn octets_opt() -> impl Strategy<Value = Option<Vec<u8>>> {
    prop::option::of(prop::collection::vec(any::<u8>(), 0..6))
}

fn changement_annexe() -> impl Strategy<Value = (usize, Option<Vec<u8>>)> {
    (0..CLES.len(), octets_opt())
}

fn relever(m: &Magasin) -> BTreeMap<String, Vec<u8>> {
    let mut vu = BTreeMap::new();
    for cle in reussi(m.cles_annexes(""), "clés") {
        if let Some(octets) = reussi(m.lire_annexe(&cle), "lecture") {
            vu.insert(cle, octets);
        }
    }
    vu
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 12, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TECH-7
    #[test]
    fn prop_annexes_egales_au_modele(
        commits in prop::collection::vec(
            (prop::collection::vec(changement_annexe(), 0..4), any::<bool>(), any::<bool>()),
            1..6,
        ),
    ) {
        let m = reussi(Magasin::en_memoire(), "magasin");
        let mut version = initial(&m);
        let mut hote = 0u32;
        let mut modele: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for (changements, avec_config, refuse) in commits {
            let mut liste: Vec<ChangementEquipement> =
                changements.iter().map(|(c, o)| annexe(*c, o)).collect();
            if avec_config {
                let ancien = arbre(&format!("h{hote}"));
                let nouveau = arbre(&format!("h{}", hote + 1));
                liste.push(ChangementEquipement::Config {
                    equipement: id("pe1"),
                    base: Some(version),
                    difference: reussi(diff(&ancien, &nouveau), "différence"),
                });
            }
            if refuse {
                // clé vide : le commit entier est refusé, le modèle ne bouge pas
                liste.push(ChangementEquipement::Annexe { cle: String::new(), octets: Some(vec![1]) });
                prop_assert!(m.valider_commit(commit(liste)).is_err());
            } else {
                let numero = reussi(m.valider_commit(commit(liste)), "commit");
                if avec_config {
                    hote += 1;
                    version = numero;
                }
                for (c, o) in &changements {
                    match o {
                        Some(octets) => { modele.insert(CLES[*c].to_owned(), octets.clone()); }
                        None => { modele.remove(CLES[*c]); }
                    }
                }
            }
            for cle in CLES {
                prop_assert_eq!(reussi(m.lire_annexe(cle), "lecture"), modele.get(cle).cloned());
            }
            prop_assert_eq!(relever(&m), modele.clone());
        }
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn prop_annexe_journal_aller_retour_octets_stables(
        index in 1u64..1000,
        liste in prop::collection::vec(changement_annexe(), 0..5),
        avec_fiche in any::<bool>(),
    ) {
        let annexes: Vec<AnnexeEnregistree> = liste
            .iter()
            .map(|(c, o)| AnnexeEnregistree { cle: CLES[*c].to_owned(), octets: o.clone() })
            .collect();
        let changements = if avec_fiche {
            vec![nos_store::format::ChangementEnregistre::Fiche {
                equipement: id("pe1"),
                fiche: Some(vec![1, 2, 3]),
            }]
        } else {
            Vec::new()
        };
        let entree = EntreeJournal {
            index,
            terme: 0,
            commit: CommitEnregistre {
                auteur: "alice".to_owned(),
                message: "prop".to_owned(),
                horodatage: Horodatage(7),
                changements,
            },
        };
        let schemas = ctx();
        let octets = reussi(encoder_entree_avec_annexes(&entree, &annexes), "encodage");
        let (relue, annexes_relues) = reussi(decoder_entree_avec_annexes(&octets, &schemas), "décodage");
        prop_assert_eq!(&relue, &entree);
        prop_assert_eq!(&annexes_relues, &annexes);
        let encore = reussi(encoder_entree_avec_annexes(&relue, &annexes_relues), "ré-encodage");
        prop_assert_eq!(encore, octets);
    }

    // exigence: NSO-TXN-ATOMIQUE-09
    #[test]
    fn prop_commit_refuse_n_ecrit_aucune_annexe(
        avant in prop::collection::vec(changement_annexe(), 0..4),
        pendant in prop::collection::vec(changement_annexe(), 1..4),
        genre_echec in 0usize..3,
    ) {
        let m = reussi(Magasin::en_memoire(), "magasin");
        let version = initial(&m);
        let liste: Vec<ChangementEquipement> = avant.iter().map(|(c, o)| annexe(*c, o)).collect();
        reussi(m.valider_commit(commit(liste)), "annexes de départ");
        let etat_avant = relever(&m);
        let dernier_avant = reussi(m.dernier_commit(), "dernier");

        let vide = ArbreDonnees::nouveau(ctx());
        let mut liste: Vec<ChangementEquipement> = pendant.iter().map(|(c, o)| annexe(*c, o)).collect();
        liste.push(match genre_echec {
            // clé invalide
            0 => ChangementEquipement::Annexe { cle: "a\nb".to_owned(), octets: Some(vec![9]) },
            // base obsolète
            1 => ChangementEquipement::Config {
                equipement: id("pe1"),
                base: Some(NumeroCommit(version.0 + 50)),
                difference: reussi(diff(&vide, &arbre("zz")), "différence"),
            },
            // équipement inconnu
            _ => ChangementEquipement::Config {
                equipement: id("inconnu"),
                base: None,
                difference: reussi(diff(&vide, &arbre("zz")), "différence"),
            },
        });
        let resultat = m.valider_commit(commit(liste));
        let refus_attendu = matches!(
            resultat,
            Err(ErreurStockage::IdentifiantInvalide { .. }
                | ErreurStockage::BaseObsolete { .. }
                | ErreurStockage::EquipementInconnu { .. })
        );
        prop_assert!(refus_attendu);
        prop_assert_eq!(relever(&m), etat_avant);
        prop_assert_eq!(reussi(m.dernier_commit(), "dernier"), dernier_avant);
    }
}
