//! Propriétés (WP213T) : retour en arrière de `nos-store` (contrat WP202, § 4.6, invariants R2 à R11).
//!
//! Le module YANG `ex-rt` est inventé pour ces tests. Une suite de 2 à 8 versions est engendrée sur
//! 1 à 3 équipements ; un petit modèle en mémoire (interface -> feuille -> valeur) sert d'oracle.
//! Le magasin n'écrit pas le retour : l'étape finale est simulée avec `valider_commit`.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::{Difference, appliquer, diff};
use nos_store::erreurs::ErreurStockage;
use nos_store::moteur::{
    ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
};
use nos_store::retour::{PorteeRetour, PreparationRetour, message_retour};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use proptest::prelude::*;

const EX_RT: &str = r#"
module ex-rt {
  yang-version 1.1; namespace "urn:nos:test:rt"; prefix rt;
  container conf {
    list interface {
      key name;
      leaf name { type string; }
      leaf description { type string; }
      leaf mtu { type string; }
    }
  }
}
"#;

const RACINE: &str = "/ex-rt:conf";
const EQUIPEMENTS: [&str; 3] = ["r1", "r2", "r3"];
const INTERFACES: [&str; 4] = ["eth0", "eth1", "eth2", "eth3"];
const FEUILLES: [&str; 2] = ["description", "mtu"];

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
            ConstructeurContexte::nouveau().ajouter_module_texte(EX_RT, FormatSource::Yang),
            "module de test",
        );
        Arc::new(reussi(b.compiler(), "compilation du schéma de test"))
    }))
}

fn ch(texte: &str) -> CheminDonnees {
    reussi(CheminDonnees::analyser(texte), texte)
}

fn id(nom: &str) -> IdEquipement {
    reussi(IdEquipement::nouveau(nom), nom)
}

fn n(x: u64) -> NumeroCommit {
    NumeroCommit(x)
}

/// Modèle d'une config : interface -> (feuille -> valeur).
type Modele = BTreeMap<String, BTreeMap<String, String>>;

fn arbre_de(m: &Modele) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(ctx());
    for (nom, feuilles) in m {
        for (feuille, valeur) in feuilles {
            let chemin = ch(&format!("{RACINE}/interface[name='{nom}']/{feuille}"));
            reussi(a.definir_texte(&chemin, valeur), "définir une feuille");
        }
    }
    a
}

fn applique(arbre: &ArbreDonnees, d: &Difference) -> ArbreDonnees {
    let mut copie = arbre.clone();
    reussi(appliquer(&mut copie, d), "application de la différence");
    copie
}

/// Un modèle non vide : 1 à 3 interfaces, chacune avec 1 ou 2 feuilles.
fn modele_strategie() -> impl Strategy<Value = Modele> {
    prop::collection::btree_map(
        prop::sample::select(INTERFACES.to_vec()).prop_map(str::to_owned),
        prop::collection::btree_map(
            prop::sample::select(FEUILLES.to_vec()).prop_map(str::to_owned),
            prop::sample::select(vec!["v0", "v1", "v2", "v3"]).prop_map(str::to_owned),
            1..=2,
        ),
        1..=3,
    )
}

/// 2 à 8 versions ; chaque version donne, pour les 3 équipements, un modèle ou rien.
fn suite_strategie() -> impl Strategy<Value = Vec<Vec<Option<Modele>>>> {
    prop::collection::vec(
        prop::collection::vec(prop::option::of(modele_strategie()), 3),
        2..=8,
    )
}

fn proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 128,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Magasin et oracle.
struct Scenario {
    magasin: Magasin,
    dernier: u64,
    versions: BTreeMap<String, u64>,
    modeles: BTreeMap<String, Modele>,
    /// Par commit (indice = numéro - 1) : ce qui a été écrit.
    ecrits: Vec<Vec<(String, Modele)>>,
}

impl Scenario {
    fn nouveau() -> Scenario {
        Scenario {
            magasin: reussi(Magasin::en_memoire(), "magasin en mémoire"),
            dernier: 0,
            versions: BTreeMap::new(),
            modeles: BTreeMap::new(),
            ecrits: Vec::new(),
        }
    }

    fn valider(&mut self, message: &str, changements: Vec<ChangementEquipement>) {
        let numero = reussi(
            self.magasin.valider_commit(NouveauCommit {
                auteur: "test".to_owned(),
                message: message.to_owned(),
                horodatage: Horodatage(1_700_000_000_000 + self.dernier + 1),
                changements,
            }),
            "valider_commit",
        );
        self.dernier = numero.0;
    }

    /// Un commit qui écrit la config de chaque équipement donné.
    fn ecrire(&mut self, ops: &[(String, Modele)]) {
        let mut changements = Vec::new();
        let numero = self.dernier + 1;
        for (e, m) in ops {
            if !self.modeles.contains_key(e) {
                changements.push(ChangementEquipement::Fiche {
                    equipement: id(e),
                    fiche: Some(format!("fiche {e}").into_bytes()),
                });
            }
            let vide = Modele::new();
            let avant = arbre_de(self.modeles.get(e).unwrap_or(&vide));
            changements.push(ChangementEquipement::Config {
                equipement: id(e),
                base: self.versions.get(e).copied().map(NumeroCommit),
                difference: reussi(diff(&avant, &arbre_de(m)), "différence"),
            });
            self.versions.insert(e.clone(), numero);
            self.modeles.insert(e.clone(), m.clone());
        }
        self.valider("commit de test", changements);
        self.ecrits.push(ops.to_vec());
    }

    /// Construit la suite : les versions sans changement sont sautées. La première version écrit
    /// toujours `r1`.
    fn depuis_suite(suite: &[Vec<Option<Modele>>]) -> Scenario {
        let mut s = Scenario::nouveau();
        for (i, version) in suite.iter().enumerate() {
            let mut ops = Vec::new();
            for (j, nom) in EQUIPEMENTS.iter().enumerate() {
                let voulu = match (&version[j], i, j) {
                    (Some(m), _, _) => Some(m.clone()),
                    (None, 0, 0) => {
                        let mut m = Modele::new();
                        m.entry("eth0".to_owned())
                            .or_default()
                            .insert("description".to_owned(), "init".to_owned());
                        Some(m)
                    }
                    (None, _, _) => None,
                };
                if let Some(m) = voulu.filter(|m| s.modeles.get(*nom) != Some(m)) {
                    ops.push(((*nom).to_owned(), m));
                }
            }
            if !ops.is_empty() {
                s.ecrire(&ops);
            }
        }
        s
    }

    /// Écrit des différences telles quelles (étape finale d'un retour).
    fn ecrire_differences(
        &mut self,
        message: &str,
        ops: Vec<(IdEquipement, NumeroCommit, Difference)>,
    ) {
        let numero = self.dernier + 1;
        let mut changements = Vec::new();
        for (equipement, base, difference) in ops {
            self.versions.insert(equipement.to_string(), numero);
            changements.push(ChangementEquipement::Config {
                equipement,
                base: Some(base),
                difference,
            });
        }
        self.valider(message, changements);
    }

    /// Modèle de `e` à la version `k` (dernière écriture à ou avant `k`).
    fn modele_a(&self, e: &str, k: u64) -> Option<&Modele> {
        let mut courant = None;
        for notes in self.ecrits.iter().take(k as usize) {
            for (nom, m) in notes {
                if nom == e {
                    courant = Some(m);
                }
            }
        }
        courant
    }

    fn a_la_version(&self, e: &str, k: u64) -> ArbreDonnees {
        match reussi(
            self.magasin.lire_version(&id(e), n(k), &ctx()),
            "lire_version",
        ) {
            Some(a) => a,
            None => panic!("{e} n'a pas de config à la version {k}"),
        }
    }

    fn preparer(&self, cible: u64, portee: &PorteeRetour) -> PreparationRetour {
        reussi(
            self.magasin.preparer_retour(n(cible), portee, &ctx()),
            "preparer_retour",
        )
    }

    /// Équipements qui ont une config à la version `k`.
    fn presents_a(&self, k: u64) -> Vec<&'static str> {
        EQUIPEMENTS
            .iter()
            .copied()
            .filter(|e| self.modele_a(e, k).is_some())
            .collect()
    }

    /// Applique un retour préparé (seulement les différences non vides).
    fn appliquer_retour(&mut self, p: &PreparationRetour, cible: u64) {
        let ops: Vec<_> = p
            .equipements
            .iter()
            .filter(|r| !r.difference.est_vide())
            .map(|r| {
                (
                    r.equipement.clone(),
                    r.version_actuelle,
                    r.difference.clone(),
                )
            })
            .collect();
        if !ops.is_empty() {
            self.ecrire_differences(&message_retour(n(cible)), ops);
        }
    }
}

fn noms_equipements(p: &PreparationRetour) -> Vec<String> {
    p.equipements
        .iter()
        .map(|r| r.equipement.to_string())
        .collect()
}

proptest! {
    #![proptest_config(proptest_config())]

    #[test]
    fn prop_retour_ramene_exactement_a_la_cible(
        suite in suite_strategie(),
        choix in any::<prop::sample::Index>(),
    ) {
        // exigence: NSO-TXN-ROLLBACK-05
        let s = Scenario::depuis_suite(&suite);
        let nc = s.dernier;
        let k = choix.index(nc as usize) as u64 + 1;
        let p = s.preparer(k, &PorteeRetour::Tout);
        let attendus: Vec<String> = s.presents_a(k).iter().map(|e| (*e).to_owned()).collect();
        prop_assert_eq!(noms_equipements(&p), attendus);
        // Un équipement sans config à la cible, mais avec une config aujourd'hui, est ignoré.
        let ignores_attendus: Vec<String> = s
            .presents_a(nc)
            .into_iter()
            .filter(|e| s.modele_a(e, k).is_none())
            .map(str::to_owned)
            .collect();
        let ignores: Vec<String> = p.ignores.iter().map(|i| i.equipement.to_string()).collect();
        prop_assert_eq!(ignores, ignores_attendus);
        for r in &p.equipements {
            let e = r.equipement.to_string();
            let voulue = s.a_la_version(&e, k);
            prop_assert_eq!(&voulue, &arbre_de(s.modele_a(&e, k).unwrap_or(&Modele::new())));
            prop_assert_eq!(&r.cible, &voulue);
            prop_assert_eq!(applique(&s.a_la_version(&e, nc), &r.difference), voulue.clone());
            // Différence entre l'arbre obtenu et la cible : vide.
            let reste = reussi(diff(&applique(&s.a_la_version(&e, nc), &r.difference), &voulue), "différence");
            prop_assert!(reste.est_vide());
        }
    }

    #[test]
    fn prop_retour_vers_l_actuelle_vide(suite in suite_strategie()) {
        // exigence: NSO-CLI-CONFIG-09
        let s = Scenario::depuis_suite(&suite);
        let p = s.preparer(s.dernier, &PorteeRetour::Tout);
        prop_assert_eq!(noms_equipements(&p), s.presents_a(s.dernier));
        prop_assert!(p.ignores.is_empty());
        prop_assert!(p.equipements.iter().all(|r| r.difference.est_vide()));
        prop_assert!(p.est_vide());
    }

    #[test]
    fn prop_retour_idempotent(
        suite in suite_strategie(),
        choix in any::<prop::sample::Index>(),
    ) {
        // exigence: NSO-TXN-ROLLBACK-05
        let mut s = Scenario::depuis_suite(&suite);
        let k = choix.index(s.dernier as usize) as u64 + 1;
        let p = s.preparer(k, &PorteeRetour::Tout);
        s.appliquer_retour(&p, k);
        let apres = s.preparer(k, &PorteeRetour::Tout);
        prop_assert!(apres.est_vide());
        for r in &apres.equipements {
            let e = r.equipement.to_string();
            prop_assert_eq!(s.a_la_version(&e, s.dernier), s.a_la_version(&e, k));
        }
    }

    #[test]
    fn prop_retour_partiel_ne_touche_pas_les_autres(
        suite in suite_strategie(),
        choix in any::<prop::sample::Index>(),
        masque in prop::collection::vec(any::<bool>(), 3),
    ) {
        // exigence: NSO-CLI-CONFIG-11
        let mut s = Scenario::depuis_suite(&suite);
        let avant = s.dernier;
        let k = choix.index(avant as usize) as u64 + 1;
        let choisis: Vec<&str> = EQUIPEMENTS
            .iter()
            .copied()
            .enumerate()
            .filter(|(j, e)| masque[*j] && s.modele_a(e, k).is_some())
            .map(|(_, e)| e)
            .collect();
        let portee = PorteeRetour::Equipements(choisis.iter().map(|e| id(e)).collect());
        let p = s.preparer(k, &portee);
        prop_assert_eq!(noms_equipements(&p), choisis.iter().map(|e| (*e).to_owned()).collect::<Vec<_>>());
        s.appliquer_retour(&p, k);
        for e in s.presents_a(avant) {
            let maintenant = s.a_la_version(e, s.dernier);
            if choisis.contains(&e) {
                prop_assert_eq!(maintenant, s.a_la_version(e, k));
            } else {
                prop_assert_eq!(maintenant, s.a_la_version(e, avant));
            }
        }
    }

    #[test]
    fn prop_fraicheur_refuse_ssi_branche_touchee_changee(
        suite in suite_strategie(),
        choix in any::<prop::sample::Index>(),
        qui in any::<prop::sample::Index>(),
        interface in prop::sample::select(INTERFACES.to_vec()),
        feuille in prop::sample::select(FEUILLES.to_vec()),
    ) {
        // exigence: NSO-TXN-CONCURRENCE-04
        let mut s = Scenario::depuis_suite(&suite);
        let k = choix.index(s.dernier as usize) as u64 + 1;
        let p = s.preparer(k, &PorteeRetour::Tout);
        // Une écriture quelconque entre la préparation et la vérification : une feuille d'un
        // équipement qui a une config.
        let existants = s.presents_a(s.dernier);
        let w = existants[qui.index(existants.len())];
        let mut nouveau = s.modeles.get(w).cloned().unwrap_or_default();
        nouveau
            .entry(interface.to_owned())
            .or_default()
            .insert(feuille.to_owned(), "ecrit".to_owned());
        prop_assume!(s.modeles.get(w) != Some(&nouveau));
        s.ecrire(&[(w.to_owned(), nouveau)]);
        let chemin_ecrit = ch(&format!("{RACINE}/interface[name='{interface}']/{feuille}"));
        // Refus attendu si et seulement si la branche d'un chemin touché contient la feuille écrite.
        let refus_attendu = p
            .equipements
            .iter()
            .filter(|r| r.equipement == id(w))
            .any(|r| {
                r.difference
                    .chemins_touches()
                    .iter()
                    .any(|c| c.est_prefixe_de(&chemin_ecrit))
            });
        let resultat = p.verifier_fraicheur(&s.magasin, &ctx());
        if refus_attendu {
            match resultat {
                Err(ErreurStockage::ConflitDeVersion { equipement, branches, .. }) => {
                    prop_assert_eq!(equipement, id(w));
                    prop_assert!(!branches.is_empty());
                }
                autre => prop_assert!(false, "conflit attendu : {:?}", autre),
            }
        } else {
            let cibles = match resultat {
                Ok(c) => c,
                Err(e) => return Err(TestCaseError::fail(format!("accepté attendu : {e:?}"))),
            };
            prop_assert_eq!(cibles.len(), p.equipements.len());
            for (c, r) in cibles.iter().zip(&p.equipements) {
                let e = r.equipement.to_string();
                let trouvee = s.a_la_version(&e, s.dernier);
                prop_assert_eq!(&c.equipement, &r.equipement);
                prop_assert_eq!(c.base, n(s.versions.get(&e).copied().unwrap_or(0)));
                // R11 : la cible est la config trouvée plus la différence du retour.
                prop_assert_eq!(&c.cible, &applique(&trouvee, &r.difference));
                if c.base == r.version_actuelle {
                    prop_assert_eq!(&c.cible, &r.cible);
                }
                let d = reussi(diff(&trouvee, &c.cible), "différence");
                prop_assert_eq!(d.chemins_touches(), r.difference.chemins_touches());
            }
        }
    }
}
