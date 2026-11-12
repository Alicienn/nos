//! Tests d'acceptation (WP213T) : préparation d'un retour en arrière et contrôle de fraîcheur de
//! `nos-store` (contrat WP202, § 4 ; corps de WP213).
//!
//! Le module YANG `ex-rt` est inventé pour ces tests. Chaque config est décrite par un petit modèle
//! en mémoire (`Modele` : interface -> feuille -> valeur) qui sert d'oracle. Le magasin n'écrit pas
//! le retour : les tests simulent l'étape finale (la transaction de M4) avec `valider_commit`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::{Difference, appliquer, diff};
use nos_store::erreurs::ErreurStockage;
use nos_store::format::FournisseurSchemas;
use nos_store::historique::{FiltreJournal, ResumeCommit};
use nos_store::moteur::{
    ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
};
use nos_store::retour::{
    EquipementIgnore, PorteeRetour, PreparationRetour, RaisonIgnore, message_retour,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, EmpreinteSchema, FormatSource};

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

/// Même module avec une révision : une autre empreinte de schéma.
const EX_RT_AUTRE: &str = r#"
module ex-rt {
  yang-version 1.1; namespace "urn:nos:test:rt"; prefix rt;
  revision 2026-11-10;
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

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn compiler(texte: &str) -> Arc<ContexteYang> {
    let b = reussi(
        ConstructeurContexte::nouveau().ajouter_module_texte(texte, FormatSource::Yang),
        "module de test",
    );
    Arc::new(reussi(b.compiler(), "compilation du schéma de test"))
}

fn ctx() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compiler(EX_RT)))
}

fn ctx_autre() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compiler(EX_RT_AUTRE)))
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

/// `modele(&[("eth0", &[("description", "a")])])`.
fn modele(entrees: &[(&str, &[(&str, &str)])]) -> Modele {
    entrees
        .iter()
        .map(|(nom, feuilles)| {
            (
                (*nom).to_owned(),
                feuilles
                    .iter()
                    .map(|(f, v)| ((*f).to_owned(), (*v).to_owned()))
                    .collect(),
            )
        })
        .collect()
}

fn arbre_avec(schema: Arc<ContexteYang>, m: &Modele) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(schema);
    for (nom, feuilles) in m {
        for (feuille, valeur) in feuilles {
            let chemin = ch(&format!("{RACINE}/interface[name='{nom}']/{feuille}"));
            reussi(a.definir_texte(&chemin, valeur), "définir une feuille");
        }
    }
    a
}

fn arbre_de(m: &Modele) -> ArbreDonnees {
    arbre_avec(ctx(), m)
}

fn feuille(interface: &str, nom: &str) -> CheminDonnees {
    ch(&format!("{RACINE}/interface[name='{interface}']/{nom}"))
}

/// Applique une différence à une copie de l'arbre.
fn applique(arbre: &ArbreDonnees, d: &Difference) -> ArbreDonnees {
    let mut copie = arbre.clone();
    reussi(appliquer(&mut copie, d), "application de la différence");
    copie
}

fn noms_equipements(p: &PreparationRetour) -> Vec<String> {
    p.equipements
        .iter()
        .map(|r| r.equipement.to_string())
        .collect()
}

fn noms_ignores(p: &PreparationRetour) -> Vec<String> {
    p.ignores.iter().map(|i| i.equipement.to_string()).collect()
}

/// Ce que M4 écrit à la fin d'un retour : (équipement, base, différence) de chaque équipement.
fn operations_du_retour(p: &PreparationRetour) -> Vec<(IdEquipement, NumeroCommit, Difference)> {
    p.equipements
        .iter()
        .map(|r| {
            (
                r.equipement.clone(),
                r.version_actuelle,
                r.difference.clone(),
            )
        })
        .collect()
}

/// Magasin en mémoire et oracle : tout ce qui est écrit par `ecrire` est aussi noté dans le modèle.
struct Banc {
    magasin: Magasin,
    dernier: u64,
    versions: BTreeMap<String, u64>,
    modeles: BTreeMap<String, Modele>,
    fiches: BTreeSet<String>,
}

impl Banc {
    fn nouveau() -> Banc {
        Banc {
            magasin: reussi(Magasin::en_memoire(), "magasin en mémoire"),
            dernier: 0,
            versions: BTreeMap::new(),
            modeles: BTreeMap::new(),
            fiches: BTreeSet::new(),
        }
    }

    fn valider(&mut self, message: &str, changements: Vec<ChangementEquipement>) -> NumeroCommit {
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
        numero
    }

    /// Un commit qui écrit la config de chaque équipement donné (crée la fiche si besoin).
    fn ecrire(&mut self, ops: &[(&str, Modele)]) -> NumeroCommit {
        let mut changements = Vec::new();
        let numero = self.dernier + 1;
        for (e, m) in ops {
            if !self.fiches.contains(*e) {
                changements.push(ChangementEquipement::Fiche {
                    equipement: id(e),
                    fiche: Some(format!("fiche {e}").into_bytes()),
                });
                self.fiches.insert((*e).to_owned());
            }
            let vide = Modele::new();
            let avant = arbre_de(self.modeles.get(*e).unwrap_or(&vide));
            changements.push(ChangementEquipement::Config {
                equipement: id(e),
                base: self.versions.get(*e).copied().map(NumeroCommit),
                difference: reussi(diff(&avant, &arbre_de(m)), "différence"),
            });
            self.versions.insert((*e).to_owned(), numero);
            self.modeles.insert((*e).to_owned(), m.clone());
        }
        self.valider("commit de test", changements)
    }

    /// Un commit qui retire la fiche (et donc la config) de l'équipement.
    fn retirer(&mut self, e: &str) -> NumeroCommit {
        self.fiches.remove(e);
        self.versions.remove(e);
        self.modeles.remove(e);
        self.valider(
            "retrait",
            vec![ChangementEquipement::Fiche {
                equipement: id(e),
                fiche: None,
            }],
        )
    }

    /// Un commit qui remet seulement la fiche de l'équipement (sans config).
    fn remettre_fiche(&mut self, e: &str) -> NumeroCommit {
        self.fiches.insert(e.to_owned());
        self.valider(
            "fiche remise",
            vec![ChangementEquipement::Fiche {
                equipement: id(e),
                fiche: Some(b"fiche remise".to_vec()),
            }],
        )
    }

    /// Écrit des différences telles quelles (étape finale d'un retour) avec leur version de base.
    fn ecrire_differences(
        &mut self,
        message: &str,
        ops: Vec<(IdEquipement, NumeroCommit, Difference)>,
    ) -> NumeroCommit {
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
        self.valider(message, changements)
    }

    /// Config de `e` à la version `k` (panique si l'équipement n'en a pas).
    fn a_la_version(&self, e: &str, k: u64) -> ArbreDonnees {
        match reussi(
            self.magasin.lire_version(&id(e), n(k), &ctx()),
            "lire_version",
        ) {
            Some(a) => a,
            None => panic!("{e} n'a pas de config à la version {k}"),
        }
    }

    fn actuelle(&self, e: &str) -> ArbreDonnees {
        self.a_la_version(e, self.dernier)
    }

    fn journal(&self) -> Vec<ResumeCommit> {
        reussi(self.magasin.journal(&FiltreJournal::default()), "journal")
    }

    fn dernier_commit(&self) -> Option<NumeroCommit> {
        reussi(self.magasin.dernier_commit(), "dernier_commit")
    }

    fn preparer(&self, cible: u64, portee: &PorteeRetour) -> PreparationRetour {
        reussi(
            self.magasin.preparer_retour(n(cible), portee, &ctx()),
            "preparer_retour",
        )
    }
}

/// v1, v2, v3 sur `r1` et `r2` (un commit par version, les deux équipements à chaque fois).
fn trois_versions() -> Banc {
    let mut b = Banc::nouveau();
    b.ecrire(&[
        (
            "r1",
            modele(&[
                ("eth0", &[("description", "a1")]),
                ("eth1", &[("mtu", "1500")]),
            ]),
        ),
        ("r2", modele(&[("eth0", &[("description", "b1")])])),
    ]);
    b.ecrire(&[
        (
            "r1",
            modele(&[
                ("eth0", &[("description", "a2")]),
                ("eth1", &[("mtu", "1500")]),
                ("eth2", &[("description", "neuf")]),
            ]),
        ),
        (
            "r2",
            modele(&[("eth0", &[("description", "b2"), ("mtu", "9000")])]),
        ),
    ]);
    b.ecrire(&[
        (
            "r1",
            modele(&[
                ("eth0", &[("description", "a3")]),
                ("eth1", &[("mtu", "1400")]),
            ]),
        ),
        (
            "r2",
            modele(&[
                ("eth0", &[("description", "b3")]),
                ("eth5", &[("description", "z")]),
            ]),
        ),
    ]);
    b
}

/// v1, v2, v3 sur `r1` et `r2`, avec `r3` ajouté en v3.
fn r3_ajoute_en_v3() -> Banc {
    let mut b = Banc::nouveau();
    b.ecrire(&[
        ("r1", modele(&[("eth0", &[("description", "a1")])])),
        ("r2", modele(&[("eth0", &[("description", "b1")])])),
    ]);
    b.ecrire(&[
        ("r1", modele(&[("eth0", &[("description", "a2")])])),
        ("r2", modele(&[("eth0", &[("description", "b2")])])),
    ]);
    b.ecrire(&[
        ("r1", modele(&[("eth0", &[("description", "a3")])])),
        ("r2", modele(&[("eth0", &[("description", "b3")])])),
        ("r3", modele(&[("eth0", &[("description", "c3")])])),
    ]);
    b
}

/// Fournisseur qui ne connaît rien.
struct SansSchema;

impl FournisseurSchemas for SansSchema {
    fn schema(&self, _empreinte: EmpreinteSchema) -> Option<Arc<ContexteYang>> {
        None
    }
}

fn tout() -> PorteeRetour {
    PorteeRetour::Tout
}

fn equipements(liste: &[&str]) -> PorteeRetour {
    PorteeRetour::Equipements(liste.iter().map(|e| id(e)).collect())
}

#[test]
fn retour_prepare_ramene_a_la_cible() {
    // exigence: NSO-TXN-ROLLBACK-05
    let b = trois_versions();
    let p = b.preparer(1, &tout());
    assert_eq!(p.commit_cible, n(1));
    assert_eq!(noms_equipements(&p), vec!["r1", "r2"]);
    assert!(p.ignores.is_empty());
    for r in &p.equipements {
        let e = r.equipement.to_string();
        assert_eq!(r.version_actuelle, n(3), "version actuelle de {e}");
        let voulue = b.a_la_version(&e, 1);
        assert_eq!(r.cible, voulue, "cible de {e}");
        assert_eq!(
            applique(&b.actuelle(&e), &r.difference),
            voulue,
            "appliquer(actuelle, difference) pour {e}"
        );
        assert!(
            !r.difference.est_vide(),
            "{e} a changé depuis v1 : la différence n'est pas vide"
        );
    }
    // Même résultat sur un instantané.
    let vue = reussi(b.magasin.lecture(), "lecture");
    let p2 = reussi(
        vue.preparer_retour(n(1), &tout(), &ctx()),
        "preparer_retour",
    );
    assert_eq!(noms_equipements(&p2), vec!["r1", "r2"]);
    assert_eq!(p2.equipements[0].cible, p.equipements[0].cible);
}

#[test]
fn retour_application_nouvelle_version_historique_intact() {
    // exigence: BRIEF-SIG-3
    let mut b = trois_versions();
    let avant_journal = b.journal();
    let v2_r1 = b.a_la_version("r1", 2);
    let v3_r1 = b.a_la_version("r1", 3);
    let v2_r2 = b.a_la_version("r2", 2);
    let v3_r2 = b.a_la_version("r2", 3);
    let p = b.preparer(1, &tout());
    assert_eq!(message_retour(n(1)), "retour vers la version 1");
    let numero = b.ecrire_differences(&message_retour(n(1)), operations_du_retour(&p));
    assert_eq!(numero, n(4));
    assert_eq!(b.a_la_version("r1", 4), b.a_la_version("r1", 1));
    assert_eq!(b.a_la_version("r2", 4), b.a_la_version("r2", 1));
    // L'historique est intact.
    assert_eq!(b.a_la_version("r1", 2), v2_r1);
    assert_eq!(b.a_la_version("r1", 3), v3_r1);
    assert_eq!(b.a_la_version("r2", 2), v2_r2);
    assert_eq!(b.a_la_version("r2", 3), v3_r2);
    let apres_journal = b.journal();
    assert_eq!(apres_journal.len(), avant_journal.len() + 1);
    // Le journal va du plus récent au plus ancien : le commit de retour est en tête, l'ancien
    // historique est intact en suffixe.
    assert_eq!(apres_journal[0].numero, n(4));
    assert_eq!(apres_journal[0].message, "retour vers la version 1");
    assert_eq!(apres_journal[1..], avant_journal[..]);
}

#[test]
fn retour_partiel_un_equipement() {
    // exigence: NSO-CLI-CONFIG-11
    let mut b = trois_versions();
    let v3_r2 = b.actuelle("r2");
    let p = b.preparer(1, &equipements(&["r1"]));
    assert_eq!(noms_equipements(&p), vec!["r1"]);
    assert!(p.ignores.is_empty(), "r2 est hors portée : pas listé");
    let numero = b.ecrire_differences(&message_retour(n(1)), operations_du_retour(&p));
    assert_eq!(b.a_la_version("r1", numero.0), b.a_la_version("r1", 1));
    assert_eq!(b.a_la_version("r2", numero.0), v3_r2);
}

#[test]
fn retour_vers_la_version_actuelle_vide() {
    // exigence: NSO-CLI-CONFIG-09
    let b = trois_versions();
    let p = b.preparer(3, &tout());
    assert_eq!(noms_equipements(&p), vec!["r1", "r2"]);
    assert!(p.equipements.iter().all(|r| r.difference.est_vide()));
    assert!(p.est_vide(), "rien à appliquer");
}

#[test]
fn retour_cible_inconnue() {
    // exigence: NSO-CLI-CONFIG-09
    let b = trois_versions();
    for portee in [tout(), equipements(&["r1"]), equipements(&[])] {
        let r = b.magasin.preparer_retour(n(99), &portee, &ctx());
        assert!(
            matches!(&r, Err(ErreurStockage::CommitInconnu { numero }) if *numero == n(99)),
            "{portee:?} : {r:?}"
        );
    }
    let vue = reussi(b.magasin.lecture(), "lecture");
    let r = vue.preparer_retour(n(99), &tout(), &ctx());
    assert!(matches!(r, Err(ErreurStockage::CommitInconnu { .. })));
    assert_eq!(b.dernier_commit(), Some(n(3)));
}

#[test]
fn retour_cible_zero() {
    // exigence: NSO-CLI-CONFIG-09
    let b = trois_versions();
    for portee in [tout(), equipements(&["r1"]), equipements(&[])] {
        let r = b.magasin.preparer_retour(n(0), &portee, &ctx());
        assert!(
            matches!(&r, Err(ErreurStockage::CommitInconnu { numero }) if *numero == n(0)),
            "{portee:?} : {r:?}"
        );
    }
}

#[test]
fn retour_equipement_ajoute_apres_la_cible_ignore() {
    // exigence: BRIEF-SIG-3
    let mut b = r3_ajoute_en_v3();
    let config_r3 = b.actuelle("r3");
    let p = b.preparer(1, &tout());
    assert_eq!(noms_equipements(&p), vec!["r1", "r2"]);
    assert_eq!(
        p.ignores,
        vec![EquipementIgnore {
            equipement: id("r3"),
            raison: RaisonIgnore::SansConfigALaCible,
        }]
    );
    // On applique le retour : la config de r3 reste.
    let numero = b.ecrire_differences(&message_retour(n(1)), operations_du_retour(&p));
    assert_eq!(b.a_la_version("r3", numero.0), config_r3);
}

#[test]
fn retour_equipement_explicite_sans_config_erreur() {
    // exigence: BRIEF-SIG-3
    let b = r3_ajoute_en_v3();
    let r = b
        .magasin
        .preparer_retour(n(1), &equipements(&["r3"]), &ctx());
    assert!(
        matches!(&r, Err(ErreurStockage::RetourImpossible { equipement, .. }) if *equipement == id("r3")),
        "{r:?}"
    );
    // Nommé avec d'autres : l'erreur est la même, rien de partiel.
    let r = b
        .magasin
        .preparer_retour(n(1), &equipements(&["r1", "r3"]), &ctx());
    assert!(
        matches!(&r, Err(ErreurStockage::RetourImpossible { equipement, .. }) if *equipement == id("r3")),
        "{r:?}"
    );
}

#[test]
fn retour_equipement_retire_depuis_ignore() {
    // exigence: BRIEF-SIG-3
    let mut b = Banc::nouveau();
    b.ecrire(&[
        ("r1", modele(&[("eth0", &[("description", "a1")])])),
        ("r2", modele(&[("eth0", &[("description", "b1")])])),
    ]);
    b.ecrire(&[("r1", modele(&[("eth0", &[("description", "a2")])]))]);
    b.retirer("r2");
    let p = b.preparer(1, &tout());
    assert_eq!(noms_equipements(&p), vec!["r1"]);
    assert_eq!(
        p.ignores,
        vec![EquipementIgnore {
            equipement: id("r2"),
            raison: RaisonIgnore::RetireDepuis,
        }]
    );
    let r = b
        .magasin
        .preparer_retour(n(1), &equipements(&["r2"]), &ctx());
    assert!(
        matches!(&r, Err(ErreurStockage::RetourImpossible { equipement, .. }) if *equipement == id("r2")),
        "{r:?}"
    );
}

#[test]
fn retour_equipement_remis_sans_config_ignore() {
    // exigence: BRIEF-SIG-3
    let mut b = Banc::nouveau();
    b.ecrire(&[
        ("r1", modele(&[("eth0", &[("description", "a1")])])),
        ("r2", modele(&[("eth0", &[("description", "b1")])])),
    ]);
    b.retirer("r2");
    b.remettre_fiche("r2");
    b.ecrire(&[("r1", modele(&[("eth0", &[("description", "a2")])]))]);
    let p = b.preparer(1, &tout());
    assert_eq!(noms_equipements(&p), vec!["r1"]);
    assert_eq!(
        p.ignores,
        vec![EquipementIgnore {
            equipement: id("r2"),
            raison: RaisonIgnore::RetireDepuis,
        }]
    );
}

#[test]
fn retour_equipement_ajoute_puis_retire_absent() {
    // exigence: BRIEF-SIG-3
    let mut b = Banc::nouveau();
    b.ecrire(&[("r1", modele(&[("eth0", &[("description", "a1")])]))]);
    b.ecrire(&[("r4", modele(&[("eth0", &[("description", "d")])]))]);
    b.retirer("r4");
    let p = b.preparer(1, &tout());
    assert_eq!(noms_equipements(&p), vec!["r1"]);
    assert!(p.ignores.is_empty(), "r4 est absent du résultat");
    let r = b
        .magasin
        .preparer_retour(n(1), &equipements(&["r4"]), &ctx());
    assert!(
        matches!(&r, Err(ErreurStockage::RetourImpossible { equipement, .. }) if *equipement == id("r4")),
        "{r:?}"
    );
}

#[test]
fn retour_fraicheur_inchangee() {
    // exigence: NSO-TXN-CONCURRENCE-02
    let b = trois_versions();
    let p = b.preparer(1, &tout());
    let cibles = reussi(p.verifier_fraicheur(&b.magasin, &ctx()), "fraîcheur");
    assert_eq!(cibles.len(), 2);
    for (c, r) in cibles.iter().zip(&p.equipements) {
        assert_eq!(c.equipement, r.equipement);
        assert_eq!(c.base, r.version_actuelle);
        assert_eq!(
            c.cible, r.cible,
            "version inchangée : cible de la préparation"
        );
    }
}

#[test]
fn retour_conflit_meme_branche() {
    // exigence: NSO-TXN-CONCURRENCE-04
    let mut b = trois_versions();
    let p = b.preparer(1, &equipements(&["r1"]));
    // Après la préparation, un commit change la feuille que le retour doit restaurer.
    b.ecrire(&[(
        "r1",
        modele(&[
            ("eth0", &[("description", "autre")]),
            ("eth1", &[("mtu", "1400")]),
        ]),
    )]);
    let r = p.verifier_fraicheur(&b.magasin, &ctx());
    match r {
        Err(ErreurStockage::ConflitDeVersion {
            equipement,
            attendue,
            trouvee,
            branches,
        }) => {
            assert_eq!(equipement, id("r1"));
            assert_eq!(attendue, n(3));
            assert_eq!(trouvee, n(4));
            assert!(
                branches.contains(&feuille("eth0", "description")),
                "branches : {branches:?}"
            );
        }
        autre => panic!("conflit attendu : {autre:?}"),
    }
}

#[test]
fn retour_ecriture_ailleurs_acceptee() {
    // exigence: NSO-TXN-CONCURRENCE-04
    let mut b = trois_versions();
    let p = b.preparer(1, &equipements(&["r1"]));
    // Autre branche du même équipement : eth7 (le retour touche eth0 et eth1).
    let v4 = b.ecrire(&[(
        "r1",
        modele(&[
            ("eth0", &[("description", "a3")]),
            ("eth1", &[("mtu", "1400")]),
            ("eth7", &[("mtu", "9")]),
        ]),
    )]);
    let cibles = reussi(p.verifier_fraicheur(&b.magasin, &ctx()), "fraîcheur");
    assert_eq!(cibles.len(), 1);
    let c = &cibles[0];
    assert_eq!(c.equipement, id("r1"));
    assert_eq!(c.base, v4, "base = la version trouvée");
    // La cible contient le retour ET l'écriture ailleurs.
    let attendu = modele(&[
        ("eth0", &[("description", "a1")]),
        ("eth1", &[("mtu", "1500")]),
        ("eth7", &[("mtu", "9")]),
    ]);
    assert_eq!(c.cible, arbre_de(&attendu));
    // On l'écrit comme le fait M4 : diff(base relue, cible), avec la base.
    let base_relue = b.a_la_version("r1", c.base.0);
    let d = reussi(diff(&base_relue, &c.cible), "différence");
    let v5 = b.ecrire_differences(
        &message_retour(n(1)),
        vec![(c.equipement.clone(), c.base, d)],
    );
    assert_eq!(b.a_la_version("r1", v5.0), arbre_de(&attendu));
}

#[test]
fn retour_ecriture_ailleurs_puis_retour_la_garde() {
    // exigence: NSO-TXN-CONCURRENCE-04
    let mut b = trois_versions();
    let p = b.preparer(1, &equipements(&["r1"]));
    let ailleurs = modele(&[
        ("eth0", &[("description", "a3")]),
        ("eth1", &[("mtu", "1400")]),
        ("eth9", &[("description", "ecrit ailleurs")]),
    ]);
    b.ecrire(&[("r1", ailleurs)]);
    let cibles = reussi(p.verifier_fraicheur(&b.magasin, &ctx()), "fraîcheur");
    let c = &cibles[0];
    // La cible périmée de la préparation ne contient pas l'écriture ailleurs : l'envoyer l'effacerait.
    assert_ne!(c.cible, p.equipements[0].cible);
    let base_relue = b.a_la_version("r1", c.base.0);
    let d = reussi(diff(&base_relue, &c.cible), "différence");
    let v = b.ecrire_differences(
        &message_retour(n(1)),
        vec![(c.equipement.clone(), c.base, d)],
    );
    let attendu = modele(&[
        ("eth0", &[("description", "a1")]),
        ("eth1", &[("mtu", "1500")]),
        ("eth9", &[("description", "ecrit ailleurs")]),
    ]);
    assert_eq!(
        b.a_la_version("r1", v.0),
        arbre_de(&attendu),
        "l'écriture ailleurs reste"
    );
}

#[test]
fn retour_cible_rendue_garde_la_difference_du_retour() {
    // exigence: NSO-TXN-CONCURRENCE-04
    // R11 : diff(config trouvée, cible) touche les mêmes chemins que la différence du retour.
    let mut b = trois_versions();
    let p = b.preparer(1, &equipements(&["r1"]));
    b.ecrire(&[(
        "r1",
        modele(&[
            ("eth0", &[("description", "a3")]),
            ("eth1", &[("mtu", "1400")]),
            ("eth9", &[("mtu", "1")]),
        ]),
    )]);
    let cibles = reussi(p.verifier_fraicheur(&b.magasin, &ctx()), "fraîcheur");
    let trouvee = b.actuelle("r1");
    let d = reussi(diff(&trouvee, &cibles[0].cible), "différence");
    assert_eq!(
        d.chemins_touches(),
        p.equipements[0].difference.chemins_touches()
    );
    assert_eq!(
        applique(&trouvee, &p.equipements[0].difference),
        cibles[0].cible
    );
}

#[test]
fn retour_ecriture_autre_equipement_acceptee() {
    // exigence: NSO-TXN-CONCURRENCE-02
    let mut b = trois_versions();
    let p = b.preparer(1, &equipements(&["r1"]));
    b.ecrire(&[("r2", modele(&[("eth0", &[("description", "autre")])]))]);
    let cibles = reussi(p.verifier_fraicheur(&b.magasin, &ctx()), "fraîcheur");
    assert_eq!(cibles.len(), 1);
    assert_eq!(cibles[0].equipement, id("r1"));
    assert_eq!(
        cibles[0].base,
        n(3),
        "r1 n'a pas bougé : sa version d'origine"
    );
    assert_eq!(cibles[0].cible, p.equipements[0].cible);
}

#[test]
fn retour_fraicheur_equipement_retire_depuis_la_preparation() {
    // exigence: NSO-TXN-CONCURRENCE-04
    let mut b = trois_versions();
    let p = b.preparer(1, &tout());
    b.retirer("r2");
    let r = p.verifier_fraicheur(&b.magasin, &ctx());
    assert!(
        matches!(&r, Err(ErreurStockage::RetourImpossible { equipement, .. }) if *equipement == id("r2")),
        "{r:?}"
    );
}

#[test]
fn retour_ne_modifie_rien() {
    // exigence: BRIEF-TECH-8
    let b = trois_versions();
    let dernier = b.dernier_commit();
    let journal = b.journal();
    let r1 = b.actuelle("r1");
    let p = b.preparer(1, &tout());
    let cibles = reussi(p.verifier_fraicheur(&b.magasin, &ctx()), "fraîcheur");
    assert_eq!(cibles.len(), 2);
    assert_eq!(b.dernier_commit(), dernier);
    assert_eq!(b.dernier_commit(), Some(n(3)));
    assert_eq!(b.journal(), journal);
    assert_eq!(b.actuelle("r1"), r1);
}

#[test]
fn retour_portee_vide() {
    // exigence: NSO-CLI-CONFIG-11
    let b = trois_versions();
    let p = b.preparer(1, &equipements(&[]));
    assert!(p.equipements.is_empty());
    assert!(p.ignores.is_empty());
    assert!(p.est_vide());
    let cibles = reussi(p.verifier_fraicheur(&b.magasin, &ctx()), "fraîcheur");
    assert!(cibles.is_empty());
}

#[test]
fn retour_portee_doublons_comptes_une_fois() {
    // exigence: NSO-CLI-CONFIG-11
    let b = trois_versions();
    let p = b.preparer(1, &equipements(&["r2", "r1", "r1"]));
    assert_eq!(noms_equipements(&p), vec!["r1", "r2"]);
}

#[test]
fn retour_est_vide() {
    // exigence: NSO-CLI-CONFIG-09
    let b = trois_versions();
    assert!(!b.preparer(1, &tout()).est_vide());
    assert!(b.preparer(3, &tout()).est_vide());
    // Les ignorés ne comptent pas : r1 inchangé depuis v1, r3 ajouté après.
    let mut c = Banc::nouveau();
    c.ecrire(&[("r1", modele(&[("eth0", &[("description", "a1")])]))]);
    c.ecrire(&[("r3", modele(&[("eth0", &[("description", "c")])]))]);
    let p = c.preparer(1, &tout());
    assert_eq!(noms_ignores(&p), vec!["r3"]);
    assert!(p.est_vide());
}

#[test]
fn retour_schema_incompatible() {
    // exigence: BRIEF-SIG-3
    let mut b = Banc::nouveau();
    // v1 : r1 écrit avec l'autre schéma.
    let m1 = modele(&[("eth0", &[("description", "a1")])]);
    let autre = arbre_avec(ctx_autre(), &m1);
    let vide_autre = ArbreDonnees::nouveau(ctx_autre());
    b.valider(
        "autre schéma",
        vec![
            ChangementEquipement::Fiche {
                equipement: id("r1"),
                fiche: Some(b"fiche r1".to_vec()),
            },
            ChangementEquipement::Config {
                equipement: id("r1"),
                base: None,
                difference: reussi(diff(&vide_autre, &autre), "différence"),
            },
        ],
    );
    // v2 : r1 retiré puis recréé avec le schéma courant, dans le même commit.
    let m2 = modele(&[("eth0", &[("description", "a2")])]);
    b.valider(
        "schéma courant",
        vec![
            ChangementEquipement::Fiche {
                equipement: id("r1"),
                fiche: None,
            },
            ChangementEquipement::Fiche {
                equipement: id("r1"),
                fiche: Some(b"fiche r1".to_vec()),
            },
            ChangementEquipement::Config {
                equipement: id("r1"),
                base: None,
                difference: reussi(
                    diff(&ArbreDonnees::nouveau(ctx()), &arbre_de(&m2)),
                    "différence",
                ),
            },
        ],
    );
    let r = b.magasin.preparer_retour(n(1), &tout(), &ctx());
    assert!(
        matches!(&r, Err(ErreurStockage::SchemaIncompatible { equipement, .. }) if *equipement == id("r1")),
        "{r:?}"
    );
    let vue = reussi(b.magasin.lecture(), "lecture");
    let r = vue.preparer_retour(n(1), &equipements(&["r1"]), &ctx());
    assert!(matches!(r, Err(ErreurStockage::SchemaIncompatible { .. })));
    assert_eq!(b.dernier_commit(), Some(n(2)), "rien n'a été écrit");
}

#[test]
fn retour_schema_absent() {
    // exigence: BRIEF-SIG-3
    let mut b = trois_versions();
    let r = b.magasin.preparer_retour(n(1), &tout(), &SansSchema);
    assert!(matches!(r, Err(ErreurStockage::SchemaAbsent { .. })));
    let p = b.preparer(1, &tout());
    // Écriture ailleurs sur r1 (branche non touchée par le retour) : la version a bougé, le contrôle
    // doit donc relire la config, ce qui demande le schéma. Sans écriture, il accepterait sans schéma.
    b.ecrire(&[(
        "r1",
        modele(&[
            ("eth0", &[("description", "a3")]),
            ("eth1", &[("mtu", "1400")]),
            ("eth9", &[("description", "x")]),
        ]),
    )]);
    let r = p.verifier_fraicheur(&b.magasin, &SansSchema);
    assert!(
        matches!(r, Err(ErreurStockage::SchemaAbsent { .. })),
        "{r:?}"
    );
}

#[test]
fn retour_version_actuelle_est_celle_de_l_equipement() {
    // exigence: NSO-TXN-CONCURRENCE-02
    let mut b = trois_versions();
    b.ecrire(&[("r2", modele(&[("eth0", &[("description", "b4")])]))]);
    assert_eq!(b.dernier_commit(), Some(n(4)));
    let p = b.preparer(1, &tout());
    assert_eq!(p.equipements[0].equipement, id("r1"));
    assert_eq!(
        p.equipements[0].version_actuelle,
        n(3),
        "r1 n'a pas bougé en v4"
    );
    assert_eq!(p.equipements[1].equipement, id("r2"));
    assert_eq!(p.equipements[1].version_actuelle, n(4));
}

#[test]
fn retour_ordre_deterministe() {
    // exigence: BRIEF-TECH-8
    let mut b = Banc::nouveau();
    for e in ["eq3", "eq1", "eq2"] {
        b.ecrire(&[(e, modele(&[("eth0", &[("description", "v1")])]))]);
    }
    let cible = b.dernier;
    for e in ["eq2", "eq3", "eq1"] {
        b.ecrire(&[(e, modele(&[("eth0", &[("description", "v2")])]))]);
    }
    // Ajoutés après la cible, dans le désordre : ils seront ignorés.
    for e in ["zz", "aa", "mm"] {
        b.ecrire(&[(e, modele(&[("eth0", &[("description", "x")])]))]);
    }
    let p1 = b.preparer(cible, &tout());
    let p2 = b.preparer(cible, &tout());
    assert_eq!(noms_equipements(&p1), vec!["eq1", "eq2", "eq3"]);
    assert_eq!(noms_equipements(&p1), noms_equipements(&p2));
    assert_eq!(noms_ignores(&p1), vec!["aa", "mm", "zz"]);
    assert_eq!(noms_ignores(&p1), noms_ignores(&p2));
    let nommes = b.preparer(cible, &equipements(&["eq3", "eq1", "eq2"]));
    assert_eq!(noms_equipements(&nommes), vec!["eq1", "eq2", "eq3"]);
}

#[test]
fn retour_beaucoup_d_equipements() {
    // exigence: NSO-TXN-ROLLBACK-05
    let mut b = Banc::nouveau();
    let noms_eq: Vec<String> = (0..50).map(|i| format!("eq{i:02}")).collect();
    let v1: Vec<(&str, Modele)> = noms_eq
        .iter()
        .enumerate()
        .map(|(i, e)| {
            (
                e.as_str(),
                modele(&[("eth0", &[("description", &format!("d{i}"))])]),
            )
        })
        .collect();
    b.ecrire(&v1);
    let v2: Vec<(&str, Modele)> = noms_eq
        .iter()
        .enumerate()
        .map(|(i, e)| {
            (
                e.as_str(),
                modele(&[
                    ("eth0", &[("description", &format!("e{i}"))]),
                    ("eth1", &[("mtu", "1500")]),
                ]),
            )
        })
        .collect();
    b.ecrire(&v2);
    let p = b.preparer(1, &tout());
    assert_eq!(p.equipements.len(), 50);
    assert!(p.ignores.is_empty());
    for r in &p.equipements {
        let e = r.equipement.to_string();
        assert_eq!(
            applique(&b.actuelle(&e), &r.difference),
            b.a_la_version(&e, 1)
        );
    }
}

#[test]
fn retour_types_send_sync() {
    // exigence: BRIEF-TECH-8
    let b = trois_versions();
    let p = b.preparer(1, &tout());
    let (noms, vide) = std::thread::scope(|s| {
        let h1 = s.spawn(|| noms_equipements(&p));
        let h2 = s.spawn(|| p.est_vide());
        (h1.join(), h2.join())
    });
    assert_eq!(noms.ok(), Some(vec!["r1".to_owned(), "r2".to_owned()]));
    assert_eq!(vide.ok(), Some(false));
}
