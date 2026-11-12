//! Propriétés (WP318T) du recalcul partiel : `MoteurRecalcul::{instances_touchees, recalculer}`
//! (contrat WP302, §7, invariants `R1` et `R2`).
//!
//! Écrites contre les signatures et la documentation du contrat final, sans lire `recalcul.rs`. Les
//! services de test sont ceux de `recalcul.rs` (rappels Rust qui déclarent leurs dépendances comme le
//! ferait `Template::dependances()`), avec quatre genres d'instances choisis pour que `R1` soit fausse
//! si une règle manque :
//!
//! - `vpn` : lit `/globaux/as` (dépendance par chemin absolu) ;
//! - `tunnel` : change de racine pour lire une classe de `/politiques/qos` : dépendance « tout »
//!   (`"/"`), sans quoi une classe modifiée serait oubliée ;
//! - `pont` : lit une entrée de `/liens/lien` désignée par sa clé : dépendance = l'entrée de liste, sans
//!   quoi un `debit` modifié serait oublié ;
//! - `opaque` : ne déclare rien (`"/"` par défaut).
//!
//! Chaque cas engendre 1 à 12 équipements, 1 à 6 instances et 1 à 3 modifications des données
//! (changement de l'AS, d'une classe, d'un lien global, d'un débit de vpn, ajout ou retrait d'un lien
//! de vpn, instance supprimée...). Chaque propriété appelle `MoteurRecalcul::indexer` en premier.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::{Difference, diff};
use nos_data::valeur::Valeur;
use nos_services::cycle::{CycleServices, EntreeCycle, OperationService, PlanService};
use nos_services::erreurs::ErreurService;
use nos_services::memoire::{EtatEquipements, IdInstance, MemoireService};
use nos_services::recalcul::MoteurRecalcul;
use nos_services::servicepoint::{Implementation, RappelService, RegistreServicePoint};
use nos_services::template::OperationTemplate;
use nos_services::template::evaluation::{
    ContexteTemplate, EffetEquipement, Effets, FournisseurSchemas,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use proptest::prelude::*;

const MODULE_SVC: &str = "nos-wp318t-svc";
const MODULE_EQ: &str = "nos-wp318t-eq";
const POINT_VPN: &str = "wp318t-vpn";
const POINT_TUNNEL: &str = "wp318t-tunnel";
const POINT_PONT: &str = "wp318t-pont";
const POINT_OPAQUE: &str = "wp318t-opaque";

const YANG_NCS: &str = r#"module tailf-ncs {
  yang-version 1.1;
  namespace "http://tail-f.com/ns/ncs";
  prefix ncs;
  extension servicepoint { argument name; }
}
"#;

const YANG_SVC: &str = r#"module nos-wp318t-svc {
  yang-version 1.1;
  namespace "urn:nos:wp318t:svc";
  prefix s;
  import tailf-ncs { prefix ncs; }
  container globaux { leaf as { type uint32; } }
  container politiques {
    container qos {
      list classe { key nom; leaf nom { type string; } leaf debit { type uint32; } }
    }
  }
  container reserve { leaf note { type string; } }
  container liens {
    list lien { key nom; leaf nom { type string; } leaf debit { type uint32; } }
  }
  list vpn {
    key name;
    ncs:servicepoint "wp318t-vpn";
    leaf name { type string; }
    list lien { key equipement; leaf equipement { type string; } leaf debit { type uint32; } }
  }
  list tunnel {
    key name;
    ncs:servicepoint "wp318t-tunnel";
    leaf name { type string; }
    leaf equipement { type string; }
    leaf classe { type string; }
  }
  list pont {
    key name;
    ncs:servicepoint "wp318t-pont";
    leaf name { type string; }
    leaf equipement { type string; }
    leaf lien { type string; }
  }
  list opaque {
    key name;
    ncs:servicepoint "wp318t-opaque";
    leaf name { type string; }
    leaf equipement { type string; }
  }
}
"#;

const YANG_EQ: &str = r#"module nos-wp318t-eq {
  yang-version 1.1;
  namespace "urn:nos:wp318t:eq";
  prefix e;
  container conf {
    leaf as { type uint32; }
    list interface { key nom; leaf nom { type string; } leaf debit { type uint32; } }
  }
}
"#;

fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

fn chemin(texte: &str) -> CheminDonnees {
    ok(CheminDonnees::analyser(texte), texte)
}

fn id_de(liste: &str, nom: &str) -> IdInstance {
    IdInstance::depuis_chemin(&chemin(&format!("/{MODULE_SVC}:{liste}[name='{nom}']")))
}

fn dependances_texte(textes: &[&str]) -> Vec<String> {
    textes.iter().map(|t| (*t).to_owned()).collect()
}

// ---------------------------------------------------------------------------------------
// Services de test (rappels Rust)
// ---------------------------------------------------------------------------------------

fn echec(point: &str, raison: impl std::fmt::Display) -> ErreurService {
    ErreurService::RappelEchoue {
        point: point.to_owned(),
        raison: raison.to_string(),
    }
}

fn effet(
    point: &str,
    equipement: &str,
    texte: &str,
    valeur: Option<Valeur>,
) -> Result<EffetEquipement, ErreurService> {
    Ok(EffetEquipement {
        equipement: equipement.to_owned(),
        chemin: CheminDonnees::analyser(texte).map_err(|e| echec(point, e))?,
        operation: OperationTemplate::Fusion,
        valeur,
        insertion: None,
    })
}

fn lire_u32(
    point: &str,
    donnees: &ArbreDonnees,
    texte: &str,
) -> Result<Option<u32>, ErreurService> {
    let c = CheminDonnees::analyser(texte).map_err(|e| echec(point, e))?;
    Ok(
        match donnees.obtenir(&c).and_then(|v| v.valeur().cloned()) {
            Some(Valeur::Uint32(n)) => Some(n),
            _ => None,
        },
    )
}

/// Valeurs texte des feuilles `name`, `equipement`, `classe`, `lien` de l'instance.
fn feuilles_texte(
    point: &str,
    contexte: &ContexteTemplate<'_>,
) -> Result<BTreeMap<String, String>, ErreurService> {
    let vue = contexte
        .donnees()
        .obtenir(contexte.instance())
        .ok_or_else(|| echec(point, "instance absente des données"))?;
    let mut feuilles = BTreeMap::new();
    for enfant in vue.enfants() {
        if let Some(Valeur::Chaine(texte)) = enfant.valeur() {
            feuilles.insert(enfant.nom().to_owned(), texte.clone());
        }
    }
    Ok(feuilles)
}

fn champ<'a>(
    point: &str,
    feuilles: &'a BTreeMap<String, String>,
    nom: &str,
) -> Result<&'a String, ErreurService> {
    feuilles
        .get(nom)
        .ok_or_else(|| echec(point, format!("feuille {nom} absente")))
}

/// `vpn` : une interface `<nom du vpn>` par équipement de ses `lien`, plus l'AS commun. Lit
/// `/globaux/as`.
struct RappelVpn;

impl RappelService for RappelVpn {
    fn creer(&self, contexte: &ContexteTemplate<'_>) -> Result<Effets, ErreurService> {
        let donnees = contexte.donnees();
        let vue = donnees
            .obtenir(contexte.instance())
            .ok_or_else(|| echec(POINT_VPN, "instance absente des données"))?;
        let mut nom = None;
        let mut liens = Vec::new();
        for enfant in vue.enfants() {
            match (enfant.nom(), enfant.valeur()) {
                ("name", Some(Valeur::Chaine(texte))) => nom = Some(texte.clone()),
                ("lien", _) => {
                    let mut equipement = None;
                    let mut debit = None;
                    for f in enfant.enfants() {
                        match (f.nom(), f.valeur()) {
                            ("equipement", Some(Valeur::Chaine(t))) => equipement = Some(t.clone()),
                            ("debit", Some(Valeur::Uint32(n))) => debit = Some(*n),
                            _ => {}
                        }
                    }
                    if let Some(e) = equipement {
                        liens.push((e, debit));
                    }
                }
                _ => {}
            }
        }
        let nom = nom.ok_or_else(|| echec(POINT_VPN, "nom absent"))?;
        let as_global = lire_u32(POINT_VPN, donnees, &format!("/{MODULE_SVC}:globaux/as"))?;
        let mut effets = Vec::new();
        for (equipement, debit) in liens {
            if let Some(a) = as_global {
                effets.push(effet(
                    POINT_VPN,
                    &equipement,
                    &format!("/{MODULE_EQ}:conf/as"),
                    Some(Valeur::Uint32(a)),
                )?);
            }
            let interface = format!("/{MODULE_EQ}:conf/interface[nom='{nom}']");
            effets.push(effet(POINT_VPN, &equipement, &interface, None)?);
            if let Some(d) = debit {
                effets.push(effet(
                    POINT_VPN,
                    &equipement,
                    &format!("{interface}/debit"),
                    Some(Valeur::Uint32(d)),
                )?);
            }
        }
        Ok(Effets::nouveau(effets))
    }

    fn dependances(&self) -> Vec<String> {
        dependances_texte(&["/globaux/as", "debit"])
    }
}

/// `tunnel` : lit la classe `/politiques/qos/classe[nom=<classe>]/debit` après un changement de
/// racine. Un template qui fait cela déclare la dépendance « tout » (`"/"`, §7, décision B3).
struct RappelTunnel;

impl RappelService for RappelTunnel {
    fn creer(&self, contexte: &ContexteTemplate<'_>) -> Result<Effets, ErreurService> {
        let feuilles = feuilles_texte(POINT_TUNNEL, contexte)?;
        let nom = champ(POINT_TUNNEL, &feuilles, "name")?;
        let equipement = champ(POINT_TUNNEL, &feuilles, "equipement")?;
        let classe = champ(POINT_TUNNEL, &feuilles, "classe")?;
        let debit = lire_u32(
            POINT_TUNNEL,
            contexte.donnees(),
            &format!("/{MODULE_SVC}:politiques/qos/classe[nom='{classe}']/debit"),
        )?;
        let interface = format!("/{MODULE_EQ}:conf/interface[nom='t-{nom}']");
        let mut effets = vec![effet(POINT_TUNNEL, equipement, &interface, None)?];
        if let Some(d) = debit {
            effets.push(effet(
                POINT_TUNNEL,
                equipement,
                &format!("{interface}/debit"),
                Some(Valeur::Uint32(d)),
            )?);
        }
        Ok(Effets::nouveau(effets))
    }

    fn dependances(&self) -> Vec<String> {
        dependances_texte(&["classe", "/"])
    }
}

/// `pont` : lit `debit` dans l'entrée `/liens/lien[nom=<lien>]` désignée par sa clé. Le template
/// équivalent lit la clé `/liens/lien/nom` (le contexte passe à l'entrée) puis `debit` en relatif.
struct RappelPont;

impl RappelService for RappelPont {
    fn creer(&self, contexte: &ContexteTemplate<'_>) -> Result<Effets, ErreurService> {
        let feuilles = feuilles_texte(POINT_PONT, contexte)?;
        let nom = champ(POINT_PONT, &feuilles, "name")?;
        let equipement = champ(POINT_PONT, &feuilles, "equipement")?;
        let lien = champ(POINT_PONT, &feuilles, "lien")?;
        let debit = lire_u32(
            POINT_PONT,
            contexte.donnees(),
            &format!("/{MODULE_SVC}:liens/lien[nom='{lien}']/debit"),
        )?;
        let interface = format!("/{MODULE_EQ}:conf/interface[nom='p-{nom}']");
        let mut effets = vec![effet(POINT_PONT, equipement, &interface, None)?];
        if let Some(d) = debit {
            effets.push(effet(
                POINT_PONT,
                equipement,
                &format!("{interface}/debit"),
                Some(Valeur::Uint32(d)),
            )?);
        }
        Ok(Effets::nouveau(effets))
    }

    fn dependances(&self) -> Vec<String> {
        dependances_texte(&["/liens/lien/nom", "lien"])
    }
}

/// `opaque` : ne déclare **aucune** dépendance (valeur par défaut du trait : `["/"]`) ; écrit toujours
/// la même chose.
struct RappelOpaque;

impl RappelService for RappelOpaque {
    fn creer(&self, contexte: &ContexteTemplate<'_>) -> Result<Effets, ErreurService> {
        let feuilles = feuilles_texte(POINT_OPAQUE, contexte)?;
        let nom = champ(POINT_OPAQUE, &feuilles, "name")?;
        let equipement = champ(POINT_OPAQUE, &feuilles, "equipement")?;
        let interface = format!("/{MODULE_EQ}:conf/interface[nom='o-{nom}']");
        Ok(Effets::nouveau(vec![
            effet(POINT_OPAQUE, equipement, &interface, None)?,
            effet(
                POINT_OPAQUE,
                equipement,
                &format!("{interface}/debit"),
                Some(Valeur::Uint32(1)),
            )?,
        ]))
    }
}

// ---------------------------------------------------------------------------------------
// Les données de service, sous forme d'une description qu'on modifie puis qu'on construit
// ---------------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Donnees {
    as_global: Option<u32>,
    classes: BTreeMap<String, u32>,
    liens: BTreeMap<String, u32>,
    note: Option<String>,
    vpns: BTreeMap<String, BTreeMap<String, u32>>,
    tunnels: BTreeMap<String, (String, String)>,
    ponts: BTreeMap<String, (String, String)>,
    opaques: BTreeMap<String, String>,
}

impl Donnees {
    /// Ajoute le vpn `nom` sur les `equipements`, tous avec le même débit.
    /// Arbre de la vue de données.
    fn arbre(&self, svc: &Arc<ContexteYang>) -> ArbreDonnees {
        let mut a = ArbreDonnees::nouveau(Arc::clone(svc));
        if let Some(v) = self.as_global {
            ok(
                a.definir_feuille(
                    &chemin(&format!("/{MODULE_SVC}:globaux/as")),
                    Valeur::Uint32(v),
                ),
                "as",
            );
        }
        for (classe, debit) in &self.classes {
            let c = chemin(&format!(
                "/{MODULE_SVC}:politiques/qos/classe[nom='{classe}']/debit"
            ));
            ok(a.definir_feuille(&c, Valeur::Uint32(*debit)), "classe");
        }
        for (lien, debit) in &self.liens {
            let c = chemin(&format!("/{MODULE_SVC}:liens/lien[nom='{lien}']/debit"));
            ok(a.definir_feuille(&c, Valeur::Uint32(*debit)), "lien global");
        }
        if let Some(note) = &self.note {
            let c = chemin(&format!("/{MODULE_SVC}:reserve/note"));
            ok(a.definir_feuille(&c, Valeur::Chaine(note.clone())), "note");
        }
        for (nom, liens) in &self.vpns {
            ok(
                a.creer(&chemin(&format!("/{MODULE_SVC}:vpn[name='{nom}']"))),
                "vpn",
            );
            for (equipement, debit) in liens {
                let c = chemin(&format!(
                    "/{MODULE_SVC}:vpn[name='{nom}']/lien[equipement='{equipement}']/debit"
                ));
                ok(a.definir_feuille(&c, Valeur::Uint32(*debit)), "lien du vpn");
            }
        }
        for (nom, (equipement, classe)) in &self.tunnels {
            let base = format!("/{MODULE_SVC}:tunnel[name='{nom}']");
            ok(
                a.definir_feuille(
                    &chemin(&format!("{base}/equipement")),
                    Valeur::Chaine(equipement.clone()),
                ),
                "tunnel",
            );
            ok(
                a.definir_feuille(
                    &chemin(&format!("{base}/classe")),
                    Valeur::Chaine(classe.clone()),
                ),
                "tunnel",
            );
        }
        for (nom, (equipement, lien)) in &self.ponts {
            let base = format!("/{MODULE_SVC}:pont[name='{nom}']");
            ok(
                a.definir_feuille(
                    &chemin(&format!("{base}/equipement")),
                    Valeur::Chaine(equipement.clone()),
                ),
                "pont",
            );
            ok(
                a.definir_feuille(
                    &chemin(&format!("{base}/lien")),
                    Valeur::Chaine(lien.clone()),
                ),
                "pont",
            );
        }
        for (nom, equipement) in &self.opaques {
            let c = chemin(&format!("/{MODULE_SVC}:opaque[name='{nom}']/equipement"));
            ok(
                a.definir_feuille(&c, Valeur::Chaine(equipement.clone())),
                "opaque",
            );
        }
        a
    }

    /// Instances de service décrites, avec leur point.
    fn instances(&self) -> Vec<(IdInstance, &'static str)> {
        let mut v = Vec::new();
        v.extend(self.vpns.keys().map(|n| (id_de("vpn", n), POINT_VPN)));
        v.extend(
            self.tunnels
                .keys()
                .map(|n| (id_de("tunnel", n), POINT_TUNNEL)),
        );
        v.extend(self.ponts.keys().map(|n| (id_de("pont", n), POINT_PONT)));
        v.extend(
            self.opaques
                .keys()
                .map(|n| (id_de("opaque", n), POINT_OPAQUE)),
        );
        v
    }

    /// Les opérations `Creer` de toutes les instances.
    fn operations_creer(&self) -> Vec<OperationService> {
        self.instances()
            .into_iter()
            .map(|(instance, point)| OperationService::Creer {
                instance,
                point: point.to_owned(),
            })
            .collect()
    }

    /// Dépendances déclarées par l'implémentation de chaque instance.
    fn dependances(&self) -> Vec<(IdInstance, Vec<String>)> {
        let mut v = Vec::new();
        v.extend(
            self.vpns
                .keys()
                .map(|n| (id_de("vpn", n), RappelVpn.dependances())),
        );
        v.extend(
            self.tunnels
                .keys()
                .map(|n| (id_de("tunnel", n), RappelTunnel.dependances())),
        );
        v.extend(
            self.ponts
                .keys()
                .map(|n| (id_de("pont", n), RappelPont.dependances())),
        );
        v.extend(
            self.opaques
                .keys()
                .map(|n| (id_de("opaque", n), RappelOpaque.dependances())),
        );
        v
    }
}

/// Moteur dont l'index suit les dépendances déclarées par les rappels des instances décrites. Premier
/// appel du service dans chaque test.
fn moteur_pour(donnees: &Donnees) -> MoteurRecalcul {
    let mut moteur = MoteurRecalcul::nouveau();
    for (instance, dependances) in donnees.dependances() {
        moteur.indexer(&instance, &dependances);
    }
    moteur
}

// ---------------------------------------------------------------------------------------
// Le monde : schémas, registre, cycle
// ---------------------------------------------------------------------------------------

struct Fournisseur {
    schema: Arc<ContexteYang>,
    noms: Vec<String>,
}

impl FournisseurSchemas for Fournisseur {
    fn schema(&self, equipement: &str) -> Option<Arc<ContexteYang>> {
        self.noms
            .iter()
            .any(|n| n == equipement)
            .then(|| Arc::clone(&self.schema))
    }

    fn profil(&self, equipement: &str) -> Option<String> {
        self.noms
            .iter()
            .any(|n| n == equipement)
            .then(|| "profil-wp318t".to_owned())
    }

    fn equipements(&self) -> Vec<String> {
        self.noms.clone()
    }
}

fn contexte_yang(modules: &[&str]) -> Arc<ContexteYang> {
    let mut constructeur = ConstructeurContexte::nouveau();
    for texte in modules {
        constructeur = ok(
            constructeur.ajouter_module_texte(texte, FormatSource::Yang),
            "module YANG",
        );
    }
    Arc::new(ok(constructeur.compiler(), "compilation YANG"))
}

static CONTEXTES: OnceLock<(Arc<ContexteYang>, Arc<ContexteYang>)> = OnceLock::new();

struct Monde {
    svc: Arc<ContexteYang>,
    eq: Arc<ContexteYang>,
    cycle: CycleServices,
    noms: Vec<String>,
}

impl Monde {
    fn nouveau(noms: Vec<String>) -> Monde {
        let (svc, eq) = CONTEXTES
            .get_or_init(|| {
                (
                    contexte_yang(&[YANG_NCS, YANG_SVC]),
                    contexte_yang(&[YANG_EQ]),
                )
            })
            .clone();
        let registre = Arc::new(RegistreServicePoint::nouveau());
        ok(
            registre.enregistrer(POINT_VPN, Implementation::Rappel(Arc::new(RappelVpn))),
            "point vpn",
        );
        ok(
            registre.enregistrer(POINT_TUNNEL, Implementation::Rappel(Arc::new(RappelTunnel))),
            "point tunnel",
        );
        ok(
            registre.enregistrer(POINT_PONT, Implementation::Rappel(Arc::new(RappelPont))),
            "point pont",
        );
        ok(
            registre.enregistrer(POINT_OPAQUE, Implementation::Rappel(Arc::new(RappelOpaque))),
            "point opaque",
        );
        let schemas: Arc<dyn FournisseurSchemas> = Arc::new(Fournisseur {
            schema: Arc::clone(&eq),
            noms: noms.clone(),
        });
        Monde {
            svc,
            eq,
            cycle: CycleServices::nouveau(registre, schemas),
            noms,
        }
    }

    /// Une config vide par équipement.
    fn configs_vides(&self) -> EtatEquipements {
        self.noms
            .iter()
            .map(|n| (n.clone(), ArbreDonnees::nouveau(Arc::clone(&self.eq))))
            .collect()
    }
}

/// Copie des configs `base` où les équipements du plan prennent leur config voulue.
fn avec_cibles(base: &EtatEquipements, plan: &PlanService) -> EtatEquipements {
    let mut configs = base.clone();
    for (equipement, cible) in plan.cibles() {
        configs.insert(equipement.clone(), cible.clone());
    }
    configs
}

/// État du service après un cycle : données, configs et mémoire.
struct Etat {
    donnees: ArbreDonnees,
    spec: Donnees,
    configs: EtatEquipements,
    memoire: MemoireService,
}

/// Crée toutes les instances de `spec` (un seul `calculer`), sans cible externe.
fn creer_tout(monde: &Monde, spec: Donnees) -> (Etat, PlanService) {
    let donnees = spec.arbre(&monde.svc);
    let configs = monde.configs_vides();
    let memoire = MemoireService::nouvelle();
    let operations = spec.operations_creer();
    let plan = ok(
        monde.cycle.calculer(&EntreeCycle {
            donnees: &donnees,
            configs: &configs,
            memoire: &memoire,
            operations: &operations,
        }),
        "calculer (création)",
    );
    let etat = Etat {
        configs: avec_cibles(&configs, &plan),
        memoire: plan.memoire_apres().clone(),
        donnees,
        spec,
    };
    (etat, plan)
}

// ---------------------------------------------------------------------------------------
// Le cas engendré
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Inst {
    Vpn(Vec<(u8, u32)>),
    Tunnel(u8, u8),
    Pont(u8, u8),
    Opaque(u8),
}

#[derive(Debug, Clone)]
enum Modif {
    SetAs(Option<u32>),
    SetClasse(u8, u32),
    RetirerClasse(u8),
    SetLienGlobal(u8, u32),
    RetirerLienGlobal(u8),
    SetNote(u8),
    VpnDebit(u8, u8, u32),
    VpnAjout(u8, u8, u32),
    VpnRetrait(u8, u8),
    SetTunnel(u8, u8),
    SetPont(u8, u8),
    Supprimer(u8),
}

#[derive(Debug, Clone)]
struct Cas {
    equipements: usize,
    as_global: Option<u32>,
    classes: Vec<u32>,
    liens: Vec<u32>,
    instances: Vec<Inst>,
    modifs: Vec<Modif>,
}

fn nom_equipement(n: usize, i: u8) -> String {
    format!("r{:05}", usize::from(i) % n + 1)
}

fn ieme<V>(m: &BTreeMap<String, V>, i: u8) -> Option<String> {
    if m.is_empty() {
        None
    } else {
        m.keys().nth(usize::from(i) % m.len()).cloned()
    }
}

impl Cas {
    fn noms(&self) -> Vec<String> {
        (1..=self.equipements).map(|i| format!("r{i:05}")).collect()
    }

    /// Données avant les modifications.
    fn avant(&self) -> Donnees {
        let n = self.equipements;
        let mut d = Donnees {
            as_global: self.as_global,
            note: Some("a".to_owned()),
            ..Donnees::default()
        };
        for (k, v) in self.classes.iter().enumerate() {
            d.classes.insert(format!("c{k}"), *v);
        }
        for (k, v) in self.liens.iter().enumerate() {
            d.liens.insert(format!("l{k}"), *v);
        }
        for (k, inst) in self.instances.iter().enumerate() {
            let nom = format!("i{k}");
            match inst {
                Inst::Vpn(liens) => {
                    let table = liens
                        .iter()
                        .map(|(e, debit)| (nom_equipement(n, *e), *debit))
                        .collect();
                    d.vpns.insert(nom, table);
                }
                Inst::Tunnel(e, c) => {
                    d.tunnels.insert(
                        nom,
                        (nom_equipement(n, *e), format!("c{}", usize::from(*c) % 4)),
                    );
                }
                Inst::Pont(e, l) => {
                    d.ponts.insert(
                        nom,
                        (nom_equipement(n, *e), format!("l{}", usize::from(*l) % 4)),
                    );
                }
                Inst::Opaque(e) => {
                    d.opaques.insert(nom, nom_equipement(n, *e));
                }
            }
        }
        d
    }

    /// Données après les modifications (sans effet quand une modification ne s'applique pas).
    fn apres(&self, avant: &Donnees) -> Donnees {
        let n = self.equipements;
        let mut d = avant.clone();
        for m in &self.modifs {
            match m {
                Modif::SetAs(v) => d.as_global = *v,
                Modif::SetClasse(k, v) => {
                    d.classes.insert(format!("c{}", usize::from(*k) % 4), *v);
                }
                Modif::RetirerClasse(k) => {
                    d.classes.remove(&format!("c{}", usize::from(*k) % 4));
                }
                Modif::SetLienGlobal(k, v) => {
                    d.liens.insert(format!("l{}", usize::from(*k) % 4), *v);
                }
                Modif::RetirerLienGlobal(k) => {
                    d.liens.remove(&format!("l{}", usize::from(*k) % 4));
                }
                Modif::SetNote(k) => d.note = Some(format!("n{k}")),
                Modif::VpnDebit(i, j, v) => {
                    if let Some(nom) = ieme(&d.vpns, *i)
                        && let Some(liens) = d.vpns.get_mut(&nom)
                        && let Some(e) = ieme(liens, *j)
                    {
                        liens.insert(e, *v);
                    }
                }
                Modif::VpnAjout(i, e, v) => {
                    if let Some(nom) = ieme(&d.vpns, *i)
                        && let Some(liens) = d.vpns.get_mut(&nom)
                    {
                        liens.insert(nom_equipement(n, *e), *v);
                    }
                }
                Modif::VpnRetrait(i, j) => {
                    if let Some(nom) = ieme(&d.vpns, *i)
                        && let Some(liens) = d.vpns.get_mut(&nom)
                        && liens.len() > 1
                        && let Some(e) = ieme(liens, *j)
                    {
                        liens.remove(&e);
                    }
                }
                Modif::SetTunnel(i, c) => {
                    if let Some(nom) = ieme(&d.tunnels, *i)
                        && let Some(t) = d.tunnels.get_mut(&nom)
                    {
                        t.1 = format!("c{}", usize::from(*c) % 4);
                    }
                }
                Modif::SetPont(i, l) => {
                    if let Some(nom) = ieme(&d.ponts, *i)
                        && let Some(p) = d.ponts.get_mut(&nom)
                    {
                        p.1 = format!("l{}", usize::from(*l) % 4);
                    }
                }
                Modif::Supprimer(i) => supprimer_instance(&mut d, usize::from(*i)),
            }
        }
        d
    }
}

/// Supprime la `i`-ième instance (modulo leur nombre) tant qu'il en reste au moins une autre.
fn supprimer_instance(d: &mut Donnees, i: usize) {
    let total = d.vpns.len() + d.tunnels.len() + d.ponts.len() + d.opaques.len();
    if total < 2 {
        return;
    }
    let mut rang = i % total;
    if rang < d.vpns.len() {
        if let Some(cle) = d.vpns.keys().nth(rang).cloned() {
            d.vpns.remove(&cle);
        }
        return;
    }
    rang -= d.vpns.len();
    if rang < d.tunnels.len() {
        if let Some(cle) = d.tunnels.keys().nth(rang).cloned() {
            d.tunnels.remove(&cle);
        }
        return;
    }
    rang -= d.tunnels.len();
    if rang < d.ponts.len() {
        if let Some(cle) = d.ponts.keys().nth(rang).cloned() {
            d.ponts.remove(&cle);
        }
        return;
    }
    rang -= d.ponts.len();
    if let Some(cle) = d.opaques.keys().nth(rang).cloned() {
        d.opaques.remove(&cle);
    }
}

fn strategie_instance() -> impl Strategy<Value = Inst> {
    prop_oneof![
        3 => prop::collection::vec((any::<u8>(), 1u32..6), 1..4).prop_map(Inst::Vpn),
        3 => (any::<u8>(), any::<u8>()).prop_map(|(e, c)| Inst::Tunnel(e, c)),
        3 => (any::<u8>(), any::<u8>()).prop_map(|(e, l)| Inst::Pont(e, l)),
        1 => any::<u8>().prop_map(Inst::Opaque),
    ]
}

fn strategie_modif() -> impl Strategy<Value = Modif> {
    prop_oneof![
        2 => prop::option::of(65000u32..65003).prop_map(Modif::SetAs),
        3 => (any::<u8>(), 1u32..8).prop_map(|(k, v)| Modif::SetClasse(k, v)),
        1 => any::<u8>().prop_map(Modif::RetirerClasse),
        3 => (any::<u8>(), 1u32..8).prop_map(|(k, v)| Modif::SetLienGlobal(k, v)),
        1 => any::<u8>().prop_map(Modif::RetirerLienGlobal),
        2 => any::<u8>().prop_map(Modif::SetNote),
        2 => (any::<u8>(), any::<u8>(), 1u32..8).prop_map(|(i, j, v)| Modif::VpnDebit(i, j, v)),
        1 => (any::<u8>(), any::<u8>(), 1u32..8).prop_map(|(i, e, v)| Modif::VpnAjout(i, e, v)),
        1 => (any::<u8>(), any::<u8>()).prop_map(|(i, j)| Modif::VpnRetrait(i, j)),
        1 => (any::<u8>(), any::<u8>()).prop_map(|(i, c)| Modif::SetTunnel(i, c)),
        1 => (any::<u8>(), any::<u8>()).prop_map(|(i, l)| Modif::SetPont(i, l)),
        1 => any::<u8>().prop_map(Modif::Supprimer),
    ]
}

fn strategie_cas() -> impl Strategy<Value = Cas> {
    (
        1usize..=12,
        prop::option::of(65000u32..65003),
        prop::collection::vec(1u32..8, 4),
        prop::collection::vec(1u32..8, 4),
        prop::collection::vec(strategie_instance(), 1..=6),
        prop::collection::vec(strategie_modif(), 1..=3),
    )
        .prop_map(
            |(equipements, as_global, classes, liens, instances, modifs)| Cas {
                equipements,
                as_global,
                classes,
                liens,
                instances,
                modifs,
            },
        )
}

// ---------------------------------------------------------------------------------------
// Exécution d'un cas
// ---------------------------------------------------------------------------------------

struct Execution {
    monde: Monde,
    avant: Etat,
    /// État obtenu en créant d'un coup toutes les instances sur les données d'après (référence).
    complet: Etat,
    touchees: BTreeSet<IdInstance>,
    plan: PlanService,
}

fn executer(cas: &Cas) -> Execution {
    let avant = cas.avant();
    let apres = cas.apres(&avant);
    // Premier appel du service : l'index des dépendances.
    let moteur = moteur_pour(&avant);
    let monde = Monde::nouveau(cas.noms());
    let (etat, _) = creer_tout(&monde, avant);
    let arbre_apres = apres.arbre(&monde.svc);
    let difference: Difference = ok(diff(&etat.donnees, &arbre_apres), "différence des données");
    let touchees = moteur.instances_touchees(&difference, &etat.memoire);
    let plan = ok(
        moteur.recalculer(
            &monde.cycle,
            &EntreeCycle {
                donnees: &arbre_apres,
                configs: &etat.configs,
                memoire: &etat.memoire,
                operations: &[],
            },
            &difference,
        ),
        "recalculer",
    );
    let (complet, _) = creer_tout(&monde, apres);
    Execution {
        monde,
        avant: etat,
        complet,
        touchees,
        plan,
    }
}

fn config_de(configs: &EtatEquipements, monde: &Monde, equipement: &str) -> ArbreDonnees {
    configs
        .get(equipement)
        .cloned()
        .unwrap_or_else(|| ArbreDonnees::nouveau(Arc::clone(&monde.eq)))
}

fn memes_configs(monde: &Monde, a: &EtatEquipements, b: &EtatEquipements) -> bool {
    monde.noms.iter().all(|nom| {
        let (x, y) = (config_de(a, monde, nom), config_de(b, monde, nom));
        ok(diff(&x, &y), "différence de configs").est_vide()
    })
}

/// Configs voulues par l'instance seule (créée sur des équipements vides) ; vides si l'instance
/// n'existe pas dans `etat`.
fn evaluer_seule(
    monde: &Monde,
    etat: &Etat,
    instance: &IdInstance,
    point: &str,
) -> EtatEquipements {
    if !etat.spec.instances().iter().any(|(i, _)| i == instance) {
        return EtatEquipements::new();
    }
    let configs = monde.configs_vides();
    let memoire = MemoireService::nouvelle();
    let operations = [OperationService::Creer {
        instance: instance.clone(),
        point: point.to_owned(),
    }];
    let plan = ok(
        monde.cycle.calculer(&EntreeCycle {
            donnees: &etat.donnees,
            configs: &configs,
            memoire: &memoire,
            operations: &operations,
        }),
        "calculer (instance seule)",
    );
    plan.cibles().clone()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, BRIEF-PERF-5
    #[test]
    fn prop_recalcul_seuls_equipements_concernes(cas in strategie_cas()) {
        let e = executer(&cas);
        // Les équipements du plan sont exactement ceux dont la config change vraiment.
        let attendus: BTreeSet<String> = e
            .monde
            .noms
            .iter()
            .filter(|nom| {
                let avant = config_de(&e.avant.configs, &e.monde, nom);
                let apres = config_de(&e.complet.configs, &e.monde, nom);
                !ok(diff(&avant, &apres), "différence").est_vide()
            })
            .cloned()
            .collect();
        prop_assert_eq!(e.plan.equipements_touches(), attendus.clone());
        let cibles: BTreeSet<String> = e.plan.cibles().keys().cloned().collect();
        prop_assert_eq!(cibles, attendus);
        for (nom, difference) in e.plan.differences() {
            prop_assert!(!difference.est_vide(), "différence vide pour {}", nom);
        }
    }

    // exigence: BRIEF-TEST-2, NSO-SERVICE-REDEPLOY-05
    #[test]
    fn prop_recalcul_partiel_egal_complet(cas in strategie_cas()) {
        let e = executer(&cas);
        let finales = avec_cibles(&e.avant.configs, &e.plan);
        prop_assert!(
            memes_configs(&e.monde, &finales, &e.complet.configs),
            "le recalcul partiel diffère du recalcul complet"
        );
    }

    // exigence: BRIEF-TEST-2, NSO-SERVICE-REDEPLOY-02
    #[test]
    fn prop_instances_touchees_exhaustif(cas in strategie_cas()) {
        let e = executer(&cas);
        for (instance, point) in e.avant.spec.instances() {
            let avant = evaluer_seule(&e.monde, &e.avant, &instance, point);
            let apres = evaluer_seule(&e.monde, &e.complet, &instance, point);
            if !memes_configs(&e.monde, &avant, &apres) {
                prop_assert!(
                    e.touchees.contains(&instance),
                    "instance {} oubliée alors que son plan change",
                    instance
                );
            }
        }
        // Seules les instances de la mémoire sont rendues.
        for instance in &e.touchees {
            prop_assert!(e.avant.memoire.contient(instance));
        }
    }
}
