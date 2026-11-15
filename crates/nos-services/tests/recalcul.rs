//! Tests d'acceptation (WP318T) du recalcul partiel des services : `MoteurRecalcul::{indexer, retirer,
//! instances_touchees, recalculer}` (contrat WP302, §7 et invariants `R1`, `R2`).
//!
//! Écrits contre les signatures et la documentation du contrat final, sans lire `recalcul.rs`.
//!
//! Notes de conception :
//!
//! - **Services de test** : des rappels Rust (`RappelService`) qui déclarent leurs dépendances comme le
//!   ferait `Template::dependances()` (§3.2 et §7) : `vpn` (lit `/globaux/as`), `tunnel` (change de
//!   racine : dépendance « tout »), `pont` (lit une entrée d'une liste désignée par sa clé), `opaque`
//!   (ne déclare rien : `"/"` par défaut).
//! - **« Touché »** : un équipement est touché dès qu'il reçoit un message NETCONF. `nos-services` n'a pas
//!   `nos-connect` (donc pas de `ContexteTransaction`) : le plan de `recalculer` est appliqué par une
//!   aide du test qui ouvre une session du client de `nos-testkit` sur **chaque équipement du plan et
//!   sur aucun autre** (verrou, remplacement de la config, déverrouillage). Les compteurs sont ceux du
//!   journal du simulateur ; un équipement non concerné doit avoir un journal vide.
//! - Les tests qui ont besoin d'équipements démarrent une flotte (`Flotte::demarrer`) dans le test ;
//!   ceux à 500 équipements tiennent dans un seul processus.
//! - Chaque test appelle `MoteurRecalcul::indexer` avant toute autre étape du service : tant que WP318
//!   n'est pas fait, c'est lui qui fait échouer le test.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::codec_xml::{OptionsDecodage, OptionsEncodage, decoder_xml, encoder_xml};
use nos_data::diff::{Difference, diff};
use nos_data::valeur::Valeur;
use nos_services::cycle::{CycleServices, EntreeCycle, OperationService, PlanService};
use nos_services::erreurs::ErreurService;
use nos_services::memoire::{EtatEquipements, IdInstance, MemoireService};
use nos_services::recalcul::MoteurRecalcul;
use nos_services::servicepoint::{Implementation, RappelService, RegistreServicePoint};
use nos_services::template::OperationTemplate;
use nos_services::template::Template;
use nos_services::template::evaluation::{
    ContexteTemplate, EffetEquipement, Effets, FournisseurSchemas,
};
use nos_testkit::client_netconf::{
    ClientNetconf, ParametresConnexion, PolitiqueCleHote, Secret, SessionNetconf,
};
use nos_testkit::sim_comportements::{Comportements, Declencheur, Effet, Panne, Repetition};
use nos_testkit::sim_flotte::{ConfigFlotte, Flotte, PoigneeFlotte};
use nos_testkit::sim_netconf::{Authentification, ConfigSimulateur, Sens, VersionBase};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NoeudXml, SchemaLeger};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const MODULE_SVC: &str = "nos-wp318t-svc";
const MODULE_EQ: &str = "nos-wp318t-eq";
const POINT_VPN: &str = "wp318t-vpn";
const POINT_TUNNEL: &str = "wp318t-tunnel";
const POINT_PONT: &str = "wp318t-pont";
const POINT_OPAQUE: &str = "wp318t-opaque";

/// Seuil de `BRIEF-PERF-5` : modifier un paramètre sur 500 équipements.
const SEUIL_MODIFICATION: Duration = Duration::from_secs(30);
/// Seuil de `BRIEF-PERF-4` : déployer un service sur 500 équipements (3 minutes).
const SEUIL_DEPLOIEMENT: Duration = Duration::from_secs(180);
/// Taille de la flotte des tests d'échelle.
const FLOTTE_ECHELLE: usize = 500;

const SCHEMA_LEGER: &str =
    "listes:\n  - chemin: /{urn:nos:wp318t:eq}conf/{urn:nos:wp318t:eq}interface\n    cles: [nom]\n";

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

/// Template dont le contexte change (`set-root-node`) : le contrat (§3.2 et §7) veut que ses
/// dépendances contiennent `"/"`.
const TEMPLATE_CHANGE_DE_RACINE: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="wp318t-tunnel">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device tags="nocreate">
      <name>{equipement}</name>
      <config tags="merge">
        <?set-root-node {/politiques/qos}?>
        <conf xmlns="urn:nos:wp318t:eq">
          <interface>
            <nom>{name}</nom>
            <debit>{classe/debit}</debit>
          </interface>
        </conf>
      </config>
    </device>
  </devices>
</config-template>
"#;

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

fn present<T>(valeur: Option<T>, contexte: &str) -> T {
    valeur.unwrap_or_else(|| panic!("{contexte} : absent"))
}

fn chemin(texte: &str) -> CheminDonnees {
    ok(CheminDonnees::analyser(texte), texte)
}

fn id_de(liste: &str, nom: &str) -> IdInstance {
    IdInstance::depuis_chemin(&chemin(&format!("/{MODULE_SVC}:{liste}[name='{nom}']")))
}

fn ensemble(ids: &[&IdInstance]) -> BTreeSet<IdInstance> {
    ids.iter().map(|i| (*i).clone()).collect()
}

fn equipements(noms: &[&str]) -> BTreeSet<String> {
    noms.iter().map(|n| (*n).to_owned()).collect()
}

/// `r00001`, `r00002`... comme les noms que donne la flotte du simulateur.
fn noms_flotte(nombre: usize) -> Vec<String> {
    (1..=nombre).map(|i| format!("r{i:05}")).collect()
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
    fn avec_vpn(mut self, nom: &str, equipements: &[String], debit: u32) -> Donnees {
        let liens = equipements.iter().map(|e| (e.clone(), debit)).collect();
        self.vpns.insert(nom.to_owned(), liens);
        self
    }

    fn avec_as(mut self, valeur: u32) -> Donnees {
        self.as_global = Some(valeur);
        self
    }

    fn avec_note(mut self, texte: &str) -> Donnees {
        self.note = Some(texte.to_owned());
        self
    }

    fn avec_classe(mut self, nom: &str, debit: u32) -> Donnees {
        self.classes.insert(nom.to_owned(), debit);
        self
    }

    fn avec_lien_global(mut self, nom: &str, debit: u32) -> Donnees {
        self.liens.insert(nom.to_owned(), debit);
        self
    }

    fn avec_tunnel(mut self, nom: &str, equipement: &str, classe: &str) -> Donnees {
        self.tunnels
            .insert(nom.to_owned(), (equipement.to_owned(), classe.to_owned()));
        self
    }

    fn avec_pont(mut self, nom: &str, equipement: &str, lien: &str) -> Donnees {
        self.ponts
            .insert(nom.to_owned(), (equipement.to_owned(), lien.to_owned()));
        self
    }

    fn avec_opaque(mut self, nom: &str, equipement: &str) -> Donnees {
        self.opaques.insert(nom.to_owned(), equipement.to_owned());
        self
    }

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

struct Monde {
    svc: Arc<ContexteYang>,
    eq: Arc<ContexteYang>,
    cycle: CycleServices,
    noms: Vec<String>,
}

impl Monde {
    fn nouveau(noms: Vec<String>) -> Monde {
        let svc = contexte_yang(&[YANG_NCS, YANG_SVC]);
        let eq = contexte_yang(&[YANG_EQ]);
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

    fn config_vide(&self) -> ArbreDonnees {
        ArbreDonnees::nouveau(Arc::clone(&self.eq))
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

/// Résultat d'un changement de données.
struct Changement {
    difference: Difference,
    apres: ArbreDonnees,
    touchees: BTreeSet<IdInstance>,
    plan: PlanService,
}

fn changer(monde: &Monde, moteur: &MoteurRecalcul, etat: &Etat, apres: &Donnees) -> Changement {
    changer_avec(monde, moteur, etat, apres, &[])
}

fn changer_avec(
    monde: &Monde,
    moteur: &MoteurRecalcul,
    etat: &Etat,
    apres: &Donnees,
    operations: &[OperationService],
) -> Changement {
    let arbre = apres.arbre(&monde.svc);
    let difference = ok(diff(&etat.donnees, &arbre), "différence des données");
    let touchees = moteur.instances_touchees(&difference, &etat.memoire);
    let plan = ok(
        moteur.recalculer(
            &monde.cycle,
            &EntreeCycle {
                donnees: &arbre,
                configs: &etat.configs,
                memoire: &etat.memoire,
                operations,
            },
            &difference,
        ),
        "recalculer",
    );
    Changement {
        difference,
        apres: arbre,
        touchees,
        plan,
    }
}

/// Seulement `instances_touchees`, pour les tests qui ne calculent pas de plan.
fn touchees_par(
    monde: &Monde,
    moteur: &MoteurRecalcul,
    etat: &Etat,
    apres: &Donnees,
) -> BTreeSet<IdInstance> {
    let arbre = apres.arbre(&monde.svc);
    let difference = ok(diff(&etat.donnees, &arbre), "différence des données");
    moteur.instances_touchees(&difference, &etat.memoire)
}

/// Recalcul **complet** de référence : `calculer` de toutes les instances de la mémoire (opération
/// `Modifier`), sur les mêmes données.
fn recalcul_complet(monde: &Monde, etat: &Etat, apres: &ArbreDonnees) -> PlanService {
    let operations: Vec<OperationService> = etat
        .spec
        .instances()
        .into_iter()
        .map(|(instance, point)| OperationService::Modifier {
            instance,
            point: point.to_owned(),
        })
        .collect();
    ok(
        monde.cycle.calculer(&EntreeCycle {
            donnees: apres,
            configs: &etat.configs,
            memoire: &etat.memoire,
            operations: &operations,
        }),
        "calculer (recalcul complet)",
    )
}

fn valeur_u32(arbre: &ArbreDonnees, texte: &str) -> Option<u32> {
    match arbre
        .obtenir(&chemin(texte))
        .and_then(|v| v.valeur().cloned())
    {
        Some(Valeur::Uint32(n)) => Some(n),
        _ => None,
    }
}

fn debit_interface(configs: &EtatEquipements, equipement: &str, interface: &str) -> Option<u32> {
    configs.get(equipement).and_then(|c| {
        valeur_u32(
            c,
            &format!("/{MODULE_EQ}:conf/interface[nom='{interface}']/debit"),
        )
    })
}

// ---------------------------------------------------------------------------------------
// Flotte de simulateurs : application du plan, compteurs, relecture
// ---------------------------------------------------------------------------------------

struct Identifiants {
    utilisateur: String,
    mot_de_passe: String,
}

fn hasard() -> u64 {
    use std::hash::{BuildHasher, Hasher, RandomState};
    let mut h = RandomState::new().build_hasher();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    h.write_u128(nanos);
    h.finish()
}

fn identifiants() -> Identifiants {
    Identifiants {
        utilisateur: format!("u{:016x}", hasard()),
        mot_de_passe: format!("m{:016x}{:016x}", hasard(), hasard()),
    }
}

async fn ouvrir(adresse: SocketAddr, id: &Identifiants) -> Result<SessionNetconf, String> {
    ClientNetconf::connecter(ParametresConnexion {
        hote: adresse.ip().to_string(),
        port: adresse.port(),
        utilisateur: id.utilisateur.clone(),
        secret: Secret::MotDePasse(id.mot_de_passe.clone()),
        cle_hote: PolitiqueCleHote::AccepterTout,
        delai: Duration::from_secs(60),
        versions: vec![VersionBase::V1_0, VersionBase::V1_1],
    })
    .await
    .map_err(|e| format!("connexion à {adresse} : {e:?}"))
}

/// Pose la config `xml` sur l'équipement : verrou, remplacement du contenu de `running`, déverrouillage.
async fn envoyer(adresse: SocketAddr, id: &Identifiants, xml: &str) -> Result<(), String> {
    let mut session = ouvrir(adresse, id).await?;
    let verrou = session
        .lock(Datastore::Running)
        .await
        .map_err(|e| format!("lock : {e:?}"))?;
    if !verrou.ok {
        return Err(format!("lock refusé : {}", verrou.brut));
    }
    let copie = session
        .copy_config(Datastore::Running, &format!("<config>{xml}</config>"))
        .await
        .map_err(|e| format!("copy-config : {e:?}"))?;
    if !copie.ok {
        return Err(format!("copy-config refusé : {}", copie.brut));
    }
    let libere = session
        .unlock(Datastore::Running)
        .await
        .map_err(|e| format!("unlock : {e:?}"))?;
    if !libere.ok {
        return Err(format!("unlock refusé : {}", libere.brut));
    }
    session
        .close_session()
        .await
        .map_err(|e| format!("close-session : {e:?}"))?;
    Ok(())
}

/// Lit la config courante de l'équipement.
async fn lire(
    adresse: SocketAddr,
    id: &Identifiants,
    schema: &Arc<ContexteYang>,
) -> Result<ArbreDonnees, String> {
    let mut session = ouvrir(adresse, id).await?;
    let reponse = session
        .get_config(Datastore::Running, None)
        .await
        .map_err(|e| format!("get-config : {e:?}"))?;
    let data: NoeudXml = reponse
        .donnees
        .ok_or_else(|| format!("get-config sans données : {}", reponse.brut))?;
    let mut octets = String::new();
    for enfant in &data.enfants {
        octets.push_str(&enfant.serialiser());
    }
    let arbre = decoder_xml(schema, octets.as_bytes(), &OptionsDecodage::default())
        .map_err(|e| format!("décodage de la config lue : {e:?}"))?;
    session
        .close_session()
        .await
        .map_err(|e| format!("close-session : {e:?}"))?;
    Ok(arbre)
}

/// Une flotte de simulateurs sans latence, dans le processus du test.
struct Banc {
    monde: Monde,
    flotte: PoigneeFlotte,
    id: Identifiants,
}

impl Banc {
    async fn demarrer(nombre: usize, surcharges: BTreeMap<usize, Comportements>) -> Banc {
        let id = identifiants();
        let initiale = Arc::new(ok(
            NoeudXml::analyser(&format!("<data xmlns=\"{NS_NETCONF_BASE}\"/>")),
            "config initiale",
        ));
        let mut gabarit = ConfigSimulateur::nouvelle(
            "gabarit",
            Authentification::MotDePasse {
                utilisateur: id.utilisateur.clone(),
                mot_de_passe: id.mot_de_passe.clone(),
            },
        );
        gabarit.config_initiale = Some(initiale);
        gabarit.schema = ok(SchemaLeger::depuis_yaml(SCHEMA_LEGER), "schéma léger");
        let flotte = ok(
            Flotte::demarrer(ConfigFlotte {
                prefixe_nom: "r".to_owned(),
                nombre,
                gabarit,
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port_base: 0,
                surcharges,
            })
            .await,
            "démarrage de la flotte",
        );
        Banc {
            monde: Monde::nouveau(noms_flotte(nombre)),
            flotte,
            id,
        }
    }

    fn adresses(&self) -> BTreeMap<String, SocketAddr> {
        self.flotte.equipements().into_iter().collect()
    }

    /// Applique le plan : une session sur chaque équipement de `plan.cibles()` et sur aucun autre, 32 au
    /// plus en même temps.
    async fn deployer(&self, plan: &PlanService) -> Result<(), String> {
        let adresses = self.adresses();
        let limite = Arc::new(tokio::sync::Semaphore::new(32));
        let mut taches = tokio::task::JoinSet::new();
        for (equipement, cible) in plan.cibles() {
            let adresse = *adresses
                .get(equipement)
                .ok_or_else(|| format!("équipement {equipement} absent de la flotte"))?;
            let xml = encoder_xml(
                cible,
                &OptionsEncodage {
                    indentation: None,
                    enveloppe: None,
                    marquer_defauts: false,
                },
            );
            let id = Identifiants {
                utilisateur: self.id.utilisateur.clone(),
                mot_de_passe: self.id.mot_de_passe.clone(),
            };
            let limite = Arc::clone(&limite);
            let nom = equipement.clone();
            taches.spawn(async move {
                let _permis = limite.acquire_owned().await.map_err(|e| e.to_string())?;
                envoyer(adresse, &id, &xml)
                    .await
                    .map_err(|e| format!("{nom} : {e}"))
            });
        }
        while let Some(fin) = taches.join_next().await {
            fin.map_err(|e| e.to_string())??;
        }
        Ok(())
    }

    /// Relit la config de chaque équipement de `equipements` (concurrence limitée) et la compare à la
    /// config voulue ; rend les noms des équipements dont la config relue diffère.
    async fn verifier(
        &self,
        equipements: &BTreeSet<String>,
        voulues: &EtatEquipements,
    ) -> Result<Vec<String>, String> {
        let adresses = self.adresses();
        let limite = Arc::new(tokio::sync::Semaphore::new(32));
        let mut taches = tokio::task::JoinSet::new();
        for equipement in equipements {
            let adresse = *adresses
                .get(equipement)
                .ok_or_else(|| format!("équipement {equipement} absent de la flotte"))?;
            let voulue = voulues
                .get(equipement)
                .cloned()
                .unwrap_or_else(|| self.monde.config_vide());
            let id = Identifiants {
                utilisateur: self.id.utilisateur.clone(),
                mot_de_passe: self.id.mot_de_passe.clone(),
            };
            let schema = Arc::clone(&self.monde.eq);
            let limite = Arc::clone(&limite);
            let nom = equipement.clone();
            taches.spawn(async move {
                let _permis = limite.acquire_owned().await.map_err(|e| e.to_string())?;
                let relue = lire(adresse, &id, &schema)
                    .await
                    .map_err(|e| format!("{nom} : {e}"))?;
                Ok::<Option<String>, String>((relue != voulue).then_some(nom))
            });
        }
        let mut differents = Vec::new();
        while let Some(fin) = taches.join_next().await {
            if let Some(nom) = fin.map_err(|e| e.to_string())?? {
                differents.push(nom);
            }
        }
        differents.sort();
        Ok(differents)
    }

    /// Vide le journal de tous les simulateurs (les compteurs repartent de zéro).
    fn vider_journaux(&self) {
        for (nom, _) in self.flotte.equipements() {
            if let Some(sim) = self.flotte.simulateur(&nom) {
                sim.vider_journal();
            }
        }
    }

    /// Messages (hors `hello`) reçus par l'équipement.
    fn requetes(&self, equipement: &str) -> usize {
        present(self.flotte.simulateur(equipement), equipement)
            .journal()
            .iter()
            .filter(|m| m.sens == Sens::Recu && !m.xml.contains("hello"))
            .count()
    }

    /// Aucun message d'aucune sorte (`hello` compris) et aucune session ouverte.
    fn muet(&self, equipement: &str) -> bool {
        let sim = present(self.flotte.simulateur(equipement), equipement);
        sim.journal().is_empty() && sim.sessions_ouvertes() == 0
    }

    /// Équipements du simulateur qui ont reçu au moins un message.
    fn touches(&self) -> BTreeSet<String> {
        self.flotte
            .equipements()
            .into_iter()
            .map(|(nom, _)| nom)
            .filter(|nom| !self.muet(nom))
            .collect()
    }
}

// ---------------------------------------------------------------------------------------
// Tests d'acceptation (spec WP318T)
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PERF-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recalcul_parametre_local_un_seul_touche() {
    let noms = noms_flotte(10);
    let avant = Donnees::default()
        .avec_as(65000)
        .avec_vpn("v1", &noms, 100)
        .avec_vpn("v2", &noms, 200);
    let moteur = moteur_pour(&avant);
    let banc = Banc::demarrer(10, BTreeMap::new()).await;
    let (etat, creation) = creer_tout(&banc.monde, avant.clone());
    ok(banc.deployer(&creation).await, "déploiement initial");
    banc.vider_journaux();

    // La bande passante du vpn v1 change sur r00003 seulement.
    let mut apres = avant.clone();
    if let Some(liens) = apres.vpns.get_mut("v1") {
        liens.insert("r00003".to_owned(), 150);
    }
    let c = changer(&banc.monde, &moteur, &etat, &apres);

    let (v1, v2) = (id_de("vpn", "v1"), id_de("vpn", "v2"));
    assert_eq!(
        c.touchees,
        ensemble(&[&v1]),
        "seule l'instance v1 est touchée"
    );
    assert_eq!(c.plan.equipements_touches(), equipements(&["r00003"]));
    assert_eq!(
        c.plan.operations(),
        &[OperationService::Modifier {
            instance: v1,
            point: POINT_VPN.to_owned()
        }],
        "v2 n'est pas réévaluée"
    );
    assert!(!c.touchees.contains(&v2));
    assert_eq!(
        debit_interface(c.plan.cibles(), "r00003", "v1"),
        Some(150),
        "la config voulue de r00003 porte la nouvelle bande passante"
    );

    ok(banc.deployer(&c.plan).await, "application du plan");
    assert_eq!(banc.touches(), equipements(&["r00003"]));
    for nom in noms_flotte(10).iter().filter(|n| *n != "r00003") {
        assert!(banc.muet(nom), "{nom} ne doit recevoir aucun message");
    }
    let differents = ok(
        banc.verifier(&equipements(&["r00003"]), c.plan.cibles())
            .await,
        "relecture",
    );
    assert!(
        differents.is_empty(),
        "config de r00003 différente : {differents:?}"
    );
}

// exigence: BRIEF-PERF-4
#[test]
fn recalcul_parametre_global_tous_touches() {
    let noms = noms_flotte(10);
    let avant = Donnees::default()
        .avec_as(65000)
        .avec_vpn("v1", &noms, 100)
        .avec_vpn("v2", &noms[..5], 200);
    let moteur = moteur_pour(&avant);
    let monde = Monde::nouveau(noms);
    let (etat, _) = creer_tout(&monde, avant.clone());

    // L'AS commun change : toutes les instances qui le lisent, donc tous les équipements.
    let mut apres = avant.clone();
    apres.as_global = Some(65001);
    let c = changer(&monde, &moteur, &etat, &apres);

    let (v1, v2) = (id_de("vpn", "v1"), id_de("vpn", "v2"));
    assert_eq!(c.touchees, ensemble(&[&v1, &v2]));
    assert_eq!(
        c.plan.equipements_touches(),
        equipements(&[
            "r00001", "r00002", "r00003", "r00004", "r00005", "r00006", "r00007", "r00008",
            "r00009", "r00010"
        ])
    );
    for equipement in noms_flotte(10) {
        assert_eq!(
            valeur_u32(
                &c.plan.cibles()[&equipement],
                &format!("/{MODULE_EQ}:conf/as")
            ),
            Some(65001),
            "{equipement}"
        );
    }

    // Le plan est celui d'un recalcul complet.
    let complet = recalcul_complet(&monde, &etat, &c.apres);
    assert_eq!(c.plan.equipements_touches(), complet.equipements_touches());
    assert_eq!(c.plan.cibles(), complet.cibles());
    assert_eq!(c.plan.differences(), complet.differences());
    assert_eq!(c.plan.operations(), complet.operations());
}

// exigence: BRIEF-PERF-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recalcul_ajout_equipement_service() {
    let dix = noms_flotte(10);
    let avant = Donnees::default().avec_as(65000).avec_vpn("v1", &dix, 100);
    let moteur = moteur_pour(&avant);
    let banc = Banc::demarrer(11, BTreeMap::new()).await;
    let (etat, creation) = creer_tout(&banc.monde, avant.clone());
    ok(banc.deployer(&creation).await, "déploiement initial");
    banc.vider_journaux();

    // Un 11e équipement entre dans l'instance.
    let mut apres = avant.clone();
    if let Some(liens) = apres.vpns.get_mut("v1") {
        liens.insert("r00011".to_owned(), 100);
    }
    let c = changer(&banc.monde, &moteur, &etat, &apres);

    assert_eq!(c.touchees, ensemble(&[&id_de("vpn", "v1")]));
    assert_eq!(c.plan.equipements_touches(), equipements(&["r00011"]));
    assert_eq!(debit_interface(c.plan.cibles(), "r00011", "v1"), Some(100));
    assert_eq!(
        valeur_u32(&c.plan.cibles()["r00011"], &format!("/{MODULE_EQ}:conf/as")),
        Some(65000)
    );

    ok(banc.deployer(&c.plan).await, "application du plan");
    assert_eq!(banc.touches(), equipements(&["r00011"]));
    for nom in &dix {
        assert!(banc.muet(nom), "{nom} ne doit recevoir aucun message");
    }
    let differents = ok(
        banc.verifier(&equipements(&["r00011"]), c.plan.cibles())
            .await,
        "relecture",
    );
    assert!(
        differents.is_empty(),
        "config de r00011 différente : {differents:?}"
    );
}

// exigence: BRIEF-PERF-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recalcul_retrait_equipement_service() {
    let noms = noms_flotte(10);
    let avant = Donnees::default().avec_as(65000).avec_vpn("v1", &noms, 100);
    let moteur = moteur_pour(&avant);
    let banc = Banc::demarrer(10, BTreeMap::new()).await;
    let (etat, creation) = creer_tout(&banc.monde, avant.clone());
    ok(banc.deployer(&creation).await, "déploiement initial");
    banc.vider_journaux();

    // r00004 sort de l'instance : seul cet équipement doit être nettoyé.
    let mut apres = avant.clone();
    if let Some(liens) = apres.vpns.get_mut("v1") {
        liens.remove("r00004");
    }
    let c = changer(&banc.monde, &moteur, &etat, &apres);

    assert_eq!(c.touchees, ensemble(&[&id_de("vpn", "v1")]));
    assert_eq!(c.plan.equipements_touches(), equipements(&["r00004"]));
    assert!(
        c.plan.cibles()["r00004"].est_vide(),
        "r00004 n'a plus rien de l'instance : l'inverse est complet"
    );
    assert!(c.plan.memoire_modifiee());

    ok(banc.deployer(&c.plan).await, "application du plan");
    assert_eq!(banc.touches(), equipements(&["r00004"]));
    for nom in noms.iter().filter(|n| *n != "r00004") {
        assert!(banc.muet(nom), "{nom} ne doit recevoir aucun message");
    }
    let differents = ok(
        banc.verifier(&equipements(&["r00004"]), c.plan.cibles())
            .await,
        "relecture",
    );
    assert!(
        differents.is_empty(),
        "r00004 n'est pas nettoyé : {differents:?}"
    );
}

// exigence: BRIEF-PERF-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recalcul_equipement_injoignable_neutre() {
    // r00007 accepte la connexion du déploiement initial, puis refuse toute connexion.
    let mut surcharges = BTreeMap::new();
    surcharges.insert(
        7,
        Comportements {
            pannes: vec![Panne {
                declencheur: Declencheur::ApresConnexions(1),
                effet: Effet::RefuserConnexion,
                repetition: Repetition::Toujours,
            }],
            ..Comportements::default()
        },
    );
    let noms = noms_flotte(10);
    let avant = Donnees::default().avec_as(65000).avec_vpn("v1", &noms, 100);
    let moteur = moteur_pour(&avant);
    let banc = Banc::demarrer(10, surcharges).await;
    let (etat, creation) = creer_tout(&banc.monde, avant.clone());
    ok(banc.deployer(&creation).await, "déploiement initial");
    banc.vider_journaux();

    let mut apres = avant.clone();
    if let Some(liens) = apres.vpns.get_mut("v1") {
        liens.insert("r00002".to_owned(), 250);
    }
    let c = changer(&banc.monde, &moteur, &etat, &apres);

    // Le plan ne touche pas r00007 : l'application réussit sans le contacter.
    assert_eq!(c.plan.equipements_touches(), equipements(&["r00002"]));
    let resultat = banc.deployer(&c.plan).await;
    assert_eq!(resultat, Ok(()), "aucune erreur de connexion attendue");
    assert!(
        banc.muet("r00007"),
        "l'équipement hors ligne n'est pas contacté"
    );
    assert_eq!(banc.touches(), equipements(&["r00002"]));
}

// exigence: NSO-SERVICE-REDEPLOY-05
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recalcul_donnee_sans_lecteur_rien_a_faire() {
    let noms = noms_flotte(4);
    let avant = Donnees::default()
        .avec_as(65000)
        .avec_note("a")
        .avec_vpn("v1", &noms, 100);
    let moteur = moteur_pour(&avant);
    let banc = Banc::demarrer(4, BTreeMap::new()).await;
    let (etat, creation) = creer_tout(&banc.monde, avant.clone());
    ok(banc.deployer(&creation).await, "déploiement initial");
    banc.vider_journaux();

    // `/reserve/note` n'est lue par aucun service.
    let mut apres = avant.clone();
    apres.note = Some("b".to_owned());
    let c = changer(&banc.monde, &moteur, &etat, &apres);

    assert!(c.touchees.is_empty(), "personne ne lit /reserve/note");
    assert!(c.plan.est_vide());
    assert!(c.plan.operations().is_empty());
    assert!(c.plan.equipements_touches().is_empty());
    assert!(!c.plan.memoire_modifiee());
    ok(banc.deployer(&c.plan).await, "application d'un plan vide");
    for nom in &noms {
        assert!(banc.muet(nom), "{nom} ne doit recevoir aucun message");
    }
}

// exigence: NSO-SERVICE-REDEPLOY-11
#[test]
fn recalcul_dependances_conservatrices_par_defaut() {
    assert_eq!(
        RappelOpaque.dependances(),
        dependances_texte(&["/"]),
        "un rappel qui ne déclare rien dépend de tout"
    );
    let noms = noms_flotte(3);
    let avant = Donnees::default()
        .avec_as(65000)
        .avec_note("a")
        .avec_vpn("v1", &noms, 100)
        .avec_opaque("o1", "r00001");
    let moteur = moteur_pour(&avant);
    let monde = Monde::nouveau(noms);
    let (etat, _) = creer_tout(&monde, avant.clone());
    let (v1, o1) = (id_de("vpn", "v1"), id_de("opaque", "o1"));

    // Une donnée que personne ne lit touche tout de même l'instance opaque, et elle seule ; la
    // différence nette est vide : le plan ne touche aucun équipement.
    let mut sans_lecteur = avant.clone();
    sans_lecteur.note = Some("b".to_owned());
    let c = changer(&monde, &moteur, &etat, &sans_lecteur);
    assert_eq!(c.touchees, ensemble(&[&o1]));
    assert_eq!(
        c.plan.operations(),
        &[OperationService::Modifier {
            instance: o1.clone(),
            point: POINT_OPAQUE.to_owned()
        }]
    );
    assert!(c.plan.est_vide());
    assert!(c.plan.equipements_touches().is_empty());

    // Une donnée lue par vpn les touche tous les deux.
    let mut avec_lecteur = avant.clone();
    avec_lecteur.as_global = Some(65001);
    let c = changer(&monde, &moteur, &etat, &avec_lecteur);
    assert_eq!(c.touchees, ensemble(&[&v1, &o1]));
}

// exigence: NSO-SERVICE-REDEPLOY-02
#[test]
fn recalcul_prefixe_et_descendant() {
    let noms = noms_flotte(2);
    let avant = Donnees::default()
        .avec_classe("c0", 10)
        .avec_note("a")
        .avec_vpn("v1", &noms, 100);
    let v1 = id_de("vpn", "v1");
    let mut moteur = MoteurRecalcul::nouveau();
    moteur.indexer(&v1, &dependances_texte(&["/politiques/qos"]));
    let monde = Monde::nouveau(noms);
    let (etat, _) = creer_tout(&monde, avant.clone());

    // `/politiques` : préfixe de la dépendance.
    let mut sans_politiques = avant.clone();
    sans_politiques.classes.clear();
    assert_eq!(
        touchees_par(&monde, &moteur, &etat, &sans_politiques),
        ensemble(&[&v1]),
        "la suppression de /politiques touche l'instance"
    );

    // `/politiques/qos/classe/...` : descendant de la dépendance.
    let mut classe_modifiee = avant.clone();
    classe_modifiee.classes.insert("c0".to_owned(), 20);
    assert_eq!(
        touchees_par(&monde, &moteur, &etat, &classe_modifiee),
        ensemble(&[&v1]),
        "la modification d'une classe touche l'instance"
    );

    // `/reserve` : sans rapport.
    let mut autre = avant.clone();
    autre.note = Some("b".to_owned());
    assert!(
        touchees_par(&monde, &moteur, &etat, &autre).is_empty(),
        "une donnée hors de la dépendance ne touche pas l'instance"
    );
}

// exigence: BRIEF-PERF-5
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn recalcul_echelle_cinq_cents_equipements_modification() {
    let noms = noms_flotte(FLOTTE_ECHELLE);
    let avant = Donnees::default().avec_as(65000).avec_vpn("v1", &noms, 100);
    let moteur = moteur_pour(&avant);
    let banc = Banc::demarrer(FLOTTE_ECHELLE, BTreeMap::new()).await;
    let (etat, creation) = creer_tout(&banc.monde, avant.clone());
    ok(
        banc.deployer(&creation).await,
        "déploiement initial des 500 équipements",
    );
    banc.vider_journaux();

    // Le débit ne change que sur 5 équipements.
    let cinq = equipements(&["r00010", "r00020", "r00030", "r00040", "r00050"]);
    let mut apres = avant.clone();
    if let Some(liens) = apres.vpns.get_mut("v1") {
        for equipement in &cinq {
            liens.insert(equipement.clone(), 175);
        }
    }

    // De bout en bout : données, différence, instances touchées, calcul, application, relecture.
    let debut = Instant::now();
    let c = changer(&banc.monde, &moteur, &etat, &apres);
    ok(banc.deployer(&c.plan).await, "application du plan");
    let differents = ok(
        banc.verifier(&c.plan.equipements_touches(), c.plan.cibles())
            .await,
        "relecture",
    );
    let duree = debut.elapsed();

    assert!(
        duree < SEUIL_MODIFICATION,
        "modification sur 500 équipements : {duree:?}, seuil {SEUIL_MODIFICATION:?} (30 s)"
    );
    assert_eq!(c.touchees, ensemble(&[&id_de("vpn", "v1")]));
    assert_eq!(c.plan.equipements_touches(), cinq);
    assert!(
        differents.is_empty(),
        "configs relues différentes : {differents:?}"
    );
    assert_eq!(
        banc.touches(),
        cinq,
        "les 495 autres équipements ont un journal vide"
    );
    let muets = noms.iter().filter(|n| banc.muet(n)).count();
    assert_eq!(muets, FLOTTE_ECHELLE - 5);
}

// exigence: BRIEF-PERF-4, NSO-SERVICE-MULTI-01
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn recalcul_echelle_cinq_cents_equipements_deploiement() {
    let noms = noms_flotte(FLOTTE_ECHELLE);
    let spec = Donnees::default().avec_as(65000).avec_vpn("v1", &noms, 100);
    let moteur = moteur_pour(&spec);
    let banc = Banc::demarrer(FLOTTE_ECHELLE, BTreeMap::new()).await;

    // Création de l'instance sur les 500 simulateurs, de bout en bout.
    let debut = Instant::now();
    let (etat, creation) = creer_tout(&banc.monde, spec.clone());
    let deploiement = banc.deployer(&creation).await;
    let duree = debut.elapsed();

    assert_eq!(deploiement, Ok(()), "la transaction doit réussir");
    assert!(
        duree < SEUIL_DEPLOIEMENT,
        "déploiement sur 500 équipements : {duree:?}, seuil {SEUIL_DEPLOIEMENT:?} (180 s)"
    );
    assert_eq!(creation.equipements_touches().len(), FLOTTE_ECHELLE);

    // Les 500 configs sont celles voulues.
    let tous: BTreeSet<String> = noms.iter().cloned().collect();
    let differents = ok(banc.verifier(&tous, creation.cibles()).await, "relecture");
    assert!(
        differents.is_empty(),
        "{} configs différentes",
        differents.len()
    );
    for nom in &noms {
        assert_eq!(
            debit_interface(creation.cibles(), nom, "v1"),
            Some(100),
            "{nom}"
        );
    }

    // Un recalcul sur une différence vide ne fait plus rien.
    let vide = ok(diff(&etat.donnees, &etat.donnees), "différence vide");
    assert!(moteur.instances_touchees(&vide, &etat.memoire).is_empty());
    let plan = ok(
        moteur.recalculer(
            &banc.monde.cycle,
            &EntreeCycle {
                donnees: &etat.donnees,
                configs: &etat.configs,
                memoire: &etat.memoire,
                operations: &[],
            },
            &vide,
        ),
        "recalculer sans changement",
    );
    assert!(plan.est_vide());
}

// exigence: BRIEF-PERF-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recalcul_touche_definition_par_message_ou_verrou() {
    let noms = noms_flotte(10);
    let avant = Donnees::default().avec_as(65000).avec_vpn("v1", &noms, 100);
    let moteur = moteur_pour(&avant);
    let banc = Banc::demarrer(10, BTreeMap::new()).await;
    let (etat, creation) = creer_tout(&banc.monde, avant.clone());
    ok(banc.deployer(&creation).await, "déploiement initial");
    // Après le déploiement initial, tout le monde a été touché ; les compteurs repartent de zéro.
    assert_eq!(banc.touches().len(), 10);

    // Le client a reçu toutes les réponses, mais le simulateur termine la fermeture dans sa tâche
    // serveur. Attendre un état réellement stable évite qu'un dernier message de fermeture soit
    // compté après la remise à zéro des journaux.
    let repos = tokio::time::timeout(Duration::from_secs(10), async {
        let calme_requis = Duration::from_millis(250);
        let mut messages_precedents = None;
        let mut calme_depuis = None;
        loop {
            let mut sessions_ouvertes = 0;
            let mut messages = 0;
            for (nom, _) in banc.flotte.equipements() {
                if let Some(sim) = banc.flotte.simulateur(&nom) {
                    sessions_ouvertes += sim.sessions_ouvertes();
                    messages += sim.journal().len();
                }
            }

            let maintenant = Instant::now();
            if sessions_ouvertes == 0 && messages_precedents == Some(messages) {
                let debut_calme = calme_depuis.get_or_insert(maintenant);
                if maintenant.duration_since(*debut_calme) >= calme_requis {
                    break;
                }
            } else {
                calme_depuis = None;
            }
            messages_precedents = Some(messages);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        repos.is_ok(),
        "les simulateurs ne sont pas restés au repos avant la remise à zéro des journaux"
    );
    banc.vider_journaux();
    assert!(banc.touches().is_empty());

    let mut apres = avant.clone();
    if let Some(liens) = apres.vpns.get_mut("v1") {
        liens.insert("r00003".to_owned(), 300);
    }
    let c = changer(&banc.monde, &moteur, &etat, &apres);
    // La transaction que construirait `appliquer` ne porte que les équipements du plan.
    ok(
        banc.monde.cycle.construire_transaction(&c.plan),
        "construire_transaction",
    );
    ok(banc.deployer(&c.plan).await, "application du plan");

    assert!(banc.requetes("r00003") > 0, "r00003 reçoit des messages");
    for nom in noms.iter().filter(|n| *n != "r00003") {
        let sim = present(banc.flotte.simulateur(nom), nom);
        assert!(sim.journal().is_empty(), "{nom} : message reçu");
        assert_eq!(
            sim.sessions_ouvertes(),
            0,
            "{nom} : session ouverte (verrou possible)"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Tests du contrat final (§7) : « tout », entrée de liste, retirer, remplacement
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-REDEPLOY-02
#[test]
fn recalcul_dependance_tout_apres_changement_de_contexte() {
    let avant = Donnees::default()
        .avec_note("a")
        .avec_classe("c0", 10)
        .avec_tunnel("t1", "r00001", "c0");
    let t1 = id_de("tunnel", "t1");
    let mut moteur = MoteurRecalcul::nouveau();
    // Ce que déclare un template qui change de racine : ses chemins relatifs ne sont plus analysables,
    // donc `"/"` s'ajoute à ses dépendances (décision B3).
    moteur.indexer(&t1, &RappelTunnel.dependances());
    let monde = Monde::nouveau(noms_flotte(1));
    let (etat, _) = creer_tout(&monde, avant.clone());

    // Une donnée sans aucun rapport avec les textes de dépendance touche tout de même l'instance.
    let mut autre = avant.clone();
    autre.note = Some("b".to_owned());
    let c = changer(&monde, &moteur, &etat, &autre);
    assert_eq!(c.touchees, ensemble(&[&t1]), "dépendance « tout »");
    assert!(
        c.plan.est_vide(),
        "faux recalcul : la différence nette est vide"
    );

    // La classe lue après le changement de racine : l'instance est touchée et son équipement mis à jour.
    let mut classe = avant.clone();
    classe.classes.insert("c0".to_owned(), 40);
    let c = changer(&monde, &moteur, &etat, &classe);
    assert_eq!(c.touchees, ensemble(&[&t1]));
    assert_eq!(c.plan.equipements_touches(), equipements(&["r00001"]));
    assert_eq!(debit_interface(c.plan.cibles(), "r00001", "t-t1"), Some(40));
}

// exigence: NSO-SERVICE-REDEPLOY-02
#[test]
fn recalcul_template_changement_de_racine_depend_de_tout() {
    let t = ok(
        Template::analyser("wp318t-racine", TEMPLATE_CHANGE_DE_RACINE),
        "analyse du template",
    );
    let dependances = t.dependances();
    assert!(
        dependances.iter().any(|d| d == "/"),
        "set-root-node : dépendance « tout » attendue, obtenu {dependances:?}"
    );

    let avant = Donnees::default()
        .avec_note("a")
        .avec_classe("c0", 10)
        .avec_tunnel("t1", "r00001", "c0");
    let t1 = id_de("tunnel", "t1");
    let mut moteur = MoteurRecalcul::nouveau();
    moteur.indexer(&t1, &dependances);
    let monde = Monde::nouveau(noms_flotte(1));
    let (etat, _) = creer_tout(&monde, avant.clone());

    let mut autre = avant.clone();
    autre.note = Some("b".to_owned());
    assert_eq!(
        touchees_par(&monde, &moteur, &etat, &autre),
        ensemble(&[&t1])
    );
}

// exigence: NSO-SERVICE-REDEPLOY-02
#[test]
fn recalcul_dependance_sur_entree_de_liste() {
    let noms = noms_flotte(2);
    let avant = Donnees::default()
        .avec_as(65000)
        .avec_note("a")
        .avec_lien_global("l1", 100)
        .avec_pont("p1", "r00001", "l1")
        .avec_vpn("v1", &noms, 100);
    let moteur = moteur_pour(&avant);
    let monde = Monde::nouveau(noms);
    let (etat, _) = creer_tout(&monde, avant.clone());
    let (p1, v1) = (id_de("pont", "p1"), id_de("vpn", "v1"));
    let _ = v1;

    // Le pont lit la clé `/liens/lien/nom` : la dépendance est l'entrée de liste, donc la
    // modification d'une autre feuille de l'entrée (`debit`) le touche.
    let mut debit = avant.clone();
    debit.liens.insert("l1".to_owned(), 200);
    let c = changer(&monde, &moteur, &etat, &debit);
    assert_eq!(c.touchees, ensemble(&[&p1]), "seul le pont lit l'entrée l1");
    assert_eq!(c.plan.equipements_touches(), equipements(&["r00001"]));
    assert_eq!(
        debit_interface(c.plan.cibles(), "r00001", "p-p1"),
        Some(200)
    );

    // Une entrée voisine de la même liste : l'instance est touchée aussi (dépendance conservatrice),
    // mais rien ne change sur les équipements.
    let mut voisine = avant.clone();
    voisine.liens.insert("l2".to_owned(), 50);
    let c = changer(&monde, &moteur, &etat, &voisine);
    assert_eq!(c.touchees, ensemble(&[&p1]));
    assert!(c.plan.est_vide());

    // Une donnée sans rapport ne touche personne.
    let mut autre = avant.clone();
    autre.note = Some("b".to_owned());
    assert!(touchees_par(&monde, &moteur, &etat, &autre).is_empty());
}

// exigence: BRIEF-TEST-1, NSO-SERVICE-REDEPLOY-05
#[test]
fn recalcul_retirer_instance() {
    let noms = noms_flotte(2);
    let avant = Donnees::default()
        .avec_as(65000)
        .avec_vpn("v1", &noms, 100)
        .avec_vpn("v2", &noms, 200);
    let mut moteur = moteur_pour(&avant);
    let monde = Monde::nouveau(noms);
    let (etat, _) = creer_tout(&monde, avant.clone());
    let (v1, v2) = (id_de("vpn", "v1"), id_de("vpn", "v2"));
    let mut apres = avant.clone();
    apres.as_global = Some(65001);
    assert_eq!(
        touchees_par(&monde, &moteur, &etat, &apres),
        ensemble(&[&v1, &v2])
    );

    // Après `retirer`, l'instance n'est plus jamais rendue.
    moteur.retirer(&v1);
    assert_eq!(
        touchees_par(&monde, &moteur, &etat, &apres),
        ensemble(&[&v2])
    );
    let mut note = avant.clone();
    note.note = Some("x".to_owned());
    assert!(touchees_par(&monde, &moteur, &etat, &note).is_empty());

    // Retirer une instance inconnue ou déjà retirée : rien.
    moteur.retirer(&v1);
    moteur.retirer(&id_de("vpn", "inconnu"));
    assert_eq!(
        touchees_par(&monde, &moteur, &etat, &apres),
        ensemble(&[&v2])
    );

    // Une instance retirée de l'index puis de nouveau indexée revient.
    moteur.indexer(&v1, &dependances_texte(&["/globaux/as"]));
    assert_eq!(
        touchees_par(&monde, &moteur, &etat, &apres),
        ensemble(&[&v1, &v2])
    );
}

// exigence: NSO-SERVICE-REDEPLOY-02
#[test]
fn recalcul_indexer_remplace_les_dependances() {
    let noms = noms_flotte(2);
    let avant = Donnees::default()
        .avec_as(65000)
        .avec_classe("c0", 10)
        .avec_vpn("v1", &noms, 100);
    let mut moteur = moteur_pour(&avant);
    let monde = Monde::nouveau(noms);
    let (etat, _) = creer_tout(&monde, avant.clone());
    let v1 = id_de("vpn", "v1");
    let mut as_change = avant.clone();
    as_change.as_global = Some(65001);
    let mut classe_change = avant.clone();
    classe_change.classes.insert("c0".to_owned(), 11);
    assert_eq!(
        touchees_par(&monde, &moteur, &etat, &as_change),
        ensemble(&[&v1])
    );
    assert!(touchees_par(&monde, &moteur, &etat, &classe_change).is_empty());

    // Nouvelles dépendances : les anciennes ne comptent plus.
    moteur.indexer(&v1, &dependances_texte(&["/politiques/qos/classe/debit"]));
    assert!(touchees_par(&monde, &moteur, &etat, &as_change).is_empty());
    assert_eq!(
        touchees_par(&monde, &moteur, &etat, &classe_change),
        ensemble(&[&v1])
    );
}

// exigence: NSO-SERVICE-REDEPLOY-02
#[test]
fn recalcul_touchees_limitees_aux_instances_de_la_memoire() {
    let noms = noms_flotte(1);
    let avant = Donnees::default().avec_as(65000).avec_vpn("v1", &noms, 100);
    let mut moteur = moteur_pour(&avant);
    // Une instance indexée mais inconnue de la mémoire, qui dépend de tout.
    let fantome = id_de("vpn", "fantome");
    moteur.indexer(&fantome, &dependances_texte(&["/"]));
    let monde = Monde::nouveau(noms);
    let (etat, _) = creer_tout(&monde, avant.clone());

    let mut apres = avant.clone();
    apres.as_global = Some(65001);
    let touchees = touchees_par(&monde, &moteur, &etat, &apres);
    assert_eq!(touchees, ensemble(&[&id_de("vpn", "v1")]));
    assert!(!touchees.contains(&fantome));
}

// exigence: NSO-SERVICE-FASTMAP-05
#[test]
fn recalcul_instance_supprimee_des_donnees() {
    let noms = noms_flotte(3);
    let avant = Donnees::default()
        .avec_as(65000)
        .avec_vpn("v1", &noms, 100)
        .avec_vpn("v2", &noms, 200);
    let moteur = moteur_pour(&avant);
    let monde = Monde::nouveau(noms);
    let (etat, _) = creer_tout(&monde, avant.clone());
    let (v1, v2) = (id_de("vpn", "v1"), id_de("vpn", "v2"));

    // Le nœud de v2 disparaît des données : `Supprimer`, et l'inverse n'atteint que ses équipements.
    let mut apres = avant.clone();
    apres.vpns.remove("v2");
    let c = changer(&monde, &moteur, &etat, &apres);
    assert_eq!(c.touchees, ensemble(&[&v2]));
    assert_eq!(
        c.plan.operations(),
        &[OperationService::Supprimer {
            instance: v2.clone()
        }]
    );
    assert_eq!(c.plan.instances_modifiees(), ensemble(&[&v2]));
    assert_eq!(
        c.plan.equipements_touches(),
        equipements(&["r00001", "r00002", "r00003"])
    );
    assert!(!c.plan.memoire_apres().contient(&v2));
    assert!(c.plan.memoire_apres().contient(&v1));
    for equipement in noms_flotte(3) {
        assert_eq!(debit_interface(c.plan.cibles(), &equipement, "v2"), None);
        assert_eq!(
            debit_interface(c.plan.cibles(), &equipement, "v1"),
            Some(100)
        );
    }
}

// exigence: NSO-SERVICE-REDEPLOY-11
#[test]
fn recalcul_operation_explicite_non_dupliquee() {
    let noms = noms_flotte(2);
    let avant = Donnees::default()
        .avec_as(65000)
        .avec_vpn("v1", &noms, 100)
        .avec_vpn("v2", &noms, 200);
    let moteur = moteur_pour(&avant);
    let monde = Monde::nouveau(noms);
    let (etat, _) = creer_tout(&monde, avant.clone());
    let (v1, v2) = (id_de("vpn", "v1"), id_de("vpn", "v2"));

    // v1 est déjà nommée par l'appelant : le recalcul n'ajoute que v2 (sinon `ConflitOperations`).
    let mut apres = avant.clone();
    apres.as_global = Some(65001);
    let explicite = [OperationService::Modifier {
        instance: v1.clone(),
        point: POINT_VPN.to_owned(),
    }];
    let c = changer_avec(&monde, &moteur, &etat, &apres, &explicite);
    assert_eq!(c.touchees, ensemble(&[&v1, &v2]));
    assert_eq!(
        c.plan.operations(),
        &[
            OperationService::Modifier {
                instance: v1,
                point: POINT_VPN.to_owned()
            },
            OperationService::Modifier {
                instance: v2,
                point: POINT_VPN.to_owned()
            }
        ]
    );
}

// exigence: NSO-SERVICE-REDEPLOY-11, NSO-SERVICE-REDEPLOY-05
#[test]
fn recalcul_rejouable_et_idempotent() {
    let noms = noms_flotte(4);
    let avant = Donnees::default()
        .avec_as(65000)
        .avec_vpn("v1", &noms, 100)
        .avec_vpn("v2", &noms[..2], 200);
    let moteur = moteur_pour(&avant);
    let monde = Monde::nouveau(noms);
    let (etat, _) = creer_tout(&monde, avant.clone());
    let mut apres = avant.clone();
    apres.as_global = Some(65002);

    // Rejouer le même recalcul donne le même plan.
    let a = changer(&monde, &moteur, &etat, &apres);
    let b = changer(&monde, &moteur, &etat, &apres);
    assert_eq!(a.touchees, b.touchees);
    assert_eq!(a.plan.operations(), b.plan.operations());
    assert_eq!(a.plan.differences(), b.plan.differences());
    assert_eq!(a.plan.cibles(), b.plan.cibles());
    assert_eq!(a.plan.memoire_apres(), b.plan.memoire_apres());
    assert_eq!(a.plan.avertissements(), b.plan.avertissements());
    assert!(!a.plan.est_vide());

    // Une fois le plan appliqué, la même différence ne change plus rien.
    let applique = Etat {
        configs: avec_cibles(&etat.configs, &a.plan),
        memoire: a.plan.memoire_apres().clone(),
        donnees: a.apres.clone(),
        spec: apres.clone(),
    };
    let encore = ok(
        moteur.recalculer(
            &monde.cycle,
            &EntreeCycle {
                donnees: &applique.donnees,
                configs: &applique.configs,
                memoire: &applique.memoire,
                operations: &[],
            },
            &a.difference,
        ),
        "recalculer après application",
    );
    assert!(encore.est_vide());
    assert!(encore.equipements_touches().is_empty());
}
