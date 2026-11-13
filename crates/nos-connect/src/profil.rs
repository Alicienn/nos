//! Profils déclaratifs d'équipement : modèles, réglages d'écriture, reconnaissance.
//!
//! Le brief exclut tout NED Cisco : un équipement NETCONF se pilote avec le connecteur générique
//! et un **profil déclaratif** (un fichier YAML, pas du code). Un profil dit :
//!
//! - **qui** est l'équipement (marque, famille, versions testées, niveau de support) et comment
//!   le reconnaître à son `<hello>` ;
//! - **quels modèles** prendre (modules de départ, motifs d'inclusion et d'exclusion,
//!   fonctionnalités) ;
//! - **comment écrire** (datastore cible, verrou, `validate`, opération de suppression) ;
//! - **comment lire** (racines de configuration, mode des valeurs par défaut).
//!
//! M4 et M5 n'utilisent que [`ReglagesEffectifs`], calculés par
//! [`ProfilEquipement::reglages_effectifs`] à partir du profil **et** des capacités réellement
//! annoncées. Un profil ne contient jamais de secret.
//!
//! # Format YAML
//!
//! Champs inconnus refusés. Champs obligatoires : `nom`, `marque`, `modele`, `famille`, `niveau_support`,
//! `reconnaissance` (non vide), `modules.depart` (non vide), `datastore_cible`, `filtres_lecture`
//! (non vide).
//!
//! ```yaml
//! # Profil d'un équipement inventé (aucune marque réelle).
//! nom: exemple-routeur            # identifiant unique ; sert de nom de dossier et d'`Equipement.profil`
//! marque: exemple
//! modele: routeur-x1000             # modèle ou simulateur (ex. `sr-os` pour SR OS)
//! famille: routeur-x
//! versions_logiciel: ["1.2", "1.3"]       # versions testées (informatif), défaut []
//! niveau_support: communautaire           # certifie | simulateur | communautaire
//! reconnaissance:                         # tous les motifs doivent correspondre à une capacité du <hello>
//!   - "urn:example:conf*"                 # `*` = toute suite de caractères
//!   - "urn:ietf:params:netconf:capability:candidate:1.0"
//! modules:
//!   source: get-schema                    # seule valeur permise en J1 (défaut : get-schema)
//!   depart: ["example-conf"]              # modules implémentés de départ (motifs)
//!   inclure: ["example-*"]                # autres modules implémentés à garder (motifs), défaut []
//!   exclure: ["example-debug"]            # modules à retirer (motifs), prioritaire, défaut []
//! fonctionnalites:                        # remplace la liste annoncée pour ces modules, défaut {}
//!   example-conf: ["ipv6", "vlan"]
//! datastore_cible: candidate              # running | candidate
//! verrouiller: true                       # verrou sur la cible avant édition (défaut true)
//! valider_avant_commit: true              # validate si l'équipement l'annonce (défaut true)
//! suppression: delete                     # delete | remove (défaut delete)
//! operation_par_defaut: merge             # merge | replace | none (défaut merge) : `default-operation`
//! mode_defauts: ~                         # report-all | trim | explicit | report-all-tagged ;
//!                                         # absent = celui annoncé par l'équipement
//! filtres_lecture:                        # racines de configuration lues (filtres de sous-arbre XML)
//!   - '<conf xmlns="urn:example:conf"/>'
//! delais:                                 # secondes, défaut 10 et 60
//!   connexion_s: 10
//!   reponse_s: 60
//! ```
//!
//! Le profil Nokia SR OS lui-même (`profils/nokia-sros/`) est fourni par ce paquet.
//!
//! ```no_run
//! use std::path::Path;
//! use nos_connect::netconf_client::Capacites;
//! use nos_connect::profil::ProfilEquipement;
//! # fn main() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
//! let profil = ProfilEquipement::charger(Path::new("profils/exemple-routeur"))?;
//! # let capacites = Capacites::default();
//! if profil.reconnait(&capacites) {
//!     let reglages = profil.reglages_effectifs(&capacites)?;
//!     println!("cible : {:?}", reglages.cible);
//! }
//! # Ok(()) }
//! ```
//!
//! [`ProfilEquipement::depuis_yaml`] does not limit the total size of the input string. The
//! file-based [`ProfilEquipement::charger`] entry point limits profile files to 1 MiB; both paths
//! enforce limits on the expanded YAML content.
//!
//! # Format étendu (J5, contrat WP501)
//!
//! Le format J1 ci-dessus reste **valide sans changement** (le profil Nokia SR OS n'est pas touché).
//! J5 ajoute des sections **facultatives** ; une section absente garde la valeur J1. Champs inconnus :
//! toujours refusés. Une seule section de modèles existe : `modules` (J1) ; `source` y accepte
//! `get-schema`, `depot-git` et `capacites-gnmi`.
//!
//! ```yaml
//! transport:                       # un transport ; ou `transports:` = liste par priorité
//!   type: gnmi                     # netconf | gnmi | cli
//!   port: 6030
//!   encodage: json_ietf            # seule valeur acceptée en J5
//!   origine: openconfig            # openconfig (défaut) | rfc7951 | native | <texte>
//!   chemins_lecture: ["/interfaces", "/network-instances"]   # obligatoire pour gnmi
//!   modeles_requis: ["openconfig-interfaces"]
//!   reconnaissance: ["openconfig-interfaces"]
//! modules:
//!   source: capacites-gnmi         # ou depot-git (avec `depot_git`) ou get-schema
//!   depart: ["openconfig-interfaces"]
//!   depot_git: { url: "https://exemple.test/modeles.git", revision: "<40 chiffres hexa>", chemins_recherche: ["yang", "yang/extra"] }
//! strategie_ecriture:
//!   type: set-gnmi                 # candidate-commit | running-direct | set-gnmi
//!   commit_confirme: { delai_s: 60, persist: false }   # candidate-commit seulement
//! particularites:
//!   motifs_sensibles: ["/system/aaa/*"]        # valeurs masquées dans les plans et les journaux
//!   espaces_de_noms: { "mon-module": "urn:exemple:mon-module" }
//!   ordre_listes: [{ chemin: "/interfaces/interface", ordre: systeme }]   # utilisateur | systeme
//!   operations_non_supportees: [creation]      # remplacement | creation | retrait | insertion
//! openconfig:
//!   modules: ["openconfig-interfaces", "openconfig-vlan"]
//!   deviations:
//!     - { fonction: vlan, chemin: "/vlans/vlan/config/name", action: { type: ignorer }, explication: "non accepté" }
//! kit_conformite:
//!   fragments: ["fragments/interface.yaml"]
//! ```
//!
//! Règles de cohérence : `reconnaissance`, `filtres_lecture` et `datastore_cible` ne sont obligatoires
//! que pour NETCONF ; `transport` absent = NETCONF port 830 ; `strategie_ecriture` absente = déduite de
//! `datastore_cible` ; `set-gnmi` exige un transport gNMI et refuse `datastore_cible`. Voir
//! [`ProfilEquipement::valider_structure`].

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use nos_data::arbre::IdDatastore;
use nos_data::defauts::ModeDefauts;
use nos_data::fusion::{OperationParDefaut, Suppression};
use nos_yang::bibliotheque::{Conformite, JeuDeModules};
use serde::Deserialize;

use crate::erreurs::ErreurConnexion;
use crate::gnmi::{CapacitesGnmi, CheminGnmi, EncodageGnmi, OrigineGnmi};
use crate::netconf_client::Capacites;
use crate::netconf_transport::DelaisTransport;
use crate::openconfig::FonctionCourante;

/// Niveau de support affiché pour un équipement (brief, « Produit »).
///
/// Valeurs YAML : `certifie`, `simulateur`, `communautaire`.
///
/// ```
/// use nos_connect::profil::NiveauSupport;
/// assert_eq!(NiveauSupport::Simulateur.etiquette(), "testé sur simulateur");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NiveauSupport {
    /// `certifie` : validé sur matériel.
    Certifie,
    /// `simulateur` : testé sur simulateur.
    Simulateur,
    /// `communautaire` : communautaire non vérifié.
    Communautaire,
}

impl NiveauSupport {
    /// Libellé affiché : « validé sur matériel », « testé sur simulateur » ou
    /// « communautaire non vérifié ».
    ///
    /// ```
    /// use nos_connect::profil::NiveauSupport;
    /// assert_eq!(NiveauSupport::Communautaire.etiquette(), "communautaire non vérifié");
    /// ```
    pub fn etiquette(&self) -> &'static str {
        match self {
            NiveauSupport::Certifie => "validé sur matériel",
            NiveauSupport::Simulateur => "testé sur simulateur",
            NiveauSupport::Communautaire => "communautaire non vérifié",
        }
    }
}

/// D'où viennent les modèles de l'équipement.
///
/// ```
/// use nos_connect::profil::SourceModeles;
/// assert_eq!(SourceModeles::GetSchema, SourceModeles::GetSchema);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceModeles {
    /// Téléchargés de l'équipement par `get-schema` (RFC 6022). Seule source en J1 ; YAML
    /// `get-schema`.
    GetSchema,
    /// Dépôt Git du constructeur à révision figée (J5) ; YAML `depot-git`, avec
    /// [`ExtensionsProfil::depot_modeles`] obligatoire. Aucun modèle n'est jamais commité dans le
    /// dépôt du projet : le chargement se fait dans le cache hors dépôt.
    DepotGit,
    /// Modèles annoncés par `Capabilities` gNMI (J5) ; YAML `capacites-gnmi`. Seul le transport gNMI
    /// l'admet. Capabilities ne donne que des **noms** : le texte YANG vient du dépôt ou du cache.
    CapacitesGnmi,
}

/// Sélection des modules (motifs avec `*`, voir [`correspond_motif`]).
///
/// ```
/// use nos_connect::profil::{SelectionModules, SourceModeles};
/// let s = SelectionModules {
///     source: SourceModeles::GetSchema,
///     depart: vec!["ex-conf".to_owned()],
///     inclure: Vec::new(),
///     exclure: Vec::new(),
/// };
/// assert_eq!(s.depart.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionModules {
    /// Source des modèles.
    pub source: SourceModeles,
    /// Modules implémentés de départ : doivent exister dans le jeu de l'équipement.
    pub depart: Vec<String>,
    /// Autres modules implémentés à garder.
    pub inclure: Vec<String>,
    /// Modules à retirer ; prioritaire sur `depart` et `inclure`.
    pub exclure: Vec<String>,
}

/// Profil déclaratif d'un équipement.
///
/// Voir le format YAML dans la documentation du module. `PartialEq` compare tous les champs.
///
/// ```
/// use nos_connect::profil::ProfilEquipement;
/// # fn exemple(yaml: &str) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let p = ProfilEquipement::depuis_yaml(yaml)?;
/// assert!(!p.nom.is_empty());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct ProfilEquipement {
    /// Identifiant unique du profil (`nokia-sros`).
    pub nom: String,
    /// Marque (`nokia`).
    pub marque: String,
    /// Modèle d'équipement ou de simulateur (`sr-os` pour le profil Nokia SR OS). Informatif ;
    /// obligatoire dans le YAML.
    pub modele: String,
    /// Famille de produits (`sros`).
    pub famille: String,
    /// Versions logicielles testées (informatif).
    pub versions_logiciel: Vec<String>,
    /// Niveau de support affiché.
    pub niveau_support: NiveauSupport,
    /// Motifs qui doivent **tous** correspondre à au moins une capacité du `<hello>`.
    pub reconnaissance: Vec<String>,
    /// Sélection des modules.
    pub modules: SelectionModules,
    /// Fonctionnalités à activer par module (clé : nom exact du module). Quand un module du jeu
    /// a une entrée ici, la liste **remplace** celle annoncée par l'équipement.
    pub fonctionnalites: BTreeMap<String, Vec<String>>,
    /// Datastore où écrire : `Running` ou `Candidate`.
    pub datastore_cible: IdDatastore,
    /// Prendre le verrou de la cible avant d'éditer.
    pub verrouiller: bool,
    /// Valider avant d'appliquer (si l'équipement annonce `:validate`).
    pub valider_avant_commit: bool,
    /// Opération utilisée pour les suppressions envoyées.
    pub suppression: Suppression,
    /// `default-operation` d'`edit-config` (`merge`, `replace`, `none`). Défaut : `Fusion`
    /// (`merge`). YAML : `operation_par_defaut`.
    pub operation_par_defaut: OperationParDefaut,
    /// Mode des valeurs par défaut imposé par le profil ; `None` : celui de l'équipement.
    pub mode_defauts: Option<ModeDefauts>,
    /// Racines de configuration à lire, chacune un filtre de sous-arbre XML complet.
    pub filtres_lecture: Vec<String>,
    /// Délais du transport.
    pub delais: DelaisTransport,
    /// Extensions de J5 (transport, stratégie d'écriture, particularités, OpenConfig, kit). Pour un
    /// profil au format J1 : [`ExtensionsProfil::par_defaut_j1`].
    pub extensions: ExtensionsProfil,
}

/// Réglages calculés à partir d'un profil et des capacités annoncées : c'est tout ce que M4 et M5
/// savent d'un profil.
///
/// ```
/// use nos_connect::profil::ReglagesEffectifs;
/// # fn exemple(r: &ReglagesEffectifs) -> bool { r.verrouiller }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct ReglagesEffectifs {
    /// Datastore où écrire.
    pub cible: IdDatastore,
    /// Prendre le verrou de la cible.
    pub verrouiller: bool,
    /// Valider avant d'appliquer : vrai si le profil le veut **et** que `:validate` est annoncée.
    pub valider: bool,
    /// Opération pour les suppressions.
    pub suppression: Suppression,
    /// `default-operation` à écrire dans l'`edit-config` : M4 la place dans
    /// `OptionsEdition::operation_defaut` (`Some(valeur)`, donc écrite dans la requête).
    pub operation_par_defaut: OperationParDefaut,
    /// Mode des valeurs par défaut : celui du profil s'il est forcé, sinon le mode de base annoncé
    /// (`with-defaults`), sinon `Explicite`.
    pub mode_defauts: ModeDefauts,
    /// Filtres de lecture (copie de ceux du profil).
    pub filtres_lecture: Vec<String>,
}

/// Transport d'un équipement (J5) : union étiquetée par `type`. L'ordre de la liste
/// [`ExtensionsProfil::transports`] est la **priorité** : le premier est le principal.
///
/// ```
/// use nos_connect::profil::{ParametresNetconf, TransportProfil};
/// let t = TransportProfil::Netconf(ParametresNetconf::par_defaut());
/// assert_eq!(t.nom(), "netconf");
/// ```
#[derive(Debug, Clone, PartialEq)]
pub enum TransportProfil {
    /// NETCONF sur SSH.
    Netconf(ParametresNetconf),
    /// gNMI sur TLS.
    Gnmi(ParametresGnmiProfil),
    /// Ligne de commande, par un plugin.
    Cli(ParametresCliProfil),
}

impl TransportProfil {
    /// Nom YAML du transport : `netconf`, `gnmi` ou `cli`.
    ///
    /// ```
    /// use nos_connect::profil::{ParametresNetconf, TransportProfil};
    /// assert_eq!(TransportProfil::Netconf(ParametresNetconf::par_defaut()).nom(), "netconf");
    /// ```
    pub fn nom(&self) -> &'static str {
        match self {
            TransportProfil::Netconf(_) => "netconf",
            TransportProfil::Gnmi(_) => "gnmi",
            TransportProfil::Cli(_) => "cli",
        }
    }
}

/// Paramètres NETCONF du profil. Les secrets et la clé d'hôte sont ceux de l'inventaire (M5), jamais
/// du profil.
///
/// ```
/// use nos_connect::profil::ParametresNetconf;
/// assert_eq!(ParametresNetconf::par_defaut().port, 830);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParametresNetconf {
    /// Port SSH (830 par défaut, RFC 6242).
    pub port: u16,
}

impl ParametresNetconf {
    /// Valeurs de J1 : port 830.
    ///
    /// ```
    /// use nos_connect::profil::ParametresNetconf;
    /// assert_eq!(ParametresNetconf::par_defaut().port, 830);
    /// ```
    pub fn par_defaut() -> ParametresNetconf {
        ParametresNetconf { port: 830 }
    }
}

/// Paramètres gNMI du profil (YAML `transport` avec `type: gnmi`).
///
/// Ni certificat, ni empreinte, ni mot de passe : ils viennent de l'inventaire (M5) et des
/// variables d'environnement.
///
/// ```
/// use nos_connect::gnmi::{EncodageGnmi, OrigineGnmi};
/// use nos_connect::profil::ParametresGnmiProfil;
/// let p = ParametresGnmiProfil {
///     port: 6030,
///     encodage: EncodageGnmi::JsonIetf,
///     origine: OrigineGnmi::Openconfig,
///     chemins_lecture: vec!["/interfaces".to_owned()],
///     modeles_requis: vec!["openconfig-interfaces".to_owned()],
///     reconnaissance: Vec::new(),
///     cible: None,
/// };
/// assert_eq!(p.port, 6030);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParametresGnmiProfil {
    /// Port gRPC (6030 pour Arista EOS ; 9339 par défaut).
    pub port: u16,
    /// Encodage exigé à la connexion : `json_ietf` seulement en J5 (`json` est refusé par la validation).
    pub encodage: EncodageGnmi,
    /// Origine écrite dans chaque chemin : `openconfig` (défaut), `rfc7951`, `native` ou un autre
    /// texte.
    pub origine: OrigineGnmi,
    /// Racines de configuration lues, en texte gNMI (`/interfaces`) ; **au moins une**.
    pub chemins_lecture: Vec<String>,
    /// Motifs de modules qui doivent être annoncés par `Capabilities` (`openconfig-*`).
    pub modeles_requis: Vec<String>,
    /// Motifs de reconnaissance : tous doivent correspondre à un nom de modèle annoncé (équivalent du
    /// `<hello>` NETCONF) ; vide = jamais reconnu automatiquement.
    pub reconnaissance: Vec<String>,
    /// `target` du préfixe, ou `None`.
    pub cible: Option<String>,
}

/// Paramètres CLI du profil (YAML `transport` avec `type: cli`).
///
/// ```
/// use nos_connect::profil::ParametresCliProfil;
/// let p = ParametresCliProfil { plugin: "exemple-cli".to_owned(), port: 22 };
/// assert_eq!(p.port, 22);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParametresCliProfil {
    /// Nom du plugin, tel qu'enregistré dans `RegistrePluginsCli`.
    pub plugin: String,
    /// Port SSH (22 par défaut).
    pub port: u16,
}

/// Commit confirmé demandé par le profil (RFC 6241 §8.4.1).
///
/// ```
/// use std::time::Duration;
/// use nos_connect::profil::CommitConfirmeProfil;
/// let c = CommitConfirmeProfil { delai: Duration::from_secs(60), persist: false };
/// assert_eq!(c.delai.as_secs(), 60);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitConfirmeProfil {
    /// Délai de confirmation, de 1 à 3 600 secondes (YAML `delai_s`).
    pub delai: Duration,
    /// Utiliser un `persist-id` (la confirmation peut venir d'une autre session).
    pub persist: bool,
}

/// Stratégie d'écriture (YAML `strategie_ecriture`, champ `type`).
///
/// ```
/// use nos_connect::profil::StrategieEcriture;
/// assert_ne!(StrategieEcriture::RunningDirect, StrategieEcriture::SetGnmi);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrategieEcriture {
    /// `candidate-commit` : verrou, `edit-config` sur `candidate`, `validate`, `commit`, déverrouillage ;
    /// avec `commit_confirme`, `commit` confirmé puis confirmation sur la même session.
    CandidateCommit {
        /// Commit confirmé, ou `None` pour un commit ordinaire.
        commit_confirme: Option<CommitConfirmeProfil>,
    },
    /// `running-direct` : `edit-config` directement sur `running`.
    RunningDirect,
    /// `set-gnmi` : un `SetRequest` unique (transport gNMI seulement).
    SetGnmi,
}

/// Dépôt Git de modèles à révision figée (YAML `modules.depot_git`).
///
/// ```
/// use nos_connect::profil::DepotModeles;
/// let d = DepotModeles { url: "https://exemple.test/modeles.git".to_owned(), revision: "0".repeat(40), chemins_recherche: Vec::new() };
/// assert_eq!(d.revision.len(), 40);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepotModeles {
    /// URL `https` du dépôt (le schéma `http`, `file` et `ssh` sont refusés).
    pub url: String,
    /// Empreinte de commit complète : 40 chiffres hexadécimaux en minuscules (pas de branche ni
    /// d'étiquette : une révision figée).
    pub revision: String,
    /// Dossiers de recherche des modèles dans le dépôt, **dans l'ordre** (le premier module trouvé
    /// gagne) ; chemins relatifs sans `..`, sans lien symbolique qui sorte du dépôt. Plusieurs : les
    /// modèles OpenConfig sont dispersés (`release/models/...`, `third_party/...`).
    pub chemins_recherche: Vec<String>,
}

/// Ordre des entrées d'une liste.
///
/// ```
/// use nos_connect::profil::OrdreListe;
/// assert_ne!(OrdreListe::Utilisateur, OrdreListe::Systeme);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrdreListe {
    /// L'équipement garde l'ordre donné (`ordered-by user`).
    Utilisateur,
    /// L'équipement range les entrées lui-même : une différence d'ordre n'est pas un écart.
    Systeme,
}

/// Règle d'ordonnancement d'une liste.
///
/// ```
/// use nos_connect::profil::{OrdreListe, RegleOrdreListe};
/// let r = RegleOrdreListe { chemin: "/interfaces/interface".to_owned(), ordre: OrdreListe::Systeme };
/// assert_eq!(r.ordre, OrdreListe::Systeme);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegleOrdreListe {
    /// Chemin de la liste (motif `*` permis).
    pub chemin: String,
    /// Ordre.
    pub ordre: OrdreListe,
}

/// Opération que l'équipement ne sait pas faire : M4 refuse un plan qui l'emploierait.
///
/// ```
/// use nos_connect::profil::OperationProfil;
/// assert_ne!(OperationProfil::Creation, OperationProfil::Retrait);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationProfil {
    /// `replace`.
    Remplacement,
    /// `create`.
    Creation,
    /// `remove`.
    Retrait,
    /// Insertion positionnée (`yang:insert`).
    Insertion,
}

/// Particularités de l'équipement (YAML `particularites`). Le mode `with-defaults` reste dans
/// `mode_defauts` (format J1) : il n'est **pas** répété ici.
///
/// ```
/// use nos_connect::profil::Particularites;
/// assert!(Particularites::default().operations_non_supportees.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Particularites {
    /// Espace de noms XML imposé par module (nom du module vers URI), pour un équipement dont les
    /// espaces de noms s'écartent du YANG (Junos).
    pub espaces_de_noms: BTreeMap<String, String>,
    /// Règles d'ordonnancement des listes.
    pub ordre_listes: Vec<RegleOrdreListe>,
    /// Opérations non supportées.
    pub operations_non_supportees: Vec<OperationProfil>,
    /// Motifs de chemin dont la valeur est sensible (`*` = toute suite de caractères) : masquée dans
    /// le plan affiché, les journaux et les rapports (`MasqueValeurs`). S'ajoutent au masquage par
    /// type YANG.
    pub motifs_sensibles: Vec<String>,
}

/// Action d'une déviation OpenConfig.
///
/// ```
/// use nos_connect::profil::ActionDeviation;
/// let a = ActionDeviation::Restreindre { min: 1, max: 4094 };
/// assert!(matches!(a, ActionDeviation::Restreindre { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionDeviation {
    /// Le nœud n'est pas accepté : il est omis du fragment.
    Ignorer,
    /// Le nœud va ailleurs (par exemple VLAN rattaché sous `network-instance`) : chemin cible.
    Deplacer {
        /// Chemin de destination.
        vers: String,
    },
    /// Le nœud prend cette valeur fixe (en forme canonique).
    Fixer {
        /// Valeur.
        valeur: String,
    },
    /// La plage de valeurs acceptée est réduite.
    Restreindre {
        /// Minimum accepté.
        min: i64,
        /// Maximum accepté.
        max: i64,
    },
}

/// Une déviation OpenConfig déclarée par un profil.
///
/// ```
/// use nos_connect::openconfig::FonctionCourante;
/// use nos_connect::profil::{ActionDeviation, DeviationOpenconfig};
/// let d = DeviationOpenconfig {
///     fonction: FonctionCourante::Vlan,
///     chemin: "/vlans/vlan/config/name".to_owned(),
///     action: ActionDeviation::Ignorer,
///     explication: "nom de VLAN non accepté".to_owned(),
/// };
/// assert_eq!(d.fonction, FonctionCourante::Vlan);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviationOpenconfig {
    /// Fonction concernée.
    pub fonction: FonctionCourante,
    /// Chemin du nœud dévié, dans le fragment OpenConfig.
    pub chemin: String,
    /// Ce que le fragment doit faire.
    pub action: ActionDeviation,
    /// Pourquoi (texte libre, obligatoire : la déviation doit se justifier).
    pub explication: String,
}

/// Section `openconfig` : modules pris en charge et déviations.
///
/// ```
/// use nos_connect::profil::ParametresOpenconfig;
/// assert!(ParametresOpenconfig::default().modules.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParametresOpenconfig {
    /// Modules OpenConfig pris en charge (noms exacts).
    pub modules: Vec<String>,
    /// Déviations, dans l'ordre d'application.
    pub deviations: Vec<DeviationOpenconfig>,
}

/// Section `kit_conformite` : fragments de test que `nos-conformite` applique.
///
/// ```
/// use nos_connect::profil::KitConformite;
/// assert!(KitConformite::default().fragments.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KitConformite {
    /// Chemins de fichiers **relatifs au dossier du profil**, sans `..` ni chemin absolu. `charger` les
    /// **canonicalise** et refuse tout fichier dont le chemin réel sort du dossier du profil (lien
    /// symbolique, jonction Windows), qui n'existe pas ou n'est pas un fichier ordinaire. Le **format**
    /// d'un fragment (YAML de configuration de test) est fixé par le contrat du kit (WP502), pas ici.
    pub fragments: Vec<String>,
}

/// Extensions du format de profil introduites en J5. Tout est optionnel pour un profil au format J1.
///
/// ```
/// use nos_connect::profil::ExtensionsProfil;
/// let e = ExtensionsProfil::par_defaut_j1();
/// assert_eq!(e.transports.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct ExtensionsProfil {
    /// Transports par priorité ; **jamais vide**. Format J1 : un seul, NETCONF port 830.
    pub transports: Vec<TransportProfil>,
    /// Stratégie d'écriture déclarée ; `None` : déduite de `datastore_cible` (voir
    /// [`ProfilEquipement::strategie_ecriture_effective`]).
    pub strategie_ecriture: Option<StrategieEcriture>,
    /// Dépôt de modèles (source `depot-git`).
    pub depot_modeles: Option<DepotModeles>,
    /// Particularités.
    pub particularites: Particularites,
    /// Section `openconfig`, ou `None`.
    pub openconfig: Option<ParametresOpenconfig>,
    /// Section `kit_conformite`, ou `None`.
    pub kit_conformite: Option<KitConformite>,
}

impl ExtensionsProfil {
    /// Valeurs d'un profil au format J1 : NETCONF port 830, rien d'autre. Le profil Nokia SR OS
    /// produit exactement ceci (`p02`).
    ///
    /// ```
    /// use nos_connect::profil::ExtensionsProfil;
    /// assert!(ExtensionsProfil::par_defaut_j1().openconfig.is_none());
    /// ```
    pub fn par_defaut_j1() -> ExtensionsProfil {
        ExtensionsProfil {
            transports: vec![TransportProfil::Netconf(ParametresNetconf::par_defaut())],
            strategie_ecriture: None,
            depot_modeles: None,
            particularites: Particularites::default(),
            openconfig: None,
            kit_conformite: None,
        }
    }
}

impl Default for ExtensionsProfil {
    /// Comme [`ExtensionsProfil::par_defaut_j1`].
    fn default() -> ExtensionsProfil {
        ExtensionsProfil::par_defaut_j1()
    }
}

/// Réglages d'écriture et de lecture d'un profil non NETCONF : l'équivalent de
/// [`ReglagesEffectifs`] pour gNMI. [`ReglagesEffectifs`] ne change pas (M4 et M5 l'emploient tel
/// quel).
///
/// ```no_run
/// # fn exemple(r: &nos_connect::profil::ReglagesGnmi) -> usize { r.chemins_lecture.len() }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct ReglagesGnmi {
    /// Stratégie d'écriture effective (`SetGnmi`).
    pub strategie: StrategieEcriture,
    /// Encodage exigé.
    pub encodage: EncodageGnmi,
    /// Origine des chemins.
    pub origine: OrigineGnmi,
    /// Chemins de lecture, déjà analysés.
    pub chemins_lecture: Vec<CheminGnmi>,
    /// Opérations que M4 ne doit pas employer.
    pub operations_non_supportees: Vec<OperationProfil>,
    /// `target` du préfixe.
    pub cible: Option<String>,
    /// Délais du profil.
    pub delais: DelaisTransport,
    /// Motifs de chemin sensibles (`particularites.motifs_sensibles`).
    pub motifs_sensibles: Vec<String>,
}

impl ProfilEquipement {
    /// Transports par priorité (jamais vide).
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::profil::ProfilEquipement) -> usize { p.transports_par_priorite().len() }
    /// ```
    pub fn transports_par_priorite(&self) -> &[TransportProfil] {
        &self.extensions.transports
    }

    /// Transport principal : le premier, **le seul employé en J5** (un seul schéma de modèles actif
    /// par profil ; plusieurs transports peuvent être déclarés, sans repli automatique). Règle de
    /// repli future (appliquée par l'appelant, jamais en silence), **avant toute écriture
    /// seulement** (connexion, `Capabilities`, lecture) : après `Reseau`, `DelaiDepasse` ou
    /// `TransportNonSupporte` ; **jamais** après `CertificatInvalide`, `CleHoteRefusee` ou
    /// `AuthentificationRefusee`, **jamais après l'envoi d'un `Set` ou d'un commit** (alors on relit,
    /// on n'écrit pas par l'autre transport).
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::profil::ProfilEquipement) -> &'static str { p.transport_principal().nom() }
    /// ```
    pub fn transport_principal(&self) -> &TransportProfil {
        self.extensions.transports.first().unwrap_or_else(|| {
            // Un profil construit en Rust peut violer l'invariant du parseur YAML.
            // Le type public conserve la garantie documentée sans inventer de transport.
            static DEFAUT: std::sync::OnceLock<TransportProfil> = std::sync::OnceLock::new();
            DEFAUT.get_or_init(|| TransportProfil::Netconf(ParametresNetconf::par_defaut()))
        })
    }

    /// Paramètres gNMI du profil, s'il déclare ce transport.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::profil::ProfilEquipement) -> bool { p.parametres_gnmi().is_some() }
    /// ```
    pub fn parametres_gnmi(&self) -> Option<&ParametresGnmiProfil> {
        self.extensions.transports.iter().find_map(|t| match t {
            TransportProfil::Gnmi(parametres) => Some(parametres),
            _ => None,
        })
    }

    /// Stratégie d'écriture effective : la déclarée ; sinon, déduite de `datastore_cible` (`candidate`
    /// donne `CandidateCommit` sans commit confirmé, `running` donne `RunningDirect`).
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::ProfilInvalide`] si la stratégie contredit `datastore_cible` ou le transport
    /// (`SetGnmi` sans transport gNMI, `CandidateCommit` ou `RunningDirect` avec gNMI).
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::profil::ProfilEquipement) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let _s = p.strategie_ecriture_effective()?;
    /// # Ok(()) }
    /// ```
    pub fn strategie_ecriture_effective(&self) -> Result<StrategieEcriture, ErreurConnexion> {
        if let Some(strategie) = &self.extensions.strategie_ecriture {
            return Ok(strategie.clone());
        }
        Ok(match self.datastore_cible {
            IdDatastore::Candidate => StrategieEcriture::CandidateCommit {
                commit_confirme: None,
            },
            IdDatastore::Running => StrategieEcriture::RunningDirect,
            _ => {
                return Err(invalide(
                    &self.nom,
                    None,
                    Some("datastore_cible"),
                    "datastore non pris en charge par une stratégie NETCONF",
                ));
            }
        })
    }

    /// Validation statique de la structure, **sans réseau** ni fichier ; appelée par `depuis_yaml`.
    /// Règles complètes : proposition de contrat, section 2.2. En bref : champs obligatoires selon le
    /// transport (`reconnaissance`, `filtres_lecture`, `datastore_cible` seulement pour NETCONF ;
    /// `chemins_lecture` non vide pour gNMI ; `plugin` pour CLI) ; stratégie cohérente ; dépôt Git
    /// complet quand la source est `depot-git` ; chemins du kit relatifs ; déviations justifiées.
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::ProfilInvalide`] (`champ` renseigné).
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::profil::ProfilEquipement) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// p.valider_structure()?;
    /// # Ok(()) }
    /// ```
    pub fn valider_structure(&self) -> Result<(), ErreurConnexion> {
        if self.extensions.transports.is_empty() {
            return Err(invalide(
                &self.nom,
                None,
                Some("transports"),
                "la liste de transports ne peut pas être vide",
            ));
        }
        let mut types = std::collections::BTreeSet::new();
        for transport in &self.extensions.transports {
            if !types.insert(transport.nom()) {
                return Err(invalide(
                    &self.nom,
                    None,
                    Some("transports"),
                    format!("transport {} déclaré plusieurs fois", transport.nom()),
                ));
            }
            match transport {
                TransportProfil::Gnmi(p) => {
                    if p.cible.as_deref().is_some_and(url_contient_secret) {
                        return Err(invalide(
                            &self.nom,
                            None,
                            Some("transport.cible"),
                            "la cible gNMI ne peut contenir d'identifiants, de requête ni de fragment",
                        ));
                    }
                    if p.chemins_lecture.is_empty() {
                        return Err(invalide(
                            &self.nom,
                            None,
                            Some("transport.chemins_lecture"),
                            "au moins un chemin gNMI est requis",
                        ));
                    }
                    for chemin in &p.chemins_lecture {
                        if !chemin.starts_with('/')
                            || chemin.contains("//")
                            || chemin.contains('*')
                            || chemin.contains("..")
                        {
                            return Err(invalide(
                                &self.nom,
                                None,
                                Some("transport.chemins_lecture"),
                                format!("chemin gNMI invalide : {chemin}"),
                            ));
                        }
                    }
                }
                TransportProfil::Cli(p) if p.plugin.trim().is_empty() => {
                    return Err(invalide(
                        &self.nom,
                        None,
                        Some("transport.plugin"),
                        "le nom du plugin ne peut pas être vide",
                    ));
                }
                _ => {}
            }
        }
        let strategie = self.strategie_ecriture_effective()?;
        let a_gnmi = self
            .extensions
            .transports
            .iter()
            .any(|t| matches!(t, TransportProfil::Gnmi(_)));
        match &strategie {
            StrategieEcriture::CandidateCommit { commit_confirme } => {
                if a_gnmi || self.datastore_cible != IdDatastore::Candidate {
                    return Err(invalide(
                        &self.nom,
                        None,
                        Some("strategie_ecriture"),
                        "candidate-commit exige un transport NETCONF et datastore_cible: candidate",
                    ));
                }
                if let Some(c) = commit_confirme
                    && !(1..=3600).contains(&c.delai.as_secs())
                {
                    return Err(invalide(
                        &self.nom,
                        None,
                        Some("strategie_ecriture.commit_confirme.delai_s"),
                        "le délai doit être compris entre 1 et 3600 secondes",
                    ));
                }
            }
            StrategieEcriture::RunningDirect
                if a_gnmi || self.datastore_cible != IdDatastore::Running =>
            {
                return Err(invalide(
                    &self.nom,
                    None,
                    Some("strategie_ecriture"),
                    "running-direct exige un transport NETCONF et datastore_cible: running",
                ));
            }
            StrategieEcriture::SetGnmi if !a_gnmi => {
                return Err(invalide(
                    &self.nom,
                    None,
                    Some("strategie_ecriture"),
                    "set-gnmi exige un transport gNMI",
                ));
            }
            _ => {}
        }
        if (self.modules.source == SourceModeles::CapacitesGnmi) && !a_gnmi {
            return Err(invalide(
                &self.nom,
                None,
                Some("modules.source"),
                "capacites-gnmi exige un transport gNMI",
            ));
        }
        if self.modules.source == SourceModeles::DepotGit {
            let d = self.extensions.depot_modeles.as_ref().ok_or_else(|| {
                invalide(
                    &self.nom,
                    None,
                    Some("modules.depot_git"),
                    "configuration depot_git absente",
                )
            })?;
            if !d.url.starts_with("https://")
                || url_contient_secret(&d.url)
                || d.revision.len() != 40
                || !d
                    .revision
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || d.chemins_recherche.len() > 16
                || d.chemins_recherche
                    .iter()
                    .any(|p| !chemin_relatif_valide(p))
            {
                return Err(invalide(
                    &self.nom,
                    None,
                    Some("modules.depot_git"),
                    "URL HTTPS, révision hexadécimale complète et chemins relatifs valides requis",
                ));
            }
        } else if self.extensions.depot_modeles.is_some() {
            return Err(invalide(
                &self.nom,
                None,
                Some("modules.depot_git"),
                "depot_git n'est permis qu'avec modules.source: depot-git",
            ));
        }
        for chemin in self
            .extensions
            .kit_conformite
            .iter()
            .flat_map(|k| &k.fragments)
        {
            if !chemin_relatif_valide(chemin) {
                return Err(invalide(
                    &self.nom,
                    None,
                    Some("kit_conformite.fragments"),
                    format!("chemin de fragment invalide : {chemin}"),
                ));
            }
        }
        if let Some(o) = &self.extensions.openconfig {
            if o.modules.iter().any(|m| m.trim().is_empty()) {
                return Err(invalide(
                    &self.nom,
                    None,
                    Some("openconfig.modules"),
                    "les noms de modules ne peuvent pas être vides",
                ));
            }
            for d in &o.deviations {
                if let ActionDeviation::Fixer { valeur } = &d.action
                    && (valeur.contains(':') && valeur.contains('@')
                        || valeur_fixe_mot_secret(valeur))
                {
                    return Err(invalide(
                        &self.nom,
                        None,
                        Some("openconfig.deviations.action.valeur"),
                        "la valeur fixe contient une forme de secret interdite",
                    ));
                }
                if d.chemin.is_empty() || d.explication.trim().is_empty() {
                    return Err(invalide(
                        &self.nom,
                        None,
                        Some("openconfig.deviations"),
                        "chemin et explication non vides requis",
                    ));
                }
                if let ActionDeviation::Restreindre { min, max } = d.action
                    && min > max
                {
                    return Err(invalide(
                        &self.nom,
                        None,
                        Some("openconfig.deviations.action"),
                        "min doit être inférieur ou égal à max",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Un profil gNMI reconnaît-il l'équipement d'après ses `Capabilities` ? Vrai si le profil a un
    /// transport gNMI, des motifs de `reconnaissance` non vides, et que chacun correspond à un modèle
    /// annoncé. Un profil NETCONF seul rend `false`.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::profil::ProfilEquipement, c: &nos_connect::gnmi::CapacitesGnmi) -> bool { p.reconnait_gnmi(c) }
    /// ```
    pub fn reconnait_gnmi(&self, capacites: &CapacitesGnmi) -> bool {
        self.parametres_gnmi().is_some_and(|p| {
            !p.reconnaissance.is_empty() && p.reconnaissance.iter().all(|m| capacites.a_modele(m))
        })
    }

    /// Réglages gNMI : vérifie les capacités (encodage exigé, modèles requis) puis rend les réglages.
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::TransportNonSupporte`] (`gnmi` : le profil n'a pas ce transport),
    /// [`ErreurConnexion::FonctionNonSupportee`] (encodage), [`ErreurConnexion::ModeleAbsent`]
    /// (module requis), [`ErreurConnexion::CheminGnmiInvalide`] (chemin de lecture).
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::profil::ProfilEquipement, c: &nos_connect::gnmi::CapacitesGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let r = p.reglages_gnmi(c)?;
    /// println!("{}", r.chemins_lecture.len());
    /// # Ok(()) }
    /// ```
    pub fn reglages_gnmi(
        &self,
        capacites: &CapacitesGnmi,
    ) -> Result<ReglagesGnmi, ErreurConnexion> {
        let p = self
            .parametres_gnmi()
            .ok_or_else(|| ErreurConnexion::TransportNonSupporte {
                transport: "gnmi".to_owned(),
            })?;
        let strategie = self.strategie_ecriture_effective()?;
        if !matches!(strategie, StrategieEcriture::SetGnmi) {
            return Err(invalide(
                &self.nom,
                None,
                Some("strategie_ecriture"),
                "le transport gNMI exige la stratégie set-gnmi",
            ));
        }
        capacites.exiger_encodage(&self.nom, p.encodage)?;
        capacites.exiger_modeles(&self.nom, &p.modeles_requis)?;
        let chemins_lecture = p
            .chemins_lecture
            .iter()
            .map(|c| {
                CheminGnmi::analyser(c, p.origine.clone()).map_err(|e| {
                    ErreurConnexion::CheminGnmiInvalide {
                        chemin: c.clone(),
                        raison: e.to_string(),
                    }
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ReglagesGnmi {
            strategie,
            encodage: p.encodage,
            origine: p.origine.clone(),
            chemins_lecture,
            operations_non_supportees: self
                .extensions
                .particularites
                .operations_non_supportees
                .clone(),
            cible: p.cible.clone(),
            delais: self.delais,
            motifs_sensibles: self.extensions.particularites.motifs_sensibles.clone(),
        })
    }
}

impl RegistreProfils {
    /// Comme `reconnaitre`, pour un équipement gNMI : le profil dont `reconnait_gnmi` est vrai.
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::AucunProfilReconnu`] ; [`ErreurConnexion::ProfilsAmbigus`] si plusieurs.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_connect::profil::RegistreProfils, c: &nos_connect::gnmi::CapacitesGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let p = r.reconnaitre_gnmi(c)?;
    /// println!("{}", p.nom);
    /// # Ok(()) }
    /// ```
    pub fn reconnaitre_gnmi(
        &self,
        capacites: &CapacitesGnmi,
    ) -> Result<&ProfilEquipement, ErreurConnexion> {
        let reconnus: Vec<&ProfilEquipement> = self
            .profils
            .iter()
            .filter(|p| p.reconnait_gnmi(capacites))
            .collect();
        match reconnus.as_slice() {
            [p] => Ok(*p),
            [] => Err(ErreurConnexion::AucunProfilReconnu {
                essayes: self.noms().into_iter().map(str::to_owned).collect(),
            }),
            plusieurs => Err(ErreurConnexion::ProfilsAmbigus {
                candidats: plusieurs.iter().map(|p| p.nom.clone()).collect(),
            }),
        }
    }
}

impl ProfilEquipement {
    /// Lit un profil YAML.
    ///
    /// Cette méthode ne plafonne pas la taille totale de `yaml`. [`Self::charger`] limite les
    /// fichiers lus à 1 Mio ; les deux méthodes bornent le contenu YAML développé.
    ///
    /// # Validation
    ///
    /// - Champs inconnus refusés ; champs obligatoires voir le module ; types vérifiés.
    /// - `niveau_support`, `datastore_cible` (`running` ou `candidate` seulement), `suppression`,
    ///   `mode_defauts`, `modules.source` : valeur hors liste → `ProfilInvalide` qui donne la
    ///   valeur reçue **et** les valeurs permises.
    /// - `nom` : identifiant (lettres minuscules, chiffres, `-`, `_` ; 1 à 64 caractères).
    /// - `reconnaissance`, `modules.depart`, `filtres_lecture` non vides ; chaque filtre est un
    ///   XML bien formé à un seul élément racine ; délais entiers de 1 à 3600 secondes.
    ///
    /// Les erreurs sont des `ProfilInvalide { chemin_ou_nom: "(texte)", ligne, champ, raison }` ;
    /// `charger` remplace `chemin_ou_nom` par le chemin du fichier.
    ///
    /// ```no_run
    /// use nos_connect::profil::ProfilEquipement;
    /// # fn main() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let p = ProfilEquipement::depuis_yaml("nom: x\n")?;
    /// # let _ = p; Ok(()) }
    /// ```
    pub fn depuis_yaml(yaml: &str) -> Result<ProfilEquipement, ErreurConnexion> {
        if let Err(erreur) = yaml_mesure_limites(yaml) {
            let message = message_yaml_borne(erreur.to_string());
            if message.contains(YAML_LIMITE_DEPASSEE) {
                return Err(invalide(
                    "(texte)",
                    None,
                    Some("fichier"),
                    "le contenu YAML développé dépasse les limites de nœuds ou de chaînes",
                ));
            }
            let ligne = erreur.location().map(|l| l.line() as u32);
            let champ = champ_erreur_yaml(&message);
            return Err(invalide("(texte)", ligne, champ, message));
        }
        let brut: ProfilYaml = {
            let _compteur = RestaurationCompteurYaml::nouveau();
            yaml_serde::from_str(yaml).map_err(|e| {
                let message = message_yaml_borne(e.to_string());
                if message.contains(YAML_LIMITE_DEPASSEE) {
                    return invalide(
                        "(texte)",
                        None,
                        Some("fichier"),
                        "le contenu YAML développé dépasse les limites de nœuds ou de chaînes",
                    );
                }
                let ligne = e.location().map(|l| l.line() as u32);
                let champ = champ_erreur_yaml(&message);
                invalide("(texte)", ligne, champ, message)
            })?
        };

        let nom = requis(brut.nom, "nom")?;
        if nom.is_empty()
            || nom.len() > 64
            || !nom
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(invalide(
                "(texte)",
                None,
                Some("nom"),
                format!(
                    "identifiant « {nom} » invalide (lettres minuscules, chiffres, `-`, `_`, 1 à 64 caractères)"
                ),
            ));
        }
        let marque = requis(brut.marque, "marque")?;
        let modele = requis(brut.modele, "modele")?;
        let famille = requis(brut.famille, "famille")?;
        for (champ, valeur) in [
            ("marque", &marque),
            ("modele", &modele),
            ("famille", &famille),
        ] {
            if valeur.trim().is_empty() {
                return Err(invalide(
                    "(texte)",
                    None,
                    Some(champ),
                    format!("le champ {champ} ne peut pas être vide"),
                ));
            }
        }
        let niveau_support = match requis(brut.niveau_support, "niveau_support")?.as_str() {
            "certifie" => NiveauSupport::Certifie,
            "simulateur" => NiveauSupport::Simulateur,
            "communautaire" => NiveauSupport::Communautaire,
            v => {
                return Err(invalide(
                    "(texte)",
                    None,
                    Some("niveau_support"),
                    format!(
                        "valeur « {v} » invalide ; valeurs permises : certifie, simulateur, communautaire"
                    ),
                ));
            }
        };
        let reconnaissance = brut.reconnaissance.clone().unwrap_or_default();
        if reconnaissance.iter().any(String::is_empty) {
            return Err(invalide(
                "(texte)",
                None,
                Some("reconnaissance"),
                "la liste doit contenir au moins un motif non vide",
            ));
        }
        let modules_yaml = brut.modules.unwrap_or_default();
        let modules = SelectionModules {
            source: match modules_yaml.source.as_deref().unwrap_or("get-schema") {
                "get-schema" => SourceModeles::GetSchema,
                "depot-git" => SourceModeles::DepotGit,
                "capacites-gnmi" => SourceModeles::CapacitesGnmi,
                v => {
                    return Err(invalide(
                        "(texte)",
                        None,
                        Some("modules.source"),
                        format!(
                            "valeur « {v} » invalide ; valeurs permises : get-schema, depot-git, capacites-gnmi"
                        ),
                    ));
                }
            },
            depart: requis(modules_yaml.depart, "modules.depart")?,
            inclure: modules_yaml.inclure.unwrap_or_default(),
            exclure: modules_yaml.exclure.unwrap_or_default(),
        };
        if modules.depart.is_empty() || modules.depart.iter().any(String::is_empty) {
            return Err(invalide(
                "(texte)",
                None,
                Some("modules.depart"),
                "la liste doit contenir au moins un nom de module non vide",
            ));
        }
        let datastore_brut = brut.datastore_cible.clone();
        let cible_par_defaut = if brut
            .strategie_ecriture
            .as_ref()
            .is_some_and(|s| s.genre == "running-direct")
        {
            "running"
        } else {
            "candidate"
        };
        let datastore_cible = match brut.datastore_cible.as_deref().unwrap_or(cible_par_defaut) {
            "running" => IdDatastore::Running,
            "candidate" => IdDatastore::Candidate,
            v => {
                return Err(invalide(
                    "(texte)",
                    None,
                    Some("datastore_cible"),
                    format!("valeur « {v} » invalide ; valeurs permises : running, candidate"),
                ));
            }
        };
        let suppression = match brut.suppression.as_deref().unwrap_or("delete") {
            "delete" => Suppression::Delete,
            "remove" => Suppression::Remove,
            v => {
                return Err(invalide(
                    "(texte)",
                    None,
                    Some("suppression"),
                    format!("valeur « {v} » invalide ; valeurs permises : delete, remove"),
                ));
            }
        };
        let operation_par_defaut = match brut.operation_par_defaut.as_deref().unwrap_or("merge") {
            "merge" => OperationParDefaut::Fusion,
            "replace" => OperationParDefaut::Remplacement,
            "none" => OperationParDefaut::Aucune,
            v => {
                return Err(invalide(
                    "(texte)",
                    None,
                    Some("operation_par_defaut"),
                    format!("valeur « {v} » invalide ; valeurs permises : merge, replace, none"),
                ));
            }
        };
        let mode_defauts = match brut.mode_defauts.as_deref() {
            None => None,
            Some(v) => ModeDefauts::depuis_parametre(v).map(Some).ok_or_else(|| invalide("(texte)", None, Some("mode_defauts"), format!("valeur « {v} » invalide ; valeurs permises : report-all, trim, explicit, report-all-tagged")))?,
        };
        let filtres_lecture = brut.filtres_lecture.clone().unwrap_or_default();
        if filtres_lecture.is_empty()
            && (brut.transport.is_none() && brut.transports.is_none()
                || brut
                    .transport
                    .as_ref()
                    .is_some_and(|t| matches!(t, TransportYaml::Netconf { .. }))
                || brut.transports.as_ref().is_some_and(|ts| {
                    ts.iter()
                        .any(|t| matches!(t, TransportYaml::Netconf { .. }))
                }))
        {
            return Err(invalide(
                "(texte)",
                None,
                Some("filtres_lecture"),
                "la liste doit contenir au moins un filtre XML",
            ));
        }
        for (index, filtre) in filtres_lecture.iter().enumerate() {
            valider_filtre(filtre).map_err(|raison| {
                invalide(
                    "(texte)",
                    None,
                    Some("filtres_lecture"),
                    format!("filtre {} invalide : {raison}", index + 1),
                )
            })?;
        }
        let delais_yaml = brut.delais.unwrap_or_default();
        let connexion = delais_yaml.connexion_s.unwrap_or(10);
        let reponse = delais_yaml.reponse_s.unwrap_or(60);
        for (champ, valeur) in [
            ("delais.connexion_s", connexion),
            ("delais.reponse_s", reponse),
        ] {
            if !(1..=3600).contains(&valeur) {
                return Err(invalide(
                    "(texte)",
                    None,
                    Some(champ),
                    format!("durée {valeur} invalide ; valeurs permises : 1 à 3600 secondes"),
                ));
            }
        }
        let fonctionnalites = brut.fonctionnalites.unwrap_or_default();
        let transport_yaml = match (brut.transport, brut.transports) {
            (Some(_), Some(_)) => {
                return Err(invalide(
                    "(texte)",
                    None,
                    Some("transport"),
                    "transport et transports ne peuvent pas être déclarés ensemble",
                ));
            }
            (Some(t), None) => vec![t],
            (None, Some(ts)) => ts,
            (None, None) => vec![TransportYaml::Netconf { port: Some(830) }],
        };
        let mut transports = Vec::new();
        for t in transport_yaml {
            transports.push(match t {
                TransportYaml::Netconf { port } => TransportProfil::Netconf(ParametresNetconf {
                    port: port.unwrap_or(830),
                }),
                TransportYaml::Cli { plugin, port } => TransportProfil::Cli(ParametresCliProfil {
                    plugin,
                    port: port.unwrap_or(22),
                }),
                TransportYaml::Gnmi {
                    port,
                    encodage,
                    origine,
                    chemins_lecture,
                    modeles_requis,
                    reconnaissance,
                    cible,
                } => {
                    let encodage = match encodage.as_deref().unwrap_or("json_ietf") {
                        "json_ietf" => EncodageGnmi::JsonIetf,
                        v => {
                            return Err(invalide(
                                "(texte)",
                                None,
                                Some("transport.encodage"),
                                format!("encodage non pris en charge : {v}"),
                            ));
                        }
                    };
                    let origine = match origine.as_deref().unwrap_or("openconfig") {
                        "openconfig" => OrigineGnmi::Openconfig,
                        "rfc7951" => OrigineGnmi::Rfc7951,
                        "native" => OrigineGnmi::Native,
                        v => OrigineGnmi::depuis_texte(v),
                    };
                    TransportProfil::Gnmi(ParametresGnmiProfil {
                        port: port.unwrap_or(9339),
                        encodage,
                        origine,
                        chemins_lecture,
                        modeles_requis,
                        reconnaissance,
                        cible,
                    })
                }
            });
        }
        let strategie_ecriture = brut
            .strategie_ecriture
            .map(|s| -> Result<StrategieEcriture, ErreurConnexion> {
                match s.genre.as_str() {
                    "candidate-commit" => Ok(StrategieEcriture::CandidateCommit {
                        commit_confirme: s.commit_confirme.map(|c| CommitConfirmeProfil {
                            delai: Duration::from_secs(c.delai_s),
                            persist: c.persist,
                        }),
                    }),
                    "running-direct" if s.commit_confirme.is_none() => {
                        Ok(StrategieEcriture::RunningDirect)
                    }
                    "set-gnmi" if s.commit_confirme.is_none() => Ok(StrategieEcriture::SetGnmi),
                    v => Err(invalide(
                        "(texte)",
                        None,
                        Some("strategie_ecriture.type"),
                        format!("stratégie invalide ou commit_confirme interdit : {v}"),
                    )),
                }
            })
            .transpose()?;
        let depot_modeles = modules_yaml.depot_git.map(|d| DepotModeles {
            url: d.url,
            revision: d.revision,
            chemins_recherche: d.chemins_recherche,
        });
        let particularites = convertir_particularites(brut.particularites)?;
        let openconfig = convertir_openconfig(brut.openconfig)?;
        let kit_conformite = brut.kit_conformite.map(|k| KitConformite {
            fragments: k.fragments,
        });
        let profil = ProfilEquipement {
            nom,
            marque,
            modele,
            famille,
            versions_logiciel: brut.versions_logiciel.unwrap_or_default(),
            niveau_support,
            reconnaissance,
            modules,
            fonctionnalites,
            datastore_cible,
            verrouiller: brut.verrouiller.unwrap_or(true),
            valider_avant_commit: brut.valider_avant_commit.unwrap_or(true),
            suppression,
            operation_par_defaut,
            mode_defauts,
            filtres_lecture,
            delais: DelaisTransport {
                connexion: Duration::from_secs(u64::from(connexion)),
                reponse: Duration::from_secs(u64::from(reponse)),
            },
            extensions: ExtensionsProfil {
                transports,
                strategie_ecriture,
                depot_modeles,
                particularites,
                openconfig,
                kit_conformite,
            },
        };
        profil.valider_structure()?;
        let netconf = profil
            .extensions
            .transports
            .iter()
            .any(|t| matches!(t, TransportProfil::Netconf(_)));
        if netconf && profil.reconnaissance.is_empty() {
            return Err(invalide(
                "(texte)",
                None,
                Some("reconnaissance"),
                "NETCONF exige au moins un motif",
            ));
        }
        if netconf && profil.filtres_lecture.is_empty() {
            return Err(invalide(
                "(texte)",
                None,
                Some("filtres_lecture"),
                "NETCONF exige au moins un filtre XML",
            ));
        }
        if netconf && datastore_brut.is_none() && profil.extensions.strategie_ecriture.is_none() {
            return Err(invalide(
                "(texte)",
                None,
                Some("datastore_cible"),
                "champ obligatoire absent : datastore_cible",
            ));
        }
        if matches!(
            profil.strategie_ecriture_effective()?,
            StrategieEcriture::SetGnmi
        ) && datastore_brut.is_some()
        {
            return Err(invalide(
                "(texte)",
                None,
                Some("datastore_cible"),
                "set-gnmi refuse un datastore_cible explicite",
            ));
        }
        Ok(profil)
    }

    /// Lit un profil dans un fichier, ou dans le fichier `profil.yaml` du dossier donné.
    ///
    /// Fichier illisible : `Io`. Erreur de contenu : `ProfilInvalide` avec le chemin, la ligne si
    /// le lecteur YAML la donne, et le champ.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_connect::profil::ProfilEquipement;
    /// # fn main() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let _p = ProfilEquipement::charger(Path::new("profils/nokia-sros"))?;
    /// # Ok(()) }
    /// ```
    pub fn charger(chemin: &Path) -> Result<ProfilEquipement, ErreurConnexion> {
        let fichier = if chemin.is_dir() {
            chemin.join("profil.yaml")
        } else {
            chemin.to_path_buf()
        };
        const TAILLE_MAX: u64 = 1024 * 1024;
        let mut contenu = Vec::new();
        File::open(&fichier)
            .and_then(|f| f.take(TAILLE_MAX + 1).read_to_end(&mut contenu))
            .map_err(|e| ErreurConnexion::Io {
                chemin: fichier.clone(),
                message: e.to_string(),
            })?;
        if contenu.len() as u64 > TAILLE_MAX {
            return Err(invalide(
                fichier.display().to_string(),
                None,
                Some("fichier"),
                "taille maximale dépassée : 1 Mio",
            ));
        }
        let contenu = String::from_utf8(contenu).map_err(|e| {
            invalide(
                fichier.display().to_string(),
                None,
                Some("fichier"),
                format!("le profil n'est pas un texte UTF-8 valide : {e}"),
            )
        })?;
        let mut profil = Self::depuis_yaml(&contenu).map_err(|e| match e {
            ErreurConnexion::ProfilInvalide {
                ligne,
                champ,
                raison,
                ..
            } => invalide(fichier.display().to_string(), ligne, champ, raison),
            autre => autre,
        })?;
        if let Some(kit) = profil.extensions.kit_conformite.as_mut() {
            let fichier_canonique = fichier.canonicalize().map_err(|e| ErreurConnexion::Io {
                chemin: fichier.clone(),
                message: e.to_string(),
            })?;
            let racine = fichier_canonique
                .parent()
                .ok_or_else(|| ErreurConnexion::Io {
                    chemin: fichier.clone(),
                    message: "le profil canonique n'a pas de dossier parent".to_owned(),
                })?;
            for fragment in &mut kit.fragments {
                let cible = racine.join(&*fragment);
                let canonique = cible.canonicalize().map_err(|_| {
                    invalide(
                        fichier.display().to_string(),
                        None,
                        Some("kit_conformite.fragments"),
                        format!("fragment absent : {fragment}"),
                    )
                })?;
                let meta = fs::metadata(&canonique).map_err(|e| {
                    invalide(
                        fichier.display().to_string(),
                        None,
                        Some("kit_conformite.fragments"),
                        format!("fragment illisible : {e}"),
                    )
                })?;
                if !canonique.starts_with(racine) || !meta.is_file() {
                    return Err(invalide(
                        fichier.display().to_string(),
                        None,
                        Some("kit_conformite.fragments"),
                        format!(
                            "le fragment sort du profil ou n'est pas un fichier ordinaire : {fragment}"
                        ),
                    ));
                }
                *fragment = canonique
                    .strip_prefix(racine)
                    .map_err(|_| {
                        invalide(
                            fichier.display().to_string(),
                            None,
                            Some("kit_conformite.fragments"),
                            "chemin canonique hors du profil",
                        )
                    })?
                    .to_string_lossy()
                    .replace('\\', "/");
            }
        }
        Ok(profil)
    }

    /// `true` si **chaque** motif de `reconnaissance` correspond (en entier, voir
    /// [`correspond_motif`]) à au moins une capacité de `Capacites::toutes`, paramètres `?…`
    /// compris.
    ///
    /// ```no_run
    /// # use nos_connect::{netconf_client::Capacites, profil::ProfilEquipement};
    /// # fn exemple(p: &ProfilEquipement, c: &Capacites) -> bool { p.reconnait(c) }
    /// ```
    pub fn reconnait(&self, capacites: &Capacites) -> bool {
        self.reconnaissance.iter().all(|motif| {
            capacites
                .toutes
                .iter()
                .any(|uri| correspond_motif(motif, uri))
        })
    }

    /// Calcule les réglages à appliquer à cet équipement.
    ///
    /// - `cible` = `datastore_cible`. `Candidate` sans `:candidate`, ou `Running` sans
    ///   `:writable-running` → `ProfilIncompatible { profil, raison }`.
    /// - `valider` = `valider_avant_commit` **et** `:validate` annoncée.
    /// - `verrouiller`, `suppression`, `operation_par_defaut`, `filtres_lecture` : ceux du profil.
    /// - `with-defaults` est une **déclaration** de l'équipement, pas une demande : on lit son
    ///   mode de base, on n'envoie jamais le paramètre `with-defaults`.
    ///
    /// # Flux des réglages
    ///
    /// 1. Avec une connexion : `ConnecteurNetconf::pour_profil(profil)` calcule les réglages à
    ///    l'ouverture depuis le `<hello>` ; la session les expose (`SessionEquipement::reglages`).
    /// 2. Sans connexion (M4 `calculer_plan`, fonction pure) : M5 conserve dans l'inventaire les
    ///    `Capacites` du dernier `<hello>` (`Capacites::toutes` suffit, relue par
    ///    `Capacites::depuis_uris`) et M4 appelle cette méthode avec elles.
    /// 3. Les deux voies appliquent la même règle : mêmes capacités, mêmes réglages.
    /// - `mode_defauts` : `mode_defauts` du profil s'il est donné (il prime sur l'équipement) ;
    ///   sinon `Capacites::avec_defauts.base` ; sinon `Explicite`.
    ///
    /// ```no_run
    /// # use nos_connect::{netconf_client::Capacites, profil::ProfilEquipement};
    /// # fn exemple(p: &ProfilEquipement, c: &Capacites) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let r = p.reglages_effectifs(c)?;
    /// assert!(!r.filtres_lecture.is_empty());
    /// # Ok(()) }
    /// ```
    pub fn reglages_effectifs(
        &self,
        capacites: &Capacites,
    ) -> Result<ReglagesEffectifs, ErreurConnexion> {
        if matches!(
            self.strategie_ecriture_effective()?,
            StrategieEcriture::CandidateCommit {
                commit_confirme: Some(_)
            }
        ) && !capacites.confirmed_commit
        {
            return Err(ErreurConnexion::ProfilIncompatible {
                profil: self.nom.clone(),
                raison: "le commit confirmé est requis, mais la capacité :confirmed-commit est absente du <hello>".to_owned(),
            });
        }
        let cible = match self.datastore_cible {
            IdDatastore::Candidate if !capacites.candidate => return Err(ErreurConnexion::ProfilIncompatible { profil: self.nom.clone(), raison: "la cible candidate est configurée, mais la capacité :candidate est absente du <hello>".to_owned() }),
            IdDatastore::Running if !capacites.writable_running => return Err(ErreurConnexion::ProfilIncompatible { profil: self.nom.clone(), raison: "la cible running est configurée, mais la capacité :writable-running est absente du <hello>".to_owned() }),
            c => c,
        };
        Ok(ReglagesEffectifs {
            cible,
            verrouiller: self.verrouiller,
            valider: self.valider_avant_commit && capacites.validate,
            suppression: self.suppression,
            operation_par_defaut: self.operation_par_defaut,
            mode_defauts: self
                .mode_defauts
                .or_else(|| capacites.avec_defauts.as_ref().map(|c| c.base))
                .unwrap_or(ModeDefauts::Explicite),
            filtres_lecture: self.filtres_lecture.clone(),
        })
    }

    /// Applique la sélection de modules du profil à un jeu lu sur l'équipement
    /// (`schemas::lire_bibliotheque`).
    ///
    /// 1. Parmi les entrées `Implemente`, ne garde que celles dont le nom correspond à un motif de
    ///    `depart` ou `inclure` et à aucun motif de `exclure`. Les entrées `ImportSeulement` sont
    ///    retirées (les imports sont résolus par la fermeture des dépendances de
    ///    `ConstructeurContexte::depuis_jeu`).
    /// 2. Les modules de déviation cités par une entrée gardée sont gardés aussi ; s'ils sont
    ///    exclus → `ProfilIncompatible`.
    /// 3. Pour chaque module ayant une entrée dans `fonctionnalites`, la liste de l'entrée du jeu
    ///    est remplacée par `JeuDeModules::definir_fonctionnalites(nom, None, …)` (qui conserve
    ///    `identifiant_contenu` et `format_source`) ; son erreur est transmise en `Schema`.
    ///
    /// Erreur `ProfilIncompatible` si un motif de `depart` ne correspond à aucun module de
    /// l'équipement, ou s'il n'en reste aucun. Le jeu est inchangé en cas d'erreur.
    ///
    /// ```no_run
    /// # use nos_connect::profil::ProfilEquipement;
    /// # use nos_yang::bibliotheque::JeuDeModules;
    /// # fn exemple(p: &ProfilEquipement, jeu: &mut JeuDeModules) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// p.appliquer_selection(jeu)
    /// # }
    /// ```
    pub fn appliquer_selection(&self, jeu: &mut JeuDeModules) -> Result<(), ErreurConnexion> {
        let avant = jeu.clone();
        let implemente: Vec<String> = jeu
            .entrees()
            .iter()
            .filter(|e| e.conformite == Conformite::Implemente)
            .map(|e| e.nom.clone())
            .collect();
        for motif in &self.modules.depart {
            if !implemente.iter().any(|n| correspond_motif(motif, n)) {
                return Err(ErreurConnexion::ProfilIncompatible {
                    profil: self.nom.clone(),
                    raison: format!(
                        "aucun module implémenté ne correspond au motif de départ « {motif} »"
                    ),
                });
            }
        }
        let retenus: Vec<String> = implemente
            .into_iter()
            .filter(|nom| {
                (self
                    .modules
                    .depart
                    .iter()
                    .chain(self.modules.inclure.iter())
                    .any(|m| correspond_motif(m, nom)))
                    && !self
                        .modules
                        .exclure
                        .iter()
                        .any(|m| correspond_motif(m, nom))
            })
            .collect();
        let mut avec_deviations = retenus.clone();
        for e in jeu.entrees().iter().filter(|e| retenus.contains(&e.nom)) {
            for deviation in &e.deviations {
                if self
                    .modules
                    .exclure
                    .iter()
                    .any(|m| correspond_motif(m, deviation))
                {
                    return Err(ErreurConnexion::ProfilIncompatible {
                        profil: self.nom.clone(),
                        raison: format!(
                            "le module de déviation « {deviation} » requis par « {} » est exclu",
                            e.nom
                        ),
                    });
                }
                avec_deviations.push(deviation.clone());
            }
        }
        if avec_deviations.is_empty() {
            return Err(ErreurConnexion::ProfilIncompatible {
                profil: self.nom.clone(),
                raison: "aucun module ne reste après sélection".to_owned(),
            });
        }
        jeu.retenir(|e| e.conformite == Conformite::Implemente && avec_deviations.contains(&e.nom));
        for (nom, fonctionnalites) in &self.fonctionnalites {
            if jeu.entrees().iter().any(|e| e.nom == *nom) {
                let refs: Vec<&str> = fonctionnalites.iter().map(String::as_str).collect();
                if let Err(e) = jeu.definir_fonctionnalites(nom, None, &refs) {
                    *jeu = avant;
                    return Err(ErreurConnexion::Schema(e));
                }
            }
        }
        Ok(())
    }
}

/// Compare un motif avec `*` (toute suite de caractères, y compris vide) à un texte **en
/// entier**. Pas d'autre caractère spécial. Sert à la reconnaissance et à la sélection des
/// modules.
///
/// ```no_run
/// use nos_connect::profil::correspond_motif;
/// assert!(correspond_motif("urn:ex:conf*", "urn:ex:conf?module=ex&revision=2024-01-10"));
/// assert!(!correspond_motif("ex-*", "autre-ex"));
/// assert!(correspond_motif("*", ""));
/// ```
pub fn correspond_motif(motif: &str, texte: &str) -> bool {
    let mut etoile: Option<(usize, usize)> = None;
    let mc: Vec<char> = motif.chars().collect();
    let tc: Vec<char> = texte.chars().collect();
    let (mut i, mut j) = (0usize, 0usize);
    while j < tc.len() {
        if i < mc.len() && mc[i] == tc[j] {
            i += 1;
            j += 1;
        } else if i < mc.len() && mc[i] == '*' {
            etoile = Some((i, j));
            i += 1;
        } else if let Some((mi, tj)) = etoile {
            i = mi + 1;
            j = tj + 1;
            etoile = Some((mi, j));
        } else {
            return false;
        }
    }
    while i < mc.len() && mc[i] == '*' {
        i += 1;
    }
    i == mc.len()
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfilYaml {
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    nom: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    marque: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    modele: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    famille: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    versions_logiciel: Option<Vec<String>>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    niveau_support: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    reconnaissance: Option<Vec<String>>,
    modules: Option<ModulesYaml>,
    #[serde(default, deserialize_with = "yaml_budget_option_map_string_vec_string")]
    fonctionnalites: Option<BTreeMap<String, Vec<String>>>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    datastore_cible: Option<String>,
    verrouiller: Option<bool>,
    valider_avant_commit: Option<bool>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    suppression: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    operation_par_defaut: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    mode_defauts: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    filtres_lecture: Option<Vec<String>>,
    delais: Option<DelaisYaml>,
    transport: Option<TransportYaml>,
    transports: Option<Vec<TransportYaml>>,
    strategie_ecriture: Option<StrategieYaml>,
    particularites: Option<ParticularitesYaml>,
    openconfig: Option<OpenconfigYaml>,
    kit_conformite: Option<KitYaml>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", deny_unknown_fields, rename_all = "kebab-case")]
enum TransportYaml {
    Netconf {
        port: Option<u16>,
    },
    Gnmi {
        port: Option<u16>,
        #[serde(default, deserialize_with = "yaml_budget_option_string")]
        encodage: Option<String>,
        #[serde(default, deserialize_with = "yaml_budget_option_string")]
        origine: Option<String>,
        #[serde(deserialize_with = "yaml_budget_vec_string")]
        chemins_lecture: Vec<String>,
        #[serde(default)]
        #[serde(deserialize_with = "yaml_budget_vec_string")]
        modeles_requis: Vec<String>,
        #[serde(default)]
        #[serde(deserialize_with = "yaml_budget_vec_string")]
        reconnaissance: Vec<String>,
        #[serde(default, deserialize_with = "yaml_budget_option_string")]
        cible: Option<String>,
    },
    Cli {
        #[serde(deserialize_with = "yaml_budget_string")]
        plugin: String,
        port: Option<u16>,
    },
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StrategieYaml {
    #[serde(rename = "type")]
    #[serde(deserialize_with = "yaml_budget_string")]
    genre: String,
    commit_confirme: Option<CommitYaml>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitYaml {
    delai_s: u64,
    #[serde(default)]
    persist: bool,
}
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ParticularitesYaml {
    #[serde(default)]
    #[serde(deserialize_with = "yaml_budget_map_string_string")]
    espaces_de_noms: BTreeMap<String, String>,
    #[serde(default)]
    ordre_listes: Vec<OrdreYaml>,
    #[serde(default)]
    #[serde(deserialize_with = "yaml_budget_vec_string")]
    operations_non_supportees: Vec<String>,
    #[serde(default)]
    #[serde(deserialize_with = "yaml_budget_vec_string")]
    motifs_sensibles: Vec<String>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OrdreYaml {
    #[serde(deserialize_with = "yaml_budget_string")]
    chemin: String,
    #[serde(deserialize_with = "yaml_budget_string")]
    ordre: String,
}
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenconfigYaml {
    #[serde(default)]
    #[serde(deserialize_with = "yaml_budget_vec_string")]
    modules: Vec<String>,
    #[serde(default)]
    deviations: Vec<DeviationYaml>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviationYaml {
    #[serde(deserialize_with = "yaml_budget_string")]
    fonction: String,
    #[serde(deserialize_with = "yaml_budget_string")]
    chemin: String,
    action: ActionYaml,
    #[serde(deserialize_with = "yaml_budget_string")]
    explication: String,
}
#[derive(Debug, Deserialize)]
#[serde(tag = "type", deny_unknown_fields, rename_all = "kebab-case")]
enum ActionYaml {
    Ignorer,
    Deplacer {
        #[serde(deserialize_with = "yaml_budget_string")]
        vers: String,
    },
    Fixer {
        #[serde(deserialize_with = "yaml_budget_string")]
        valeur: String,
    },
    Restreindre {
        min: i64,
        max: i64,
    },
}
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct KitYaml {
    #[serde(default)]
    #[serde(deserialize_with = "yaml_budget_vec_string")]
    fragments: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModulesYaml {
    #[serde(default, deserialize_with = "yaml_budget_option_string")]
    source: Option<String>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    depart: Option<Vec<String>>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    inclure: Option<Vec<String>>,
    #[serde(default, deserialize_with = "yaml_budget_option_vec_string")]
    exclure: Option<Vec<String>>,
    depot_git: Option<DepotYaml>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DepotYaml {
    #[serde(deserialize_with = "yaml_budget_string")]
    url: String,
    #[serde(deserialize_with = "yaml_budget_string")]
    revision: String,
    #[serde(deserialize_with = "yaml_budget_vec_string")]
    chemins_recherche: Vec<String>,
}

fn convertir_particularites(
    yaml: Option<ParticularitesYaml>,
) -> Result<Particularites, ErreurConnexion> {
    let Some(yaml) = yaml else {
        return Ok(Particularites::default());
    };
    let mut ordre_listes = Vec::new();
    for r in yaml.ordre_listes {
        let ordre = match r.ordre.as_str() {
            "utilisateur" => OrdreListe::Utilisateur,
            "systeme" => OrdreListe::Systeme,
            v => {
                return Err(invalide(
                    "(texte)",
                    None,
                    Some("particularites.ordre_listes.ordre"),
                    format!("valeur invalide : {v}"),
                ));
            }
        };
        ordre_listes.push(RegleOrdreListe {
            chemin: r.chemin,
            ordre,
        });
    }
    let mut operations_non_supportees = Vec::new();
    for op in yaml.operations_non_supportees {
        operations_non_supportees.push(match op.as_str() {
            "remplacement" => OperationProfil::Remplacement,
            "creation" => OperationProfil::Creation,
            "retrait" => OperationProfil::Retrait,
            "insertion" => OperationProfil::Insertion,
            v => {
                return Err(invalide(
                    "(texte)",
                    None,
                    Some("particularites.operations_non_supportees"),
                    format!("opération inconnue : {v}"),
                ));
            }
        });
    }
    if yaml
        .espaces_de_noms
        .iter()
        .any(|(m, n)| m.trim().is_empty() || n.trim().is_empty())
    {
        return Err(invalide(
            "(texte)",
            None,
            Some("particularites.espaces_de_noms"),
            "module et espace de noms doivent être non vides",
        ));
    }
    Ok(Particularites {
        espaces_de_noms: yaml.espaces_de_noms,
        ordre_listes,
        operations_non_supportees,
        motifs_sensibles: yaml.motifs_sensibles,
    })
}

fn convertir_openconfig(
    yaml: Option<OpenconfigYaml>,
) -> Result<Option<ParametresOpenconfig>, ErreurConnexion> {
    let Some(yaml) = yaml else { return Ok(None) };
    let mut deviations = Vec::new();
    for d in yaml.deviations {
        let fonction = FonctionCourante::depuis_nom(&d.fonction).ok_or_else(|| {
            invalide(
                "(texte)",
                None,
                Some("openconfig.deviations.fonction"),
                format!("fonction inconnue : {}", d.fonction),
            )
        })?;
        let action = match d.action {
            ActionYaml::Ignorer => ActionDeviation::Ignorer,
            ActionYaml::Deplacer { vers } => ActionDeviation::Deplacer { vers },
            ActionYaml::Fixer { valeur } => ActionDeviation::Fixer { valeur },
            ActionYaml::Restreindre { min, max } => ActionDeviation::Restreindre { min, max },
        };
        deviations.push(DeviationOpenconfig {
            fonction,
            chemin: d.chemin,
            action,
            explication: d.explication,
        });
    }
    Ok(Some(ParametresOpenconfig {
        modules: yaml.modules,
        deviations,
    }))
}

fn chemin_relatif_valide(texte: &str) -> bool {
    let p = Path::new(texte);
    !texte.is_empty()
        && !p.is_absolute()
        && p.components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DelaisYaml {
    connexion_s: Option<u32>,
    reponse_s: Option<u32>,
}

fn requis<T>(valeur: Option<T>, champ: &str) -> Result<T, ErreurConnexion> {
    valeur.ok_or_else(|| {
        invalide(
            "(texte)",
            None,
            Some(champ),
            format!("champ obligatoire absent : {champ}"),
        )
    })
}

fn invalide(
    chemin: impl Into<String>,
    ligne: Option<u32>,
    champ: Option<impl Into<String>>,
    raison: impl Into<String>,
) -> ErreurConnexion {
    ErreurConnexion::ProfilInvalide {
        chemin_ou_nom: chemin.into(),
        ligne,
        champ: champ.map(Into::into),
        raison: raison.into(),
    }
}

fn champ_erreur_yaml(message: &str) -> Option<String> {
    ["unknown field `", "missing field `"]
        .iter()
        .find_map(|marqueur| {
            let debut = message.find(marqueur)? + marqueur.len();
            let fin = message[debut..].find('`')? + debut;
            Some(message[debut..fin].to_owned())
        })
}

fn message_yaml_borne(message: String) -> String {
    const MAX_CARACTERES: usize = 256;
    let mut caracteres = message.chars();
    let prefixe: String = caracteres.by_ref().take(MAX_CARACTERES).collect();
    if caracteres.next().is_some() {
        format!("{prefixe}… [message tronqué]")
    } else {
        prefixe
    }
}

// yaml_serde ne publie pas ses événements Alias/Anchor. On parcourt donc l'arbre produit par
// son désérialiseur, sans le stocker, et on arrête dès que l'expansion dépasse les plafonds.
const YAML_NOEUDS_MAX: usize = 1_000_000;
const YAML_PROFONDEUR_MAX: usize = 256;
const YAML_OCTETS_CHAINES_MAX: usize = 1024 * 1024;
const YAML_COUT_SCALAIRE_TYPE: usize = 1024;
const YAML_LIMITE_DEPASSEE: &str = "limite de contenu YAML développé dépassée";

thread_local! {
    static YAML_OCTETS_CHAINES_CHARGEES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct RestaurationCompteurYaml(usize);

impl RestaurationCompteurYaml {
    fn nouveau() -> Self {
        let precedent = YAML_OCTETS_CHAINES_CHARGEES.with(|compteur| compteur.replace(0));
        Self(precedent)
    }
}

impl Drop for RestaurationCompteurYaml {
    fn drop(&mut self) {
        YAML_OCTETS_CHAINES_CHARGEES.with(|compteur| compteur.set(self.0));
    }
}

fn compter_texte_yaml<E: serde::de::Error>(texte: &str) -> Result<(), E> {
    YAML_OCTETS_CHAINES_CHARGEES.with(|compteur| {
        let total = compteur.get().saturating_add(texte.len());
        if total > YAML_OCTETS_CHAINES_MAX {
            return Err(E::custom(YAML_LIMITE_DEPASSEE));
        }
        compteur.set(total);
        Ok(())
    })
}

fn compter_cout_scalaire_type<E: serde::de::Error>(limites: &mut LimitesYaml) -> Result<(), E> {
    limites.octets_chaines = limites
        .octets_chaines
        .saturating_add(YAML_COUT_SCALAIRE_TYPE);
    if limites.octets_chaines > YAML_OCTETS_CHAINES_MAX {
        return Err(E::custom(YAML_LIMITE_DEPASSEE));
    }
    Ok(())
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
// The typed profile pass requests strings for every schema field that will be stored as `String`.
// yaml_serde's `deserialize_str` returns the scalar text even when its implicit YAML type is a
// number, boolean, or null, and follows aliases before invoking this visitor. Count before making
// the owned copy so the decision does not depend on YAML's scalar type inference.
struct TexteYamlBorne(String);

impl<'de> Deserialize<'de> for TexteYamlBorne {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct VisiteurTexteYaml;

        impl serde::de::Visitor<'_> for VisiteurTexteYaml {
            type Value = TexteYamlBorne;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("un scalaire YAML converti en texte")
            }

            fn visit_str<E>(self, valeur: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                compter_texte_yaml::<E>(valeur)?;
                Ok(TexteYamlBorne(valeur.to_owned()))
            }

            fn visit_borrowed_str<E>(self, valeur: &'_ str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                self.visit_str(valeur)
            }

            fn visit_string<E>(self, valeur: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                compter_texte_yaml::<E>(&valeur)?;
                Ok(TexteYamlBorne(valeur))
            }
        }

        deserializer.deserialize_string(VisiteurTexteYaml)
    }
}

fn yaml_budget_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    TexteYamlBorne::deserialize(deserializer).map(|texte| texte.0)
}

fn yaml_budget_option_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<TexteYamlBorne>::deserialize(deserializer).map(|texte| texte.map(|texte| texte.0))
}

fn yaml_budget_vec_string<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<TexteYamlBorne>::deserialize(deserializer)
        .map(|textes| textes.into_iter().map(|texte| texte.0).collect())
}

fn yaml_budget_option_vec_string<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<Vec<TexteYamlBorne>>::deserialize(deserializer)
        .map(|textes| textes.map(|textes| textes.into_iter().map(|texte| texte.0).collect()))
}

fn yaml_budget_map_string_string<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    BTreeMap::<TexteYamlBorne, TexteYamlBorne>::deserialize(deserializer).map(|entrees| {
        entrees
            .into_iter()
            .map(|(cle, valeur)| (cle.0, valeur.0))
            .collect()
    })
}

fn yaml_budget_option_map_string_vec_string<'de, D>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, Vec<String>>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<BTreeMap<TexteYamlBorne, Vec<TexteYamlBorne>>>::deserialize(deserializer).map(
        |entrees| {
            entrees.map(|entrees| {
                entrees
                    .into_iter()
                    .map(|(cle, valeurs)| {
                        (cle.0, valeurs.into_iter().map(|valeur| valeur.0).collect())
                    })
                    .collect()
            })
        },
    )
}

#[derive(Default)]
struct LimitesYaml {
    noeuds: usize,
    octets_chaines: usize,
    profondeur: usize,
}

struct NoeudYaml<'a>(&'a mut LimitesYaml);

impl<'de> serde::de::DeserializeSeed<'de> for NoeudYaml<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        self.0.noeuds = self.0.noeuds.saturating_add(1);
        if self.0.noeuds > YAML_NOEUDS_MAX {
            return Err(serde::de::Error::custom(YAML_LIMITE_DEPASSEE));
        }
        self.0.profondeur = self.0.profondeur.saturating_add(1);
        if self.0.profondeur > YAML_PROFONDEUR_MAX {
            self.0.profondeur -= 1;
            return Err(serde::de::Error::custom(YAML_LIMITE_DEPASSEE));
        }
        let resultat = deserializer.deserialize_any(VisiteurYaml(self.0));
        self.0.profondeur -= 1;
        resultat
    }
}

struct VisiteurYaml<'a>(&'a mut LimitesYaml);

impl<'de> serde::de::Visitor<'de> for VisiteurYaml<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("une valeur YAML")
    }

    fn visit_str<E>(self, valeur: &str) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        self.0.octets_chaines = self.0.octets_chaines.saturating_add(valeur.len());
        if self.0.octets_chaines > YAML_OCTETS_CHAINES_MAX {
            return Err(E::custom(YAML_LIMITE_DEPASSEE));
        }
        Ok(())
    }

    fn visit_borrowed_str<E>(self, valeur: &'de str) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        self.visit_str(valeur)
    }

    fn visit_string<E>(self, valeur: String) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        self.visit_str(&valeur)
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        compter_cout_scalaire_type::<E>(self.0)
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        compter_cout_scalaire_type::<E>(self.0)
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        compter_cout_scalaire_type::<E>(self.0)
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        compter_cout_scalaire_type::<E>(self.0)
    }
    fn visit_unit<E>(self) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        compter_cout_scalaire_type::<E>(self.0)
    }
    fn visit_none<E>(self) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        compter_cout_scalaire_type::<E>(self.0)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::DeserializeSeed;
        NoeudYaml(self.0).deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        while seq.next_element_seed(NoeudYaml(self.0))?.is_some() {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        while map.next_key_seed(NoeudYaml(self.0))?.is_some() {
            map.next_value_seed(NoeudYaml(self.0))?;
        }
        Ok(())
    }

    fn visit_enum<A>(self, data: A) -> Result<(), A::Error>
    where
        A: serde::de::EnumAccess<'de>,
    {
        use serde::de::{DeserializeSeed, VariantAccess};

        struct BaliseYaml<'a>(&'a mut LimitesYaml);

        impl<'de> DeserializeSeed<'de> for BaliseYaml<'_> {
            type Value = ();

            fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                struct VisiteurBalise<'a>(&'a mut LimitesYaml);

                impl serde::de::Visitor<'_> for VisiteurBalise<'_> {
                    type Value = ();

                    fn expecting(
                        &self,
                        formatter: &mut std::fmt::Formatter<'_>,
                    ) -> std::fmt::Result {
                        formatter.write_str("une balise YAML")
                    }

                    fn visit_str<E>(self, valeur: &str) -> Result<(), E>
                    where
                        E: serde::de::Error,
                    {
                        self.0.octets_chaines = self.0.octets_chaines.saturating_add(valeur.len());
                        if self.0.octets_chaines > YAML_OCTETS_CHAINES_MAX {
                            return Err(E::custom(YAML_LIMITE_DEPASSEE));
                        }
                        Ok(())
                    }

                    fn visit_borrowed_str<E>(self, valeur: &'_ str) -> Result<(), E>
                    where
                        E: serde::de::Error,
                    {
                        self.visit_str(valeur)
                    }

                    fn visit_string<E>(self, valeur: String) -> Result<(), E>
                    where
                        E: serde::de::Error,
                    {
                        self.visit_str(&valeur)
                    }
                }

                deserializer.deserialize_identifier(VisiteurBalise(self.0))
            }
        }

        let (_variant, contenu) = data.variant_seed(BaliseYaml(self.0))?;
        contenu.newtype_variant_seed(NoeudYaml(self.0))
    }
}

fn yaml_mesure_limites(yaml: &str) -> Result<(), yaml_serde::Error> {
    use serde::de::DeserializeSeed;

    let mut limites = LimitesYaml::default();
    mesurer_cout_aliases_yaml::<yaml_serde::Error>(yaml, &mut limites)?;
    NoeudYaml(&mut limites).deserialize(yaml_serde::Deserializer::from_str(yaml))
}

fn mesurer_cout_aliases_yaml<E: serde::de::Error>(
    yaml: &str,
    limites: &mut LimitesYaml,
) -> Result<(), E> {
    let mut ancres = HashMap::<&str, usize>::new();
    let mut quote = None;
    for ligne in yaml.lines() {
        let octets = ligne.as_bytes();
        let mut index = 0;
        while index < octets.len() {
            let byte = octets[index];
            if let Some(delimiteur) = quote {
                if byte == delimiteur {
                    if delimiteur == b'\'' && octets.get(index + 1) == Some(&b'\'') {
                        index += 2;
                        continue;
                    }
                    if delimiteur == b'"' && index > 0 && octets[index - 1] == b'\\' {
                        index += 1;
                        continue;
                    }
                    quote = None;
                }
                index += 1;
                continue;
            }
            if byte == b'#' && (index == 0 || octets[index - 1].is_ascii_whitespace()) {
                break;
            }
            if byte == b'\'' || byte == b'"' {
                quote = Some(byte);
                index += 1;
                continue;
            }
            let frontiere = index == 0
                || octets[index - 1].is_ascii_whitespace()
                || matches!(octets[index - 1], b'[' | b'{' | b',' | b':' | b'?');
            if frontiere && matches!(byte, b'&' | b'*') {
                let debut_nom = index + 1;
                let mut fin_nom = debut_nom;
                while octets
                    .get(fin_nom)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                {
                    fin_nom += 1;
                }
                if fin_nom == debut_nom {
                    index += 1;
                    continue;
                }
                if fin_nom - debut_nom > YAML_OCTETS_CHAINES_MAX {
                    return Err(E::custom(YAML_LIMITE_DEPASSEE));
                }
                let nom = std::str::from_utf8(&octets[debut_nom..fin_nom])
                    .map_err(|_| E::custom(YAML_LIMITE_DEPASSEE))?;
                if byte == b'&' {
                    if ancres.len() >= YAML_NOEUDS_MAX {
                        return Err(E::custom(YAML_LIMITE_DEPASSEE));
                    }
                    let mut debut_valeur = fin_nom;
                    while octets
                        .get(debut_valeur)
                        .is_some_and(u8::is_ascii_whitespace)
                    {
                        debut_valeur += 1;
                    }
                    let fin_valeur = octets[debut_valeur..]
                        .iter()
                        .position(|b| *b == b'#')
                        .map_or(octets.len(), |offset| debut_valeur + offset);
                    let cout =
                        (fin_valeur.saturating_sub(debut_valeur)).max(YAML_COUT_SCALAIRE_TYPE);
                    ancres.insert(nom, cout);
                } else if let Some(cout) = ancres.get(nom).copied() {
                    limites.octets_chaines = limites.octets_chaines.saturating_add(cout);
                    if limites.octets_chaines > YAML_OCTETS_CHAINES_MAX {
                        return Err(E::custom(YAML_LIMITE_DEPASSEE));
                    }
                }
                index = fin_nom;
                continue;
            }
            index += 1;
        }
    }
    Ok(())
}

fn url_contient_secret(url: &str) -> bool {
    if url.contains('?') || url.contains('#') {
        return true;
    }
    let reste = url.find("://").map_or(url, |debut| &url[debut + 3..]);
    let fin_autorite = reste.find('/').unwrap_or(reste.len());
    reste[..fin_autorite].contains('@')
}

fn valeur_fixe_mot_secret(valeur: &str) -> bool {
    const MOTS_COMPOSES_BENINS: [&str; 2] = ["keepalive-key", "token-bucket"];

    crate::plugin_cli::MOTS_SECRETS_PAR_DEFAUT
        .iter()
        .any(|mot| {
            valeur
                .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_'))
                .any(|partie| {
                    if MOTS_COMPOSES_BENINS
                        .iter()
                        .any(|benin| partie.eq_ignore_ascii_case(benin))
                    {
                        return false;
                    }
                    partie
                        .split(['-', '_'])
                        .any(|mot_partie| mot_partie.eq_ignore_ascii_case(mot))
                })
        })
}

fn valider_filtre(xml: &str) -> Result<(), String> {
    let mut lecteur = quick_xml::Reader::from_str(xml);
    lecteur.config_mut().trim_text(true);
    let mut profondeur = 0usize;
    let mut racines = 0usize;
    loop {
        match lecteur.read_event() {
            Ok(quick_xml::events::Event::Start(_)) => {
                if profondeur == 0 {
                    racines += 1;
                }
                profondeur += 1;
            }
            Ok(quick_xml::events::Event::Empty(_)) => {
                if profondeur == 0 {
                    racines += 1;
                }
            }
            Ok(quick_xml::events::Event::End(_)) => profondeur = profondeur.saturating_sub(1),
            Ok(quick_xml::events::Event::DocType(_)) => return Err("DOCTYPE interdit".to_owned()),
            Ok(quick_xml::events::Event::Eof) => break,
            Ok(_) => {}
            Err(e) => return Err(format!("XML mal formé : {e}")),
        }
    }
    if racines != 1 || profondeur != 0 {
        return Err("un seul élément racine complet est requis".to_owned());
    }
    Ok(())
}

/// Registre des profils connus : un dossier par profil, `profils/<nom>/profil.yaml`.
///
/// ```no_run
/// use std::path::Path;
/// use nos_connect::profil::RegistreProfils;
/// # fn main() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let registre = RegistreProfils::depuis_repertoire(Path::new("profils"))?;
/// let connus: Vec<String> = registre.noms().iter().map(|n| (*n).to_owned()).collect();
/// println!("{connus:?}");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Default)]
pub struct RegistreProfils {
    profils: Vec<ProfilEquipement>,
}

impl RegistreProfils {
    /// Registre vide.
    ///
    /// ```no_run
    /// use nos_connect::profil::RegistreProfils;
    /// assert!(RegistreProfils::nouveau().noms().is_empty());
    /// ```
    pub fn nouveau() -> RegistreProfils {
        RegistreProfils {
            profils: Vec::new(),
        }
    }

    /// Ajoute un profil. Un deuxième profil de même `nom` → `ProfilInvalide`.
    ///
    /// ```no_run
    /// # use nos_connect::profil::*;
    /// # fn exemple(r: &mut RegistreProfils, p: ProfilEquipement) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// r.ajouter(p)
    /// # }
    /// ```
    pub fn ajouter(&mut self, profil: ProfilEquipement) -> Result<(), ErreurConnexion> {
        if self.profils.iter().any(|p| p.nom == profil.nom) {
            return Err(invalide(
                profil.nom,
                None,
                Some("nom"),
                "un profil de ce nom existe déjà",
            ));
        }
        self.profils.push(profil);
        self.profils.sort_by(|a, b| a.nom.cmp(&b.nom));
        Ok(())
    }

    /// Charge tous les sous-dossiers de `repertoire` qui contiennent un `profil.yaml` (les autres
    /// entrées sont ignorées, ordre alphabétique). Le dossier doit porter le nom du profil, sinon
    /// `ProfilInvalide`. Dossier illisible : `Io`.
    ///
    /// ```no_run
    /// # use std::path::Path;
    /// # use nos_connect::profil::*;
    /// # fn exemple() -> Result<RegistreProfils, nos_connect::erreurs::ErreurConnexion> {
    /// RegistreProfils::depuis_repertoire(Path::new("profils"))
    /// # }
    /// ```
    pub fn depuis_repertoire(repertoire: &Path) -> Result<RegistreProfils, ErreurConnexion> {
        let entrees = fs::read_dir(repertoire).map_err(|e| ErreurConnexion::Io {
            chemin: repertoire.to_path_buf(),
            message: e.to_string(),
        })?;
        let mut chemins = Vec::new();
        for entree in entrees {
            let entree = entree.map_err(|e| ErreurConnexion::Io {
                chemin: repertoire.to_path_buf(),
                message: e.to_string(),
            })?;
            let chemin = entree.path();
            if chemin.is_dir() && chemin.join("profil.yaml").is_file() {
                chemins.push(chemin);
            }
        }
        chemins.sort();
        let mut registre = Self::nouveau();
        for chemin in chemins {
            let profil = ProfilEquipement::charger(&chemin)?;
            if chemin.file_name().and_then(|n| n.to_str()) != Some(profil.nom.as_str()) {
                return Err(invalide(
                    chemin.display().to_string(),
                    None,
                    Some("nom"),
                    format!("le dossier doit porter le nom du profil « {} »", profil.nom),
                ));
            }
            registre.ajouter(profil)?;
        }
        Ok(registre)
    }

    /// Noms des profils, triés.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_connect::profil::RegistreProfils) -> Vec<&str> { r.noms() }
    /// ```
    pub fn noms(&self) -> Vec<&str> {
        self.profils.iter().map(|p| p.nom.as_str()).collect()
    }

    /// Profil de ce nom.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_connect::profil::RegistreProfils) -> bool { r.obtenir("nokia-sros").is_some() }
    /// ```
    pub fn obtenir(&self, nom: &str) -> Option<&ProfilEquipement> {
        self.profils.iter().find(|p| p.nom == nom)
    }

    /// Cherche le profil qui reconnaît ces capacités.
    ///
    /// Aucun → `AucunProfilReconnu { essayes }` (tous les noms, triés) ; plusieurs →
    /// `ProfilsAmbigus { candidats }` (on ne choisit jamais le premier).
    ///
    /// ```no_run
    /// # use nos_connect::{netconf_client::Capacites, profil::*};
    /// # fn exemple(r: &RegistreProfils, c: &Capacites) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let profil = r.reconnaitre(c)?;
    /// println!("{}", profil.niveau_support.etiquette());
    /// # Ok(()) }
    /// ```
    pub fn reconnaitre(&self, capacites: &Capacites) -> Result<&ProfilEquipement, ErreurConnexion> {
        let reconnus: Vec<&ProfilEquipement> = self
            .profils
            .iter()
            .filter(|p| p.reconnait(capacites))
            .collect();
        match reconnus.as_slice() {
            [seul] => Ok(seul),
            [] => Err(ErreurConnexion::AucunProfilReconnu {
                essayes: self.noms().into_iter().map(str::to_owned).collect(),
            }),
            plusieurs => Err(ErreurConnexion::ProfilsAmbigus {
                candidats: plusieurs.iter().map(|p| p.nom.clone()).collect(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netconf_client::CAP_CANDIDATE;
    use nos_yang::bibliotheque::{EntreeModule, JeuDeModules};

    fn yaml(mode: &str) -> String {
        format!(
            "nom: test\nmarque: x\nmodele: x\nfamille: x\nniveau_support: communautaire\nreconnaissance: [\"urn:x*\"]\nmodules:\n  depart: [x]\ndatastore_cible: candidate\nfiltres_lecture: ['<x/>']\n{mode}"
        )
    }

    // exigence: RFC6243-2-MUST-1
    #[test]
    fn capacite_defauts_lit_mode_base_et_modes_acceptes() {
        let uri = "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=trim&also-supported=explicit,report-all".to_owned();
        let capacites = Capacites::depuis_uris(&[uri]).expect("URI de capacité valide");
        let defauts = capacites.avec_defauts.expect("capacité with-defaults lue");
        assert_eq!(defauts.base, ModeDefauts::Reduire);
        assert!(defauts.aussi.contains(&ModeDefauts::Explicite));
        assert!(defauts.aussi.contains(&ModeDefauts::RapporterTout));
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn motif_de_reconnaissance_accepte_uri_avec_parametres() {
        assert!(correspond_motif(
            "urn:nokia:sros:conf*",
            "urn:nokia:sros:conf?module=nokia-conf"
        ));
        assert!(!correspond_motif(
            "urn:nokia:sros:conf",
            "urn:nokia:sros:conf?module=nokia-conf"
        ));
        assert!(correspond_motif(
            "urn:nokia:sros:conf",
            "urn:nokia:sros:conf"
        ));
        assert!(!correspond_motif(
            "urn:nokia:sros:conf?module=nokia-conf",
            "urn:nokia:sros:conf"
        ));
    }

    // exigence: NSO-DEVICE-DEFAUTS-06
    #[test]
    fn mode_defauts_non_precise_prend_la_capacite_du_hello() {
        let profil = ProfilEquipement::depuis_yaml(&yaml("")).expect("profil valide");
        let capacites = Capacites::depuis_uris(&[
            CAP_CANDIDATE.to_owned(),
            "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=trim&also-supported=explicit".to_owned(),
        ]).expect("capacités valides");
        let reglages = profil
            .reglages_effectifs(&capacites)
            .expect("réglages compatibles");
        assert_eq!(reglages.mode_defauts, ModeDefauts::Reduire);
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn schema_yaml_refuse_champs_inconnus_et_valeurs_invalides() {
        let cas = [
            (
                yaml("").replace("famille: x", "famille: x\ncouleur: bleu"),
                "couleur",
            ),
            (
                yaml("").replace("niveau_support: communautaire", "niveau_support: mauvais"),
                "niveau_support",
            ),
            (
                yaml("").replace("datastore_cible: candidate", "datastore_cible: bureau"),
                "datastore_cible",
            ),
            (
                yaml("").replace("depart: [x]", "depart: []"),
                "modules.depart",
            ),
            (
                yaml("").replace("filtres_lecture: ['<x/>']", "filtres_lecture: ['<x>']"),
                "filtres_lecture",
            ),
            (
                yaml("").replace(
                    "datastore_cible: candidate",
                    "datastore_cible: candidate\ndelais:\n  connexion_s: 0",
                ),
                "delais.connexion_s",
            ),
            (
                yaml("").replace("modules:\n  depart", "modules:\n  inconnu: oui\n  depart"),
                "inconnu",
            ),
        ];
        for (texte, champ_attendu) in cas {
            let resultat = ProfilEquipement::depuis_yaml(&texte);
            assert!(
                resultat.is_err(),
                "le profil invalide {champ_attendu} a été accepté"
            );
            assert!(
                resultat
                    .err()
                    .is_some_and(|e| e.to_string().contains(champ_attendu))
            );
        }
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn valeurs_yaml_optionnelles_hors_ensemble_sont_expliquees() {
        for (texte, valeur, permise) in [
            (
                yaml("").replace("modules:\n  depart", "modules:\n  source: autre\n  depart"),
                "autre",
                "get-schema",
            ),
            (
                yaml("").replace(
                    "datastore_cible: candidate",
                    "datastore_cible: running\nsuppression: conserve",
                ),
                "conserve",
                "remove",
            ),
            (
                yaml("").replace(
                    "datastore_cible: candidate",
                    "datastore_cible: running\noperation_par_defaut: erase",
                ),
                "erase",
                "replace",
            ),
            (
                yaml("").replace(
                    "datastore_cible: candidate",
                    "datastore_cible: running\nmode_defauts: strange",
                ),
                "strange",
                "report-all",
            ),
        ] {
            let erreur = ProfilEquipement::depuis_yaml(&texte).err();
            assert!(
                erreur
                    .as_ref()
                    .is_some_and(|e| e.to_string().contains(valeur))
            );
            assert!(
                erreur
                    .as_ref()
                    .is_some_and(|e| e.to_string().contains(permise))
            );
        }
    }

    // exigence: NSO-DEVICE-SCHEMAS-01
    #[test]
    fn selection_reduit_les_modules_et_remplace_les_fonctionnalites() {
        let texte = yaml("").replace("depart: [x]", "depart: [x-conf]").replace(
            "filtres_lecture: ['<x/>']",
            "fonctionnalites:\n  x-conf: [ipv6]\nfiltres_lecture: ['<x/>']",
        );
        let profil = ProfilEquipement::depuis_yaml(&texte).expect("profil de sélection valide");
        let entrees = vec![
            EntreeModule::nouvelle("x-conf", None, Conformite::Implemente),
            EntreeModule::nouvelle("x-extra", None, Conformite::Implemente),
            EntreeModule::nouvelle("x-types", None, Conformite::ImportSeulement),
        ];
        let mut jeu = JeuDeModules::depuis_entrees(entrees).expect("jeu valide");
        profil
            .appliquer_selection(&mut jeu)
            .expect("sélection valide");
        assert_eq!(jeu.entrees().len(), 1);
        assert_eq!(jeu.entrees()[0].nom, "x-conf");
        assert_eq!(jeu.entrees()[0].fonctionnalites, vec!["ipv6"]);
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[test]
    fn selection_incompatible_ne_modifie_pas_le_jeu() {
        let texte = yaml("").replace("depart: [x]", "depart: [absent]");
        let profil = ProfilEquipement::depuis_yaml(&texte).expect("profil valide");
        let mut jeu = JeuDeModules::depuis_entrees(vec![EntreeModule::nouvelle(
            "x-conf",
            None,
            Conformite::Implemente,
        )])
        .expect("jeu valide");
        let avant = jeu.clone();
        assert!(profil.appliquer_selection(&mut jeu).is_err());
        assert_eq!(jeu.entrees(), avant.entrees());
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn filtre_xml_refuse_un_document_a_plusieurs_racines() {
        assert!(valider_filtre("<a/><b/>").is_err());
        assert!(valider_filtre("<a/> ").is_ok());
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn fichier_profil_superieur_a_un_mio_est_refuse() {
        let dossier =
            std::env::temp_dir().join(format!("profil-trop-grand-{}", std::process::id()));
        fs::create_dir_all(&dossier).expect("création du dossier temporaire");
        let chemin = dossier.join("profil.yaml");
        fs::write(&chemin, vec![b' '; 1024 * 1024 + 1]).expect("écriture du profil temporaire");
        let resultat = ProfilEquipement::charger(&chemin);
        assert!(
            resultat
                .as_ref()
                .is_err_and(|e| e.to_string().contains("1 Mio"))
        );
        fs::remove_dir_all(dossier).expect("suppression du dossier temporaire");
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn identite_profil_refuse_champs_vides() {
        for champ in ["marque", "modele", "famille"] {
            let texte = yaml("").replace(&format!("{champ}: x"), &format!("{champ}: ''"));
            let resultat = ProfilEquipement::depuis_yaml(&texte);
            assert!(
                resultat
                    .as_ref()
                    .is_err_and(|e| e.to_string().contains(champ))
            );
        }
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn profil_gnmi_resout_capacites_et_chemins_de_lecture() {
        let texte = "nom: profil-gnmi\nmarque: exemple\nmodele: routeur\nfamille: exemple\nniveau_support: communautaire\ntransport:\n  type: gnmi\n  chemins_lecture: [/interfaces]\n  reconnaissance: [openconfig-interfaces]\n  modeles_requis: [openconfig-interfaces]\nmodules:\n  source: capacites-gnmi\n  depart: [openconfig-interfaces]\nstrategie_ecriture:\n  type: set-gnmi\n";
        let profil = ProfilEquipement::depuis_yaml(texte).expect("profil gNMI valide");
        let capacites = CapacitesGnmi {
            version_gnmi: "0.10.0".to_owned(),
            encodages: vec![EncodageGnmi::JsonIetf],
            modeles: vec![crate::gnmi::ModeleGnmi {
                nom: "openconfig-interfaces".to_owned(),
                organisation: String::new(),
                version: "1.0".to_owned(),
            }],
        };
        assert!(profil.reconnait_gnmi(&capacites));
        assert!(!profil.reconnait_gnmi(&CapacitesGnmi::default()));
        assert!(matches!(
            profil.reglages_gnmi(&CapacitesGnmi::default()),
            Err(ErreurConnexion::FonctionNonSupportee { .. })
        ));
        assert!(matches!(
            ProfilEquipement::depuis_yaml(&yaml(""))
                .expect("profil NETCONF")
                .reglages_gnmi(&capacites),
            Err(ErreurConnexion::TransportNonSupporte { .. })
        ));
    }

    // exigence: BRIEF-PROD-4
    #[test]
    fn profil_refuse_depot_git_non_fige_et_chemin_absolu() {
        let profil = yaml("").replace(
            "modules:\n  depart: [x]",
            "modules:\n  source: depot-git\n  depart: [x]\n  depot_git: { url: 'http://exemple.test/modeles', revision: branche, chemins_recherche: ['/tmp'] }",
        );
        let erreur = ProfilEquipement::depuis_yaml(&profil).expect_err("dépôt non figé refusé");
        assert!(erreur.to_string().contains("depot_git"));
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn extensions_j5_valident_strategies_sources_et_deviations() {
        let running = yaml("strategie_ecriture:\n  type: running-direct")
            .replace("datastore_cible: candidate", "");
        let running =
            ProfilEquipement::depuis_yaml(&running).expect("running-direct infère running");
        assert_eq!(running.datastore_cible, IdDatastore::Running);
        assert_eq!(running.transport_principal().nom(), "netconf");
        assert_eq!(
            running.strategie_ecriture_effective().expect("stratégie"),
            StrategieEcriture::RunningDirect
        );

        let depot = yaml("").replace(
            "modules:\n  depart: [x]",
            &format!("modules:\n  source: depot-git\n  depart: [x]\n  depot_git: {{ url: 'https://example.test/yang.git', revision: {}, chemins_recherche: [yang, extra] }}", "a".repeat(40)),
        );
        let depot = ProfilEquipement::depuis_yaml(&depot).expect("dépôt figé valide");
        assert_eq!(
            depot
                .extensions
                .depot_modeles
                .as_ref()
                .map(|d| d.chemins_recherche.len()),
            Some(2)
        );

        let riche = format!(
            "{}\nparticularites:\n  espaces_de_noms: {{ exemple: urn:exemple }}\n  ordre_listes: [{{ chemin: '/interfaces/*', ordre: utilisateur }}]\n  operations_non_supportees: [remplacement, creation, retrait, insertion]\n  motifs_sensibles: ['/system/*']\nopenconfig:\n  modules: [openconfig-interfaces]\n  deviations:\n    - {{ fonction: interfaces, chemin: /interfaces/interface, action: {{ type: ignorer }}, explication: test }}\n    - {{ fonction: bgp, chemin: /bgp, action: {{ type: deplacer, vers: /native/bgp }}, explication: test }}\n    - {{ fonction: vlan, chemin: /vlans, action: {{ type: fixer, valeur: '1' }}, explication: test }}\n    - {{ fonction: routage-statique, chemin: /routes, action: {{ type: restreindre, min: 1, max: 10 }}, explication: test }}",
            yaml("")
        );
        let riche =
            ProfilEquipement::depuis_yaml(&riche).expect("particularités et déviations valides");
        let p = &riche.extensions.particularites;
        assert_eq!(p.ordre_listes[0].ordre, OrdreListe::Utilisateur);
        assert_eq!(p.operations_non_supportees.len(), 4);
        assert_eq!(p.motifs_sensibles, vec!["/system/*"]);
        assert_eq!(
            riche
                .extensions
                .openconfig
                .as_ref()
                .map(|o| o.deviations.len()),
            Some(4)
        );

        let mut sans_transport = riche.clone();
        sans_transport.extensions.transports.clear();
        assert!(sans_transport.valider_structure().is_err());
        for ajout in [
            "particularites:\n  ordre_listes: [{ chemin: /x, ordre: autre }]",
            "particularites:\n  operations_non_supportees: [autre]",
            "particularites:\n  espaces_de_noms: { '': urn:x }",
            "openconfig:\n  modules: ['']",
            "openconfig:\n  deviations: [{ fonction: autre, chemin: /x, action: { type: ignorer }, explication: test }]",
            "openconfig:\n  deviations: [{ fonction: vlan, chemin: /x, action: { type: restreindre, min: 9, max: 1 }, explication: test }]",
            "openconfig:\n  deviations: [{ fonction: vlan, chemin: '', action: { type: ignorer }, explication: test }]",
        ] {
            assert!(
                ProfilEquipement::depuis_yaml(&yaml(ajout)).is_err(),
                "{ajout}"
            );
        }
    }

    // exigence: BRIEF-PROD-4
    #[test]
    fn registre_gnmi_gere_succes_absence_et_ambiguite() {
        let texte = "nom: profil-gnmi\nmarque: exemple\nmodele: routeur\nfamille: exemple\nniveau_support: communautaire\ntransport: { type: gnmi, chemins_lecture: [/interfaces], reconnaissance: [openconfig-*] }\nmodules: { source: capacites-gnmi, depart: [openconfig-interfaces] }\nstrategie_ecriture: { type: set-gnmi }\n";
        let profil = ProfilEquipement::depuis_yaml(texte).expect("profil gNMI valide");
        let caps = CapacitesGnmi {
            version_gnmi: "0.10.0".into(),
            encodages: vec![EncodageGnmi::JsonIetf],
            modeles: vec![crate::gnmi::ModeleGnmi {
                nom: "openconfig-interfaces".into(),
                organisation: String::new(),
                version: String::new(),
            }],
        };
        let mut registre = RegistreProfils::nouveau();
        registre.ajouter(profil.clone()).expect("ajout du profil");
        assert_eq!(registre.noms(), vec!["profil-gnmi"]);
        assert!(registre.obtenir("profil-gnmi").is_some());
        assert_eq!(
            registre
                .reconnaitre_gnmi(&caps)
                .expect("reconnaissance")
                .nom,
            "profil-gnmi"
        );
        assert!(
            registre
                .reconnaitre_gnmi(&CapacitesGnmi::default())
                .is_err()
        );
        registre.ajouter(profil).expect_err("doublon refusé");
        registre
            .ajouter(
                ProfilEquipement::depuis_yaml(&texte.replace("profil-gnmi", "second-gnmi"))
                    .expect("second profil"),
            )
            .expect("second ajout");
        assert!(registre.reconnaitre_gnmi(&caps).is_err());
    }

    // exigence: BRIEF-PROD-4
    #[test]
    fn registre_charge_un_repertoire_de_profils_declare() {
        let racine = std::env::temp_dir().join(format!("registre-profils-{}", std::process::id()));
        let dossier = racine.join("test");
        let _ = fs::remove_dir_all(&racine);
        fs::create_dir_all(&dossier).expect("création du dossier");
        fs::write(dossier.join("profil.yaml"), yaml("")).expect("écriture du profil");
        fs::write(racine.join("note.txt"), "entrée ignorée").expect("écriture de l'entrée annexe");
        let registre = RegistreProfils::depuis_repertoire(&racine).expect("chargement du registre");
        assert_eq!(registre.noms(), vec!["test"]);
        assert!(registre.obtenir("test").is_some());
        fs::remove_dir_all(racine).expect("suppression du dossier temporaire");
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn profil_j5_taille_maximale_est_parse() {
        let mut texte = "nom: profil-max\nmarque: exemple\nmodele: routeur\nfamille: exemple\nniveau_support: communautaire\nreconnaissance: [urn:exemple:configuration]\nmodules:\n  depart:\n".to_owned();
        let fin = "datastore_cible: candidate\nfiltres_lecture: ['<configuration/>']\ntransport: { type: netconf, port: 830 }\nstrategie_ecriture: { type: candidate-commit }\n";
        let mut indice = 0u32;
        loop {
            let ligne = format!("    - module-reseau-{indice:08}-configuration\n");
            if texte.len() + ligne.len() + fin.len() + 2 > 1024 * 1024 {
                break;
            }
            texte.push_str(&ligne);
            indice += 1;
        }
        texte.push_str(fin);
        texte.push_str("# ");
        texte.extend(std::iter::repeat_n('x', 1024 * 1024 - texte.len()));
        assert_eq!(texte.len(), 1024 * 1024);
        let debut = std::time::Instant::now();
        let resultat = ProfilEquipement::depuis_yaml(&texte);
        let ecoule = debut.elapsed();
        assert!(
            resultat.is_ok(),
            "le profil J5 de taille maximale doit être accepté : {resultat:?}"
        );
        eprintln!(
            "WP512 mesure + désérialisation YAML J5 de 1 Mio (release, en mémoire) : {ecoule:?}"
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn chargement_refuse_alias_yaml_avant_deserialisation() {
        let enorme = "z".repeat(500_000);
        let prefixes = [
            "",                      // bombe simple
            "a: x'y\n",              // apostrophe dans un scalaire simple
            "a: 'a''b'\n",           // apostrophes doublées dans une chaîne YAML
            "a: |\n  l'interface\n", // apostrophe dans un scalaire bloc
        ];
        for prefixe in prefixes {
            let mut texte = yaml("");
            texte.push('\n');
            texte.push_str(prefixe);
            texte.push_str(&format!("charge: &charge '{enorme}'\nvaleurs: ["));
            for i in 0..50_000 {
                if i != 0 {
                    texte.push(',');
                }
                texte.push_str("*charge");
            }
            texte.push_str("]\nb: z'w\n");
            let erreur = ProfilEquipement::depuis_yaml(&texte).expect_err("expansion YAML bornée");
            assert!(
                erreur
                    .to_string()
                    .contains("limites de nœuds ou de chaînes"),
                "refus par plafond avant désérialisation du profil : {erreur}"
            );
            assert!(!erreur.to_string().contains(&enorme[..32]));
        }
    }

    #[test]
    fn chargement_borne_texte_des_scalaires_yaml_aliases_independamment_du_type() {
        fn profil_avec_alias(sources: &str, nombre: usize) -> String {
            let mut texte = yaml("").replace("marque: x", &format!("marque: &c {sources}"));
            let mut filtres = String::from("filtres_lecture: [");
            for index in 0..nombre {
                if index != 0 {
                    filtres.push(',');
                }
                filtres.push_str("*c");
            }
            filtres.push(']');
            texte = texte.replace("filtres_lecture: ['<x/>']", &filtres);
            texte
        }

        let cas = [
            profil_avec_alias(&format!("0.{}1", "0".repeat(500_000)), 8),
            profil_avec_alias(&"9".repeat(300), 5_000),
            profil_avec_alias("true", 300_000),
            profil_avec_alias("null", 300_000),
            profil_avec_alias("!x 0.0000000001", 100_000),
            profil_avec_alias("!!str 123", 400_000),
            profil_avec_alias("!!binary eA==", 300_000),
        ];

        for texte in cas {
            let erreur = ProfilEquipement::depuis_yaml(&texte)
                .expect_err("le texte développé des alias doit respecter le plafond");
            assert!(
                erreur
                    .to_string()
                    .contains("limites de nœuds ou de chaînes"),
                "le refus doit provenir de la limite du contenu développé : {erreur}"
            );
        }

        assert!(
            ProfilEquipement::depuis_yaml(&yaml("")).is_ok(),
            "un profil valide reste accepté"
        );
    }

    #[test]
    fn chargement_refuse_rapidement_aliases_numeriques_et_balises_longues() {
        let enorme_nombre = format!("0.{}1", "0".repeat(500_000));
        let mut nombres = yaml("").replace("marque: x", &format!("marque: &c {enorme_nombre}"));
        let mut filtres = String::from("filtres_lecture: [");
        for index in 0..170_000 {
            if index != 0 {
                filtres.push(',');
            }
            filtres.push_str("*c");
        }
        filtres.push(']');
        nombres = nombres.replace("filtres_lecture: ['<x/>']", &filtres);
        let debut = std::time::Instant::now();
        let erreur = ProfilEquipement::depuis_yaml(&nombres)
            .expect_err("le coût des conversions numériques répétées doit être borné");
        assert!(
            erreur
                .to_string()
                .contains("limites de nœuds ou de chaînes"),
            "le refus doit venir du budget de mesure : {erreur}"
        );
        assert!(
            debut.elapsed() < Duration::from_secs(10),
            "la bombe numérique doit être refusée rapidement, durée : {:?}",
            debut.elapsed()
        );

        let balise = format!("tag:example.com,2020:{}", "x".repeat(500_000));
        let mut texte = yaml("").replace("marque: x", &format!("marque: &c !<{balise}> valeur"));
        texte = texte.replace("filtres_lecture: ['<x/>']", "filtres_lecture: [*c, *c, *c]");
        let erreur = ProfilEquipement::depuis_yaml(&texte)
            .expect_err("la longueur des balises répétées doit entrer dans le budget");
        assert!(
            erreur
                .to_string()
                .contains("limites de nœuds ou de chaînes"),
            "le refus doit venir du budget de mesure : {erreur}"
        );
    }

    #[test]
    fn chargement_compte_les_cles_yaml_aliases_dans_fonctionnalites() {
        let cle = "m".repeat(300_000);
        let mut texte = yaml("").replace("marque: x", &format!("marque: &c {cle}"));
        let mut fonctionnalites = String::from("fonctionnalites:\n");
        for _ in 0..5 {
            fonctionnalites.push_str("  *c: [x]\n");
        }
        texte = texte.replace(
            "filtres_lecture: ['<x/>']",
            &format!("{}filtres_lecture: ['<x/>']", fonctionnalites),
        );

        let erreur = ProfilEquipement::depuis_yaml(&texte)
            .expect_err("les clés aliasées sont comptées dans le budget développé");
        assert!(
            erreur
                .to_string()
                .contains("limites de nœuds ou de chaînes"),
            "le refus doit venir du budget de mesure : {erreur}"
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn chargement_accepte_apostrophes_et_scalaires_bloc_yaml() {
        let texte = yaml("")
            .replace("marque: x", "marque: l'interface")
            .replace("modele: x", "modele: |\n  routeur l'interface\n  Junos");
        let profil = ProfilEquipement::depuis_yaml(&texte)
            .expect("les apostrophes et scalaires bloc sont des valeurs YAML valides");
        assert_eq!(profil.marque, "l'interface");
        assert!(profil.modele.contains("routeur l'interface"));
    }

    #[test]
    fn erreur_de_syntaxe_yaml_conserve_sa_ligne() {
        let texte = format!(
            "{}\nmodules: [}}",
            yaml("").lines().take(6).collect::<Vec<_>>().join("\n")
        );
        let erreur = ProfilEquipement::depuis_yaml(&texte).expect_err("syntaxe YAML invalide");
        assert!(
            matches!(
                erreur,
                ErreurConnexion::ProfilInvalide { ligne: Some(7), .. }
            ),
            "l'erreur doit conserver la ligne donnée par yaml_serde : {erreur}"
        );
    }

    #[test]
    fn erreur_yaml_ne_restitue_pas_un_scalaire_entier() {
        let texte = format!("{}\n{}: x\n", yaml(""), "x".repeat(500_000));
        let erreur =
            ProfilEquipement::depuis_yaml(&texte).expect_err("un champ YAML inconnu est invalide");
        let message = erreur.to_string();
        assert!(
            message.len() < 1024,
            "message trop long : {} octets",
            message.len()
        );
        assert!(!message.contains(&"x".repeat(1024)));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn chargement_refuse_contenu_de_balises_yaml_qui_depasse_les_limites() {
        let charge = "s".repeat(300_000);
        let scalaire = yaml("").replace(
            "marque: x",
            &format!("marque: !x '{}'", "s".repeat(1_048_577)),
        );
        let sequence = yaml("")
            .replace("marque: x", &format!("marque: &charge '{charge}'"))
            .replace(
                "reconnaissance: [\"urn:x*\"]",
                "reconnaissance: !x [*charge, *charge, *charge, *charge]",
            );
        let mapping = yaml("")
            .replace("marque: x", &format!("marque: &charge '{charge}'"))
            .replace(
                "modules:\n  depart: [x]",
                "modules: !x { depart: [*charge, *charge, *charge, *charge] }",
            );

        for (nom, texte) in [
            ("scalaire", scalaire),
            ("séquence", sequence),
            ("mapping", mapping),
        ] {
            let erreur = ProfilEquipement::depuis_yaml(&texte)
                .expect_err("le contenu développé d'une balise doit respecter les plafonds");
            assert!(
                matches!(&erreur, ErreurConnexion::ProfilInvalide { .. }),
                "le refus du {nom} balisé doit être ProfilInvalide"
            );
            assert!(
                erreur.to_string().contains("parcours du contenu YAML")
                    || erreur
                        .to_string()
                        .contains("limites de nœuds ou de chaînes"),
                "le {nom} balisé doit être refusé pendant la mesure : {erreur}"
            );
        }

        let mut bombe = yaml("").replace("nom: test", "nom: !x exemple");
        bombe = bombe.replace(
            "marque: x",
            &format!("marque: &charge '{}'", "s".repeat(500_000)),
        );
        let mut aliases = String::from("filtres_lecture: [");
        for index in 0..50_000 {
            if index != 0 {
                aliases.push(',');
            }
            aliases.push_str("*charge");
        }
        aliases.push_str("]\n");
        bombe = bombe.replace("filtres_lecture: ['<x/>']", &aliases);
        let erreur = ProfilEquipement::depuis_yaml(&bombe)
            .expect_err("la bombe d'alias sous une balise doit être refusée");
        assert!(
            matches!(&erreur, ErreurConnexion::ProfilInvalide { .. }),
            "le refus de la bombe balisée doit être ProfilInvalide"
        );
        assert!(
            erreur.to_string().contains("parcours du contenu YAML")
                || erreur
                    .to_string()
                    .contains("limites de nœuds ou de chaînes"),
            "la mesure doit refuser la bombe avant sa désérialisation complète : {erreur}"
        );

        assert!(
            ProfilEquipement::depuis_yaml(&yaml("")).is_ok(),
            "un profil légitime sans balise reste accepté"
        );
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn chargement_refuse_secrets_dans_url_et_valeur_fixe() {
        let revision = "a".repeat(40);
        for url in [
            "https://ci:ghp_secret@git.exemple.org/modeles.git",
            "https://git.exemple.org/modeles.git?token=secret",
            "https://git.exemple.org/modeles.git#secret",
        ] {
            let texte = yaml("").replace(
                "modules:\n  depart: [x]",
                &format!("modules:\n  source: depot-git\n  depart: [x]\n  depot_git: {{ url: '{url}', revision: {revision}, chemins_recherche: [yang] }}"),
            );
            let erreur = ProfilEquipement::depuis_yaml(&texte).expect_err("URL sensible refusée");
            assert!(erreur.to_string().contains("depot_git"));
            assert!(!erreur.to_string().contains("ghp_secret"));
        }
        for cible in [
            "https://ci:secret@host/path",
            "host?token=secret",
            "host#secret",
            "ci:secret@host",
        ] {
            let gnmi = yaml(&format!(
                "transport: {{ type: gnmi, chemins_lecture: [/interfaces], cible: '{cible}' }}\nstrategie_ecriture: {{ type: set-gnmi }}"
            ))
            .replace(
                "modules:\n  depart: [x]",
                "modules: { source: capacites-gnmi, depart: [x] }",
            )
            .replace("datastore_cible: candidate\n", "");
            let erreur =
                ProfilEquipement::depuis_yaml(&gnmi).expect_err("cible gNMI sensible refusée");
            assert!(erreur.to_string().contains("transport.cible"));
        }
        for valeur in ["keepalive-key", "token-bucket"] {
            let benin = yaml(&format!(
                "openconfig:\n  deviations: [{{ fonction: vlan, chemin: /vlans, action: {{ type: fixer, valeur: {valeur} }}, explication: test }}]"
            ));
            assert!(
                ProfilEquipement::depuis_yaml(&benin).is_ok(),
                "une valeur bénigne contenant {valeur} est acceptée"
            );
        }
        let valeur = "token abc123";
        {
            let texte = yaml(&format!(
                "openconfig:\n  deviations: [{{ fonction: vlan, chemin: /vlans, action: {{ type: fixer, valeur: '{valeur}' }}, explication: test }}]"
            ));
            let erreur =
                ProfilEquipement::depuis_yaml(&texte).expect_err("valeur sensible refusée");
            assert!(
                matches!(erreur, ErreurConnexion::ProfilInvalide { champ: Some(ref champ), .. } if champ == "openconfig.deviations.action.valeur"),
                "l'erreur désigne le champ de valeur fixe : {erreur}"
            );
        }
        for valeur in [
            "username:password@host",
            "password secret",
            "db_password=x",
            "api-key abc",
            "snmp-community public",
        ] {
            let texte = yaml(&format!(
                "openconfig:\n  deviations: [{{ fonction: vlan, chemin: /vlans, action: {{ type: fixer, valeur: '{valeur}' }}, explication: test }}]"
            ));
            let erreur = ProfilEquipement::depuis_yaml(&texte)
                .expect_err("valeur contenant un mot secret refusée");
            assert!(
                matches!(&erreur, ErreurConnexion::ProfilInvalide { champ: Some(champ), .. } if champ == "openconfig.deviations.action.valeur"),
                "l'erreur doit nommer le champ de valeur sensible ({valeur}) : {erreur}"
            );
        }
    }

    // exigence: BRIEF-PROD-4
    #[test]
    fn chargement_kit_conformite_depuis_chemin_relatif_racine_et_lien_symbolique() {
        use std::sync::Mutex;

        struct RestaurationCwd(std::path::PathBuf);

        impl Drop for RestaurationCwd {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }

        static CWD_LOCK: Mutex<()> = Mutex::new(());
        let _guard = CWD_LOCK.lock().expect("verrou du cwd");
        let base = std::env::temp_dir().join(format!("wp512-chemins-{}", std::process::id()));
        let cible = base.join("cible");
        let lien = base.join("lien");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(cible.join("fragments")).expect("création du dossier cible");
        fs::create_dir_all(&lien).expect("création du dossier lien");
        fs::write(cible.join("fragments/interface.yaml"), "interface: {}").expect("fragment");
        let contenu = yaml("kit_conformite:\n  fragments: [fragments/interface.yaml]");
        fs::write(cible.join("profil.yaml"), &contenu).expect("profil cible");
        #[cfg(unix)]
        std::os::unix::fs::symlink(cible.join("profil.yaml"), lien.join("profil.yaml"))
            .expect("lien symbolique");

        let ancien_cwd = std::env::current_dir().expect("cwd actuel");
        std::env::set_current_dir(&cible).expect("changement de cwd");
        let _restauration = RestaurationCwd(ancien_cwd);
        let relatif = ProfilEquipement::charger(Path::new("profil.yaml"))
            .expect("kit relatif chargé depuis le cwd");
        assert_eq!(
            relatif.extensions.kit_conformite.unwrap().fragments,
            ["fragments/interface.yaml"]
        );
        #[cfg(unix)]
        {
            let via_lien = ProfilEquipement::charger(&lien.join("profil.yaml"))
                .expect("racine dérivée de la cible canonique");
            assert_eq!(
                via_lien.extensions.kit_conformite.unwrap().fragments,
                ["fragments/interface.yaml"]
            );
        }
        fs::remove_dir_all(base).expect("nettoyage");
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[test]
    fn commit_confirme_exige_capacite_avant_application() {
        let texte = yaml(
            "strategie_ecriture:\n  type: candidate-commit\n  commit_confirme: { delai_s: 30 }",
        );
        let profil = ProfilEquipement::depuis_yaml(&texte).expect("profil valide");
        let capacites =
            Capacites::depuis_uris(&[CAP_CANDIDATE.to_owned()]).expect("capacité candidate");
        let erreur = profil
            .reglages_effectifs(&capacites)
            .expect_err("capacité absente");
        assert!(matches!(erreur, ErreurConnexion::ProfilIncompatible { .. }));
    }

    // exigence: BRIEF-PROD-3
    #[test]
    fn chargement_couvre_refus_de_structure_j5() {
        let valides = yaml("");
        let depot = format!(
            "modules:\n  source: depot-git\n  depart: [x]\n  depot_git: {{ url: 'https://git.example.org/modeles', revision: {}, chemins_recherche: [yang] }}",
            "b".repeat(40)
        );
        for (ajout, champ) in [
            (
                "transports: []\ndatastore_cible: candidate\nmodules: { depart: [x] }",
                "transports",
            ),
            (
                "transport: { type: gnmi, chemins_lecture: [] }\nmodules: { source: capacites-gnmi, depart: [x] }\nstrategie_ecriture: { type: set-gnmi }",
                "transport.chemins_lecture",
            ),
            (
                "transport: { type: gnmi, chemins_lecture: [interfaces] }\nmodules: { source: capacites-gnmi, depart: [x] }\nstrategie_ecriture: { type: set-gnmi }",
                "transport.chemins_lecture",
            ),
            (
                "transport: { type: cli, plugin: ' ' }\nstrategie_ecriture: { type: running-direct }\ndatastore_cible: running\nmodules: { depart: [x] }",
                "transport.plugin",
            ),
            (
                "transport: { type: gnmi, chemins_lecture: [/interfaces] }\nmodules: { source: capacites-gnmi, depart: [x] }\nstrategie_ecriture: { type: candidate-commit }",
                "strategie_ecriture",
            ),
            (
                "datastore_cible: candidate\nmodules: { depart: [x] }\nstrategie_ecriture: { type: candidate-commit, commit_confirme: { delai_s: 3601 } }",
                "strategie_ecriture.commit_confirme.delai_s",
            ),
            (
                "datastore_cible: candidate\nmodules: { depart: [x] }\nstrategie_ecriture: { type: running-direct }",
                "strategie_ecriture",
            ),
            (
                "datastore_cible: candidate\nmodules: { depart: [x] }\nstrategie_ecriture: { type: set-gnmi }",
                "strategie_ecriture",
            ),
            (
                "datastore_cible: candidate\nmodules: { source: capacites-gnmi, depart: [x] }",
                "modules.source",
            ),
            (
                "kit_conformite: { fragments: [/tmp/fragment.yaml] }",
                "kit_conformite.fragments",
            ),
            ("openconfig: { modules: [''] }", "openconfig.modules"),
            (
                "openconfig: { deviations: [{ fonction: vlan, chemin: '', action: { type: ignorer }, explication: test }] }",
                "openconfig.deviations",
            ),
        ] {
            let mut prefixe = valides.clone();
            if ajout.lines().any(|ligne| ligne.starts_with("modules:")) {
                prefixe = prefixe.replace("modules:\n  depart: [x]\n", "");
            }
            if ajout.contains("datastore_cible:") || ajout.contains("type: set-gnmi") {
                prefixe = prefixe.replace("datastore_cible: candidate\n", "");
            }
            let texte = format!("{prefixe}\n{ajout}");
            let erreur = ProfilEquipement::depuis_yaml(&texte).expect_err(ajout);
            assert!(
                matches!(erreur, ErreurConnexion::ProfilInvalide { champ: Some(ref champ_erreur), .. } if champ_erreur == champ),
                "{ajout}: champ attendu {champ}, erreur: {erreur}"
            );
        }
        let erreur =
            ProfilEquipement::depuis_yaml(&valides.replace("modules:\n  depart: [x]", &depot));
        assert!(erreur.is_ok(), "dépôt valide accepté");
    }
}
