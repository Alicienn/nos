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

use std::collections::BTreeMap;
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
use crate::netconf_client::Capacites;
use crate::netconf_transport::DelaisTransport;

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
    /// Téléchargés de l'équipement par `get-schema` (RFC 6022). Seule source en J1.
    GetSchema,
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

impl ProfilEquipement {
    /// Lit un profil YAML.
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
        let brut: ProfilYaml = yaml_serde::from_str(yaml).map_err(|e| {
            let ligne = e.location().map(|l| l.line() as u32);
            let message = e.to_string();
            let champ = champ_erreur_yaml(&message);
            invalide("(texte)", ligne, champ, message)
        })?;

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
        let reconnaissance = requis(brut.reconnaissance, "reconnaissance")?;
        if reconnaissance.is_empty() || reconnaissance.iter().any(String::is_empty) {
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
                v => {
                    return Err(invalide(
                        "(texte)",
                        None,
                        Some("modules.source"),
                        format!("valeur « {v} » invalide ; valeur permise : get-schema"),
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
        let datastore_cible = match requis(brut.datastore_cible, "datastore_cible")?.as_str() {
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
        let filtres_lecture = requis(brut.filtres_lecture, "filtres_lecture")?;
        if filtres_lecture.is_empty() {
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
        Ok(ProfilEquipement {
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
        })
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
        Self::depuis_yaml(&contenu).map_err(|e| match e {
            ErreurConnexion::ProfilInvalide {
                ligne,
                champ,
                raison,
                ..
            } => invalide(fichier.display().to_string(), ligne, champ, raison),
            autre => autre,
        })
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
    nom: Option<String>,
    marque: Option<String>,
    modele: Option<String>,
    famille: Option<String>,
    versions_logiciel: Option<Vec<String>>,
    niveau_support: Option<String>,
    reconnaissance: Option<Vec<String>>,
    modules: Option<ModulesYaml>,
    fonctionnalites: Option<BTreeMap<String, Vec<String>>>,
    datastore_cible: Option<String>,
    verrouiller: Option<bool>,
    valider_avant_commit: Option<bool>,
    suppression: Option<String>,
    operation_par_defaut: Option<String>,
    mode_defauts: Option<String>,
    filtres_lecture: Option<Vec<String>>,
    delais: Option<DelaisYaml>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModulesYaml {
    source: Option<String>,
    depart: Option<Vec<String>>,
    inclure: Option<Vec<String>>,
    exclure: Option<Vec<String>>,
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
}
