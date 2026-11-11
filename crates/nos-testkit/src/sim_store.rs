//! Magasin de configuration simulé : arbre XML, sélecteur, schéma léger, erreurs RPC,
//! filtre de sous-arbre et magasin à deux datastores.
//!
//! Ce module ne dépend d'aucune crate produit : `nos-testkit` est un oracle indépendant.
//! Il implémente le contrat de WP014 (WP015 pour ce module). L'analyseur XML est écrit ici :
//! il est strict (pas de DTD, RFC 6241 §3.2) et sans dépendance autre que la bibliothèque
//! standard.
//!
//! # Éléments racine attendus (convention fixée)
//!
//! | Où | Élément racine | Contenu |
//! |---|---|---|
//! | `MagasinSimule::nouveau` (`config_initiale`), `MagasinSimule::lire`, `instantane`, `PoigneeSimulateur::config` / `remplacer_config`, `GenerateurConfig::generer`, fichiers `config/<equipement>.xml` | `<data>` (espace de noms de base NETCONF) | les nœuds de plus haut niveau de la configuration |
//! | `MagasinSimule::editer`, `SourceCopie::Config`, fichiers `plan/<equipement>.xml` | `<config>` | idem |
//!
//! Une racine d'un autre nom est une erreur (`bad-element` côté RPC, `Configuration` côté
//! démarrage). Les chemins (`Selecteur`, `CheminLeger`, `Difference.chemin`) ne nomment
//! **jamais** la racine : `/interfaces/interface[name='e1']/mtu`.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use serde::Deserialize;
use thiserror::Error;

/// Espace de noms de base NETCONF : `urn:ietf:params:xml:ns:netconf:base:1.0` (RFC 6241 §3.1).
///
/// Les éléments `<rpc>`, `<rpc-reply>`, `<rpc-error>`, `<data>`, `<config>`, `<ok>` produits
/// par `nos-testkit` portent cet espace de noms.
pub const NS_NETCONF_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";

/// Attribut XML d'un [`NoeudXml`], avec son espace de noms résolu en URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributXml {
    /// URI de l'espace de noms de l'attribut (`None` si l'attribut n'en a pas).
    pub espace_noms: Option<String>,
    /// Nom local de l'attribut.
    pub nom: String,
    /// Valeur de l'attribut, déjà débarrassée des échappements XML.
    pub valeur: String,
}

/// Élément XML : l'unité d'arbre manipulée par tout `nos-testkit`.
///
/// Les préfixes sont résolus en URI à l'analyse : deux documents qui n'utilisent pas les
/// mêmes préfixes pour le même espace de noms donnent le même arbre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoeudXml {
    /// URI de l'espace de noms de l'élément (`None` si l'élément n'en a pas).
    pub espace_noms: Option<String>,
    /// Nom local de l'élément.
    pub nom: String,
    /// Attributs, dans l'ordre du document (hors déclarations `xmlns`).
    pub attributs: Vec<AttributXml>,
    /// Éléments enfants, dans l'ordre du document.
    pub enfants: Vec<NoeudXml>,
    /// Texte de l'élément (`None` s'il n'a pas de texte).
    pub texte: Option<String>,
}

impl NoeudXml {
    /// Crée un élément vide.
    ///
    /// Entrées : l'URI d'espace de noms (ou `None`) et le nom local. Sortie : l'élément,
    /// sans attribut, sans enfant, sans texte.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let n = NoeudXml::element(Some("urn:exemple"), "interface");
    /// assert_eq!(n.nom, "interface");
    /// ```
    pub fn element(espace_noms: Option<&str>, nom: &str) -> NoeudXml {
        NoeudXml {
            espace_noms: espace_noms.map(str::to_string),
            nom: nom.to_string(),
            attributs: Vec::new(),
            enfants: Vec::new(),
            texte: None,
        }
    }

    /// Fixe le texte de l'élément (constructeur chaînable).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let n = NoeudXml::element(None, "name").avec_texte("eth0");
    /// assert_eq!(n.texte.as_deref(), Some("eth0"));
    /// ```
    pub fn avec_texte(mut self, texte: &str) -> NoeudXml {
        self.texte = if texte.is_empty() {
            None
        } else {
            Some(texte.to_string())
        };
        self
    }

    /// Ajoute un enfant à la fin (constructeur chaînable).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let n = NoeudXml::element(None, "a").avec_enfant(NoeudXml::element(None, "b"));
    /// assert_eq!(n.enfants.len(), 1);
    /// ```
    pub fn avec_enfant(mut self, enfant: NoeudXml) -> NoeudXml {
        self.enfants.push(enfant);
        self
    }

    /// Ajoute un attribut à la fin (constructeur chaînable).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let n = NoeudXml::element(None, "rpc").avec_attribut(None, "message-id", "101");
    /// assert_eq!(n.attributs.len(), 1);
    /// ```
    pub fn avec_attribut(mut self, espace_noms: Option<&str>, nom: &str, valeur: &str) -> NoeudXml {
        self.attributs.push(AttributXml {
            espace_noms: espace_noms.map(str::to_string),
            nom: nom.to_string(),
            valeur: valeur.to_string(),
        });
        self
    }

    /// Analyse un document XML (RFC 6241 §3.2 : pas de déclaration de type de document).
    ///
    /// Entrée : le texte du document. Sortie : l'élément racine, préfixes résolus en URI.
    ///
    /// Règles :
    /// - la déclaration `<?xml ...?>` est acceptée et ignorée ; les commentaires et les
    ///   instructions de traitement sont ignorés ; les sections CDATA deviennent du texte ;
    /// - le texte d'une feuille est conservé **tel quel** (espaces compris) ; les nœuds de
    ///   texte composés uniquement d'espaces blancs sont **supprimés** (indentation) ;
    ///   `texte` vaut `None` quand il ne reste rien ;
    /// - contenu mixte : les textes non blancs sont concaténés dans `texte`, dans l'ordre.
    ///
    /// # Erreurs
    ///
    /// [`ErreurXml::Vide`] (aucun élément), [`ErreurXml::RacineMultiple`] (plusieurs
    /// racines), [`ErreurXml::DtdInterdite`] (déclaration `<!DOCTYPE`),
    /// [`ErreurXml::PrefixeInconnu`] et [`ErreurXml::Syntaxe`] (XML mal formé).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let racine = NoeudXml::analyser("<a xmlns=\"urn:x\"><b>1</b></a>");
    /// assert!(racine.is_ok());
    /// ```
    pub fn analyser(texte: &str) -> Result<NoeudXml, ErreurXml> {
        Analyseur::nouveau(texte).document()
    }

    /// Sérialise l'arbre en une ligne, de façon déterministe (mêmes entrées, mêmes octets).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let texte = NoeudXml::element(None, "a").serialiser();
    /// assert!(texte.contains("<a"));
    /// ```
    pub fn serialiser(&self) -> String {
        Ecrivain::nouveau(false, None).document(self)
    }

    /// Sérialise sur une ligne en écrivant les éléments de l'espace de noms donné avec un
    /// préfixe (par exemple `nc:rpc-reply`). Réservé au processeur NETCONF.
    pub(crate) fn serialiser_avec_prefixe(&self, prefixe: &str, espace_noms: &str) -> String {
        Ecrivain::nouveau(false, Some((prefixe.to_string(), espace_noms.to_string())))
            .document(self)
    }

    /// Sérialise l'arbre avec un élément par ligne.
    ///
    /// Le nombre de lignes de cette sortie est l'unité de « ligne de configuration » du
    /// banc (voir `GenerateurConfig` et `MagasinSimule::nombre_lignes`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let n = NoeudXml::element(None, "a").avec_enfant(NoeudXml::element(None, "b"));
    /// assert_eq!(n.serialiser_indente().lines().count(), 3);
    /// ```
    pub fn serialiser_indente(&self) -> String {
        Ecrivain::nouveau(true, None).document(self)
    }

    /// Premier enfant direct portant cet espace de noms et ce nom local.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let n = NoeudXml::element(None, "a").avec_enfant(NoeudXml::element(None, "b"));
    /// assert!(n.enfant(None, "b").is_some());
    /// ```
    pub fn enfant(&self, espace_noms: Option<&str>, nom: &str) -> Option<&NoeudXml> {
        self.enfants
            .iter()
            .find(|e| e.nom == nom && e.espace_noms.as_deref() == espace_noms)
    }

    /// Tous les enfants directs portant cet espace de noms et ce nom local, dans l'ordre.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let n = NoeudXml::element(None, "a");
    /// assert!(n.enfants_nommes(None, "b").is_empty());
    /// ```
    pub fn enfants_nommes(&self, espace_noms: Option<&str>, nom: &str) -> Vec<&NoeudXml> {
        self.enfants
            .iter()
            .filter(|e| e.nom == nom && e.espace_noms.as_deref() == espace_noms)
            .collect()
    }
}

/// Erreur d'analyse d'un document XML ou d'une `<rpc-error>`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurXml {
    /// XML mal formé.
    #[error("XML mal formé à la ligne {ligne}, colonne {colonne} : {message}")]
    Syntaxe {
        /// Ligne (à partir de 1).
        ligne: usize,
        /// Colonne (à partir de 1).
        colonne: usize,
        /// Description de l'erreur.
        message: String,
    },
    /// Le document ne contient aucun élément.
    #[error("document XML vide")]
    Vide,
    /// Le document contient plus d'un élément racine.
    #[error("plusieurs éléments racine")]
    RacineMultiple,
    /// Le document déclare un type de document (RFC 6241 §3.2).
    #[error("déclaration de type de document interdite")]
    DtdInterdite,
    /// Un préfixe n'est lié à aucun espace de noms.
    #[error("préfixe inconnu : {prefixe}")]
    PrefixeInconnu {
        /// Le préfixe non résolu.
        prefixe: String,
    },
    /// Le XML est bien formé mais un champ attendu manque ou a une valeur non permise
    /// (par exemple un `<rpc-error>` sans `error-tag`).
    #[error("champ « {champ} » invalide : {raison}")]
    ChampInvalide {
        /// Nom du champ (`error-tag`, `error-type`...).
        champ: String,
        /// Pourquoi il est refusé.
        raison: String,
    },
}

/// Une étape d'un [`Selecteur`] : un nom local et un prédicat d'égalité facultatif.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtapeSelecteur {
    /// Nom local de l'élément visé.
    pub nom: String,
    /// Prédicat `[enfant='valeur']` : nom local de l'enfant et valeur de son texte.
    pub predicat: Option<(String, String)>,
}

/// Sélecteur de chemin très simple, de syntaxe `/a/b[c='v']/d`.
///
/// Noms locaux seulement (pas de préfixe), prédicat d'égalité sur un enfant. Il sert aux
/// règles `ignorer` de la comparaison et aux captures de scénario. Le chemin **ne nomme
/// pas la racine** : la première étape désigne un enfant de la racine fournie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selecteur {
    /// Les étapes, depuis les enfants de la racine vers la cible.
    pub etapes: Vec<EtapeSelecteur>,
}

impl Selecteur {
    /// Analyse un sélecteur.
    ///
    /// # Erreurs
    ///
    /// [`ErreurXml::Syntaxe`] si le texte ne suit pas la syntaxe `/a/b[c='v']/d`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Selecteur;
    /// let s = Selecteur::analyser("/interfaces/interface[name='eth0']/mtu");
    /// assert!(s.is_ok());
    /// ```
    pub fn analyser(texte: &str) -> Result<Selecteur, ErreurXml> {
        let erreur = |colonne: usize, message: &str| ErreurXml::Syntaxe {
            ligne: 1,
            colonne,
            message: message.to_string(),
        };
        if !texte.starts_with('/') {
            return Err(erreur(1, "le chemin doit commencer par « / »"));
        }
        let c: Vec<char> = texte.chars().collect();
        let au = |i: usize| c.get(i).copied();
        let mut etapes = Vec::new();
        let mut i = 1;
        loop {
            let debut = i;
            while au(i).is_some_and(|x| {
                !matches!(x, '/' | '[' | ']' | '\'' | '"' | '=') && !x.is_whitespace()
            }) {
                i += 1;
            }
            if i == debut {
                return Err(erreur(i + 1, "nom d'étape vide ou invalide"));
            }
            let nom: String = c[debut..i].iter().collect();
            let mut predicat = None;
            if au(i) == Some('[') {
                i += 1;
                let debut_cle = i;
                while au(i).is_some_and(|x| x != '=' && x != ']') {
                    i += 1;
                }
                if au(i) != Some('=') || i == debut_cle {
                    return Err(erreur(i + 1, "prédicat « [enfant='valeur'] » attendu"));
                }
                let cle: String = c[debut_cle..i].iter().collect();
                i += 1;
                if au(i) != Some('\'') {
                    return Err(erreur(i + 1, "valeur entre apostrophes attendue"));
                }
                i += 1;
                let debut_valeur = i;
                while au(i).is_some_and(|x| x != '\'') {
                    i += 1;
                }
                if au(i).is_none() {
                    return Err(erreur(i + 1, "apostrophe fermante manquante"));
                }
                let valeur: String = c[debut_valeur..i].iter().collect();
                i += 1;
                if au(i) != Some(']') {
                    return Err(erreur(i + 1, "« ] » attendu"));
                }
                i += 1;
                predicat = Some((cle, valeur));
            }
            etapes.push(EtapeSelecteur { nom, predicat });
            match au(i) {
                None => break,
                Some('/') => i += 1,
                Some(_) => return Err(erreur(i + 1, "caractère inattendu")),
            }
        }
        Ok(Selecteur { etapes })
    }

    /// Renvoie les nœuds désignés par le sélecteur, dans l'ordre du document.
    ///
    /// La première étape est comparée aux **enfants** de `racine` (la racine elle-même, par
    /// exemple `<data>`, n'est pas nommée dans le chemin).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{NoeudXml, Selecteur};
    /// # fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let arbre = NoeudXml::analyser("<data><a><b>1</b></a></data>")?;
    /// let trouves = Selecteur::analyser("/a/b")?.selectionner(&arbre);
    /// assert_eq!(trouves.len(), 1);
    /// # Ok(())
    /// # }
    /// ```
    pub fn selectionner<'a>(&self, racine: &'a NoeudXml) -> Vec<&'a NoeudXml> {
        let mut courants: Vec<&'a NoeudXml> = vec![racine];
        for etape in &self.etapes {
            let mut suivants = Vec::new();
            for parent in courants {
                for enfant in &parent.enfants {
                    let predicat_ok = etape.predicat.as_ref().is_none_or(|(cle, valeur)| {
                        enfant
                            .enfants
                            .iter()
                            .any(|c| c.nom == *cle && c.texte.as_deref() == Some(valeur.as_str()))
                    });
                    if enfant.nom == etape.nom && predicat_ok {
                        suivants.push(enfant);
                    }
                }
            }
            courants = suivants;
        }
        courants
    }
}

/// Chemin du schéma léger : suite de `(espace de noms, nom local)`.
///
/// Écriture textuelle : `/{urn:exemple}a/{urn:exemple}b`. Comme pour le sélecteur, la
/// racine (`<data>`) n'est pas nommée.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CheminLeger {
    /// Les segments, depuis les enfants de la racine vers la cible.
    pub segments: Vec<(Option<String>, String)>,
}

impl CheminLeger {
    /// Analyse l'écriture textuelle d'un chemin.
    ///
    /// # Erreurs
    ///
    /// [`ErreurSchema::Chemin`] si le texte est mal formé.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::CheminLeger;
    /// let c = CheminLeger::analyser("/{urn:exemple}interfaces/{urn:exemple}interface");
    /// assert!(c.is_ok());
    /// ```
    pub fn analyser(texte: &str) -> Result<CheminLeger, ErreurSchema> {
        let erreur = |raison: &str| ErreurSchema::Chemin {
            chemin: texte.to_string(),
            raison: raison.to_string(),
        };
        let Some(mut reste) = texte.strip_prefix('/') else {
            return Err(erreur("le chemin doit commencer par « / »"));
        };
        let mut segments = Vec::new();
        loop {
            let (espace, apres) = match reste.strip_prefix('{') {
                Some(r) => {
                    let Some(fin) = r.find('}') else {
                        return Err(erreur("« } » manquant après l'espace de noms"));
                    };
                    let uri = &r[..fin];
                    if uri.is_empty() {
                        return Err(erreur("espace de noms vide"));
                    }
                    (Some(uri.to_string()), &r[fin + 1..])
                }
                None => (None, reste),
            };
            let fin_nom = apres.find('/').unwrap_or(apres.len());
            let nom = &apres[..fin_nom];
            if nom.is_empty() || nom.contains(['{', '}']) {
                return Err(erreur("nom local vide ou invalide"));
            }
            segments.push((espace, nom.to_string()));
            if fin_nom >= apres.len() {
                break;
            }
            reste = &apres[fin_nom + 1..];
        }
        Ok(CheminLeger { segments })
    }
}

/// Une liste du schéma léger et les clés qui identifient ses entrées.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionListe {
    /// Chemin de la liste.
    pub chemin: CheminLeger,
    /// Noms locaux des enfants qui forment la clé, dans l'ordre.
    pub cles: Vec<String>,
}

/// Schéma léger : sans YANG, dit quelles entrées sont des listes et par quelles clés on
/// les identifie (fusion, remplacement, suppression).
///
/// Format YAML : clés `listes` (éléments `chemin`, `cles`) et `listes_feuilles`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SchemaLeger {
    /// Les listes à clés.
    pub listes: Vec<DefinitionListe>,
    /// Les listes de feuilles (`leaf-list`), dont les entrées sont identifiées par leur texte.
    pub listes_feuilles: Vec<CheminLeger>,
}

impl SchemaLeger {
    /// Schéma sans aucune liste.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::SchemaLeger;
    /// assert!(SchemaLeger::vide().listes.is_empty());
    /// ```
    pub fn vide() -> SchemaLeger {
        SchemaLeger::default()
    }

    /// Lit un schéma léger au format YAML.
    ///
    /// # Erreurs
    ///
    /// [`ErreurSchema::Yaml`] (YAML invalide) ou [`ErreurSchema::Chemin`] (chemin mal formé).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::SchemaLeger;
    /// let texte = "listes:\n  - chemin: /{urn:x}a/{urn:x}b\n    cles: [name]\n";
    /// assert!(SchemaLeger::depuis_yaml(texte).is_ok());
    /// ```
    pub fn depuis_yaml(texte: &str) -> Result<SchemaLeger, ErreurSchema> {
        let brut: SchemaYaml = yaml_serde::from_str(texte).map_err(|e| ErreurSchema::Yaml {
            message: e.to_string(),
        })?;
        let mut schema = SchemaLeger::vide();
        for liste in brut.listes {
            schema.listes.push(DefinitionListe {
                chemin: CheminLeger::analyser(&liste.chemin)?,
                cles: liste.cles,
            });
        }
        for chemin in brut.listes_feuilles {
            schema.listes_feuilles.push(CheminLeger::analyser(&chemin)?);
        }
        Ok(schema)
    }

    /// Clés de la liste située à ce chemin, ou `None` si ce n'est pas une liste à clés.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{CheminLeger, SchemaLeger};
    /// # fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let chemin = CheminLeger::analyser("/{urn:x}a")?;
    /// assert!(SchemaLeger::vide().cles_de(&chemin).is_none());
    /// # Ok(())
    /// # }
    /// ```
    pub fn cles_de(&self, chemin: &CheminLeger) -> Option<&[String]> {
        self.listes
            .iter()
            .find(|l| l.chemin == *chemin)
            .map(|l| l.cles.as_slice())
    }

    /// Indique si le chemin désigne une liste de feuilles.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{CheminLeger, SchemaLeger};
    /// # fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let chemin = CheminLeger::analyser("/{urn:x}a")?;
    /// assert!(!SchemaLeger::vide().est_liste_feuilles(&chemin));
    /// # Ok(())
    /// # }
    /// ```
    pub fn est_liste_feuilles(&self, chemin: &CheminLeger) -> bool {
        self.listes_feuilles.contains(chemin)
    }
}

/// Erreur de lecture d'un schéma léger.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurSchema {
    /// Le YAML est invalide.
    #[error("schéma léger : YAML invalide : {message}")]
    Yaml {
        /// Message de l'analyseur YAML.
        message: String,
    },
    /// Un chemin est mal formé.
    #[error("schéma léger : chemin invalide « {chemin} » : {raison}")]
    Chemin {
        /// Le chemin fautif, tel qu'écrit.
        chemin: String,
        /// Pourquoi il est refusé.
        raison: String,
    },
}

/// Champ `error-type` d'une `<rpc-error>` (RFC 6241 §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypeErreur {
    /// Couche transport (`transport`).
    Transport,
    /// Couche RPC (`rpc`).
    Rpc,
    /// Couche protocole (`protocol`).
    Protocol,
    /// Couche application (`application`).
    Application,
}

/// Champ `error-severity` d'une `<rpc-error>` (RFC 6241 §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Severite {
    /// Erreur (`error`).
    Error,
    /// Avertissement (`warning`).
    Warning,
}

/// Champ `error-tag` d'une `<rpc-error>` : les codes de l'annexe A de RFC 6241.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagErreur {
    /// `in-use`.
    InUse,
    /// `invalid-value`.
    InvalidValue,
    /// `too-big`.
    TooBig,
    /// `missing-attribute`.
    MissingAttribute,
    /// `bad-attribute`.
    BadAttribute,
    /// `unknown-attribute`.
    UnknownAttribute,
    /// `missing-element`.
    MissingElement,
    /// `bad-element`.
    BadElement,
    /// `unknown-element`.
    UnknownElement,
    /// `unknown-namespace`.
    UnknownNamespace,
    /// `access-denied`.
    AccessDenied,
    /// `lock-denied`.
    LockDenied,
    /// `resource-denied`.
    ResourceDenied,
    /// `rollback-failed`.
    RollbackFailed,
    /// `data-exists`.
    DataExists,
    /// `data-missing`.
    DataMissing,
    /// `operation-not-supported`.
    OperationNotSupported,
    /// `operation-failed`.
    OperationFailed,
    /// `partial-operation`.
    PartialOperation,
    /// `malformed-message`.
    MalformedMessage,
}

impl TagErreur {
    /// Texte du code tel qu'il apparaît dans `<error-tag>` (par exemple `data-exists`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::TagErreur;
    /// assert_eq!(TagErreur::DataExists.comme_texte(), "data-exists");
    /// ```
    pub fn comme_texte(&self) -> &'static str {
        match self {
            TagErreur::InUse => "in-use",
            TagErreur::InvalidValue => "invalid-value",
            TagErreur::TooBig => "too-big",
            TagErreur::MissingAttribute => "missing-attribute",
            TagErreur::BadAttribute => "bad-attribute",
            TagErreur::UnknownAttribute => "unknown-attribute",
            TagErreur::MissingElement => "missing-element",
            TagErreur::BadElement => "bad-element",
            TagErreur::UnknownElement => "unknown-element",
            TagErreur::UnknownNamespace => "unknown-namespace",
            TagErreur::AccessDenied => "access-denied",
            TagErreur::LockDenied => "lock-denied",
            TagErreur::ResourceDenied => "resource-denied",
            TagErreur::RollbackFailed => "rollback-failed",
            TagErreur::DataExists => "data-exists",
            TagErreur::DataMissing => "data-missing",
            TagErreur::OperationNotSupported => "operation-not-supported",
            TagErreur::OperationFailed => "operation-failed",
            TagErreur::PartialOperation => "partial-operation",
            TagErreur::MalformedMessage => "malformed-message",
        }
    }

    /// Code correspondant à un texte d'`<error-tag>`, ou `None` si le texte est inconnu.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::TagErreur;
    /// assert_eq!(TagErreur::depuis_texte("in-use"), Some(TagErreur::InUse));
    /// ```
    pub fn depuis_texte(texte: &str) -> Option<TagErreur> {
        TOUS_LES_TAGS
            .iter()
            .copied()
            .find(|t| t.comme_texte() == texte)
    }
}

/// Tous les codes de l'annexe A, pour la lecture réciproque.
const TOUS_LES_TAGS: [TagErreur; 20] = [
    TagErreur::InUse,
    TagErreur::InvalidValue,
    TagErreur::TooBig,
    TagErreur::MissingAttribute,
    TagErreur::BadAttribute,
    TagErreur::UnknownAttribute,
    TagErreur::MissingElement,
    TagErreur::BadElement,
    TagErreur::UnknownElement,
    TagErreur::UnknownNamespace,
    TagErreur::AccessDenied,
    TagErreur::LockDenied,
    TagErreur::ResourceDenied,
    TagErreur::RollbackFailed,
    TagErreur::DataExists,
    TagErreur::DataMissing,
    TagErreur::OperationNotSupported,
    TagErreur::OperationFailed,
    TagErreur::PartialOperation,
    TagErreur::MalformedMessage,
];

/// Une `<rpc-error>` (RFC 6241 §4.3).
///
/// Implémente `Display` et `std::error::Error` (utilisable avec `?` dans les tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErreurRpc {
    /// `error-type`.
    pub type_erreur: TypeErreur,
    /// `error-tag`.
    pub tag: TagErreur,
    /// `error-severity`.
    pub severite: Severite,
    /// `error-app-tag`.
    pub app_tag: Option<String>,
    /// `error-path`.
    pub chemin: Option<String>,
    /// `error-message`.
    pub message: Option<String>,
    /// Éléments de `error-info` (par exemple `session-id` pour `lock-denied`).
    pub info: Vec<NoeudXml>,
}

impl fmt::Display for ErreurRpc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rpc-error {} (type {}) : {}",
            self.tag.comme_texte(),
            texte_type(self.type_erreur),
            self.message.as_deref().unwrap_or("sans message")
        )
    }
}

fn texte_type(type_erreur: TypeErreur) -> &'static str {
    match type_erreur {
        TypeErreur::Transport => "transport",
        TypeErreur::Rpc => "rpc",
        TypeErreur::Protocol => "protocol",
        TypeErreur::Application => "application",
    }
}

impl std::error::Error for ErreurRpc {}

impl ErreurRpc {
    /// Construit l'élément `<rpc-error>` (espace de noms de base NETCONF).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{ErreurRpc, Severite, TagErreur, TypeErreur};
    /// let e = ErreurRpc {
    ///     type_erreur: TypeErreur::Protocol,
    ///     tag: TagErreur::DataExists,
    ///     severite: Severite::Error,
    ///     app_tag: None,
    ///     chemin: None,
    ///     message: None,
    ///     info: vec![],
    /// };
    /// assert_eq!(e.vers_xml().nom, "rpc-error");
    /// ```
    pub fn vers_xml(&self) -> NoeudXml {
        let champ = |nom: &str, texte: &str| {
            NoeudXml::element(Some(NS_NETCONF_BASE), nom).avec_texte(texte)
        };
        let mut racine = NoeudXml::element(Some(NS_NETCONF_BASE), "rpc-error")
            .avec_enfant(champ("error-type", texte_type(self.type_erreur)))
            .avec_enfant(champ("error-tag", self.tag.comme_texte()))
            .avec_enfant(champ(
                "error-severity",
                match self.severite {
                    Severite::Error => "error",
                    Severite::Warning => "warning",
                },
            ));
        if let Some(app_tag) = &self.app_tag {
            racine = racine.avec_enfant(champ("error-app-tag", app_tag));
        }
        if let Some(chemin) = &self.chemin {
            racine = racine.avec_enfant(champ("error-path", chemin));
        }
        if let Some(message) = &self.message {
            racine = racine.avec_enfant(champ("error-message", message));
        }
        if !self.info.is_empty() {
            let mut info = NoeudXml::element(Some(NS_NETCONF_BASE), "error-info");
            info.enfants = self.info.clone();
            racine = racine.avec_enfant(info);
        }
        racine
    }

    /// Lit un élément `<rpc-error>`.
    ///
    /// # Erreurs
    ///
    /// [`ErreurXml::ChampInvalide`] si un champ obligatoire (`error-type`, `error-tag`,
    /// `error-severity`) manque ou a une valeur inconnue.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{ErreurRpc, NoeudXml};
    /// let noeud = NoeudXml::element(None, "rpc-error");
    /// assert!(ErreurRpc::depuis_xml(&noeud).is_err());
    /// ```
    pub fn depuis_xml(noeud: &NoeudXml) -> Result<ErreurRpc, ErreurXml> {
        let enfant = |nom: &str| noeud.enfants.iter().find(|e| e.nom == nom);
        let texte = |nom: &str| enfant(nom).and_then(|e| e.texte.as_deref()).map(str::trim);
        let invalide = |champ: &str, raison: String| ErreurXml::ChampInvalide {
            champ: champ.to_string(),
            raison,
        };
        let type_erreur = match texte("error-type") {
            Some("transport") => TypeErreur::Transport,
            Some("rpc") => TypeErreur::Rpc,
            Some("protocol") => TypeErreur::Protocol,
            Some("application") => TypeErreur::Application,
            Some(autre) => {
                return Err(invalide(
                    "error-type",
                    format!("valeur inconnue « {autre} »"),
                ));
            }
            None => return Err(invalide("error-type", "champ absent".to_string())),
        };
        let tag = match texte("error-tag") {
            Some(t) => TagErreur::depuis_texte(t)
                .ok_or_else(|| invalide("error-tag", format!("valeur inconnue « {t} »")))?,
            None => return Err(invalide("error-tag", "champ absent".to_string())),
        };
        let severite = match texte("error-severity") {
            Some("error") => Severite::Error,
            Some("warning") => Severite::Warning,
            Some(autre) => {
                return Err(invalide(
                    "error-severity",
                    format!("valeur inconnue « {autre} »"),
                ));
            }
            None => return Err(invalide("error-severity", "champ absent".to_string())),
        };
        let brut = |nom: &str| enfant(nom).and_then(|e| e.texte.clone());
        Ok(ErreurRpc {
            type_erreur,
            tag,
            severite,
            app_tag: brut("error-app-tag"),
            chemin: brut("error-path"),
            message: brut("error-message"),
            info: enfant("error-info")
                .map(|e| e.enfants.clone())
                .unwrap_or_default(),
        })
    }
}

/// Filtre de sous-arbre (RFC 6241 §6), analysé depuis le contenu de `<filter type="subtree">`.
#[derive(Debug, Clone)]
pub struct FiltreSousArbre {
    noeuds: Vec<NoeudXml>,
}

impl FiltreSousArbre {
    /// Analyse le contenu d'un filtre de sous-arbre.
    ///
    /// Entrée : l'élément `<filter>` (ses enfants forment le filtre).
    ///
    /// # Erreurs
    ///
    /// Une [`ErreurRpc`] (`bad-element`, `unknown-namespace`...) si le filtre est invalide.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{FiltreSousArbre, NoeudXml};
    /// let filtre = NoeudXml::element(None, "filter").avec_attribut(None, "type", "subtree");
    /// assert!(FiltreSousArbre::analyser(&filtre).is_ok());
    /// ```
    pub fn analyser(filtre: &NoeudXml) -> Result<FiltreSousArbre, ErreurRpc> {
        let type_filtre = filtre
            .attributs
            .iter()
            .find(|a| a.espace_noms.is_none() && a.nom == "type")
            .map(|a| a.valeur.as_str());
        if let Some(autre) = type_filtre.filter(|t| *t != "subtree") {
            return Err(erreur_protocole(
                TagErreur::OperationNotSupported,
                &format!("type de filtre non géré : {autre}"),
            ));
        }
        Ok(FiltreSousArbre {
            noeuds: filtre.enfants.clone(),
        })
    }

    /// Applique le filtre à des données (élément `<data>`) et renvoie un `<data>` qui ne
    /// contient que le sous-arbre retenu.
    ///
    /// Règles de RFC 6241 §6 : sélection d'espace de noms, d'attributs, nœuds conteneurs,
    /// de sélection et de correspondance de contenu. Un filtre vide ne retient rien (un
    /// `<data/>` vide).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{FiltreSousArbre, NoeudXml};
    /// let donnees = NoeudXml::element(None, "data");
    /// if let Ok(filtre) = FiltreSousArbre::analyser(&NoeudXml::element(None, "filter")) {
    ///     let _retenu = filtre.appliquer(&donnees);
    /// }
    /// ```
    pub fn appliquer(&self, donnees: &NoeudXml) -> NoeudXml {
        let mut paires = Vec::new();
        for (i, enfant) in donnees.enfants.iter().enumerate() {
            for noeud in &self.noeuds {
                if let Some(r) = evaluer(noeud, enfant) {
                    paires.push((i, r));
                }
            }
        }
        materialiser(donnees, &partiel_depuis(paires))
    }
}

/// Datastore NETCONF connu du simulateur.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Datastore {
    /// `running`.
    Running,
    /// `candidate` (capacité `:candidate`).
    Candidate,
}

/// Opération par défaut de `<edit-config>` (RFC 6241 §7.2, `default-operation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OperationDefaut {
    /// `merge` (valeur par défaut).
    #[default]
    Merge,
    /// `replace`.
    Replace,
    /// `none`.
    Aucune,
}

/// Option d'erreur de `<edit-config>` (RFC 6241 §7.2, `error-option`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OptionErreur {
    /// `stop-on-error` (valeur par défaut).
    #[default]
    StopOnError,
    /// `continue-on-error`.
    ContinueOnError,
    /// `rollback-on-error`.
    RollbackOnError,
}

/// Valeur de l'attribut `operation` d'un élément de `<config>` (RFC 6241 §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationEdition {
    /// `merge`.
    Merge,
    /// `replace`.
    Replace,
    /// `create`.
    Create,
    /// `delete`.
    Delete,
    /// `remove`.
    Remove,
}

impl OperationEdition {
    /// Texte de la valeur de l'attribut `operation` (`merge`, `replace`, `create`,
    /// `delete`, `remove`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::OperationEdition;
    /// assert_eq!(OperationEdition::Remove.comme_texte(), "remove");
    /// ```
    pub fn comme_texte(&self) -> &'static str {
        match self {
            OperationEdition::Merge => "merge",
            OperationEdition::Replace => "replace",
            OperationEdition::Create => "create",
            OperationEdition::Delete => "delete",
            OperationEdition::Remove => "remove",
        }
    }
}

/// Source de `<copy-config>` (RFC 6241 §7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceCopie {
    /// Un datastore.
    Datastore(Datastore),
    /// Une configuration donnée en ligne : l'élément `<config>` (voir la table en tête de module).
    Config(NoeudXml),
}

/// Commit confirmé en attente dans un [`MagasinSimule`] (J2, WP203, `RFC6241-8.4.1`).
///
/// ```
/// use std::time::Duration;
/// use nos_testkit::sim_store::ConfirmationSimulee;
///
/// let c = ConfirmationSimulee { session: 1, persist: None, echeance: Duration::from_secs(600) };
/// assert!(c.persist.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationSimulee {
    /// Session qui a lancé le commit confirmé.
    pub session: u32,
    /// Jeton `persist` (`None` : la confirmation doit venir de la même session, et la fin de cette
    /// session fait revenir l'état d'avant, `RFC6241-8.4.1-MUST-4`).
    pub persist: Option<String>,
    /// Échéance sur l'horloge du simulateur (durée écoulée depuis son démarrage).
    pub echeance: std::time::Duration,
}

/// Magasin de configuration du simulateur : `running`, `candidate` facultatif, verrous.
///
/// Toutes les méthodes agissent au nom d'une session (identifiant `session`), pour les
/// verrous et les écritures (RFC 6241 §7.5 et §7.6).
///
/// **Datastore absent** (`Candidate` alors que le magasin a été créé sans `candidate`) :
/// toutes les méthodes qui renvoient une [`ErreurRpc`] répondent de la même façon,
/// `operation-not-supported` (type `protocol`). Les méthodes sans erreur possible
/// (`instantane`, `nombre_lignes`) renvoient alors un `<data/>` vide et 0.
#[derive(Debug)]
pub struct MagasinSimule {
    schema: SchemaLeger,
    running: Arc<NoeudXml>,
    candidate: Option<Arc<NoeudXml>>,
    verrou_running: Option<u32>,
    verrou_candidate: Option<u32>,
    confirmation: Option<ConfirmationSimulee>,
    avant_confirmation: Option<Arc<NoeudXml>>,
}

impl MagasinSimule {
    /// Crée un magasin.
    ///
    /// Entrées : le schéma léger, la configuration initiale (élément `<data>`, **partagée**
    /// par `Arc` : elle n'est copiée qu'à la première modification d'un datastore, ce qui
    /// permet à une flotte de partager une seule configuration) et la présence de
    /// `candidate`.
    ///
    /// # Erreurs
    ///
    /// Une [`ErreurRpc`] `bad-element` (type `protocol`) si la racine de `config_initiale`
    /// n'est pas `<data>`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let _m = MagasinSimule::nouveau(SchemaLeger::vide(), None, true).is_ok();
    /// ```
    pub fn nouveau(
        schema: SchemaLeger,
        config_initiale: Option<Arc<NoeudXml>>,
        avec_candidate: bool,
    ) -> Result<MagasinSimule, ErreurRpc> {
        let running = match config_initiale {
            Some(config) if config.nom != "data" => {
                return Err(erreur_protocole(
                    TagErreur::BadElement,
                    &format!(
                        "la configuration initiale doit avoir pour racine <data>, pas <{}>",
                        config.nom
                    ),
                ));
            }
            Some(config) => config,
            None => Arc::new(donnees_vides()),
        };
        Ok(MagasinSimule {
            schema,
            candidate: avec_candidate.then(|| Arc::clone(&running)),
            running,
            verrou_running: None,
            verrou_candidate: None,
            confirmation: None,
            avant_confirmation: None,
        })
    }

    /// Lit un datastore (`<get-config>`), avec un filtre facultatif.
    ///
    /// Sortie : l'élément `<data>`.
    ///
    /// # Erreurs
    ///
    /// Une [`ErreurRpc`] `operation-not-supported` si le datastore est absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let Ok(m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, false) else { return };
    /// assert!(m.lire(Datastore::Running, None).is_ok());
    /// ```
    pub fn lire(
        &self,
        ds: Datastore,
        filtre: Option<&FiltreSousArbre>,
    ) -> Result<NoeudXml, ErreurRpc> {
        let donnees = self.donnees(ds).ok_or_else(ds_absent)?;
        Ok(match filtre {
            Some(f) => f.appliquer(donnees),
            None => (**donnees).clone(),
        })
    }

    /// Applique un `<edit-config>` (RFC 6241 §7.2) ; `config` est l'élément `<config>`.
    ///
    /// L'opération par défaut s'applique à chaque élément sans attribut `operation`
    /// (attribut dans l'espace de noms de base NETCONF) ; les éléments des listes sont
    /// identifiés par les clés du schéma léger. `create` sur une donnée existante donne
    /// `data-exists` ; `delete` sur une donnée absente donne `data-missing` ; `remove` sur
    /// une donnée absente réussit. Une écriture alors qu'une autre session tient le verrou
    /// donne `in-use`. Une racine qui n'est pas `<config>` donne `bad-element`.
    ///
    /// Options d'erreur : `StopOnError` s'arrête à la première erreur et **garde** les
    /// modifications déjà faites ; `ContinueOnError` applique le reste et renvoie toutes
    /// les erreurs ; `RollbackOnError` ne modifie rien dès qu'une erreur survient.
    ///
    /// # Erreurs
    ///
    /// La liste (non vide) des [`ErreurRpc`] rencontrées ; `operation-not-supported` si le
    /// datastore est absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{
    ///     Datastore, MagasinSimule, NoeudXml, OperationDefaut, OptionErreur, SchemaLeger,
    /// };
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, false) else { return };
    /// let config = NoeudXml::element(None, "config");
    /// let r = m.editer(
    ///     1,
    ///     Datastore::Running,
    ///     &config,
    ///     OperationDefaut::Merge,
    ///     OptionErreur::StopOnError,
    /// );
    /// assert!(r.is_ok());
    /// ```
    pub fn editer(
        &mut self,
        session: u32,
        ds: Datastore,
        config: &NoeudXml,
        defaut: OperationDefaut,
        option: OptionErreur,
    ) -> Result<(), Vec<ErreurRpc>> {
        if self.donnees(ds).is_none() {
            return Err(vec![ds_absent()]);
        }
        if config.nom != "config" {
            return Err(vec![erreur_protocole(
                TagErreur::BadElement,
                &format!("la racine doit être <config>, pas <{}>", config.nom),
            )]);
        }
        self.verifier_ecriture(ds, session).map_err(|e| vec![e])?;
        let Some(actuel) = self.donnees(ds) else {
            return Err(vec![ds_absent()]);
        };
        let mut copie: NoeudXml = (**actuel).clone();
        if defaut == OperationDefaut::Replace {
            copie.enfants.clear();
            copie.texte = None;
        }
        let mut moteur = Moteur {
            schema: &self.schema,
            option,
            erreurs: Vec::new(),
            arret: false,
            chemin_texte: Vec::new(),
        };
        let operation = match defaut {
            OperationDefaut::Merge => OpEff::Merge,
            OperationDefaut::Replace => OpEff::Replace,
            OperationDefaut::Aucune => OpEff::Aucune,
        };
        moteur.appliquer_liste(
            &mut copie.enfants,
            &config.enfants,
            &mut Vec::new(),
            operation,
        );
        let erreurs = moteur.erreurs;
        if (erreurs.is_empty() || option != OptionErreur::RollbackOnError)
            && let Some(cible) = self.donnees_mut(ds)
            && **cible != copie
        {
            *cible = Arc::new(copie);
        }
        if erreurs.is_empty() {
            Ok(())
        } else {
            Err(erreurs)
        }
    }

    /// Applique un `<copy-config>` (RFC 6241 §7.3).
    ///
    /// Avec `SourceCopie::Config`, l'élément est un `<config>`.
    ///
    /// # Erreurs
    ///
    /// `invalid-value` si la source et la cible sont le même datastore ; `in-use` si un
    /// verrou d'une autre session s'y oppose ; `operation-not-supported` si un datastore
    /// est absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger, SourceCopie};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// let r = m.copier(1, Datastore::Running, SourceCopie::Datastore(Datastore::Candidate));
    /// assert!(r.is_ok());
    /// ```
    pub fn copier(
        &mut self,
        session: u32,
        cible: Datastore,
        source: SourceCopie,
    ) -> Result<(), ErreurRpc> {
        if self.donnees(cible).is_none() {
            return Err(ds_absent());
        }
        let nouvelles = match source {
            SourceCopie::Datastore(origine) => {
                let donnees = self.donnees(origine).ok_or_else(ds_absent)?;
                if origine == cible {
                    return Err(erreur_protocole(
                        TagErreur::InvalidValue,
                        "la source et la cible de <copy-config> sont le même datastore",
                    ));
                }
                Arc::clone(donnees)
            }
            SourceCopie::Config(config) => {
                if config.nom != "config" {
                    return Err(erreur_protocole(
                        TagErreur::BadElement,
                        &format!("la racine doit être <config>, pas <{}>", config.nom),
                    ));
                }
                let mut donnees = donnees_vides();
                donnees.enfants = config.enfants.iter().map(nettoyer).collect();
                Arc::new(donnees)
            }
        };
        self.verifier_ecriture(cible, session)?;
        if let Some(emplacement) = self.donnees_mut(cible) {
            *emplacement = nouvelles;
        }
        Ok(())
    }

    /// Applique un `<delete-config>` (RFC 6241 §7.4).
    ///
    /// # Erreurs
    ///
    /// Une [`ErreurRpc`] si le datastore est `running` (`operation-not-supported`) ou
    /// verrouillé par une autre session (`in-use`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// assert!(m.supprimer(1, Datastore::Running).is_err());
    /// ```
    pub fn supprimer(&mut self, session: u32, ds: Datastore) -> Result<(), ErreurRpc> {
        if self.donnees(ds).is_none() {
            return Err(ds_absent());
        }
        if ds == Datastore::Running {
            return Err(erreur_protocole(
                TagErreur::OperationNotSupported,
                "le datastore running ne peut pas être supprimé",
            ));
        }
        self.verifier_ecriture(ds, session)?;
        if let Some(emplacement) = self.donnees_mut(ds) {
            *emplacement = Arc::new(donnees_vides());
        }
        Ok(())
    }

    /// Valide `candidate` dans `running` (`<commit>`, RFC 6241 §8.3.4.1).
    ///
    /// # Erreurs
    ///
    /// `operation-not-supported` sans `candidate` ; `in-use` si `running` est verrouillé
    /// par une autre session.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// assert!(m.valider_candidate(1).is_ok());
    /// ```
    pub fn valider_candidate(&mut self, session: u32) -> Result<(), ErreurRpc> {
        let Some(candidate) = self.candidate.clone() else {
            return Err(ds_absent());
        };
        self.verifier_ecriture(Datastore::Running, session)?;
        self.verifier_ecriture(Datastore::Candidate, session)?;
        self.valider_donnees(&candidate)?;
        self.running = candidate;
        Ok(())
    }

    /// Remet `candidate` à l'état de `running` (`<discard-changes>`, RFC 6241 §8.3.4.2).
    ///
    /// Sans `candidate`, ne fait rien.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// m.abandonner_candidate(1);
    /// ```
    pub fn abandonner_candidate(&mut self, _session: u32) {
        if self.candidate.is_some() {
            self.candidate = Some(Arc::clone(&self.running));
        }
    }

    /// Indique si le magasin possède un datastore `candidate`.
    ///
    /// Sert au processeur NETCONF pour annoncer (ou non) `:candidate`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// assert!(m.possede_candidate());
    /// ```
    pub fn possede_candidate(&self) -> bool {
        self.candidate.is_some()
    }

    /// Indique si `candidate` diffère de `running` (toujours `false` sans `candidate`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// assert!(!m.candidate_modifiee());
    /// ```
    pub fn candidate_modifiee(&self) -> bool {
        self.candidate
            .as_ref()
            .is_some_and(|c| !Arc::ptr_eq(c, &self.running) && **c != *self.running)
    }

    /// Prend le verrou d'un datastore (`<lock>`, RFC 6241 §7.5).
    ///
    /// # Erreurs
    ///
    /// - `lock-denied`, avec l'identifiant de session du détenteur dans `info` (élément
    ///   `session-id`), si le verrou est déjà tenu ;
    /// - `operation-failed` si la cible est `candidate` et qu'elle contient des changements
    ///   non validés (RFC 6241 §7.5, deuxième condition de refus) ;
    /// - `operation-not-supported` si le datastore est absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, false) else { return };
    /// assert!(m.verrouiller(Datastore::Running, 1).is_ok());
    /// ```
    pub fn verrouiller(&mut self, ds: Datastore, session: u32) -> Result<(), ErreurRpc> {
        if self.donnees(ds).is_none() {
            return Err(ds_absent());
        }
        if let Some(detenteur) = self.detenteur_verrou(ds) {
            let mut erreur = erreur_protocole(
                TagErreur::LockDenied,
                &format!("verrou déjà tenu par la session {detenteur}"),
            );
            erreur.info.push(
                NoeudXml::element(Some(NS_NETCONF_BASE), "session-id")
                    .avec_texte(&detenteur.to_string()),
            );
            return Err(erreur);
        }
        if ds == Datastore::Candidate && self.candidate_modifiee() {
            return Err(erreur_protocole(
                TagErreur::OperationFailed,
                "candidate contient des changements non validés",
            ));
        }
        *self.verrou_mut(ds) = Some(session);
        Ok(())
    }

    /// Rend le verrou d'un datastore (`<unlock>`, RFC 6241 §7.6).
    ///
    /// Rendre le verrou de `candidate` **abandonne** ses changements (RFC 6241 §8.3.5.2).
    ///
    /// # Erreurs
    ///
    /// Une [`ErreurRpc`] si la session ne tient pas ce verrou (`operation-failed`) ;
    /// `operation-not-supported` si le datastore est absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, false) else { return };
    /// assert!(m.deverrouiller(Datastore::Running, 1).is_err());
    /// ```
    pub fn deverrouiller(&mut self, ds: Datastore, session: u32) -> Result<(), ErreurRpc> {
        if self.donnees(ds).is_none() {
            return Err(ds_absent());
        }
        if self.detenteur_verrou(ds) != Some(session) {
            return Err(erreur_protocole(
                TagErreur::OperationFailed,
                "la session ne tient pas le verrou de ce datastore",
            ));
        }
        *self.verrou_mut(ds) = None;
        if ds == Datastore::Candidate {
            self.abandonner_candidate(session);
        }
        Ok(())
    }

    /// Session qui tient le verrou du datastore, s'il y en a une (`None` aussi si absent).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let Ok(m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, false) else { return };
    /// assert_eq!(m.detenteur_verrou(Datastore::Running), None);
    /// ```
    pub fn detenteur_verrou(&self, ds: Datastore) -> Option<u32> {
        match ds {
            Datastore::Running => self.verrou_running,
            Datastore::Candidate if self.candidate.is_some() => self.verrou_candidate,
            Datastore::Candidate => None,
        }
    }

    /// Fin de session : libère ses verrous et abandonne les changements de `candidate`
    /// si cette session tenait le verrou de `candidate`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// m.liberer_session(1);
    /// ```
    pub fn liberer_session(&mut self, session: u32) {
        if self.verrou_running == Some(session) {
            self.verrou_running = None;
        }
        if self.verrou_candidate == Some(session) {
            self.verrou_candidate = None;
            self.abandonner_candidate(session);
        }
    }

    /// Copie complète d'un datastore (élément `<data>`), sans filtre. Datastore absent :
    /// `<data/>` vide.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let Ok(m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, false) else { return };
    /// let _donnees = m.instantane(Datastore::Running);
    /// ```
    pub fn instantane(&self, ds: Datastore) -> NoeudXml {
        self.donnees(ds)
            .map_or_else(donnees_vides, |d| (**d).clone())
    }

    /// Nombre de lignes de `serialiser_indente` du datastore (voir
    /// [`NoeudXml::serialiser_indente`]). Datastore absent : 0.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let Ok(m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, false) else { return };
    /// let _n = m.nombre_lignes(Datastore::Running);
    /// ```
    pub fn nombre_lignes(&self, ds: Datastore) -> usize {
        self.donnees(ds).map_or(0, |d| compter_lignes(d))
    }

    /// Remplace le contenu d'un datastore. Faux (sans effet) si le datastore est absent ou
    /// si la racine n'est pas `<data>`.
    pub(crate) fn remplacer_donnees(&mut self, ds: Datastore, donnees: NoeudXml) -> bool {
        if donnees.nom != "data" {
            return false;
        }
        match self.donnees_mut(ds) {
            Some(emplacement) => {
                *emplacement = Arc::new(donnees);
                true
            }
            None => false,
        }
    }

    fn donnees(&self, ds: Datastore) -> Option<&Arc<NoeudXml>> {
        match ds {
            Datastore::Running => Some(&self.running),
            Datastore::Candidate => self.candidate.as_ref(),
        }
    }

    fn donnees_mut(&mut self, ds: Datastore) -> Option<&mut Arc<NoeudXml>> {
        match ds {
            Datastore::Running => Some(&mut self.running),
            Datastore::Candidate => self.candidate.as_mut(),
        }
    }

    fn verrou_mut(&mut self, ds: Datastore) -> &mut Option<u32> {
        match ds {
            Datastore::Running => &mut self.verrou_running,
            Datastore::Candidate => &mut self.verrou_candidate,
        }
    }

    /// Refuse l'écriture (`in-use`) si une autre session tient le verrou du datastore.
    fn verifier_ecriture(&self, ds: Datastore, session: u32) -> Result<(), ErreurRpc> {
        match self.detenteur_verrou(ds) {
            Some(detenteur) if detenteur != session => Err(erreur_protocole(
                TagErreur::InUse,
                &format!("datastore verrouillé par la session {detenteur}"),
            )),
            _ => Ok(()),
        }
    }

    fn valider_donnees(&self, donnees: &NoeudXml) -> Result<(), ErreurRpc> {
        if donnees.nom != "data" {
            return Err(erreur_protocole(
                TagErreur::BadElement,
                "la racine de configuration doit être <data>",
            ));
        }
        fn parcourir(
            schema: &SchemaLeger,
            noeud: &NoeudXml,
            chemin: &mut Vec<(Option<String>, String)>,
        ) -> Result<(), ErreurRpc> {
            chemin.push((noeud.espace_noms.clone(), noeud.nom.clone()));
            let chemin_leger = CheminLeger {
                segments: chemin.clone(),
            };
            if let Some(cles) = schema.cles_de(&chemin_leger) {
                for cle in cles {
                    if !noeud
                        .enfants
                        .iter()
                        .any(|e| e.nom == *cle && e.texte.is_some())
                    {
                        return Err(erreur_protocole(
                            TagErreur::MissingElement,
                            &format!("clé « {cle} » absente de l'entrée <{}>", noeud.nom),
                        ));
                    }
                }
            }
            for enfant in &noeud.enfants {
                parcourir(schema, enfant, chemin)?;
            }
            chemin.pop();
            Ok(())
        }
        let mut chemin = Vec::new();
        for enfant in &donnees.enfants {
            parcourir(&self.schema, enfant, &mut chemin)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Erreurs et utilitaires internes
// ---------------------------------------------------------------------------

/// Erreur `protocol` de sévérité `error`.
pub(crate) fn erreur_protocole(tag: TagErreur, message: &str) -> ErreurRpc {
    ErreurRpc {
        type_erreur: TypeErreur::Protocol,
        tag,
        severite: Severite::Error,
        app_tag: None,
        chemin: None,
        message: Some(message.to_string()),
        info: Vec::new(),
    }
}

fn erreur_application(tag: TagErreur, message: &str, chemin: Option<String>) -> ErreurRpc {
    ErreurRpc {
        type_erreur: TypeErreur::Application,
        tag,
        severite: Severite::Error,
        app_tag: None,
        chemin,
        message: Some(message.to_string()),
        info: Vec::new(),
    }
}

/// Erreur d'un datastore absent.
fn ds_absent() -> ErreurRpc {
    erreur_protocole(
        TagErreur::OperationNotSupported,
        "datastore non disponible sur cet équipement",
    )
}

/// Élément `<data/>` vide, dans l'espace de noms de base.
fn donnees_vides() -> NoeudXml {
    NoeudXml::element(Some(NS_NETCONF_BASE), "data")
}

/// Nombre de lignes de `serialiser_indente`, sans construire le texte.
fn compter_lignes(noeud: &NoeudXml) -> usize {
    if noeud.enfants.is_empty() {
        1
    } else {
        2 + noeud.enfants.iter().map(compter_lignes).sum::<usize>()
    }
}

/// Copie d'un arbre sans les attributs `operation` de l'espace de noms de base.
fn nettoyer(noeud: &NoeudXml) -> NoeudXml {
    let mut copie = noeud.clone();
    retirer_operations(&mut copie);
    copie
}

fn retirer_operations(noeud: &mut NoeudXml) {
    noeud.attributs.retain(|a| !est_attribut_operation(a));
    for enfant in &mut noeud.enfants {
        retirer_operations(enfant);
    }
}

fn est_attribut_operation(a: &AttributXml) -> bool {
    a.nom == "operation" && a.espace_noms.as_deref() == Some(NS_NETCONF_BASE)
}

// ---------------------------------------------------------------------------
// Moteur de `edit-config`
// ---------------------------------------------------------------------------

/// Opération effective d'un élément (explicite, héritée ou par défaut).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpEff {
    Merge,
    Replace,
    Create,
    Delete,
    Remove,
    Aucune,
}

/// Ce qui identifie une entrée parmi ses frères.
enum Identite {
    /// Conteneur ou feuille : le premier frère de même nom.
    Unique,
    /// Entrée de liste : valeurs des clés (nom local, texte).
    Cles(Vec<(String, Option<String>)>),
    /// Entrée de liste de feuilles : son texte.
    Valeur(Option<String>),
}

struct Moteur<'a> {
    schema: &'a SchemaLeger,
    option: OptionErreur,
    erreurs: Vec<ErreurRpc>,
    arret: bool,
    chemin_texte: Vec<String>,
}

impl Moteur<'_> {
    fn signaler(&mut self, erreur: ErreurRpc) {
        self.erreurs.push(erreur);
        if self.option != OptionErreur::ContinueOnError {
            self.arret = true;
        }
    }

    fn chemin_courant(&self) -> String {
        format!("/{}", self.chemin_texte.join("/"))
    }

    fn appliquer_liste(
        &mut self,
        cible: &mut Vec<NoeudXml>,
        elements: &[NoeudXml],
        chemin: &mut Vec<(Option<String>, String)>,
        heritee: OpEff,
    ) {
        for element in elements {
            if self.arret {
                return;
            }
            self.appliquer_un(cible, element, chemin, heritee);
        }
    }

    fn operation_de(&mut self, element: &NoeudXml, heritee: OpEff) -> Option<OpEff> {
        let Some(attribut) = element.attributs.iter().find(|a| est_attribut_operation(a)) else {
            return Some(heritee);
        };
        match attribut.valeur.as_str() {
            "merge" => Some(OpEff::Merge),
            "replace" => Some(OpEff::Replace),
            "create" => Some(OpEff::Create),
            "delete" => Some(OpEff::Delete),
            "remove" => Some(OpEff::Remove),
            autre => {
                let mut erreur = erreur_protocole(
                    TagErreur::BadAttribute,
                    &format!("valeur d'attribut operation inconnue : {autre}"),
                );
                erreur.chemin = Some(self.chemin_courant());
                self.signaler(erreur);
                None
            }
        }
    }

    fn identite_de(
        &self,
        chemin: &[(Option<String>, String)],
        element: &NoeudXml,
    ) -> Result<Identite, ErreurRpc> {
        let chemin_leger = CheminLeger {
            segments: chemin.to_vec(),
        };
        if let Some(cles) = self.schema.cles_de(&chemin_leger) {
            let mut valeurs = Vec::new();
            for cle in cles {
                let Some(feuille) = element.enfants.iter().find(|e| e.nom == *cle) else {
                    return Err(erreur_application(
                        TagErreur::MissingElement,
                        &format!("clé « {cle} » absente de l'entrée de liste"),
                        Some(self.chemin_courant()),
                    ));
                };
                valeurs.push((cle.clone(), feuille.texte.clone()));
            }
            Ok(Identite::Cles(valeurs))
        } else if self.schema.est_liste_feuilles(&chemin_leger) {
            Ok(Identite::Valeur(element.texte.clone()))
        } else {
            Ok(Identite::Unique)
        }
    }

    fn appliquer_un(
        &mut self,
        cible: &mut Vec<NoeudXml>,
        element: &NoeudXml,
        chemin: &mut Vec<(Option<String>, String)>,
        heritee: OpEff,
    ) {
        chemin.push((element.espace_noms.clone(), element.nom.clone()));
        self.chemin_texte.push(element.nom.clone());
        self.appliquer_au_niveau(cible, element, chemin, heritee);
        self.chemin_texte.pop();
        chemin.pop();
    }

    fn appliquer_au_niveau(
        &mut self,
        cible: &mut Vec<NoeudXml>,
        element: &NoeudXml,
        chemin: &mut Vec<(Option<String>, String)>,
        heritee: OpEff,
    ) {
        let Some(operation) = self.operation_de(element, heritee) else {
            return;
        };
        let identite = match self.identite_de(chemin, element) {
            Ok(identite) => identite,
            Err(erreur) => {
                self.signaler(erreur);
                return;
            }
        };
        if let Identite::Cles(cles) = &identite
            && let Some(dernier) = self.chemin_texte.last_mut()
        {
            for (cle, valeur) in cles {
                dernier.push_str(&format!("[{cle}='{}']", valeur.as_deref().unwrap_or("")));
            }
        }
        let position = cible.iter().position(|t| correspond(t, element, &identite));
        match (operation, position) {
            (OpEff::Create, Some(_)) => self.signaler(erreur_application(
                TagErreur::DataExists,
                "la donnée existe déjà",
                Some(self.chemin_courant()),
            )),
            (OpEff::Create | OpEff::Merge | OpEff::Replace, None) => cible.push(nettoyer(element)),
            (OpEff::Replace, Some(i)) => {
                if let Some(emplacement) = cible.get_mut(i) {
                    *emplacement = nettoyer(element);
                }
            }
            (OpEff::Merge, Some(i)) => {
                if let Some(existant) = cible.get_mut(i) {
                    if element.enfants.is_empty() {
                        if element.texte.is_some() {
                            existant.texte = element.texte.clone();
                        }
                    } else {
                        let mut enfants = std::mem::take(&mut existant.enfants);
                        self.appliquer_liste(&mut enfants, &element.enfants, chemin, operation);
                        existant.enfants = enfants;
                    }
                }
            }
            (OpEff::Delete, None) | (OpEff::Aucune, None) => self.signaler(erreur_application(
                TagErreur::DataMissing,
                "la donnée n'existe pas",
                Some(self.chemin_courant()),
            )),
            (OpEff::Delete | OpEff::Remove, Some(i)) => {
                cible.remove(i);
            }
            (OpEff::Remove, None) => {}
            (OpEff::Aucune, Some(i)) => {
                if let Some(existant) = cible.get_mut(i) {
                    let mut enfants = std::mem::take(&mut existant.enfants);
                    self.appliquer_liste(&mut enfants, &element.enfants, chemin, operation);
                    existant.enfants = enfants;
                }
            }
        }
    }
}

/// Le frère `candidat` est-il l'entrée désignée par `element` ?
fn correspond(candidat: &NoeudXml, element: &NoeudXml, identite: &Identite) -> bool {
    if candidat.nom != element.nom || candidat.espace_noms != element.espace_noms {
        return false;
    }
    match identite {
        Identite::Unique => true,
        Identite::Cles(cles) => cles.iter().all(|(cle, valeur)| {
            candidat
                .enfants
                .iter()
                .find(|e| e.nom == *cle)
                .and_then(|e| e.texte.as_deref())
                == valeur.as_deref()
        }),
        Identite::Valeur(valeur) => candidat.texte == *valeur,
    }
}

// ---------------------------------------------------------------------------
// Filtre de sous-arbre : évaluation
// ---------------------------------------------------------------------------

/// Partie d'un élément de données retenue par un filtre.
#[derive(Debug)]
enum Retention {
    /// Tout le sous-arbre.
    Tout,
    /// Certains enfants seulement (indice dans les enfants des données).
    Partiel(Vec<(usize, Retention)>),
}

fn fusionner_retentions(a: Retention, b: Retention) -> Retention {
    match (a, b) {
        (Retention::Tout, _) | (_, Retention::Tout) => Retention::Tout,
        (Retention::Partiel(mut x), Retention::Partiel(y)) => {
            x.extend(y);
            partiel_depuis(x)
        }
    }
}

fn partiel_depuis(paires: Vec<(usize, Retention)>) -> Retention {
    let mut par_indice: BTreeMap<usize, Retention> = BTreeMap::new();
    for (indice, retention) in paires {
        let fusionnee = match par_indice.remove(&indice) {
            Some(existante) => fusionner_retentions(existante, retention),
            None => retention,
        };
        par_indice.insert(indice, fusionnee);
    }
    Retention::Partiel(par_indice.into_iter().collect())
}

fn materialiser(donnees: &NoeudXml, retention: &Retention) -> NoeudXml {
    match retention {
        Retention::Tout => donnees.clone(),
        Retention::Partiel(enfants) => {
            let mut copie = NoeudXml {
                espace_noms: donnees.espace_noms.clone(),
                nom: donnees.nom.clone(),
                attributs: donnees.attributs.clone(),
                enfants: Vec::new(),
                texte: None,
            };
            for (indice, sous) in enfants {
                if let Some(enfant) = donnees.enfants.get(*indice) {
                    copie.enfants.push(materialiser(enfant, sous));
                }
            }
            copie
        }
    }
}

fn texte_de_filtre(noeud: &NoeudXml) -> Option<&str> {
    noeud
        .texte
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

/// Nœud de correspondance de contenu : une feuille avec une valeur.
fn est_contenu(noeud: &NoeudXml) -> bool {
    noeud.enfants.is_empty() && texte_de_filtre(noeud).is_some()
}

fn nom_correspond(filtre: &NoeudXml, donnees: &NoeudXml) -> bool {
    filtre.nom == donnees.nom
        && (filtre.espace_noms.is_none() || filtre.espace_noms == donnees.espace_noms)
}

fn attributs_correspondent(filtre: &NoeudXml, donnees: &NoeudXml) -> bool {
    filtre.attributs.iter().all(|a| {
        donnees
            .attributs
            .iter()
            .any(|b| b.espace_noms == a.espace_noms && b.nom == a.nom && b.valeur == a.valeur)
    })
}

fn contenu_correspond(filtre: &NoeudXml, donnees: &NoeudXml) -> bool {
    nom_correspond(filtre, donnees)
        && attributs_correspondent(filtre, donnees)
        && donnees.texte.as_deref().map(str::trim) == texte_de_filtre(filtre)
}

/// Évalue un nœud du filtre contre un élément de données (RFC 6241 §6.2).
fn evaluer(filtre: &NoeudXml, donnees: &NoeudXml) -> Option<Retention> {
    if !nom_correspond(filtre, donnees) || !attributs_correspondent(filtre, donnees) {
        return None;
    }
    if filtre.enfants.is_empty() {
        return match texte_de_filtre(filtre) {
            Some(_) if !contenu_correspond(filtre, donnees) => None,
            _ => Some(Retention::Tout),
        };
    }
    let (contenus, autres): (Vec<&NoeudXml>, Vec<&NoeudXml>) =
        filtre.enfants.iter().partition(|e| est_contenu(e));
    let mut paires = Vec::new();
    for contenu in &contenus {
        let trouves: Vec<usize> = donnees
            .enfants
            .iter()
            .enumerate()
            .filter(|(_, e)| contenu_correspond(contenu, e))
            .map(|(i, _)| i)
            .collect();
        if trouves.is_empty() {
            return None;
        }
        paires.extend(trouves.into_iter().map(|i| (i, Retention::Tout)));
    }
    if autres.is_empty() {
        return Some(Retention::Tout);
    }
    let mut trouve_autre = false;
    for (i, enfant) in donnees.enfants.iter().enumerate() {
        for autre in &autres {
            if let Some(r) = evaluer(autre, enfant) {
                trouve_autre = true;
                paires.push((i, r));
            }
        }
    }
    trouve_autre.then(|| partiel_depuis(paires))
}

// ---------------------------------------------------------------------------
// Schéma léger : lecture YAML
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct SchemaYaml {
    #[serde(default)]
    listes: Vec<ListeYaml>,
    #[serde(default)]
    listes_feuilles: Vec<String>,
}

#[derive(Deserialize)]
struct ListeYaml {
    chemin: String,
    #[serde(default)]
    cles: Vec<String>,
}

// ---------------------------------------------------------------------------
// Analyse XML
// ---------------------------------------------------------------------------

const NS_XML: &str = "http://www.w3.org/XML/1998/namespace";
const PROFONDEUR_MAX: usize = 512;

fn est_blanc(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn est_debut_nom(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b':' || b >= 0x80
}

/// Remplace les références d'entités et de caractères. Le message d'erreur est un texte.
fn decoder_entites(brut: &str) -> Result<String, String> {
    if !brut.contains('&') {
        return Ok(brut.to_string());
    }
    let mut sortie = String::with_capacity(brut.len());
    let mut reste = brut;
    while let Some(i) = reste.find('&') {
        sortie.push_str(&reste[..i]);
        let apres = &reste[i + 1..];
        let Some(j) = apres.find(';') else {
            return Err("référence d'entité non terminée".to_string());
        };
        let nom = &apres[..j];
        let caractere = match nom {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let numero = nom.strip_prefix('#').and_then(|n| {
                    match n.strip_prefix('x').or_else(|| n.strip_prefix('X')) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok(),
                        None => n.parse::<u32>().ok(),
                    }
                });
                numero
                    .and_then(char::from_u32)
                    .ok_or_else(|| format!("entité inconnue : &{nom};"))?
            }
        };
        sortie.push(caractere);
        reste = &apres[j + 1..];
    }
    sortie.push_str(reste);
    Ok(sortie)
}

struct Cadre {
    qnom: String,
    noeud: NoeudXml,
    declarations: usize,
    texte: String,
}

enum Ouverture {
    Vide(NoeudXml),
    Cadre(Cadre),
}

struct Analyseur<'a> {
    texte: &'a str,
    octets: &'a [u8],
    pos: usize,
    portees: Vec<(String, Option<String>)>,
}

impl<'a> Analyseur<'a> {
    fn nouveau(texte: &'a str) -> Analyseur<'a> {
        Analyseur {
            texte,
            octets: texte.as_bytes(),
            pos: 0,
            portees: Vec::new(),
        }
    }

    fn erreur(&self, pos: usize, message: &str) -> ErreurXml {
        let avant = self.texte.get(..pos).unwrap_or("");
        let ligne = 1 + avant.matches('\n').count();
        let colonne = 1 + avant.rsplit('\n').next().map_or(0, |l| l.chars().count());
        ErreurXml::Syntaxe {
            ligne,
            colonne,
            message: message.to_string(),
        }
    }

    fn courant(&self) -> Option<u8> {
        self.octets.get(self.pos).copied()
    }

    fn commence_par(&self, motif: &str) -> bool {
        self.octets
            .get(self.pos..)
            .is_some_and(|r| r.starts_with(motif.as_bytes()))
    }

    fn debut_element(&self) -> bool {
        self.octets
            .get(self.pos + 1)
            .is_some_and(|b| est_debut_nom(*b))
    }

    fn sauter_blancs(&mut self) {
        while self.courant().is_some_and(est_blanc) {
            self.pos += 1;
        }
    }

    fn sauter_jusqu_a(&mut self, fin: &str, message: &str) -> Result<(), ErreurXml> {
        let debut = self.pos;
        let reste = self.texte.get(self.pos..).unwrap_or("");
        match reste.find(fin) {
            Some(i) => {
                self.pos += i + fin.len();
                Ok(())
            }
            None => Err(self.erreur(debut, message)),
        }
    }

    /// Blancs, instructions de traitement et commentaires (avant et après la racine).
    fn sauter_divers(&mut self) -> Result<(), ErreurXml> {
        loop {
            self.sauter_blancs();
            if self.commence_par("<?") {
                self.pos += 2;
                self.sauter_jusqu_a("?>", "instruction de traitement non terminée")?;
            } else if self.commence_par("<!--") {
                self.pos += 4;
                self.sauter_jusqu_a("-->", "commentaire non terminé")?;
            } else if self.commence_par("<!DOCTYPE") {
                return Err(ErreurXml::DtdInterdite);
            } else {
                return Ok(());
            }
        }
    }

    fn document(&mut self) -> Result<NoeudXml, ErreurXml> {
        self.sauter_divers()?;
        match self.courant() {
            None => return Err(ErreurXml::Vide),
            Some(b'<') if self.debut_element() => {}
            Some(_) => {
                return Err(self.erreur(self.pos, "contenu inattendu hors de l'élément racine"));
            }
        }
        let racine = self.contenu()?;
        self.sauter_divers()?;
        match self.courant() {
            None => Ok(racine),
            Some(b'<') if self.debut_element() => Err(ErreurXml::RacineMultiple),
            Some(_) => Err(self.erreur(self.pos, "contenu inattendu après l'élément racine")),
        }
    }

    fn lire_nom(&mut self) -> Result<String, ErreurXml> {
        let debut = self.pos;
        if !self.courant().is_some_and(est_debut_nom) {
            return Err(self.erreur(debut, "nom XML attendu"));
        }
        while self.courant().is_some_and(|b| {
            !est_blanc(b) && !matches!(b, b'=' | b'>' | b'/' | b'<' | b'"' | b'\'' | b'&')
        }) {
            self.pos += 1;
        }
        Ok(self.texte.get(debut..self.pos).unwrap_or("").to_string())
    }

    fn chercher_prefixe(&self, prefixe: &str) -> Option<String> {
        if prefixe == "xml" {
            return Some(NS_XML.to_string());
        }
        self.portees
            .iter()
            .rev()
            .find(|(p, _)| p == prefixe)
            .and_then(|(_, uri)| uri.clone())
    }

    /// Résout un nom qualifié : (espace de noms, nom local).
    fn resoudre(
        &self,
        qnom: &str,
        est_attribut: bool,
    ) -> Result<(Option<String>, String), ErreurXml> {
        match qnom.split_once(':') {
            Some((prefixe, local)) => match self.chercher_prefixe(prefixe) {
                Some(uri) => Ok((Some(uri), local.to_string())),
                None => Err(ErreurXml::PrefixeInconnu {
                    prefixe: prefixe.to_string(),
                }),
            },
            None if est_attribut => Ok((None, qnom.to_string())),
            None => Ok((self.chercher_prefixe(""), qnom.to_string())),
        }
    }

    fn ouvrir(&mut self) -> Result<Ouverture, ErreurXml> {
        let debut = self.pos;
        self.pos += 1;
        let qnom = self.lire_nom()?;
        let mut bruts: Vec<(String, String)> = Vec::new();
        let auto_ferme = loop {
            self.sauter_blancs();
            match self.courant() {
                None => return Err(self.erreur(debut, "balise non terminée")),
                Some(b'>') => {
                    self.pos += 1;
                    break false;
                }
                Some(b'/') => {
                    if self.commence_par("/>") {
                        self.pos += 2;
                        break true;
                    }
                    return Err(self.erreur(self.pos, "« / » inattendu dans une balise"));
                }
                Some(_) => {
                    let nom = self.lire_nom()?;
                    self.sauter_blancs();
                    if self.courant() != Some(b'=') {
                        return Err(self.erreur(self.pos, "« = » attendu après le nom d'attribut"));
                    }
                    self.pos += 1;
                    self.sauter_blancs();
                    let guillemet = match self.courant() {
                        Some(q @ (b'"' | b'\'')) => q,
                        _ => {
                            return Err(self.erreur(self.pos, "valeur d'attribut sans guillemets"));
                        }
                    };
                    self.pos += 1;
                    let debut_valeur = self.pos;
                    let reste = self.texte.get(self.pos..).unwrap_or("");
                    let Some(fin) = reste.find(char::from(guillemet)) else {
                        return Err(self.erreur(debut, "valeur d'attribut non terminée"));
                    };
                    let brut = reste.get(..fin).unwrap_or("");
                    if brut.contains('<') {
                        return Err(self.erreur(debut_valeur, "« < » interdit dans une valeur"));
                    }
                    self.pos += fin + 1;
                    let valeur = decoder_entites(brut)
                        .map_err(|message| self.erreur(debut_valeur, &message))?;
                    if bruts.iter().any(|(n, _)| *n == nom) {
                        return Err(self.erreur(debut, "attribut en double"));
                    }
                    bruts.push((nom, valeur));
                }
            }
        };
        let mut declarations = 0;
        for (nom, valeur) in &bruts {
            let cible = if nom == "xmlns" {
                Some(String::new())
            } else {
                nom.strip_prefix("xmlns:").map(str::to_string)
            };
            if let Some(prefixe) = cible {
                let uri = (!valeur.is_empty()).then(|| valeur.clone());
                self.portees.push((prefixe, uri));
                declarations += 1;
            }
        }
        let (espace_noms, nom_local) = self.resoudre(&qnom, false)?;
        let mut noeud = NoeudXml {
            espace_noms,
            nom: nom_local,
            attributs: Vec::new(),
            enfants: Vec::new(),
            texte: None,
        };
        for (nom, valeur) in bruts {
            if nom == "xmlns" || nom.starts_with("xmlns:") {
                continue;
            }
            let (espace_noms, local) = self.resoudre(&nom, true)?;
            noeud.attributs.push(AttributXml {
                espace_noms,
                nom: local,
                valeur,
            });
        }
        if auto_ferme {
            self.portees
                .truncate(self.portees.len().saturating_sub(declarations));
            Ok(Ouverture::Vide(noeud))
        } else {
            Ok(Ouverture::Cadre(Cadre {
                qnom,
                noeud,
                declarations,
                texte: String::new(),
            }))
        }
    }

    /// Lit l'élément racine et tout son contenu (à partir de son `<`).
    fn contenu(&mut self) -> Result<NoeudXml, ErreurXml> {
        let mut pile: Vec<Cadre> = Vec::new();
        match self.ouvrir()? {
            Ouverture::Vide(noeud) => return Ok(noeud),
            Ouverture::Cadre(cadre) => pile.push(cadre),
        }
        loop {
            let debut = self.pos;
            if self.courant().is_none() {
                return Err(self.erreur(debut, "fin de document inattendue"));
            }
            if self.commence_par("</") {
                self.pos += 2;
                let reste = self.texte.get(self.pos..).unwrap_or("");
                let Some(fin) = reste.find('>') else {
                    return Err(self.erreur(debut, "balise fermante non terminée"));
                };
                let nom = reste.get(..fin).unwrap_or("").trim();
                let correct = pile.last().is_some_and(|c| c.qnom == nom);
                if !correct {
                    return Err(self.erreur(debut, "balise fermante inattendue"));
                }
                self.pos += fin + 1;
                let Some(cadre) = pile.pop() else {
                    return Err(self.erreur(debut, "balise fermante inattendue"));
                };
                self.portees
                    .truncate(self.portees.len().saturating_sub(cadre.declarations));
                let mut noeud = cadre.noeud;
                noeud.texte = (!cadre.texte.is_empty()).then_some(cadre.texte);
                match pile.last_mut() {
                    Some(parent) => parent.noeud.enfants.push(noeud),
                    None => return Ok(noeud),
                }
            } else if self.commence_par("<!--") {
                self.pos += 4;
                self.sauter_jusqu_a("-->", "commentaire non terminé")?;
            } else if self.commence_par("<![CDATA[") {
                self.pos += 9;
                let reste = self.texte.get(self.pos..).unwrap_or("");
                let Some(fin) = reste.find("]]>") else {
                    return Err(self.erreur(debut, "section CDATA non terminée"));
                };
                let brut = reste.get(..fin).unwrap_or("");
                self.pos += fin + 3;
                if let Some(cadre) = pile.last_mut()
                    && !brut.bytes().all(est_blanc)
                {
                    cadre.texte.push_str(brut);
                }
            } else if self.commence_par("<?") {
                self.pos += 2;
                self.sauter_jusqu_a("?>", "instruction de traitement non terminée")?;
            } else if self.commence_par("<!") {
                return Err(self.erreur(debut, "déclaration inattendue dans un élément"));
            } else if self.courant() == Some(b'<') {
                if !self.debut_element() {
                    return Err(self.erreur(debut, "« < » inattendu"));
                }
                match self.ouvrir()? {
                    Ouverture::Vide(noeud) => {
                        if let Some(parent) = pile.last_mut() {
                            parent.noeud.enfants.push(noeud);
                        }
                    }
                    Ouverture::Cadre(cadre) => {
                        if pile.len() >= PROFONDEUR_MAX {
                            return Err(self.erreur(debut, "éléments trop imbriqués"));
                        }
                        pile.push(cadre);
                    }
                }
            } else {
                let reste = self.texte.get(self.pos..).unwrap_or("");
                let fin = reste.find('<').unwrap_or(reste.len());
                let brut = reste.get(..fin).unwrap_or("");
                self.pos += fin;
                let decode =
                    decoder_entites(brut).map_err(|message| self.erreur(debut, &message))?;
                if let Some(cadre) = pile.last_mut()
                    && !decode.bytes().all(est_blanc)
                {
                    cadre.texte.push_str(&decode);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Sérialisation XML
// ---------------------------------------------------------------------------

fn echapper_texte(texte: &str) -> String {
    let mut sortie = String::with_capacity(texte.len());
    for c in texte.chars() {
        match c {
            '&' => sortie.push_str("&amp;"),
            '<' => sortie.push_str("&lt;"),
            '>' => sortie.push_str("&gt;"),
            '\r' => sortie.push_str("&#13;"),
            '\n' => sortie.push_str("&#10;"),
            autre => sortie.push(autre),
        }
    }
    sortie
}

fn echapper_attribut(texte: &str) -> String {
    let mut sortie = String::with_capacity(texte.len());
    for c in texte.chars() {
        match c {
            '&' => sortie.push_str("&amp;"),
            '<' => sortie.push_str("&lt;"),
            '>' => sortie.push_str("&gt;"),
            '"' => sortie.push_str("&quot;"),
            '\r' => sortie.push_str("&#13;"),
            '\n' => sortie.push_str("&#10;"),
            '\t' => sortie.push_str("&#9;"),
            autre => sortie.push(autre),
        }
    }
    sortie
}

struct Ecrivain {
    sortie: String,
    indente: bool,
    defaut: Option<String>,
    liaisons: Vec<(String, String)>,
    force: Option<(String, String)>,
    compteur: usize,
}

impl Ecrivain {
    fn nouveau(indente: bool, force: Option<(String, String)>) -> Ecrivain {
        Ecrivain {
            sortie: String::new(),
            indente,
            defaut: None,
            liaisons: Vec::new(),
            force,
            compteur: 0,
        }
    }

    fn document(mut self, noeud: &NoeudXml) -> String {
        self.ecrire(noeud, 0);
        self.sortie
    }

    fn prefixe_de(&self, uri: &str) -> Option<String> {
        self.liaisons
            .iter()
            .rev()
            .find(|(_, u)| u == uri)
            .map(|(p, _)| p.clone())
    }

    fn ecrire(&mut self, noeud: &NoeudXml, niveau: usize) {
        let defaut_avant = self.defaut.clone();
        let liaisons_avant = self.liaisons.len();
        let mut declarations = String::new();
        if niveau == 0
            && let Some((prefixe, uri)) = self.force.clone()
        {
            declarations.push_str(&format!(" xmlns:{prefixe}=\"{}\"", echapper_attribut(&uri)));
            self.liaisons.push((prefixe, uri));
        }
        let balise = match noeud.espace_noms.as_deref() {
            Some(uri) => match self.prefixe_de(uri) {
                Some(prefixe) => format!("{prefixe}:{}", noeud.nom),
                None => {
                    if self.defaut.as_deref() != Some(uri) {
                        declarations.push_str(&format!(" xmlns=\"{}\"", echapper_attribut(uri)));
                        self.defaut = Some(uri.to_string());
                    }
                    noeud.nom.clone()
                }
            },
            None => {
                if self.defaut.is_some() {
                    declarations.push_str(" xmlns=\"\"");
                    self.defaut = None;
                }
                noeud.nom.clone()
            }
        };
        let mut attributs = String::new();
        for attribut in &noeud.attributs {
            let nom = match attribut.espace_noms.as_deref() {
                None => attribut.nom.clone(),
                Some(NS_XML) => format!("xml:{}", attribut.nom),
                Some(uri) => {
                    let prefixe = match self.prefixe_de(uri) {
                        Some(p) => p,
                        None => {
                            self.compteur += 1;
                            let p = format!("ns{}", self.compteur);
                            declarations
                                .push_str(&format!(" xmlns:{p}=\"{}\"", echapper_attribut(uri)));
                            self.liaisons.push((p.clone(), uri.to_string()));
                            p
                        }
                    };
                    format!("{prefixe}:{}", attribut.nom)
                }
            };
            attributs.push_str(&format!(
                " {nom}=\"{}\"",
                echapper_attribut(&attribut.valeur)
            ));
        }
        if self.indente {
            if niveau > 0 {
                self.sortie.push('\n');
            }
            self.sortie.push_str(&"  ".repeat(niveau));
        }
        self.sortie
            .push_str(&format!("<{balise}{declarations}{attributs}"));
        if noeud.enfants.is_empty() {
            match &noeud.texte {
                None => self.sortie.push_str("/>"),
                Some(texte) => self
                    .sortie
                    .push_str(&format!(">{}</{balise}>", echapper_texte(texte))),
            }
        } else {
            self.sortie.push('>');
            if let Some(texte) = &noeud.texte {
                self.sortie.push_str(&echapper_texte(texte));
            }
            for enfant in &noeud.enfants {
                self.ecrire(enfant, niveau + 1);
            }
            if self.indente {
                self.sortie.push('\n');
                self.sortie.push_str(&"  ".repeat(niveau));
            }
            self.sortie.push_str(&format!("</{balise}>"));
        }
        self.defaut = defaut_avant;
        self.liaisons.truncate(liaisons_avant);
    }
}

// ================================================================================================
// Extensions J2 du magasin simulé (contrat WP203, corps de WP223) : `candidate` complet, commit
// confirmé 1.1 (`persist`, `persist-id`, `cancel-commit`), `validate`, redémarrage. Les méthodes de
// J1 ne changent pas (`valider_candidate` reste le `commit` simple de J0 ; WP223 lui ajoute le
// contrôle de validité du schéma léger demandé par `commit_refuse_candidate_invalide_running_intact`
// sans changer son résultat pour une `candidate` valide).
// ================================================================================================
impl MagasinSimule {
    /// `<validate><source><candidate/></source></validate>` : contrôle `candidate` contre le schéma
    /// léger (clés de liste présentes, racine `<data>`…) sans rien modifier.
    ///
    /// # Erreurs
    ///
    /// `operation-failed` ou `missing-element` (type `application`) si `candidate` est invalide ;
    /// `operation-not-supported` sans `candidate`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// assert!(m.valider_contenu_candidate().is_ok());
    /// ```
    pub fn valider_contenu_candidate(&self) -> Result<(), ErreurRpc> {
        let candidate = self.candidate.as_ref().ok_or_else(ds_absent)?;
        self.valider_donnees(candidate)
    }

    /// `<commit><confirmed/>[<confirm-timeout>][<persist>]</commit>` : comme `valider_candidate`, et
    /// garde l'état d'**avant** pour le retour. `maintenant` : horloge du simulateur. Un commit confirmé
    /// déjà en attente est **prolongé** (le délai repart, l'état de retour reste le plus ancien :
    /// `RFC6241-8.4.1`, tous les changements des deux commits sont défaits à l'expiration). `delai` :
    /// 600 s par défaut à l'appelant.
    ///
    /// # Erreurs
    ///
    /// Celles de `valider_candidate` (`in-use`, validité) ; `invalid-value` si un `persist` est donné
    /// alors qu'une confirmation sans `persist` est en attente d'une autre session.
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// assert!(m.commit_confirme(1, Duration::from_secs(60), Some("jeton"), None, Duration::ZERO).is_ok());
    /// ```
    pub fn commit_confirme(
        &mut self,
        session: u32,
        delai: std::time::Duration,
        persist: Option<&str>,
        persist_id: Option<&str>,
        maintenant: std::time::Duration,
    ) -> Result<(), ErreurRpc> {
        let premiere_confirmation = self.confirmation.is_none();
        if let Some(attente) = &self.confirmation {
            match (&attente.persist, persist_id) {
                (Some(ancien), Some(recu)) if ancien == recu => {}
                (Some(_), _) => {
                    return Err(erreur_protocole(
                        TagErreur::InvalidValue,
                        "persist-id absent ou incorrect pour prolonger la confirmation",
                    ));
                }
                (None, None) if attente.session == session => {}
                (None, None) => {
                    return Err(erreur_protocole(
                        TagErreur::OperationFailed,
                        "une confirmation sans persist doit rester sur la session d'origine",
                    ));
                }
                (None, Some(_)) => {
                    return Err(erreur_protocole(
                        TagErreur::InvalidValue,
                        "persist-id fourni sans persist en attente",
                    ));
                }
            }
        } else if persist_id.is_some() {
            return Err(erreur_protocole(
                TagErreur::InvalidValue,
                "persist-id fourni sans confirmation en attente",
            ));
        }
        let avant = self
            .avant_confirmation
            .clone()
            .or_else(|| premiere_confirmation.then(|| Arc::clone(&self.running)));
        if let Err(erreur) = self.valider_candidate(session) {
            if premiere_confirmation {
                self.avant_confirmation = None;
            }
            return Err(erreur);
        }
        self.avant_confirmation = avant;
        let jeton = persist
            .map(str::to_string)
            .or_else(|| self.confirmation.as_ref().and_then(|c| c.persist.clone()));
        self.confirmation = Some(ConfirmationSimulee {
            session,
            persist: jeton,
            echeance: maintenant.saturating_add(delai),
        });
        Ok(())
    }

    /// `<commit/>` (`persist_id` `None`) ou `<commit><persist-id>…</persist-id></commit>` : **confirme**
    /// le commit confirmé en attente. Sans `persist` au lancement : même session exigée
    /// (`RFC6241-8.4.1-MUST-2`). Sans commit en attente : un `commit` simple (compatibilité J0).
    ///
    /// # Erreurs
    ///
    /// `invalid-value` (mauvais `persist-id`, la confirmation en attente reste) ; `operation-failed` (autre
    /// session sans `persist`).
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// assert!(m.confirmer(1, Some("jeton"), Duration::ZERO).is_err());
    /// ```
    pub fn confirmer(
        &mut self,
        session: u32,
        persist_id: Option<&str>,
        _maintenant: std::time::Duration,
    ) -> Result<(), ErreurRpc> {
        if let Some(attente) = self.confirmation.clone() {
            self.verifier_identite_confirmation(&attente, session, persist_id)?;
            self.confirmation = None;
            self.avant_confirmation = None;
            Ok(())
        } else {
            if persist_id.is_some() {
                return Err(erreur_protocole(
                    TagErreur::InvalidValue,
                    "persist-id fourni sans confirmation en attente",
                ));
            }
            self.valider_candidate(session)
        }
    }

    /// `<cancel-commit/>` ou `<cancel-commit><persist-id>…</persist-id></cancel-commit>` : retour
    /// **immédiat** à l'état d'avant le commit confirmé (`RFC6241-8.4.4.1`).
    ///
    /// # Erreurs
    ///
    /// `invalid-value` (mauvais `persist-id`, ou aucun commit confirmé en attente) ; sans `persist-id`
    /// depuis une autre session que celle du lancement : `operation-failed`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// assert!(m.annuler_commit(1, None).is_err());
    /// ```
    pub fn annuler_commit(
        &mut self,
        session: u32,
        persist_id: Option<&str>,
    ) -> Result<(), ErreurRpc> {
        let attente = self.confirmation.clone().ok_or_else(|| {
            erreur_protocole(
                TagErreur::InvalidValue,
                "aucun commit confirmé n'est en attente",
            )
        })?;
        self.verifier_identite_confirmation(&attente, session, persist_id)?;
        self.restaurer_confirmation();
        Ok(())
    }

    /// À appeler quand l'horloge avance : si l'échéance du commit confirmé est atteinte
    /// (`echeance <= maintenant`) et que le minuteur n'est pas ignoré, restaure l'état d'avant et rend
    /// `true`.
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// assert!(!m.verifier_expiration(Duration::from_secs(1), false));
    /// ```
    pub fn verifier_expiration(
        &mut self,
        maintenant: std::time::Duration,
        ignorer_minuteur: bool,
    ) -> bool {
        if !ignorer_minuteur
            && self
                .confirmation
                .as_ref()
                .is_some_and(|c| c.echeance <= maintenant)
        {
            self.restaurer_confirmation();
            true
        } else {
            false
        }
    }

    /// Le commit confirmé en attente, s'il y en a un.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// assert!(m.confirmation_en_attente().is_none());
    /// ```
    pub fn confirmation_en_attente(&self) -> Option<&ConfirmationSimulee> {
        self.confirmation.as_ref()
    }

    /// Fin d'une session **avec** retour : `liberer_session` de J1 (verrous, `candidate`) **plus** le
    /// retour à l'état d'avant si la session avait lancé un commit confirmé **sans** `persist`
    /// (`RFC6241-8.4.1-MUST-4`, `kill-session` compris, `RFC6241-7.9-MUST-1`). Avec `persist` : rien.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// m.terminer_session(1);
    /// ```
    pub fn terminer_session(&mut self, session: u32) {
        if self
            .confirmation
            .as_ref()
            .is_some_and(|c| c.session == session && c.persist.is_none())
        {
            self.restaurer_confirmation();
        }
        self.liberer_session(session);
    }

    /// Redémarrage de l'équipement (`RFC6241-8.4.1-MUST-5`) : oublie **tous** les verrous, rend
    /// `candidate` égale à `running` et restaure `running` à l'état d'avant le commit confirmé en
    /// attente (avec ou sans `persist`), puis oublie la confirmation.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// m.redemarrer();
    /// ```
    pub fn redemarrer(&mut self) {
        if self.confirmation.is_some() {
            self.restaurer_confirmation();
        }
        self.verrou_running = None;
        self.verrou_candidate = None;
        if let Some(candidate) = &mut self.candidate {
            *candidate = Arc::clone(&self.running);
        }
    }

    fn verifier_identite_confirmation(
        &self,
        attente: &ConfirmationSimulee,
        session: u32,
        jeton: Option<&str>,
    ) -> Result<(), ErreurRpc> {
        match (&attente.persist, jeton) {
            (Some(attendu), Some(recu)) if attendu == recu => Ok(()),
            (Some(_), _) => Err(erreur_protocole(
                TagErreur::InvalidValue,
                "persist-id absent ou incorrect",
            )),
            (None, None) if attente.session == session => Ok(()),
            (None, None) => Err(erreur_protocole(
                TagErreur::OperationFailed,
                "la confirmation doit venir de la session d'origine",
            )),
            (None, Some(_)) => Err(erreur_protocole(
                TagErreur::InvalidValue,
                "persist-id fourni sans persist",
            )),
        }
    }

    fn restaurer_confirmation(&mut self) {
        if let Some(avant) = self.avant_confirmation.take() {
            self.running = avant;
        }
        self.confirmation = None;
        if let Some(candidate) = &mut self.candidate {
            *candidate = Arc::clone(&self.running);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NS: &str = "urn:test:u";

    fn xml(texte: &str) -> NoeudXml {
        NoeudXml::analyser(texte).unwrap()
    }

    fn syntaxe(texte: &str) -> bool {
        matches!(NoeudXml::analyser(texte), Err(ErreurXml::Syntaxe { .. }))
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn espaces_de_noms_imbriques_et_redefinis() {
        let a = xml("<a xmlns=\"u1\"><b xmlns=\"u2\"><c/></b><d/><e xmlns=\"\"><f/></e></a>");
        assert_eq!(a.enfants[0].espace_noms.as_deref(), Some("u2"));
        assert_eq!(a.enfants[0].enfants[0].espace_noms.as_deref(), Some("u2"));
        assert_eq!(a.enfants[1].espace_noms.as_deref(), Some("u1"));
        assert_eq!(a.enfants[2].espace_noms, None);
        assert_eq!(a.enfants[2].enfants[0].espace_noms, None);
        let p = xml("<p:a xmlns:p=\"u1\"><p:b xmlns:p=\"u2\"/><p:c/></p:a>");
        assert_eq!(p.espace_noms.as_deref(), Some("u1"));
        assert_eq!(p.enfants[0].espace_noms.as_deref(), Some("u2"));
        assert_eq!(p.enfants[1].espace_noms.as_deref(), Some("u1"));
        let attribut = xml("<a xmlns:x=\"u1\"><b xmlns:x=\"u2\" x:k=\"1\"/><c x:k=\"2\"/></a>");
        assert_eq!(
            attribut.enfants[0].attributs[0].espace_noms.as_deref(),
            Some("u2")
        );
        assert_eq!(
            attribut.enfants[1].attributs[0].espace_noms.as_deref(),
            Some("u1")
        );
        let langue = xml("<a xml:lang=\"fr\"/>");
        assert_eq!(langue.attributs[0].espace_noms.as_deref(), Some(NS_XML));
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn serialisation_exacte() {
        let n = NoeudXml::element(Some("urn:x"), "a")
            .avec_enfant(NoeudXml::element(Some("urn:x"), "b").avec_texte("1"));
        assert_eq!(n.serialiser(), "<a xmlns=\"urn:x\"><b>1</b></a>");
        let sans = NoeudXml::element(Some("urn:x"), "a").avec_enfant(NoeudXml::element(None, "b"));
        assert_eq!(sans.serialiser(), "<a xmlns=\"urn:x\"><b xmlns=\"\"/></a>");
        let attribut = NoeudXml::element(None, "a").avec_attribut(Some("urn:y"), "k", "v&\"<");
        assert_eq!(
            attribut.serialiser(),
            "<a xmlns:ns1=\"urn:y\" ns1:k=\"v&amp;&quot;&lt;\"/>"
        );
        let deux = NoeudXml::element(None, "a")
            .avec_attribut(Some("urn:y"), "k", "1")
            .avec_attribut(Some("urn:y"), "l", "2");
        assert_eq!(
            deux.serialiser(),
            "<a xmlns:ns1=\"urn:y\" ns1:k=\"1\" ns1:l=\"2\"/>"
        );
        let langue = NoeudXml::element(None, "a").avec_attribut(Some(NS_XML), "lang", "fr");
        assert_eq!(langue.serialiser(), "<a xml:lang=\"fr\"/>");
        let texte = NoeudXml::element(None, "a").avec_texte("x\ny\r&<>");
        assert_eq!(texte.serialiser(), "<a>x&#10;y&#13;&amp;&lt;&gt;</a>");
        assert_eq!(xml(&texte.serialiser()), texte);
        assert_eq!(NoeudXml::element(None, "a").avec_texte("").texte, None);
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn serialisation_avec_prefixe_et_indentee() {
        let reponse = NoeudXml::element(Some(NS_NETCONF_BASE), "rpc-reply")
            .avec_enfant(NoeudXml::element(Some(NS_NETCONF_BASE), "ok"))
            .avec_enfant(NoeudXml::element(Some("urn:x"), "d"));
        assert_eq!(
            reponse.serialiser_avec_prefixe("nc", NS_NETCONF_BASE),
            format!(
                "<nc:rpc-reply xmlns:nc=\"{NS_NETCONF_BASE}\"><nc:ok/><d xmlns=\"urn:x\"/></nc:rpc-reply>"
            )
        );
        let arbre = NoeudXml::element(None, "a")
            .avec_enfant(NoeudXml::element(None, "b").avec_texte("1"))
            .avec_enfant(NoeudXml::element(None, "c"));
        assert_eq!(arbre.serialiser_indente(), "<a>\n  <b>1</b>\n  <c/>\n</a>");
        let ligne = NoeudXml::element(None, "a").avec_texte("x\ny");
        assert_eq!(ligne.serialiser_indente().lines().count(), 1);
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn positions_des_erreurs_xml() {
        assert!(matches!(
            NoeudXml::analyser("<a>\n  <b></c></a>"),
            Err(ErreurXml::Syntaxe {
                ligne: 2,
                colonne: 6,
                ..
            })
        ));
        assert!(matches!(
            NoeudXml::analyser("<a"),
            Err(ErreurXml::Syntaxe {
                ligne: 1,
                colonne: 1,
                ..
            })
        ));
        let message = NoeudXml::analyser("<a></b>").unwrap_err().to_string();
        assert!(message.contains("ligne 1"), "{message}");
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn entites_et_references() {
        let a = xml("<a>&#65;&#x42;&#X43;&lt;&gt;&amp;&quot;&apos;</a>");
        assert_eq!(a.texte.as_deref(), Some("ABC<>&\"'"));
        for mauvais in [
            "<a>&inconnue;</a>",
            "<a>&amp</a>",
            "<a>&#xZZ;</a>",
            "<a>&#1114112;</a>",
            "<a k=\"&bad;\"/>",
        ] {
            assert!(syntaxe(mauvais), "{mauvais}");
        }
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn cas_limites_de_l_analyse_xml() {
        for mauvais in [
            "<a k=\"1\" k=\"2\"/>",
            "<a k=\"<\"/>",
            "<a><!-- x </a>",
            "<a><![CDATA[x</a>",
            "<a><!x></a>",
            "</a>",
            "<1a/>",
            "texte",
            "<a/>texte",
            "<a></a",
            "<a k=\"1/>",
            "<a / >",
            "<a><?pi</a>",
            "<a><</a>",
            "<?pi",
        ] {
            assert!(syntaxe(mauvais), "{mauvais}");
        }
        assert_eq!(xml("<a><![CDATA[ ]]></a>").texte, None);
        assert_eq!(
            xml("<a>x<!--c-->y<?pi z?></a>").texte.as_deref(),
            Some("xy")
        );
        assert_eq!(xml("<a/><!--c--><?pi?>\n").nom, "a");
        assert_eq!(xml("<a><b/>\n<b/></a>").enfants.len(), 2);
        assert_eq!(
            NoeudXml::analyser("<p:a/>"),
            Err(ErreurXml::PrefixeInconnu {
                prefixe: "p".into()
            })
        );
        assert_eq!(
            NoeudXml::analyser("<a q:k=\"1\"/>"),
            Err(ErreurXml::PrefixeInconnu {
                prefixe: "q".into()
            })
        );
        assert_eq!(
            NoeudXml::analyser("<a/><b/>"),
            Err(ErreurXml::RacineMultiple)
        );
        assert_eq!(
            NoeudXml::analyser("<a/><!DOCTYPE a>"),
            Err(ErreurXml::DtdInterdite)
        );
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn profondeur_limitee() {
        let profond = |n: usize| format!("{}{}", "<a>".repeat(n), "</a>".repeat(n));
        assert!(NoeudXml::analyser(&profond(100)).is_ok());
        assert!(syntaxe(&profond(600)));
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn selecteur_cas_limites() {
        for mauvais in [
            "/a[b='c'd]",
            "/a[]",
            "/a[='x']",
            "/a b",
            "/",
            "/a/",
            "/a[b='c]",
            "/a[b]",
        ] {
            assert!(
                matches!(Selecteur::analyser(mauvais), Err(ErreurXml::Syntaxe { .. })),
                "{mauvais}"
            );
        }
        for (texte, attendue) in [
            ("interfaces", 1),
            ("/", 2),
            ("/a b", 3),
            ("/a[]", 4),
            ("/a[b]", 5),
            ("/a[b=c]", 6),
            ("/a[b='c", 8),
            ("/a[b='c'd]", 9),
        ] {
            assert!(
                matches!(
                    Selecteur::analyser(texte),
                    Err(ErreurXml::Syntaxe { ligne: 1, colonne, .. }) if colonne == attendue
                ),
                "{texte} : {:?}",
                Selecteur::analyser(texte)
            );
        }
        let s = Selecteur::analyser("/a[b='x y']/c").unwrap();
        assert_eq!(
            s.etapes[0].predicat,
            Some(("b".to_string(), "x y".to_string()))
        );
        let arbre = xml("<r><a><b>x y</b><c>1</c></a><a><b>z</b><c>2</c></a></r>");
        let trouves = s.selectionner(&arbre);
        assert_eq!(trouves.len(), 1);
        assert_eq!(trouves[0].texte.as_deref(), Some("1"));
        let tous = Selecteur::analyser("/a/c").unwrap().selectionner(&arbre);
        assert_eq!(tous.len(), 2);
        assert!(
            Selecteur::analyser("/a[b='q']")
                .unwrap()
                .selectionner(&arbre)
                .is_empty()
        );
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn chemin_leger_cas_limites() {
        let c = CheminLeger::analyser("/{http://x/y}a/{urn:z}b/c").unwrap();
        assert_eq!(
            c.segments,
            vec![
                (Some("http://x/y".to_string()), "a".to_string()),
                (Some("urn:z".to_string()), "b".to_string()),
                (None, "c".to_string()),
            ]
        );
        for mauvais in ["/{}a", "/a//b", "/", "/a/", "", "/a{b}"] {
            assert!(
                matches!(
                    CheminLeger::analyser(mauvais),
                    Err(ErreurSchema::Chemin { .. })
                ),
                "{mauvais}"
            );
        }
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn schema_yaml_cas_limites() {
        let vide = SchemaLeger::depuis_yaml("{}").unwrap();
        assert!(vide.listes.is_empty() && vide.listes_feuilles.is_empty());
        let sans_cles = SchemaLeger::depuis_yaml("listes:\n  - chemin: /a\n").unwrap();
        assert_eq!(sans_cles.listes[0].cles.len(), 0);
        assert!(matches!(
            SchemaLeger::depuis_yaml("listes_feuilles:\n  - pas-un-chemin\n"),
            Err(ErreurSchema::Chemin { .. })
        ));
        let message = SchemaLeger::depuis_yaml("listes: [: :")
            .unwrap_err()
            .to_string();
        assert!(message.contains("YAML"), "{message}");
    }

    // exigence: RFC6241-4.3-MUST-1
    #[test]
    fn erreur_rpc_affichage_et_xml() {
        let e = erreur_protocole(TagErreur::InUse, "occupé");
        assert_eq!(e.to_string(), "rpc-error in-use (type protocol) : occupé");
        let sans_message = ErreurRpc {
            message: None,
            ..e.clone()
        };
        assert!(sans_message.to_string().ends_with("sans message"));
        let noms: Vec<String> = e.vers_xml().enfants.iter().map(|n| n.nom.clone()).collect();
        assert_eq!(
            noms,
            ["error-type", "error-tag", "error-severity", "error-message"]
        );
        let avertissement = ErreurRpc {
            severite: Severite::Warning,
            ..e.clone()
        };
        let relue = ErreurRpc::depuis_xml(&avertissement.vers_xml()).unwrap();
        assert_eq!(relue.severite, Severite::Warning);
        let complete = ErreurRpc {
            app_tag: Some("t".into()),
            chemin: Some("/p".into()),
            info: vec![NoeudXml::element(None, "x")],
            ..e
        };
        let noms: Vec<String> = complete
            .vers_xml()
            .enfants
            .iter()
            .map(|n| n.nom.clone())
            .collect();
        assert_eq!(
            noms,
            [
                "error-type",
                "error-tag",
                "error-severity",
                "error-app-tag",
                "error-path",
                "error-message",
                "error-info"
            ]
        );
        assert_eq!(ErreurRpc::depuis_xml(&complete.vers_xml()), Ok(complete));
    }

    // exigence: RFC6241-4.3-MUST-1
    #[test]
    fn erreur_rpc_valeurs_inconnues() {
        let element = |nom: &str, texte: &str| NoeudXml::element(None, nom).avec_texte(texte);
        let base = |severite: &str| {
            NoeudXml::element(None, "rpc-error")
                .avec_enfant(element("error-type", " rpc "))
                .avec_enfant(element("error-tag", "in-use"))
                .avec_enfant(element("error-severity", severite))
        };
        assert_eq!(
            ErreurRpc::depuis_xml(&base("warning")).unwrap().severite,
            Severite::Warning
        );
        assert!(matches!(
            ErreurRpc::depuis_xml(&base("grave")),
            Err(ErreurXml::ChampInvalide { ref champ, .. }) if champ == "error-severity"
        ));
        assert_eq!(TOUS_LES_TAGS.len(), 20);
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn operations_retirees_des_donnees_creees() {
        let mut m = magasin();
        appliquer(
            &mut m,
            "<item><a>1</a><b>x</b><c nc:operation=\"merge\" operation=\"garde\"/></item>",
            OptionErreur::StopOnError,
        )
        .unwrap();
        let data = m.instantane(Datastore::Running);
        let c = data.enfants[0].enfants[0].enfant(Some(NS), "c").unwrap();
        assert_eq!(c.attributs.len(), 1);
        assert_eq!(c.attributs[0].nom, "operation");
        assert_eq!(c.attributs[0].espace_noms, None);
    }

    // comportement du simulateur : une candidate redevenue égale à running n’est plus marquée modifiée (pas d’exigence RFC précise)
    #[test]
    fn candidate_egale_mais_distincte_n_est_pas_modifiee() {
        let mut m = magasin();
        m.editer(
            1,
            Datastore::Candidate,
            &config("<tag>t</tag>"),
            OperationDefaut::Merge,
            OptionErreur::StopOnError,
        )
        .unwrap();
        assert!(m.candidate_modifiee());
        appliquer(&mut m, "<tag>t</tag>", OptionErreur::StopOnError).unwrap();
        assert!(!m.candidate_modifiee());
    }

    // exigence: RFC6241-6.2.5-MUST-1
    #[test]
    fn filtre_feuille_en_tete_et_attribut_etranger() {
        let d = donnees(&format!("<a xmlns=\"{NS}\">1</a><b xmlns=\"{NS}\"/>"));
        let vide = filtre_de(&format!("<a xmlns=\"{NS}\">2</a>")).appliquer(&d);
        assert!(vide.enfants.is_empty());
        let un = filtre_de(&format!("<a xmlns=\"{NS}\">1</a>")).appliquer(&d);
        assert_eq!(un.enfants.len(), 1);
        let f = xml(&format!(
            "<filter xmlns=\"{NS_NETCONF_BASE}\" foo=\"xpath\" xmlns:q=\"urn:q\" q:type=\"xpath\"/>"
        ));
        assert!(FiltreSousArbre::analyser(&f).is_ok());
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn noms_xml_inhabituels() {
        assert!(NoeudXml::analyser("<_a/>").is_ok());
        assert_eq!(xml("<éa>x</éa>").nom, "éa");
        assert!(syntaxe("<-a/>"));
        assert!(syntaxe("<.a/>"));
    }

    fn donnees(contenu: &str) -> NoeudXml {
        xml(&format!(
            "<data xmlns=\"{NS_NETCONF_BASE}\">{contenu}</data>"
        ))
    }

    fn filtre_de(contenu: &str) -> FiltreSousArbre {
        let f = xml(&format!(
            "<filter xmlns=\"{NS_NETCONF_BASE}\" type=\"subtree\">{contenu}</filter>"
        ));
        FiltreSousArbre::analyser(&f).unwrap()
    }

    // exigence: RFC6241-6.2.1-MUST-1
    #[test]
    fn filtre_type_non_gere() {
        let f = xml(&format!(
            "<filter xmlns=\"{NS_NETCONF_BASE}\" type=\"xpath\"/>"
        ));
        let erreur = FiltreSousArbre::analyser(&f).unwrap_err();
        assert_eq!(erreur.tag, TagErreur::OperationNotSupported);
        let sans_type = xml(&format!("<filter xmlns=\"{NS_NETCONF_BASE}\"/>"));
        assert!(FiltreSousArbre::analyser(&sans_type).is_ok());
    }

    // exigence: RFC6241-6.2.5-MUST-2
    #[test]
    fn filtre_contenus_multiples_et_fusion() {
        let d = donnees(&format!(
            "<i xmlns=\"{NS}\"><e><name>e1</name><mtu>1500</mtu><desc>d</desc></e><e><name>e2</name><mtu>9</mtu></e></i>"
        ));
        let et = filtre_de(&format!(
            "<i xmlns=\"{NS}\"><e><name>e1</name><mtu>1500</mtu></e></i>"
        ))
        .appliquer(&d);
        assert_eq!(et.enfants[0].enfants.len(), 1);
        let aucun = filtre_de(&format!(
            "<i xmlns=\"{NS}\"><e><name>e1</name><mtu>2000</mtu></e></i>"
        ))
        .appliquer(&d);
        assert!(aucun.enfants.is_empty());
        // Deux sélections sur la même entrée : fusionnées, l'ordre du document est conservé.
        let union = filtre_de(&format!(
            "<i xmlns=\"{NS}\"><e><name>e1</name><mtu/></e></i><i xmlns=\"{NS}\"><e><name>e1</name><desc/></e></i>"
        ))
        .appliquer(&d);
        assert_eq!(union.enfants.len(), 1);
        let entrees = &union.enfants[0].enfants;
        assert_eq!(entrees.len(), 1);
        let noms: Vec<&str> = entrees[0].enfants.iter().map(|n| n.nom.as_str()).collect();
        assert_eq!(noms, ["name", "mtu", "desc"]);
        // Une sélection qui ne trouve rien ne retient pas le conteneur.
        let rien = filtre_de(&format!("<i xmlns=\"{NS}\"><e><absent/></e></i>")).appliquer(&d);
        assert!(rien.enfants.is_empty());
        // Texte de correspondance avec blancs autour ; feuille du filtre sans enfant.
        let blancs =
            filtre_de(&format!("<i xmlns=\"{NS}\"><e><name>  e2 </name></e></i>")).appliquer(&d);
        assert_eq!(blancs.enfants[0].enfants.len(), 1);
        let feuille =
            filtre_de(&format!("<i xmlns=\"{NS}\"><e><mtu>9</mtu></e></i>")).appliquer(&d);
        assert_eq!(
            feuille.enfants[0].enfants[0].enfants[0].texte.as_deref(),
            Some("e2")
        );
    }

    fn schema_composite() -> SchemaLeger {
        SchemaLeger::depuis_yaml(
            "listes:\n  - chemin: /{urn:test:u}top/{urn:test:u}item\n    cles: [a, b]\nlistes_feuilles:\n  - /{urn:test:u}top/{urn:test:u}tag\n",
        )
        .unwrap()
    }

    fn magasin() -> MagasinSimule {
        MagasinSimule::nouveau(schema_composite(), None, true).unwrap()
    }

    fn config(contenu: &str) -> NoeudXml {
        xml(&format!(
            "<config xmlns=\"{NS_NETCONF_BASE}\" xmlns:nc=\"{NS_NETCONF_BASE}\"><top xmlns=\"{NS}\">{contenu}</top></config>"
        ))
    }

    fn appliquer(
        m: &mut MagasinSimule,
        contenu: &str,
        option: OptionErreur,
    ) -> Result<(), Vec<ErreurRpc>> {
        m.editer(
            1,
            Datastore::Running,
            &config(contenu),
            OperationDefaut::Merge,
            option,
        )
    }

    fn items(m: &MagasinSimule) -> Vec<(String, String, Vec<String>)> {
        let data = m.instantane(Datastore::Running);
        data.enfants
            .iter()
            .flat_map(|top| top.enfants_nommes(Some(NS), "item"))
            .map(|i| {
                let texte = |nom: &str| {
                    i.enfant(Some(NS), nom)
                        .and_then(|n| n.texte.clone())
                        .unwrap_or_default()
                };
                let autres = i
                    .enfants
                    .iter()
                    .filter(|n| n.nom != "a" && n.nom != "b")
                    .map(|n| n.nom.clone())
                    .collect();
                (texte("a"), texte("b"), autres)
            })
            .collect()
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn liste_a_cle_composee() {
        let mut m = magasin();
        appliquer(
            &mut m,
            "<item><a>1</a><b>x</b></item><item><a>1</a><b>y</b></item>",
            OptionErreur::StopOnError,
        )
        .unwrap();
        assert_eq!(items(&m).len(), 2);
        appliquer(
            &mut m,
            "<item><a>1</a><b>x</b><c>z</c></item>",
            OptionErreur::StopOnError,
        )
        .unwrap();
        assert_eq!(
            items(&m),
            vec![
                ("1".to_string(), "x".to_string(), vec!["c".to_string()]),
                ("1".to_string(), "y".to_string(), vec![]),
            ]
        );
        appliquer(
            &mut m,
            "<item nc:operation=\"delete\"><a>1</a><b>y</b></item>",
            OptionErreur::StopOnError,
        )
        .unwrap();
        assert_eq!(items(&m).len(), 1);
        let erreurs = appliquer(
            &mut m,
            "<item nc:operation=\"delete\"><a>9</a><b>8</b></item>",
            OptionErreur::StopOnError,
        )
        .unwrap_err();
        assert_eq!(erreurs[0].tag, TagErreur::DataMissing);
        assert_eq!(erreurs[0].type_erreur, TypeErreur::Application);
        assert_eq!(
            erreurs[0].chemin.as_deref(),
            Some("/top/item[a='9'][b='8']")
        );
        let erreurs =
            appliquer(&mut m, "<item><a>1</a></item>", OptionErreur::StopOnError).unwrap_err();
        assert_eq!(erreurs[0].tag, TagErreur::MissingElement);
        assert_eq!(erreurs[0].chemin.as_deref(), Some("/top/item"));
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn liste_de_feuilles_et_operations_heritees() {
        let mut m = magasin();
        appliquer(
            &mut m,
            "<tag>t1</tag><tag>t2</tag>",
            OptionErreur::StopOnError,
        )
        .unwrap();
        appliquer(
            &mut m,
            "<tag nc:operation=\"delete\">t1</tag><tag nc:operation=\"remove\">t9</tag>",
            OptionErreur::StopOnError,
        )
        .unwrap();
        let data = m.instantane(Datastore::Running);
        let tags: Vec<_> = data.enfants[0]
            .enfants_nommes(Some(NS), "tag")
            .iter()
            .map(|t| t.texte.clone().unwrap())
            .collect();
        assert_eq!(tags, ["t2"]);
        // Un conteneur supprimé en bloc ; un second delete échoue, remove réussit.
        let hors = "<top nc:operation=\"delete\" xmlns=\"urn:test:u\"/>";
        let supprimer = |m: &mut MagasinSimule, op: &str| {
            let c = xml(&format!(
                "<config xmlns=\"{NS_NETCONF_BASE}\" xmlns:nc=\"{NS_NETCONF_BASE}\">{}</config>",
                hors.replace("delete", op)
            ));
            m.editer(
                1,
                Datastore::Running,
                &c,
                OperationDefaut::Merge,
                OptionErreur::StopOnError,
            )
        };
        supprimer(&mut m, "delete").unwrap();
        assert!(m.instantane(Datastore::Running).enfants.is_empty());
        let erreurs = supprimer(&mut m, "delete").unwrap_err();
        assert_eq!(erreurs[0].tag, TagErreur::DataMissing);
        supprimer(&mut m, "remove").unwrap();
        let erreurs = supprimer(&mut m, "bogus").unwrap_err();
        assert_eq!(erreurs[0].tag, TagErreur::BadAttribute);
        assert_eq!(erreurs[0].chemin.as_deref(), Some("/top"));
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn options_d_erreur_comptent_les_erreurs() {
        let mut m = magasin();
        appliquer(
            &mut m,
            "<item><a>1</a><b>x</b></item><item><a>2</a><b>x</b></item>",
            OptionErreur::StopOnError,
        )
        .unwrap();
        let doublons = "<item nc:operation=\"create\"><a>1</a><b>x</b></item><item nc:operation=\"create\"><a>2</a><b>x</b></item>";
        let stop = appliquer(&mut m, doublons, OptionErreur::StopOnError).unwrap_err();
        assert_eq!(stop.len(), 1);
        let suite = appliquer(&mut m, doublons, OptionErreur::ContinueOnError).unwrap_err();
        assert_eq!(suite.len(), 2);
        let retour = appliquer(&mut m, doublons, OptionErreur::RollbackOnError).unwrap_err();
        assert_eq!(retour.len(), 1);
        assert_eq!(items(&m).len(), 2);
    }

    // exigence: RFC6241-7.5-MUST-2
    #[test]
    fn verrous_et_datastores() {
        let mut m = magasin();
        // commit refusé quand candidate est verrouillée par une autre session, accepté pour le détenteur.
        m.verrouiller(Datastore::Candidate, 2).unwrap();
        assert_eq!(m.valider_candidate(1).unwrap_err().tag, TagErreur::InUse);
        m.valider_candidate(2).unwrap();
        // Rendre un verrou deux fois : la seconde est une erreur.
        m.deverrouiller(Datastore::Candidate, 2).unwrap();
        assert_eq!(
            m.deverrouiller(Datastore::Candidate, 2).unwrap_err().tag,
            TagErreur::OperationFailed
        );
        // Copie vers un datastore verrouillé par une autre session.
        m.verrouiller(Datastore::Candidate, 3).unwrap();
        let erreur = m
            .copier(
                1,
                Datastore::Candidate,
                SourceCopie::Datastore(Datastore::Running),
            )
            .unwrap_err();
        assert_eq!(erreur.tag, TagErreur::InUse);
        let mauvaise = m
            .copier(3, Datastore::Candidate, SourceCopie::Config(donnees("")))
            .unwrap_err();
        assert_eq!(mauvaise.tag, TagErreur::BadElement);
        // Une copie de running vers candidate ne laisse aucune différence.
        m.liberer_session(3);
        m.copier(
            1,
            Datastore::Candidate,
            SourceCopie::Datastore(Datastore::Running),
        )
        .unwrap();
        assert!(!m.candidate_modifiee());
        // delete-config de candidate : vide, donc différente de running si running n'est pas vide.
        appliquer(&mut m, "<tag>t</tag>", OptionErreur::StopOnError).unwrap();
        m.supprimer(1, Datastore::Candidate).unwrap();
        assert!(m.instantane(Datastore::Candidate).enfants.is_empty());
        assert!(m.candidate_modifiee());
        // Les verrous de running ne sont pas libérés par la fin d'une autre session.
        m.verrouiller(Datastore::Running, 5).unwrap();
        m.liberer_session(6);
        assert_eq!(m.detenteur_verrou(Datastore::Running), Some(5));
        m.liberer_session(5);
        assert_eq!(m.detenteur_verrou(Datastore::Running), None);
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn remplacement_direct_et_comptage() {
        let mut m = magasin();
        assert_eq!(m.nombre_lignes(Datastore::Running), 1);
        let nouveau = donnees(&format!("<top xmlns=\"{NS}\"><tag>t</tag></top>"));
        assert!(m.remplacer_donnees(Datastore::Running, nouveau.clone()));
        assert_eq!(m.instantane(Datastore::Running), nouveau);
        assert_eq!(m.nombre_lignes(Datastore::Running), 5);
        assert!(!m.remplacer_donnees(Datastore::Running, config("")));
        let mut sans = MagasinSimule::nouveau(SchemaLeger::vide(), None, false).unwrap();
        assert!(!sans.remplacer_donnees(Datastore::Candidate, donnees("")));
        assert!(!sans.candidate_modifiee());
        assert!(
            sans.lire(Datastore::Candidate, Some(&filtre_de("")))
                .is_err()
        );
        sans.abandonner_candidate(1);
        assert!(!sans.possede_candidate());
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn config_initiale_partagee_sans_copie_inutile() {
        let partagee = Arc::new(donnees(&format!("<top xmlns=\"{NS}\"/>")));
        let mut m =
            MagasinSimule::nouveau(SchemaLeger::vide(), Some(Arc::clone(&partagee)), true).unwrap();
        assert!(Arc::ptr_eq(&m.running, &partagee));
        // Une modification sans effet ne détache pas la configuration partagée.
        appliquer(&mut m, "", OptionErreur::StopOnError).unwrap();
        assert!(Arc::ptr_eq(&m.running, &partagee));
        appliquer(&mut m, "<x/>", OptionErreur::StopOnError).unwrap();
        assert!(!Arc::ptr_eq(&m.running, &partagee));
        assert!(!Arc::ptr_eq(m.candidate.as_ref().unwrap(), &m.running));
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[test]
    fn confirmation_conserve_ancienne_config_et_expire() {
        let schema = SchemaLeger::depuis_yaml(&format!(
            "listes:\n  - chemin: /{{{NS}}}top/{{{NS}}}item\n    cles: [name]\n"
        ))
        .unwrap();
        let mut m = MagasinSimule::nouveau(
            schema,
            Some(Arc::new(donnees(&format!(
                "<top xmlns=\"{NS}\"><item><name>a</name></item></top>"
            )))),
            true,
        )
        .unwrap();
        let candidate = donnees(&format!(
            "<top xmlns=\"{NS}\"><item><name>b</name></item></top>"
        ));
        assert!(m.remplacer_donnees(Datastore::Candidate, candidate));
        assert!(
            m.commit_confirme(
                9,
                std::time::Duration::from_secs(5),
                Some("jeton"),
                None,
                std::time::Duration::ZERO
            )
            .is_ok()
        );
        assert_eq!(
            m.confirmation_en_attente().map(|c| c.echeance),
            Some(std::time::Duration::from_secs(5))
        );
        assert!(m.verifier_expiration(std::time::Duration::from_secs(5), false));
        assert_eq!(
            m.instantane(Datastore::Running),
            donnees(&format!(
                "<top xmlns=\"{NS}\"><item><name>a</name></item></top>"
            ))
        );
    }
}
