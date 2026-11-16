//! YANG library (RFC 8525 et RFC 7895), jeux de modules et sources de modules (contrat de WP101).
//!
//! Ce module fait le lien entre ce qu'un équipement **annonce** (YANG library, modules du
//! `<hello>`) et le contexte compilé qui sert à lire et écrire sa configuration.
//!
//! # Le jeu de modules
//!
//! Un [`ModuleSet`] est une liste d'[`ModuleEntry`] **triée** par nom, puis par révision
//! (révision absente avant les autres) et **sans doublon**. Invariants, garantis par tous les
//! constructeurs :
//!
//! - deux entrées n'ont jamais le même (nom, révision) ;
//! - au plus une révision `Implemented` par nom (RFC 7950 §5.6.5) : sinon `RevisionConflict` ;
//! - une entrée `ImportOnly` n'a ni fonctionnalité ni déviation (RFC 8525 §3) ;
//! - les listes d'une entrée sont triées et sans doublon ;
//! - **validation** à la construction (`InvalidLibrary` sinon) : nom, fonctionnalités,
//!   déviations et sous-modules sont des identifiants YANG (`[A-Za-z_][A-Za-z0-9_.-]*`, 255 octets
//!   au plus) ; une révision est `AAAA-MM-JJ` ; `Some("")` est **normalisé en `None`** (révision
//!   absente) ; un espace de noms n'est ni vide ni fait d'espaces. Ces règles garantissent que le
//!   texte haché pour l'empreinte est sans ambiguïté.
//!
//! Limites (contrôlées avant tout traitement) : un document XML de YANG library de 64 Mio au plus ;
//! 100 000 entrées au plus ; une capacité de `<hello>` de 4096 octets au plus, 100 000 capacités.
//!
//! # Lecture d'une YANG library
//!
//! Voir [`ModuleSet::from_library_xml`]. Le lecteur refuse toute déclaration
//! `<!DOCTYPE` (aucune entité n'est développée) et ne panique jamais sur un document reçu.

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;

use crate::context::{
    ContextBuilder, YangContext, ModuleDependency, SchemaFingerprint, FormatSource,
    DependencyKind, ModuleFingerprint, MODULE_SIZE_MAX, parse_module, compute_fingerprint,
    identifier_valid, revision_valid,
};
use crate::errors::YangError;

/// Espace de noms de `ietf-yang-library` (le même pour la RFC 8525 et la RFC 7895).
const LIBRARY_SPACE: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-library";
/// Espace de noms de `ietf-datastores`.
const DATASTORES_SPACE: &str = "urn:ietf:params:xml:ns:yang:ietf-datastores";
/// Taille maximale d'un document XML de YANG library : 64 Mio.
const XML_MAX_SIZE: usize = 64 * 1024 * 1024;
/// Nombre maximal d'entrées d'un jeu.
const ENTRIES_MAX: usize = 100_000;
/// Longueur maximale d'une capacité du `<hello>`.
const CAPABILITY_MAX: usize = 4096;
/// Nombre maximal de capacités du `<hello>`.
const CAPABILITIES_MAX: usize = 100_000;
/// Profondeur maximale d'imbrication d'un document XML de YANG library.
const XML_MAX_DEPTH: usize = 64;
/// Nombre maximal d'éléments d'un document XML de YANG library.
const NODES_XML_MAX: usize = 2_000_000;
/// Capacité `yang-library` de la RFC 7895.
const CAPABILITY_YL_10: &str = "urn:ietf:params:netconf:capability:yang-library:1.0";
/// Capacité `yang-library` de la RFC 8525.
const CAPABILITY_YL_11: &str = "urn:ietf:params:netconf:capability:yang-library:1.1";
/// Modules que libyang embarque : un `import` de l'un d'eux n'a pas besoin de texte.
const INTERNAL_MODULES: [&str; 7] = [
    "ietf-yang-metadata",
    "yang",
    "ietf-inet-types",
    "ietf-yang-types",
    "ietf-datastores",
    "ietf-yang-schema-mount",
    "ietf-yang-structure-ext",
];

/// Erreur `InvalidLibrary` avec la raison donnée.
fn invalid(reason: impl Into<String>) -> YangError {
    YangError::InvalidLibrary {
        reason: reason.into(),
    }
}

/// Début d'une valeur reçue, pour les messages d'erreur (jamais le texte entier).
fn extracted(value: &str) -> String {
    value.chars().take(64).collect()
}

/// Rôle d'un module pour le serveur (RFC 8525 `module` / `import-only-module`, RFC 7895
/// `conformance-type`).
///
/// ```
/// use nos_yang::library::Conformance;
/// assert_ne!(Conformance::Implemented, Conformance::ImportOnly);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Conformance {
    /// Le serveur implémente le module (`implement`).
    Implemented,
    /// Le module n'est qu'importé (`import`, `import-only-module`) : types, groupings...
    ImportOnly,
}

/// Format d'une YANG library lue ou produite.
///
/// ```
/// use nos_yang::library::LibraryFormat;
/// assert_ne!(LibraryFormat::Rfc8525, LibraryFormat::Rfc7895);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LibraryFormat {
    /// `ietf-yang-library` de la RFC 8525 (`yang-library`, `content-id`).
    Rfc8525,
    /// Ancienne bibliothèque de la RFC 7895 (`modules-state`, `module-set-id`), utilisée par SR OS.
    Rfc7895,
}

/// Un module d'un jeu.
///
/// ```
/// use nos_yang::library::{Conformance, ModuleEntry};
/// let e = ModuleEntry::new_value("ex-biblio", Some("2024-04-01"), Conformance::Implemented);
/// assert!(e.features.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleEntry {
    /// Nom du module.
    pub name: String,
    /// Révision (`AAAA-MM-JJ`) ; `None` si l'annonce n'en donne pas (YANG library : chaîne vide).
    pub revision: Option<String>,
    /// Espace de noms XML ; `None` quand la source ne le donne pas (modules du `<hello>` : c'est
    /// alors l'URI de la capacité qui le donne, voir `from_capabilities`).
    pub namespace: Option<String>,
    /// Implémenté ou importé seulement.
    pub conformance: Conformance,
    /// Fonctionnalités actives, triées. Vide pour `ImportOnly`.
    pub features: Vec<String>,
    /// Noms des modules de déviation, triés. Vide pour `ImportOnly`.
    pub deviations: Vec<String>,
    /// Sous-modules `(name, révision)`, triés.
    pub sub_modules: Vec<(String, Option<String>)>,
    /// Emplacements où l'on peut obtenir le texte (`location` de la RFC 8525, `schema` de la
    /// RFC 7895), triés.
    pub locations: Vec<String>,
}

impl ModuleEntry {
    /// Entrée sans fonctionnalité, déviation, sous-module ni emplacement, et sans espace de noms.
    ///
    /// ```
    /// use nos_yang::library::{Conformance, ModuleEntry};
    /// let e = ModuleEntry::new_value("m", None, Conformance::ImportOnly);
    /// assert_eq!(e.revision, None);
    /// ```
    pub fn new_value(name: &str, revision: Option<&str>, conformance: Conformance) -> ModuleEntry {
        ModuleEntry {
            name: name.to_owned(),
            revision: revision.map(str::to_owned),
            namespace: None,
            conformance,
            features: Vec::new(),
            deviations: Vec::new(),
            sub_modules: Vec::new(),
            locations: Vec::new(),
        }
    }
}

/// Jeu de modules d'un équipement (ou d'un contexte), avec l'identifiant de contenu annoncé.
///
/// `PartialEq` compare **tout** : entrées, identifiant et format.
///
/// ```no_run
/// use nos_yang::library::ModuleSet;
/// # fn main() -> Result<(), nos_yang::errors::YangError> {
/// # let xml: Vec<u8> = Vec::new();
/// let set = ModuleSet::from_library_xml(&xml, "ietf-datastores:running")?;
/// for e in set.entries() { println!("{} {:?}", e.name, e.conformance); }
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModuleSet {
    entries: Vec<ModuleEntry>,
    identifier_content: Option<String>,
    format_source: Option<LibraryFormat>,
}

impl ModuleSet {
    /// Construit un jeu à partir d'entrées en ordre quelconque : trie, normalise les listes de
    /// chaque entrée (tri, sans doublon) et vérifie les invariants du module. `format_source` et
    /// `identifier_content` du jeu rendu valent `None`.
    ///
    /// Validation et normalisation : voir la documentation du module (`Some("")` devient `None`).
    ///
    /// Erreurs : `RevisionConflict` (deux révisions implémentées d'un nom), `InvalidLibrary`
    /// (même (nom, révision) deux fois, ou `ImportOnly` avec fonctionnalités ou déviations,
    /// ou identifiant, révision ou espace de noms invalide, ou nom vide).
    ///
    /// ```no_run
    /// use nos_yang::library::{Conformance, ModuleEntry, ModuleSet};
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// let set = ModuleSet::from_entries(vec![
    ///     ModuleEntry::new_value("b", Some("2024-01-01"), Conformance::Implemented),
    ///     ModuleEntry::new_value("a", None, Conformance::ImportOnly),
    /// ])?;
    /// assert_eq!(set.entries()[0].name, "a");
    /// # Ok(()) }
    /// ```
    pub fn from_entries(entries: Vec<ModuleEntry>) -> Result<ModuleSet, YangError> {
        Ok(ModuleSet {
            entries: build_entries(entries, false)?,
            identifier_content: None,
            format_source: None,
        })
    }

    /// Les entrées, triées par nom puis révision.
    ///
    /// ```no_run
    /// # fn exemple(set: &nos_yang::library::ModuleSet) { let _n = set.entries().len(); }
    /// ```
    pub fn entries(&self) -> &[ModuleEntry] {
        &self.entries
    }

    /// `content-id` (RFC 8525) ou `module-set-id` (RFC 7895) **tel qu'annoncé** par la source.
    /// `None` pour un jeu venu de `from_capabilities` ou de `from_entries`.
    ///
    /// ```no_run
    /// # fn exemple(set: &nos_yang::library::ModuleSet) { let _id = set.identifier_content(); }
    /// ```
    pub fn identifier_content(&self) -> Option<&str> {
        self.identifier_content.as_deref()
    }

    /// Format de la YANG library d'où vient le jeu ; `None` hors `from_library_xml` et
    /// `YangContext::library`.
    ///
    /// ```no_run
    /// # fn exemple(set: &nos_yang::library::ModuleSet) { let _f = set.format_source(); }
    /// ```
    pub fn format_source(&self) -> Option<LibraryFormat> {
        self.format_source
    }

    /// Lit une YANG library au format XML.
    ///
    /// # Entrée
    ///
    /// - `xml` : UTF-8. L'élément racine est `rpc-reply` (on lit son enfant `data`), `data`,
    ///   `yang-library` ou `modules-state`. `yang-library` et `modules-state` sont dans l'espace de
    ///   noms `urn:ietf:params:xml:ns:yang:ietf-yang-library` (le même pour les deux RFC), sinon
    ///   `InvalidLibrary`. Si les deux arbres sont présents, **RFC 8525 l'emporte**.
    /// - `datastore` : identité `module:name` (`ietf-datastores:running`). Il choisit le schéma
    ///   RFC 8525 à utiliser (liste `datastore` -> `schema` -> union de ses `module-set`). Il est
    ///   **ignoré** pour RFC 7895. Dans le XML, le nom du datastore est une identityref : le préfixe
    ///   est résolu par les `xmlns` en portée ; l'espace de noms `ietf-datastores` donne le module
    ///   `ietf-datastores`, un préfixe inconnu est pris tel quel comme nom de module.
    ///
    /// # Sortie
    ///
    /// Un jeu dont `format_source()` est `Some(Rfc8525)` ou `Some(Rfc7895)`, `identifier_content()`
    /// égal à `content-id` / `module-set-id` (`None` si `content-id` est absent : lecture tolérante).
    ///
    /// RFC 7895 : un module `import` qui porte des `feature` ou des `deviation` est lu **sans**
    /// elles (choix prudent : elles n'ont aucun effet sur un module non implémenté et un
    /// cible externe peut les annoncer) ; un événement `tracing` de niveau `warn` le signale.
    /// RFC 8525 : `module` donne `Implemented`, `import-only-module` donne `ImportOnly`,
    /// `location` donne `locations`. RFC 7895 : `conformance-type` `implement` / `import`,
    /// `deviation` (nom, révision) donne `deviations` (noms), `schema` donne `locations`. Une
    /// révision vide est `None`. Un module présent dans plusieurs `module-set` du schéma est
    /// fusionné (mêmes règles que `complete_with`).
    ///
    /// # Erreurs
    ///
    /// Toutes en `InvalidLibrary` dont la raison nomme l'élément fautif : XML mal formé,
    /// `<!DOCTYPE`, UTF-8 invalide, mauvais espace de noms, racine inconnue, aucune YANG library,
    /// `namespace` / `name` / `conformance-type` / `module-set-id` absent (la raison cite le champ
    /// **et** le module), datastore non déclaré (la raison cite le datastore), schéma ou
    /// `module-set` inconnu. Deux révisions implémentées d'un même module :
    /// `RevisionConflict { name, revisions }`.
    ///
    /// L'ordre des éléments du document n'a aucune influence sur le résultat.
    ///
    /// ```no_run
    /// use nos_yang::library::ModuleSet;
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// let xml = std::fs::read("yang-library.xml").map_err(|e| nos_yang::errors::YangError::Io {
    ///     path: "yang-library.xml".into(),
    ///     message: e.to_string(),
    /// })?;
    /// let set = ModuleSet::from_library_xml(&xml, "ietf-datastores:running")?;
    /// assert!(set.identifier_content().is_some());
    /// # Ok(()) }
    /// ```
    pub fn from_library_xml(
        xml: &[u8],
        datastore: &str,
    ) -> Result<ModuleSet, YangError> {
        if xml.len() > XML_MAX_SIZE {
            return Err(invalid(format!(
                "le document XML dépasse la taille maximale de {XML_MAX_SIZE} octets"
            )));
        }
        let text = std::str::from_utf8(xml)
            .map_err(|_| invalid("le document XML n'est pas de l'UTF-8"))?;
        let document = Document::parse(text)?;
        let (rfc8525, rfc7895) = document.libraries()?;
        match (rfc8525, rfc7895) {
            (Some(yl), _) => read_rfc8525(&document, yl, datastore),
            (None, Some(ms)) => read_rfc7895(&document, ms),
            (None, None) => Err(invalid(
                "aucune YANG library (yang-library ou modules-state) dans le document",
            )),
        }
    }

    /// Construit un jeu à partir des capacités du `<hello>` (RFC 6020 §5.6.4, RFC 7950 §5.6.4).
    ///
    /// - Une capacité contenant un paramètre `module=` est un module :
    ///   `<space de names>?module=<name>&revision=<date>&features=<f1,f2>&deviations=<d1,d2>`. Les
    ///   valeurs sont décodées du pourcentage (UTF-8) ; `+` reste un `+` (pas une espace) ; les
    ///   capacités sont des chaînes **déjà décodées du XML** : `&amp;` n'est pas décodé une seconde
    ///   fois (le séparateur est le seul `&`). L'espace de noms (partie avant `?`) devient
    ///   `namespace` ; vide, c'est une erreur. `revision` vide ou absent donne `None` ; `features=` / `deviations=`
    ///   vides donnent aucune valeur ; les paramètres inconnus sont ignorés.
    /// - Toute capacité **sans** `module=` est ignorée (dont `yang-library`, voir
    ///   [`LibraryIdentifier::from_capabilities`]).
    /// - Tous les modules annoncés sont `Implemented` (le `<hello>` ne distingue pas les modules
    ///   importés). `format_source()` et `identifier_content()` valent `None`.
    ///
    /// Erreurs `InvalidLibrary` : espace de noms vide, `module=` vide, paramètre répété dans une même URI,
    /// pourcentage mal formé ou non UTF-8. Deux capacités du même (nom, révision) sont fusionnées ;
    /// deux révisions différentes d'un module donnent `RevisionConflict`.
    ///
    /// ```no_run
    /// use nos_yang::library::ModuleSet;
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// let caps = vec![
    ///     "urn:ietf:params:netconf:base:1.1".to_owned(),
    ///     "urn:ex:biblio?module=ex-biblio-v10&revision=2023-05-05&features=f1,f2".to_owned(),
    /// ];
    /// let set = ModuleSet::from_capabilities(&caps)?;
    /// assert_eq!(set.entries().len(), 1);
    /// # Ok(()) }
    /// ```
    pub fn from_capabilities(capabilities: &[String]) -> Result<ModuleSet, YangError> {
        verify_capabilities(capabilities)?;
        let mut entries = Vec::new();
        for capability in capabilities {
            if let Some(entry) = capacity_entry(capability)? {
                entries.push(entry);
            }
        }
        Ok(ModuleSet {
            entries: build_entries(entries, true)?,
            identifier_content: None,
            format_source: None,
        })
    }

    /// Ajoute à `self` les entrées de `other` (union).
    ///
    /// - Même (nom, révision) : fusion en une seule entrée. `Implemented` l'emporte sur
    ///   `ImportOnly` ; fonctionnalités, déviations, sous-modules et emplacements sont
    ///   réunis (triés, sans doublon) ; deux espaces de noms `Some` différents sont une erreur
    ///   `InvalidLibrary` ; `Some` l'emporte sur `None`.
    /// - Révisions différentes du même nom : toutes gardées, sauf si les deux sont `Implemented` :
    ///   `RevisionConflict { name, revisions }` (révisions triées).
    /// - `identifier_content` et `format_source` de `self` sont **conservés** tels quels : ils
    ///   disent ce que l'équipement a annoncé, pas le contenu du jeu (utiliser `fingerprint`).
    ///
    /// En cas d'erreur `self` est **inchangé**.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// # let (mut a, b) = (nos_yang::library::ModuleSet::default(), nos_yang::library::ModuleSet::default());
    /// a.complete_with(&b)?;
    /// # Ok(()) }
    /// ```
    pub fn complete_with(&mut self, other: &ModuleSet) -> Result<(), YangError> {
        let mut all_of_them = self.entries.clone();
        all_of_them.extend(other.entries.iter().cloned());
        self.entries = build_entries(all_of_them, true)?;
        Ok(())
    }

    /// Remplace la liste des fonctionnalités de l'entrée (nom, révision) : API de M6 (réglages d'un
    /// profil d'équipement). `revision: None` désigne l'entrée `Implemented` de ce nom, sinon
    /// l'unique entrée de ce nom ; plusieurs candidates : `InvalidLibrary` (ambigu). La
    /// liste est validée, triée, sans doublon. `identifier_content` et `format_source` du jeu sont
    /// **conservés**.
    ///
    /// Erreurs : entrée absente `ModuleMissing { name, revision }` ; liste non vide pour une
    /// entrée `ImportOnly` ou nom de fonctionnalité invalide `InvalidLibrary`. En cas
    /// d'erreur le jeu est inchangé.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// # let mut set = nos_yang::library::ModuleSet::default();
    /// set.define_features("ex-biblio", None, &["option-a", "option-b"])?;
    /// # Ok(()) }
    /// ```
    pub fn define_features(
        &mut self,
        name: &str,
        revision: Option<&str>,
        features: &[&str],
    ) -> Result<(), YangError> {
        let revision = revision.filter(|r| !r.is_empty());
        let position = self.entry_position(name, revision)?;
        let mut list: Vec<String> = Vec::with_capacity(features.len());
        for f in features {
            validate_identifier("fonctionnalité", f)?;
            list.push((*f).to_owned());
        }
        let list = sorted_without_duplicate(list);
        let entry = &mut self.entries[position];
        if entry.conformance == Conformance::ImportOnly && !list.is_empty() {
            return Err(invalid(format!(
                "le module {name} n'est qu'importé : il ne peut pas avoir de fonctionnalité (RFC 8525 §3)"
            )));
        }
        entry.features = list;
        Ok(())
    }

    /// Position de l'entrée désignée par `define_features`.
    fn entry_position(&self, name: &str, revision: Option<&str>) -> Result<usize, YangError> {
        let missing = || YangError::ModuleMissing {
            name: name.to_owned(),
            revision: revision.map(str::to_owned),
        };
        if let Some(r) = revision {
            return self
                .entries
                .iter()
                .position(|e| e.name == name && e.revision.as_deref() == Some(r))
                .ok_or_else(missing);
        }
        let candidates: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.name == name)
            .map(|(i, _)| i)
            .collect();
        let implemented_entry = candidates
            .iter()
            .copied()
            .find(|&i| self.entries[i].conformance == Conformance::Implemented);
        match (implemented_entry, candidates.as_slice()) {
            (Some(i), _) => Ok(i),
            (None, [sole]) => Ok(*sole),
            (None, []) => Err(missing()),
            (None, _) => Err(invalid(format!(
                "plusieurs révisions du module {name}, aucune n'est implémentée : précisez la révision"
            ))),
        }
    }

    /// Ne garde que les entrées pour lesquelles `f` rend `true` (ordre conservé). Ne vérifie pas
    /// que les modules retirés sont encore référencés (déviations, imports) : `from_set` s'en
    /// charge.
    ///
    /// ```no_run
    /// # fn exemple(set: &mut nos_yang::library::ModuleSet) {
    /// set.retain(|e| !e.name.ends_with("-dev"));
    /// # }
    /// ```
    pub fn retain(&mut self, f: impl Fn(&ModuleEntry) -> bool) {
        self.entries.retain(f);
    }

    /// Empreinte du jeu : **même calcul** que `YangContext::fingerprint` (voir [`SchemaFingerprint`]).
    /// `set.fingerprint() == ctx.library().fingerprint()` pour le contexte `ctx` construit depuis
    /// ce jeu **sous les conditions** de `ContextBuilder::from_set` (jeu « fermé »).
    ///
    /// ```no_run
    /// # fn exemple(set: &nos_yang::library::ModuleSet) { println!("{}", set.fingerprint()); }
    /// ```
    pub fn fingerprint(&self) -> SchemaFingerprint {
        let lines: Vec<ModuleFingerprint<'_>> = self
            .entries
            .iter()
            .map(|e| ModuleFingerprint {
                name: &e.name,
                revision: e.revision.as_deref(),
                implemented: e.conformance == Conformance::Implemented,
                features: &e.features,
                deviations: &e.deviations,
            })
            .collect();
        compute_fingerprint(&lines)
    }
}

/// Identifiant de YANG library annoncé par la capacité `yang-library` du `<hello>`
/// (RFC 7950 §5.6.4).
///
/// ```
/// use nos_yang::library::LibraryIdentifier;
/// let id = LibraryIdentifier::Rfc7895 {
///     revision: "2016-06-21".to_owned(),
///     module_set_id: "m-042".to_owned(),
/// };
/// assert_eq!(id.identifier(), "m-042");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LibraryIdentifier {
    /// Capacité `urn:ietf:params:netconf:capability:yang-library:1.0?revision=…&module-set-id=…`.
    Rfc7895 {
        /// Paramètre `revision` (obligatoire).
        revision: String,
        /// Paramètre `module-set-id` (obligatoire).
        module_set_id: String,
    },
    /// Capacité `urn:ietf:params:netconf:capability:yang-library:1.1?revision=…&content-id=…`.
    Rfc8525 {
        /// Paramètre `revision` (obligatoire).
        revision: String,
        /// Paramètre `content-id` (obligatoire).
        content_id: String,
    },
}

impl LibraryIdentifier {
    /// La valeur qui change quand le contenu change : `module_set_id` ou `content_id`.
    ///
    /// ```
    /// use nos_yang::library::LibraryIdentifier;
    /// let id = LibraryIdentifier::Rfc8525 { revision: "2019-01-04".into(), content_id: "c-001".into() };
    /// assert_eq!(id.identifier(), "c-001");
    /// ```
    pub fn identifier(&self) -> &str {
        match self {
            LibraryIdentifier::Rfc7895 { module_set_id, .. } => module_set_id,
            LibraryIdentifier::Rfc8525 { content_id, .. } => content_id,
        }
    }

    /// Cherche la capacité `yang-library` dans les capacités du `<hello>`.
    ///
    /// - `…:yang-library:1.1?…` donne `Rfc8525` ; `…:yang-library:1.0?…` donne `Rfc7895`. Si les deux
    ///   sont annoncées, `Rfc8525` l'emporte. Une autre version (`:2.0`) est ignorée. Si la 1.1 est
    ///   **invalide** (paramètre manquant), c'est une erreur même si la 1.0 est valide : pas de repli
    ///   silencieux.
    /// - Aucune capacité `yang-library` : `Ok(None)`.
    /// - Paramètre obligatoire absent ou vide (`revision`, `module-set-id` en 1.0 ; `revision`,
    ///   `content-id` en 1.1) : `InvalidLibrary` dont la raison **nomme le paramètre**
    ///   (RFC 7950 §5.6.4). Valeurs décodées du pourcentage.
    ///
    /// ```no_run
    /// use nos_yang::library::LibraryIdentifier;
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// let caps = vec![
    ///     "urn:ietf:params:netconf:capability:yang-library:1.0?revision=2016-06-21&module-set-id=m-042".to_owned(),
    /// ];
    /// let id = LibraryIdentifier::from_capabilities(&caps)?;
    /// assert_eq!(id.map(|i| i.identifier().to_owned()), Some("m-042".to_owned()));
    /// # Ok(()) }
    /// ```
    pub fn from_capabilities(
        capabilities: &[String],
    ) -> Result<Option<LibraryIdentifier>, YangError> {
        verify_capabilities(capabilities)?;
        if let Some(parameters) = parameters_capacity(capabilities, CAPABILITY_YL_11) {
            let revision = parameter_mandatory(&parameters, "revision", CAPABILITY_YL_11)?;
            let content_id = parameter_mandatory(&parameters, "content-id", CAPABILITY_YL_11)?;
            return Ok(Some(LibraryIdentifier::Rfc8525 {
                revision,
                content_id,
            }));
        }
        if let Some(parameters) = parameters_capacity(capabilities, CAPABILITY_YL_10) {
            let revision = parameter_mandatory(&parameters, "revision", CAPABILITY_YL_10)?;
            let module_set_id =
                parameter_mandatory(&parameters, "module-set-id", CAPABILITY_YL_10)?;
            return Ok(Some(LibraryIdentifier::Rfc7895 {
                revision,
                module_set_id,
            }));
        }
        Ok(None)
    }
}

/// Source de texte de modules : répertoire, cache `get-schema` de M6 (WP104), table en mémoire...
///
/// `Ok(None)` veut dire « module introuvable » (ce n'est pas une erreur de la source) ; `Err` est
/// réservé aux pannes (`Io`, `Syntax` pour un texte illisible).
///
/// ```
/// use nos_yang::library::SourceModules;
/// use nos_yang::context::FormatSource;
/// use nos_yang::errors::YangError;
///
/// struct Empty;
/// impl SourceModules for Empty {
///     fn module_text(&self, _name: &str, _revision: Option<&str>)
///         -> Result<Option<(String, FormatSource)>, YangError> { Ok(None) }
/// }
/// ```
pub trait SourceModules: Send + Sync {
    /// Texte du module `name` à la révision demandée (`None` : la plus récente que la source
    /// connaît) et son format.
    ///
    /// ```no_run
    /// # fn exemple(source: &dyn nos_yang::library::SourceModules) -> Result<(), nos_yang::errors::YangError> {
    /// let _t = source.module_text("ex-biblio", Some("2024-04-01"))?;
    /// # Ok(()) }
    /// ```
    fn module_text(
        &self,
        name: &str,
        revision: Option<&str>,
    ) -> Result<Option<(String, FormatSource)>, YangError>;
}

/// Source de modules qui lit un répertoire (non récursif).
///
/// # Recherche de `module_text(name, revision)`
///
/// 1. Un `name` qui n'est pas un identifiant YANG, ou une `revision` qui n'est pas `AAAA-MM-JJ`,
///    donne `Ok(None)` sans toucher au disque (aucune traversée de répertoire possible).
/// 2. `revision: Some(r)` : `name@r.yang`, puis `name@r.yin`, puis `name.yang`, puis `name.yin`. Un
///    fichier sans révision dans son nom n'est accepté que si sa révision la plus récente
///    (lue par un `parse_module` sans compilation) vaut `r`.
/// 3. `revision: None` : parmi les `name@*.yang` / `name@*.yin`, la plus grande révision (ordre
///    lexicographique ; YANG avant YIN à révision égale) ; sinon `name.yang`, puis `name.yin`.
/// 4. Un texte YIN avec `<!DOCTYPE` : `Err(Syntax)`. Rien trouvé : `Ok(None)`. Répertoire illisible ou fichier illisible : `Err(Io { path })`.
///    Contenu non UTF-8 : `Err(Syntax)`.
///
/// ```no_run
/// use std::path::PathBuf;
/// use nos_yang::library::{ModuleDirectory, SourceModules};
/// # fn main() -> Result<(), nos_yang::errors::YangError> {
/// let src = ModuleDirectory::new(PathBuf::from("/modeles"));
/// let _t = src.module_text("ex-biblio-v10", Some("2023-05-05"))?;
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct ModuleDirectory {
    directory: PathBuf,
}

impl ModuleDirectory {
    /// Crée la source ; ne lit rien (les erreurs viennent des recherches).
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_yang::library::ModuleDirectory;
    /// let _r = ModuleDirectory::new(PathBuf::from("/modeles"));
    /// ```
    pub fn new(directory: PathBuf) -> ModuleDirectory {
        ModuleDirectory { directory }
    }
}

impl SourceModules for ModuleDirectory {
    fn module_text(
        &self,
        name: &str,
        revision: Option<&str>,
    ) -> Result<Option<(String, FormatSource)>, YangError> {
        if !identifier_valid(name) || revision.is_some_and(|r| !revision_valid(r)) {
            return Ok(None);
        }
        self.verify_directory()?;
        match revision {
            Some(r) => self.find_revision(name, r),
            None => self.find_last(name),
        }
    }
}

// Méthodes qui touchent à la YANG library : placées ici (et non dans `context.rs`) pour que
// WP110 et WP111 aient des `owns` disjoints.

impl ContextBuilder {
    /// Prépare un constructeur à partir d'un jeu de modules.
    ///
    /// 1. Pour **chaque entrée** du jeu, dans l'ordre, `source.module_text(name, revision)` est
    ///    appelée **une fois** ; `Ok(None)` donne `ModuleMissing { name, revision }`. Une erreur
    ///    de la source est rendue telle quelle.
    /// 2. Les entrées `Implemented` sont ajoutées comme modules implémentés, avec **exactement**
    ///    leurs fonctionnalités (aucune autre) ; les `ImportOnly` sont mises à disposition des
    ///    `import` sans être implémentées.
    /// 3. Fermeture des dépendances : pour chaque `import` / `include` des textes obtenus que le
    ///    jeu ne fournit pas (sous-modules, imports absents du jeu), la source est interrogée une
    ///    fois par couple (nom, révision) distinct, récursivement ; un `import` sans `revision-date`
    ///    est satisfait par toute révision déjà fournie du même nom (la plus récente). Introuvable :
    ///    `ModuleMissing`. Ces modules supplémentaires ne sont pas implémentés (sous-modules
    ///    exceptés, qui suivent leur module). **Exception** : un `import` (pas un `include`) d'un
    ///    module interne de libyang (`INTERNAL_MODULES` : `ietf-yang-metadata`, `yang`,
    ///    `ietf-inet-types`, `ietf-yang-types`, `ietf-datastores`, `ietf-yang-schema-mount`,
    ///    `ietf-yang-structure-ext`) que le jeu ne fournit pas et que la source ne connaît pas
    ///    (`Ok(None)`) n'est pas une erreur : libyang le fournit lui-même. Un texte rendu par la
    ///    source doit porter le nom demandé et, si l'`import` ou l'entrée donne une révision, cette
    ///    révision : sinon `InvalidLibrary`.
    /// 4. Chaque module de déviation cité par une entrée doit être une entrée `Implemented` du jeu ;
    ///    sinon `InvalidLibrary` nommant le module et sa déviation.
    ///
    /// Aucune fonctionnalité ni déviation n'est devinée. Les erreurs de syntaxe ou de compilation
    /// des textes sont rendues par `compile()` (voir [`ContextBuilder`]). Une entrée
    /// `ImportOnly` que personne n'importe (directement ou par fermeture) est ignorée avec un
    /// événement `tracing` `warn` : le contexte ne la liste pas.
    ///
    /// # Réseau et `CacheSchemas::fill` (M6)
    ///
    /// La source est **synchrone** et `from_set` n'accède jamais au réseau. Règle pour M6 :
    /// `CacheSchemas::fill` télécharge les textes des entrées retenues **puis** la fermeture de
    /// leurs dépendances, en lisant chaque texte avec [`parse_module`] et en téléchargeant ce que
    /// ses `import` / `include` désignent hors du jeu ; un texte absent du cache donne `Ok(None)`
    /// donc `ModuleMissing` ici.
    ///
    /// # Quand `set.fingerprint() == ctx.fingerprint()`
    ///
    /// Le contexte compilé depuis `set` a la même empreinte que `set` si et seulement si le jeu est
    /// **fermé** : (1) chaque `import` / `include` des modules est satisfait, avec la révision que
    /// le contexte choisira, par une entrée du jeu (les modules obtenus seulement par la fermeture
    /// de la source, hors jeu, s'ajoutent au contexte et changent l'empreinte) ; (2) la conformité
    /// de chaque entrée est l'état final : aucune entrée `ImportOnly` n'est que libyang doive
    /// implémenter (cible d'`augment` ou de `deviation`, référence `leafref` / `when` / `must`) ;
    /// (3) toute entrée `ImportOnly` est importée ; (4) les fonctionnalités et déviations de
    /// chaque entrée sont exactement celles que le contexte lira ; (5) les modules internes de
    /// libyang importés sont dans le jeu avec leur révision. Sinon, la relation exacte est
    /// `ctx.library()` = le jeu **observé** du contexte (toujours vrai :
    /// `ctx.library().fingerprint() == ctx.fingerprint()`).
    ///
    /// ```no_run
    /// use std::path::PathBuf;
    /// use nos_yang::library::{ModuleSet, ModuleDirectory};
    /// use nos_yang::context::ContextBuilder;
    /// # fn main() -> Result<(), nos_yang::errors::YangError> {
    /// # let set = ModuleSet::default();
    /// let source = ModuleDirectory::new(PathBuf::from("/modeles"));
    /// let ctx = ContextBuilder::from_set(&set, &source)?.compile()?;
    /// assert_eq!(ctx.fingerprint(), set.fingerprint());
    /// # Ok(()) }
    /// ```
    pub fn from_set(
        set: &ModuleSet,
        source: &dyn SourceModules,
    ) -> Result<ContextBuilder, YangError> {
        verify_deviations(set)?;
        let mut supplied = read_set_entries(set, source)?;
        close_dependencies(&mut supplied, source)?;
        assemble_builder(supplied)
    }
}

impl YangContext {
    /// Jeu de modules décrit par ce contexte, d'après [`YangContext::modules`] : une entrée par
    /// module listé, `namespace: Some(..)`, fonctionnalités actives, déviations,
    /// sous-modules, `locations` vide, `identifier_content() == Some(fingerprint en hexadécimal)`
    /// et `format_source() == Some(Rfc8525)`.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::context::YangContext) {
    /// let set = ctx.library();
    /// assert_eq!(set.fingerprint(), ctx.fingerprint());
    /// # }
    /// ```
    pub fn library(&self) -> ModuleSet {
        let mut entries: Vec<ModuleEntry> = self
            .modules_ref()
            .iter()
            .map(|m| ModuleEntry {
                name: m.name.clone(),
                revision: m.revision.clone(),
                namespace: Some(m.namespace.clone()),
                conformance: if m.implemented {
                    Conformance::Implemented
                } else {
                    Conformance::ImportOnly
                },
                features: sorted_without_duplicate(m.active_features.clone()),
                deviations: sorted_without_duplicate(m.deviations.clone()),
                sub_modules: sorted_without_duplicate(m.sub_modules.clone()),
                locations: Vec::new(),
            })
            .collect();
        entries.sort_by(|a, b| (&a.name, &a.revision).cmp(&(&b.name, &b.revision)));
        ModuleSet {
            entries,
            identifier_content: Some(self.fingerprint().to_string()),
            format_source: Some(LibraryFormat::Rfc8525),
        }
    }

    /// Document `<yang-library>` (RFC 8525) du contexte, sans déclaration XML ni espace blanc entre
    /// les éléments, déterministe :
    ///
    /// ```text
    /// <yang-library xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-library">
    ///   <module-set><name>nos</name>
    ///     <module><name/><revision/><namespace/><submodule><name/><revision/></submodule>*
    ///             <feature/>* <deviation/>*</module>*      (modules implémentés)
    ///     <import-only-module><name/><revision/><namespace/><submodule/>*</import-only-module>*
    ///                                                  (revision toujours présente, vide si absente)
    ///   </module-set>
    ///   <schema><name>nos</name><module-set>nos</module-set></schema>
    ///   <datastore><name xmlns:ds="urn:ietf:params:xml:ns:yang:ietf-datastores">ds:running</name>
    ///              <schema>nos</schema></datastore>
    ///   <content-id>empreinte en hexadécimal minuscule</content-id>
    /// </yang-library>
    /// ```
    ///
    /// Modules triés by name puis révision, fonctionnalités, déviations and sub-modules triés ;
    /// `revision` omise si absent purpose one `module` ; purpose one `import-only-module`, current révision
    /// absent s'écrit `<revision/>` **empty** (clé de current RFC 8525) ; à current rereading, one `<revision/>`
    /// empty donne `None` ; les texts sont échappés (`&`, `<`, `>`, `"`). Un seul
    /// datastore, `running`, est déclaré. Relu by
    /// [`ModuleSet::from_library_xml`] with `ietf-datastores:running`, il redonne one set
    /// égal à [`YangContext::library`].
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let xml = ctx.bibliotheque_xml();
    /// assert!(xml.starts_with("<yang-library"));
    /// # }
    /// ```
    pub fn xml_library(&self) -> String {
        let set = self.library();
        let mut xml =
            format!("<yang-library xmlns=\"{LIBRARY_SPACE}\"><module-set><name>nos</name>");
        for conformance in [Conformance::Implemented, Conformance::ImportOnly] {
            for e in set.entries().iter().filter(|e| e.conformance == conformance) {
                write_module(&mut xml, e);
            }
        }
        xml.push_str(&format!(
            "</module-set><schema><name>nos</name><module-set>nos</module-set></schema>\
             <datastore><name xmlns:ds=\"{DATASTORES_SPACE}\">ds:running</name>\
             <schema>nos</schema></datastore><content-id>{}</content-id></yang-library>",
            escape(&self.fingerprint().to_string())
        ));
        xml
    }
}

// ---------------------------------------------------------------------------------------------
// Validation, normalisation et fusion des entrées
// ---------------------------------------------------------------------------------------------

/// Trie et retire les doublons.
fn sorted_without_duplicate<T: Ord>(mut values: Vec<T>) -> Vec<T> {
    values.sort();
    values.dedup();
    values
}

/// Un identifiant YANG de 255 octets au plus, sinon `InvalidLibrary`.
fn validate_identifier(kind: &str, value: &str) -> Result<(), YangError> {
    if identifier_valid(value) {
        Ok(())
    } else {
        Err(invalid(format!(
            "{kind} « {} » : ce n'est pas un identifiant YANG valide",
            extracted(value)
        )))
    }
}

/// `Some("")` et `None` donnent `None` ; sinon la révision doit être `AAAA-MM-JJ`.
fn normalize_revision(
    module: &str,
    revision: Option<String>,
) -> Result<Option<String>, YangError> {
    match revision {
        None => Ok(None),
        Some(r) if r.is_empty() => Ok(None),
        Some(r) if revision_valid(&r) => Ok(Some(r)),
        Some(r) => Err(invalid(format!(
            "module {module} : la révision « {} » n'est pas de la forme AAAA-MM-JJ",
            extracted(&r)
        ))),
    }
}

/// Valide une entrée et trie ses listes.
fn normalize_entry(mut e: ModuleEntry) -> Result<ModuleEntry, YangError> {
    validate_identifier("nom de module", &e.name)?;
    e.revision = normalize_revision(&e.name, e.revision.take())?;
    if e.namespace
        .as_deref()
        .is_some_and(|ns| ns.trim().is_empty())
    {
        return Err(invalid(format!(
            "module {} : l'espace de noms (namespace) est vide",
            e.name
        )));
    }
    for f in &e.features {
        validate_identifier("fonctionnalité", f)?;
    }
    for d in &e.deviations {
        validate_identifier("module de déviation", d)?;
    }
    let mut sub_modules = Vec::with_capacity(e.sub_modules.len());
    for (name, revision) in std::mem::take(&mut e.sub_modules) {
        validate_identifier("sous-module", &name)?;
        let revision = normalize_revision(&name, revision)?;
        sub_modules.push((name, revision));
    }
    e.sub_modules = sorted_without_duplicate(sub_modules);
    e.features = sorted_without_duplicate(e.features);
    e.deviations = sorted_without_duplicate(e.deviations);
    e.locations = sorted_without_duplicate(e.locations);
    Ok(e)
}

/// Ajoute à `a` le contenu de `b`, deux entrées du même (nom, révision).
fn merge_two(a: &mut ModuleEntry, b: ModuleEntry) -> Result<(), YangError> {
    match (&a.namespace, &b.namespace) {
        (Some(x), Some(y)) if x != y => {
            return Err(invalid(format!(
                "module {} : deux espaces de noms (namespace) différents, {} et {}",
                a.name,
                extracted(x),
                extracted(y)
            )));
        }
        (None, Some(_)) => a.namespace = b.namespace,
        _ => {}
    }
    if b.conformance == Conformance::Implemented {
        a.conformance = Conformance::Implemented;
    }
    a.features =
        sorted_without_duplicate([&a.features[..], &b.features[..]].concat());
    a.deviations = sorted_without_duplicate([&a.deviations[..], &b.deviations[..]].concat());
    a.sub_modules = sorted_without_duplicate([&a.sub_modules[..], &b.sub_modules[..]].concat());
    a.locations = sorted_without_duplicate([&a.locations[..], &b.locations[..]].concat());
    Ok(())
}

/// Fusionne les entrées voisines de même (nom, révision) ; `entries` est trié.
fn merge_into(entries: Vec<ModuleEntry>) -> Result<Vec<ModuleEntry>, YangError> {
    let mut output: Vec<ModuleEntry> = Vec::with_capacity(entries.len());
    for e in entries {
        match output.last_mut() {
            Some(latest) if latest.name == e.name && latest.revision == e.revision => {
                merge_two(latest, e)?;
            }
            _ => output.push(e),
        }
    }
    Ok(output)
}

/// Invariants d'un jeu trié et sans doublon : pas de fonctionnalité ni de déviation sur un
/// module importé, une seule révision implémentée par nom.
fn verify_set(entries: &[ModuleEntry]) -> Result<(), YangError> {
    for e in entries {
        if e.conformance == Conformance::ImportOnly
            && !(e.features.is_empty() && e.deviations.is_empty())
        {
            return Err(invalid(format!(
                "module {} : un module importé seulement n'a ni fonctionnalité ni déviation (RFC 8525 §3)",
                e.name
            )));
        }
    }
    let mut start = 0;
    while start < entries.len() {
        let name = &entries[start].name;
        let end = entries[start..]
            .iter()
            .position(|e| e.name != *name)
            .map_or(entries.len(), |p| start + p);
        let mut revisions: Vec<String> = entries[start..end]
            .iter()
            .filter(|e| e.conformance == Conformance::Implemented)
            .map(|e| {
                e.revision
                    .clone()
                    .unwrap_or_else(|| "sans-revision".to_owned())
            })
            .collect();
        if revisions.len() > 1 {
            revisions.sort();
            return Err(YangError::RevisionConflict {
                name: name.clone(),
                revisions,
            });
        }
        start = end;
    }
    Ok(())
}

/// Normalise, trie et vérifie les entrées. `merge` réunit les entrées de même (nom, révision) ;
/// sinon un doublon est une erreur.
fn build_entries(
    entries: Vec<ModuleEntry>,
    merge: bool,
) -> Result<Vec<ModuleEntry>, YangError> {
    if entries.len() > ENTRIES_MAX {
        return Err(invalid(format!(
            "plus de {ENTRIES_MAX} modules dans la YANG library"
        )));
    }
    let mut entries = entries
        .into_iter()
        .map(normalize_entry)
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort_by(|a, b| (&a.name, &a.revision).cmp(&(&b.name, &b.revision)));
    let entries = if merge {
        merge_into(entries)?
    } else {
        if let Some(d) = entries
            .windows(2)
            .find(|p| p[0].name == p[1].name && p[0].revision == p[1].revision)
        {
            return Err(invalid(format!(
                "le module {} apparaît deux fois à la même révision",
                d[0].name
            )));
        }
        entries
    };
    verify_set(&entries)?;
    Ok(entries)
}

// ---------------------------------------------------------------------------------------------
// Capacités du <hello>
// ---------------------------------------------------------------------------------------------

/// Paramètres d'une capacité : couples (clé, valeur brute).
type Parameters<'a> = Vec<(&'a str, &'a str)>;

/// Limites sur les capacités reçues.
fn verify_capabilities(capabilities: &[String]) -> Result<(), YangError> {
    if capabilities.len() > CAPABILITIES_MAX {
        return Err(invalid(format!(
            "plus de {CAPABILITIES_MAX} capacités dans le hello"
        )));
    }
    if let Some(c) = capabilities.iter().find(|c| c.len() > CAPABILITY_MAX) {
        return Err(invalid(format!(
            "capacité de plus de {CAPABILITY_MAX} octets : {}…",
            extracted(c)
        )));
    }
    Ok(())
}

/// Sépare une capacité en base (avant `?`) et paramètres (séparés par `&`, valeur après le
/// premier `=`). Rien n'est décodé.
fn separate_capability(capability: &str) -> (&str, Parameters<'_>) {
    let (base, request) = capability.split_once('?').unwrap_or((capability, ""));
    let parameters = request
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
        .collect();
    (base, parameters)
}

/// Valeur brute d'un paramètre ; répété, c'est une erreur.
fn parameter_unique<'a>(
    parameters: &[(&'a str, &'a str)],
    key: &str,
) -> Result<Option<&'a str>, YangError> {
    let mut values = parameters
        .iter()
        .filter(|(k, _)| *k == key)
        .map(|(_, v)| *v);
    let first_one = values.next();
    if values.next().is_some() {
        return Err(invalid(format!(
            "le paramètre « {key} » est répété dans une même capacité"
        )));
    }
    Ok(first_one)
}

/// Chiffre hexadécimal.
fn hex_digit_value(byte: Option<&u8>) -> Option<u8> {
    let value = char::from(*byte?).to_digit(16)?;
    u8::try_from(value).ok()
}

/// Décode `%XX` (octets UTF-8) ; `+` reste `+`.
fn decode_percentage(value: &str) -> Result<String, YangError> {
    let bytes = value.as_bytes();
    let mut output: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            match (
                hex_digit_value(bytes.get(i + 1)),
                hex_digit_value(bytes.get(i + 2)),
            ) {
                (Some(high), Some(low)) => output.push(high * 16 + low),
                _ => {
                    return Err(invalid(format!(
                        "pourcentage mal formé dans « {} »",
                        extracted(value)
                    )));
                }
            }
            i += 3;
        } else {
            output.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(output).map_err(|_| {
        invalid(format!(
            "« {} » décodé n'est pas de l'UTF-8",
            extracted(value)
        ))
    })
}

/// Valeur décodée d'un paramètre facultatif.
fn parameter_decode(parameters: &[(&str, &str)], key: &str) -> Result<Option<String>, YangError> {
    parameter_unique(parameters, key)?
        .map(decode_percentage)
        .transpose()
}

/// Liste séparée par des virgules (chaque élément décodé, éléments vides ignorés).
fn parameter_list(parameters: &[(&str, &str)], key: &str) -> Result<Vec<String>, YangError> {
    match parameter_unique(parameters, key)? {
        None => Ok(Vec::new()),
        Some(value) => value
            .split(',')
            .filter(|v| !v.is_empty())
            .map(decode_percentage)
            .collect(),
    }
}

/// Paramètre obligatoire non vide de la capacité `yang-library`.
fn parameter_mandatory(
    parameters: &[(&str, &str)],
    key: &str,
    capability: &str,
) -> Result<String, YangError> {
    match parameter_decode(parameters, key)? {
        Some(value) if !value.is_empty() => Ok(value),
        _ => Err(invalid(format!(
            "capacité {capability} : le paramètre obligatoire « {key} » est absent ou vide (RFC 7950 §5.6.4)"
        ))),
    }
}

/// Paramètres de la première capacité dont la base est `base`.
fn parameters_capacity<'a>(capabilities: &'a [String], base: &str) -> Option<Parameters<'a>> {
    capabilities.iter().find_map(|c| {
        let (b, parameters) = separate_capability(c);
        (b == base).then_some(parameters)
    })
}

/// Module annoncé par une capacité, `None` si elle n'a pas de paramètre `module=`.
fn capacity_entry(capability: &str) -> Result<Option<ModuleEntry>, YangError> {
    let (base, parameters) = separate_capability(capability);
    if !parameters.iter().any(|(k, _)| *k == "module") {
        return Ok(None);
    }
    let name = parameter_decode(&parameters, "module")?.unwrap_or_default();
    if name.is_empty() {
        return Err(invalid(format!(
            "capacité {} : le paramètre module est vide",
            extracted(capability)
        )));
    }
    if base.is_empty() {
        return Err(invalid(format!(
            "capacité {} : l'espace de noms (namespace) est vide",
            extracted(capability)
        )));
    }
    let mut entry = ModuleEntry::new_value(&name, None, Conformance::Implemented);
    entry.revision = parameter_decode(&parameters, "revision")?;
    entry.namespace = Some(base.to_owned());
    entry.features = parameter_list(&parameters, "features")?;
    entry.deviations = parameter_list(&parameters, "deviations")?;
    Ok(Some(entry))
}

// ---------------------------------------------------------------------------------------------
// Lecture XML d'une YANG library
// ---------------------------------------------------------------------------------------------

/// Élément d'un document XML (arène : `parent` et `children` sont des index).
struct Node {
    parent: Option<usize>,
    local: String,
    space: Option<String>,
    /// Déclarations `xmlns` de l'élément : (préfixe, URI) ; préfixe vide pour `xmlns=`.
    declarations: Vec<(String, String)>,
    text: String,
    children: Vec<usize>,
}

/// Document XML réduit à ce que la lecture d'une YANG library utilise. La racine est l'index 0.
struct Document {
    nodes: Vec<Node>,
}

impl Document {
    /// Lit un document : refuse `<!DOCTYPE`, ne développe que les cinq entités prédéfinies et
    /// les références de caractère, vérifie les préfixes d'espaces de noms, la profondeur et le
    /// nombre d'éléments.
    fn parse(text: &str) -> Result<Document, YangError> {
        use quick_xml::Reader;
        use quick_xml::events::Event;

        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut reader = Reader::from_str(text);
        let mut document = Document { nodes: Vec::new() };
        let mut stack: Vec<usize> = Vec::new();
        let mut root_closed = false;
        loop {
            let event = reader
                .read_event()
                .map_err(|e| invalid(format!("XML mal formé : {e}")))?;
            match event {
                Event::Eof => break,
                Event::DocType(_) => {
                    return Err(invalid(
                        "déclaration <!DOCTYPE refusée (aucune entité n'est développée)",
                    ));
                }
                Event::Start(e) => {
                    let index = document.open(&e, &stack, root_closed)?;
                    stack.push(index);
                }
                Event::Empty(e) => {
                    document.open(&e, &stack, root_closed)?;
                    root_closed |= stack.is_empty();
                }
                Event::End(_) => {
                    stack.pop();
                    root_closed |= stack.is_empty();
                }
                Event::Text(t) => document.add_text(&stack, &t.xml10_content())?,
                Event::CData(c) => document.add_text(&stack, &c)?,
                Event::GeneralRef(r) => {
                    let character = match &*r {
                        "lt" => '<',
                        "gt" => '>',
                        "amp" => '&',
                        "quot" => '"',
                        "apos" => '\'',
                        other => match r.resolve_char_ref() {
                            Ok(Some(c)) => c,
                            _ => {
                                return Err(invalid(format!(
                                    "entité « {} » non définie",
                                    extracted(other)
                                )));
                            }
                        },
                    };
                    let mut buffer = [0u8; 4];
                    document.add_text(&stack, character.encode_utf8(&mut buffer))?;
                }
                _ => {}
            }
        }
        if !stack.is_empty() {
            return Err(invalid(
                "document XML tronqué : un élément n'est pas fermé",
            ));
        }
        if document.nodes.is_empty() {
            return Err(invalid("document XML vide : aucun élément"));
        }
        Ok(document)
    }

    /// Crée l'élément et le rattache à son parent.
    fn open(
        &mut self,
        e: &quick_xml::events::BytesStart<'_>,
        stack: &[usize],
        root_closed: bool,
    ) -> Result<usize, YangError> {
        if stack.is_empty() && root_closed {
            return Err(invalid("le document a plusieurs éléments racine"));
        }
        if stack.len() >= XML_MAX_DEPTH {
            return Err(invalid(format!(
                "imbrication de plus de {XML_MAX_DEPTH} niveaux"
            )));
        }
        if self.nodes.len() >= NODES_XML_MAX {
            return Err(invalid(format!(
                "plus de {NODES_XML_MAX} éléments dans le document"
            )));
        }
        let name: String = e.name().as_ref().to_owned();
        let mut declarations = Vec::new();
        for attribute in e.attributes() {
            let attribute = attribute.map_err(|x| invalid(format!("XML mal formé : {x}")))?;
            let key: &str = attribute.key.as_ref();
            let path_prefix = if key == "xmlns" {
                Some(String::new())
            } else {
                key.strip_prefix("xmlns:").map(str::to_owned)
            };
            if let Some(path_prefix) = path_prefix {
                let value = attribute
                    .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                    .map_err(|x| invalid(format!("XML mal formé : {x}")))?;
                declarations.push((path_prefix, value.into_owned()));
            }
        }
        let (path_prefix, local) = name.split_once(':').unwrap_or(("", name.as_str()));
        let index = self.nodes.len();
        self.nodes.push(Node {
            parent: stack.last().copied(),
            local: local.to_owned(),
            space: None,
            declarations,
            text: String::new(),
            children: Vec::new(),
        });
        let space = match self.resolve(index, path_prefix) {
            Some(uri) if !uri.is_empty() => Some(uri.to_owned()),
            Some(_) => None,
            None if path_prefix.is_empty() => None,
            None => {
                return Err(invalid(format!(
                    "préfixe d'espace de noms (namespace) « {} » non déclaré",
                    extracted(path_prefix)
                )));
            }
        };
        self.nodes[index].space = space;
        if let Some(&parent) = stack.last() {
            self.nodes[parent].children.push(index);
        }
        Ok(index)
    }

    /// Ajoute du texte à l'élément ouvert ; hors de la racine, seul l'espace blanc est permis.
    fn add_text(&mut self, stack: &[usize], text: &str) -> Result<(), YangError> {
        match stack.last() {
            Some(&index) => self.nodes[index].text.push_str(text),
            None if text.trim().is_empty() => {}
            None => return Err(invalid("du texte se trouve hors de l'élément racine")),
        }
        Ok(())
    }

    /// URI du préfixe (vide : espace par défaut) vu depuis l'élément `index`.
    fn resolve(&self, index: usize, path_prefix: &str) -> Option<&str> {
        let mut current = Some(index);
        while let Some(i) = current {
            let node = &self.nodes[i];
            if let Some((_, uri)) = node.declarations.iter().find(|(p, _)| p == path_prefix) {
                return Some(uri);
            }
            current = node.parent;
        }
        None
    }

    /// Enfants de `index` nommés `name` dans l'espace de noms de la YANG library, dans l'ordre du
    /// document.
    fn children<'a>(&'a self, index: usize, name: &'a str) -> impl Iterator<Item = usize> + 'a {
        self.nodes[index]
            .children
            .iter()
            .copied()
            .filter(move |&c| {
                let child = &self.nodes[c];
                child.local == name && child.space.as_deref() == Some(LIBRARY_SPACE)
            })
    }

    /// Premier enfant nommé `name`.
    fn first(&self, index: usize, name: &str) -> Option<usize> {
        self.children(index, name).next()
    }

    /// Texte de l'élément, sans espace blanc de part et d'autre.
    fn text_of(&self, index: usize) -> &str {
        self.nodes[index].text.trim()
    }

    /// Texte du premier enfant nommé `name`.
    fn value(&self, index: usize, name: &str) -> Option<&str> {
        self.first(index, name).map(|c| self.text_of(c))
    }

    /// Texte non vide du premier enfant nommé `name`.
    fn value_not_empty(&self, index: usize, name: &str) -> Option<&str> {
        self.value(index, name).filter(|v| !v.is_empty())
    }

    /// Textes non vides de tous les enfants nommés `name`.
    fn values(&self, index: usize, name: &str) -> Vec<String> {
        self.children(index, name)
            .map(|c| self.text_of(c))
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// Identité `module:name` d'un identityref : le préfixe est résolu par les `xmlns` en portée ;
    /// l'espace de noms de `ietf-datastores` donne le module `ietf-datastores`, un préfixe
    /// inconnu est pris tel quel comme nom de module.
    fn identity(&self, index: usize) -> (String, String) {
        let text = self.text_of(index);
        let (path_prefix, name) = text.split_once(':').unwrap_or(("", text));
        let module = match self.resolve(index, path_prefix) {
            Some(DATASTORES_SPACE) => "ietf-datastores".to_owned(),
            _ => path_prefix.to_owned(),
        };
        (module, name.to_owned())
    }

    /// Les éléments `yang-library` (RFC 8525) et `modules-state` (RFC 7895) du document, dont la
    /// racine est `rpc-reply` (on lit son enfant `data`), `data`, `yang-library` ou
    /// `modules-state`.
    fn libraries(&self) -> Result<(Option<usize>, Option<usize>), YangError> {
        let root = &self.nodes[0];
        let candidates: Vec<usize> = match root.local.as_str() {
            "rpc-reply" => {
                let data = root
                    .children
                    .iter()
                    .copied()
                    .find(|&c| self.nodes[c].local == "data")
                    .ok_or_else(|| invalid("l'élément rpc-reply n'a pas d'enfant data"))?;
                self.nodes[data].children.clone()
            }
            "data" => root.children.clone(),
            "yang-library" | "modules-state" => vec![0],
            other => {
                return Err(invalid(format!(
                    "élément racine « {} » inattendu (rpc-reply, data, yang-library ou modules-state attendu)",
                    extracted(other)
                )));
            }
        };
        let mut rfc8525 = None;
        let mut rfc7895 = None;
        for index in candidates {
            let node = &self.nodes[index];
            let target = match node.local.as_str() {
                "yang-library" => &mut rfc8525,
                "modules-state" => &mut rfc7895,
                _ => continue,
            };
            if node.space.as_deref() != Some(LIBRARY_SPACE) {
                return Err(invalid(format!(
                    "l'élément {} n'est pas dans l'espace de noms (namespace) {LIBRARY_SPACE}",
                    node.local
                )));
            }
            target.get_or_insert(index);
        }
        Ok((rfc8525, rfc7895))
    }
}

/// Sous-modules d'un module : (nom, révision).
fn read_sub_modules(
    document: &Document,
    module: usize,
    module_name: &str,
) -> Result<Vec<(String, Option<String>)>, YangError> {
    document
        .children(module, "submodule")
        .map(|s| {
            let name = document.value_not_empty(s, "name").ok_or_else(|| {
                invalid(format!(
                    "élément « name » absent d'un sous-module du module {module_name}"
                ))
            })?;
            let revision = document.value_not_empty(s, "revision").map(str::to_owned);
            Ok((name.to_owned(), revision))
        })
        .collect()
}

/// Nom et espace de noms d'un module de la YANG library, tous deux obligatoires.
fn name_and_space(document: &Document, module: usize) -> Result<(&str, &str), YangError> {
    let name = document
        .value_not_empty(module, "name")
        .ok_or_else(|| invalid("élément « name » absent d'un module de la YANG library"))?;
    let space = document
        .value_not_empty(module, "namespace")
        .ok_or_else(|| {
            invalid(format!(
                "élément « namespace » absent pour le module {}",
                extracted(name)
            ))
        })?;
    Ok((name, space))
}

/// Un `module` ou `import-only-module` de la RFC 8525.
fn read_module_rfc8525(
    document: &Document,
    module: usize,
    conformance: Conformance,
) -> Result<ModuleEntry, YangError> {
    let (name, space) = name_and_space(document, module)?;
    let mut entry = ModuleEntry::new_value(name, document.value(module, "revision"), conformance);
    entry.namespace = Some(space.to_owned());
    entry.sub_modules = read_sub_modules(document, module, name)?;
    entry.locations = document.values(module, "location");
    if conformance == Conformance::Implemented {
        entry.features = document.values(module, "feature");
        entry.deviations = document.values(module, "deviation");
    }
    Ok(entry)
}

/// Un `module` de la RFC 7895 (`modules-state`).
fn read_module_rfc7895(document: &Document, module: usize) -> Result<ModuleEntry, YangError> {
    let (name, space) = name_and_space(document, module)?;
    let conformance = match document.value_not_empty(module, "conformance-type") {
        Some("implement") => Conformance::Implemented,
        Some("import") => Conformance::ImportOnly,
        Some(other) => {
            return Err(invalid(format!(
                "conformance-type « {} » inconnu pour le module {name}",
                extracted(other)
            )));
        }
        None => {
            return Err(invalid(format!(
                "élément « conformance-type » absent pour le module {name}"
            )));
        }
    };
    let mut entry = ModuleEntry::new_value(name, document.value(module, "revision"), conformance);
    entry.namespace = Some(space.to_owned());
    entry.sub_modules = read_sub_modules(document, module, name)?;
    entry.locations = document.values(module, "schema");
    let features = document.values(module, "feature");
    let mut deviations = Vec::new();
    for d in document.children(module, "deviation") {
        let deviation = document.value_not_empty(d, "name").ok_or_else(|| {
            invalid(format!(
                "élément « name » absent d'une deviation du module {name}"
            ))
        })?;
        deviations.push(deviation.to_owned());
    }
    if conformance == Conformance::Implemented {
        entry.features = features;
        entry.deviations = deviations;
    } else if !(features.is_empty() && deviations.is_empty()) {
        tracing::warn!(
            module = %name,
            "module importé seulement : fonctionnalités et déviations annoncées ignorées"
        );
    }
    Ok(entry)
}

/// Lit `modules-state` (RFC 7895). Le datastore n'intervient pas.
fn read_rfc7895(document: &Document, state: usize) -> Result<ModuleSet, YangError> {
    let identifier = document
        .value_not_empty(state, "module-set-id")
        .ok_or_else(|| invalid("élément « module-set-id » absent de modules-state"))?
        .to_owned();
    let mut entries = Vec::new();
    for module in document.children(state, "module") {
        entries.push(read_module_rfc7895(document, module)?);
    }
    Ok(ModuleSet {
        entries: build_entries(entries, true)?,
        identifier_content: Some(identifier),
        format_source: Some(LibraryFormat::Rfc7895),
    })
}

/// Modules d'un `module-set` de la RFC 8525.
fn read_module_set(document: &Document, set: usize) -> Result<Vec<ModuleEntry>, YangError> {
    let mut entries = Vec::new();
    for module in document.children(set, "module") {
        entries.push(read_module_rfc8525(
            document,
            module,
            Conformance::Implemented,
        )?);
    }
    for module in document.children(set, "import-only-module") {
        entries.push(read_module_rfc8525(
            document,
            module,
            Conformance::ImportOnly,
        )?);
    }
    Ok(entries)
}

/// Lit `yang-library` (RFC 8525) pour le datastore donné : liste `datastore`, puis `schema`, puis
/// union de ses `module-set`.
fn read_rfc8525(
    document: &Document,
    library: usize,
    datastore: &str,
) -> Result<ModuleSet, YangError> {
    let target = datastore
        .split_once(':')
        .filter(|(m, n)| !m.is_empty() && !n.is_empty())
        .map(|(m, n)| (m.to_owned(), n.to_owned()))
        .ok_or_else(|| {
            invalid(format!(
                "datastore « {} » : la forme attendue est module:nom, par exemple ietf-datastores:running",
                extracted(datastore)
            ))
        })?;
    let declare = document
        .children(library, "datastore")
        .find(|&d| {
            document
                .first(d, "name")
                .is_some_and(|n| document.identity(n) == target)
        })
        .ok_or_else(|| {
            invalid(format!(
                "le datastore {} n'est pas déclaré dans la YANG library",
                extracted(datastore)
            ))
        })?;
    let schema_name = document.value_not_empty(declare, "schema").ok_or_else(|| {
        invalid(format!(
            "élément « schema » absent du datastore {}",
            extracted(datastore)
        ))
    })?;
    let schema = document
        .children(library, "schema")
        .find(|&s| document.value(s, "name") == Some(schema_name))
        .ok_or_else(|| {
            invalid(format!(
                "schéma « {} » inconnu (référencé par le datastore {})",
                extracted(schema_name),
                extracted(datastore)
            ))
        })?;
    let mut entries = Vec::new();
    for reference in document.children(schema, "module-set") {
        let set_name = document.text_of(reference);
        let set = document
            .children(library, "module-set")
            .find(|&m| document.value(m, "name") == Some(set_name))
            .ok_or_else(|| {
                invalid(format!(
                    "module-set « {} » inconnu (référencé par le schéma {})",
                    extracted(set_name),
                    extracted(schema_name)
                ))
            })?;
        entries.extend(read_module_set(document, set)?);
    }
    Ok(ModuleSet {
        entries: build_entries(entries, true)?,
        identifier_content: document
            .value_not_empty(library, "content-id")
            .map(str::to_owned),
        format_source: Some(LibraryFormat::Rfc8525),
    })
}

// ---------------------------------------------------------------------------------------------
// Écriture XML (RFC 8525)
// ---------------------------------------------------------------------------------------------

/// Échappe `&`, `<`, `>` et `"`.
fn escape(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            other => output.push(other),
        }
    }
    output
}

/// Écrit un `module` ou un `import-only-module`.
fn write_module(xml: &mut String, e: &ModuleEntry) {
    let implemented = e.conformance == Conformance::Implemented;
    let tag = if implemented {
        "module"
    } else {
        "import-only-module"
    };
    xml.push_str(&format!("<{tag}><name>{}</name>", escape(&e.name)));
    match (&e.revision, implemented) {
        (Some(r), _) => xml.push_str(&format!("<revision>{}</revision>", escape(r))),
        (None, false) => xml.push_str("<revision/>"),
        (None, true) => {}
    }
    xml.push_str(&format!(
        "<namespace>{}</namespace>",
        escape(e.namespace.as_deref().unwrap_or_default())
    ));
    for (name, revision) in &e.sub_modules {
        xml.push_str(&format!("<submodule><name>{}</name>", escape(name)));
        if let Some(r) = revision {
            xml.push_str(&format!("<revision>{}</revision>", escape(r)));
        }
        xml.push_str("</submodule>");
    }
    if implemented {
        for f in &e.features {
            xml.push_str(&format!("<feature>{}</feature>", escape(f)));
        }
        for d in &e.deviations {
            xml.push_str(&format!("<deviation>{}</deviation>", escape(d)));
        }
    }
    xml.push_str(&format!("</{tag}>"));
}

// ---------------------------------------------------------------------------------------------
// Répertoire de modules
// ---------------------------------------------------------------------------------------------

impl ModuleDirectory {
    /// Le répertoire existe et est un répertoire.
    fn verify_directory(&self) -> Result<(), YangError> {
        let meta = std::fs::metadata(&self.directory).map_err(|e| YangError::Io {
            path: self.directory.clone(),
            message: e.to_string(),
        })?;
        if meta.is_dir() {
            Ok(())
        } else {
            Err(YangError::Io {
                path: self.directory.clone(),
                message: "ce n'est pas un répertoire".to_owned(),
            })
        }
    }

    /// Texte du fichier `file` du répertoire ; `Ok(None)` s'il n'existe pas. Un texte YIN est
    /// lu une fois par l'analyse d'en-tête (refus de `<!DOCTYPE`).
    fn read_file(
        &self,
        file: &str,
        module: &str,
        format: FormatSource,
    ) -> Result<Option<String>, YangError> {
        let path = self.directory.join(file);
        let io = |e: std::io::Error| YangError::Io {
            path: path.clone(),
            message: e.to_string(),
        };
        let syntax = |message: String| YangError::Syntax {
            module: module.to_owned(),
            line: None,
            message,
        };
        let meta = match std::fs::metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        if usize::try_from(meta.len()).map_or(true, |n| n > MODULE_SIZE_MAX) {
            return Err(syntax(format!(
                "le fichier dépasse la taille maximale de {MODULE_SIZE_MAX} octets"
            )));
        }
        let bytes = match std::fs::read(&path) {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        let text = String::from_utf8(bytes)
            .map_err(|_| syntax("le contenu du fichier n'est pas de l'UTF-8".to_owned()))?;
        if format == FormatSource::Yin {
            parse_module(&text, format)?;
        }
        Ok(Some(text))
    }

    /// `name@r.yang`, `name@r.yin`, puis `name.yang` et `name.yin` si leur révision la plus récente
    /// est `r`.
    fn find_revision(
        &self,
        name: &str,
        revision: &str,
    ) -> Result<Option<(String, FormatSource)>, YangError> {
        const FORMATS: [(&str, FormatSource); 2] =
            [("yang", FormatSource::Yang), ("yin", FormatSource::Yin)];
        for (extension, format) in FORMATS {
            if let Some(t) =
                self.read_file(&format!("{name}@{revision}.{extension}"), name, format)?
            {
                return Ok(Some((t, format)));
            }
        }
        for (extension, format) in FORMATS {
            if let Some(t) = self.read_file(&format!("{name}.{extension}"), name, format)?
                && parse_module(&t, format)?.revision.as_deref() == Some(revision)
            {
                return Ok(Some((t, format)));
            }
        }
        Ok(None)
    }

    /// La plus grande révision parmi les `name@*.yang` et `name@*.yin` (YANG avant YIN à révision
    /// égale), sinon `name.yang`, puis `name.yin`.
    fn find_last(&self, name: &str) -> Result<Option<(String, FormatSource)>, YangError> {
        let io = |e: std::io::Error| YangError::Io {
            path: self.directory.clone(),
            message: e.to_string(),
        };
        let path_prefix = format!("{name}@");
        // (révision, fichier, format)
        let mut candidates: Vec<(String, String, FormatSource)> = Vec::new();
        for entry in std::fs::read_dir(&self.directory).map_err(io)? {
            let entry = entry.map_err(io)?;
            let Some(file) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(remains) = file.strip_prefix(&path_prefix) else {
                continue;
            };
            let (revision, format) = if let Some(r) = remains.strip_suffix(".yang") {
                (r, FormatSource::Yang)
            } else if let Some(r) = remains.strip_suffix(".yin") {
                (r, FormatSource::Yin)
            } else {
                continue;
            };
            if revision_valid(revision) {
                candidates.push((revision.to_owned(), file.clone(), format));
            }
        }
        // Révision décroissante ; à révision égale, YANG avant YIN.
        candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then((a.2 == FormatSource::Yin).cmp(&(b.2 == FormatSource::Yin)))
        });
        for (_, file, format) in candidates {
            if let Some(t) = self.read_file(&file, name, format)? {
                return Ok(Some((t, format)));
            }
        }
        for (extension, format) in [("yang", FormatSource::Yang), ("yin", FormatSource::Yin)] {
            if let Some(t) = self.read_file(&format!("{name}.{extension}"), name, format)? {
                return Ok(Some((t, format)));
            }
        }
        Ok(None)
    }
}

// ---------------------------------------------------------------------------------------------
// Construction d'un contexte depuis un jeu
// ---------------------------------------------------------------------------------------------

/// Un texte de module mis à disposition du constructeur.
struct Provided {
    name: String,
    revision: Option<String>,
    text: String,
    format: FormatSource,
    dependencies: Vec<ModuleDependency>,
    /// Sous-modules annoncés par l'entrée du jeu d'où vient ce texte.
    sub_modules: Vec<(String, Option<String>)>,
    /// Fonctionnalités à activer (entrée `Implemented` du jeu).
    features: Vec<String>,
    /// Vient d'une entrée du jeu (et non de la fermeture des dépendances).
    set: bool,
    implemented: bool,
    /// Atteint depuis un module implémenté.
    used: bool,
    processed: bool,
}

/// Chaque module cité en déviation est une entrée `Implemented` du jeu.
fn verify_deviations(set: &ModuleSet) -> Result<(), YangError> {
    for e in set.entries() {
        for d in &e.deviations {
            let present = set
                .entries()
                .iter()
                .any(|a| a.name == *d && a.conformance == Conformance::Implemented);
            if !present {
                return Err(invalid(format!(
                    "le module {} cite la déviation {d}, qui n'est pas un module implémenté du jeu",
                    e.name
                )));
            }
        }
    }
    Ok(())
}

/// Une demande à la source par entrée du jeu.
fn read_set_entries(
    set: &ModuleSet,
    source: &dyn SourceModules,
) -> Result<Vec<Provided>, YangError> {
    let mut supplied = Vec::with_capacity(set.entries().len());
    for e in set.entries() {
        let (text, format) = source
            .module_text(&e.name, e.revision.as_deref())?
            .ok_or_else(|| YangError::ModuleMissing {
                name: e.name.clone(),
                revision: e.revision.clone(),
            })?;
        let analysis = parse_module(&text, format)?;
        if analysis.name != e.name {
            return Err(invalid(format!(
                "la source a rendu le texte du module {} à la place de {}",
                analysis.name, e.name
            )));
        }
        if e.revision.is_some() && analysis.revision != e.revision {
            return Err(invalid(format!(
                "la source a rendu le module {} à une autre révision que {}",
                e.name,
                e.revision.as_deref().unwrap_or_default()
            )));
        }
        let implemented = e.conformance == Conformance::Implemented;
        supplied.push(Provided {
            name: e.name.clone(),
            revision: e.revision.clone(),
            text,
            format,
            dependencies: analysis.dependencies,
            sub_modules: e.sub_modules.clone(),
            features: e.features.clone(),
            set: true,
            implemented,
            used: implemented,
            processed: false,
        });
    }
    Ok(supplied)
}

/// Texte déjà fourni pour (nom, révision). Sans révision : le module implémenté, sinon le plus
/// récent.
fn find_provided(supplied: &[Provided], name: &str, revision: Option<&str>) -> Option<usize> {
    match revision {
        Some(r) => supplied
            .iter()
            .position(|f| f.name == name && f.revision.as_deref() == Some(r)),
        None => supplied
            .iter()
            .enumerate()
            .filter(|(_, f)| f.name == name)
            .max_by_key(|(_, f)| (f.implemented, f.revision.clone()))
            .map(|(i, _)| i),
    }
}

/// Ajoute les modules que les `import` / `include` désignent hors du jeu, en interrogeant la
/// source une fois par couple (nom, révision), et marque les entrées atteintes.
fn close_dependencies(
    supplied: &mut Vec<Provided>,
    source: &dyn SourceModules,
) -> Result<(), YangError> {
    let mut requests: HashSet<(String, Option<String>)> = HashSet::new();
    let mut file: VecDeque<usize> = (0..supplied.len())
        .filter(|&i| supplied[i].implemented)
        .collect();
    while let Some(i) = file.pop_front() {
        if supplied[i].processed {
            continue;
        }
        supplied[i].processed = true;
        let dependencies = supplied[i].dependencies.clone();
        let sub_modules = supplied[i].sub_modules.clone();
        for dependency in dependencies {
            let revision = match (&dependency.revision, dependency.kind) {
                (None, DependencyKind::Inclusion) => sub_modules
                    .iter()
                    .find(|(n, _)| *n == dependency.name)
                    .and_then(|(_, r)| r.clone()),
                (r, _) => r.clone(),
            };
            let found = match find_provided(supplied, &dependency.name, revision.as_deref()) {
                Some(j) => Some(j),
                None if requests.insert((dependency.name.clone(), revision.clone())) => {
                    request_dependency(supplied, source, &dependency, revision, &sub_modules)?
                }
                None => None,
            };
            if let Some(j) = found {
                supplied[j].used = true;
                file.push_back(j);
            }
        }
    }
    Ok(())
}

/// Interroge la source pour une dépendance absente du jeu et ajoute son texte.
fn request_dependency(
    supplied: &mut Vec<Provided>,
    source: &dyn SourceModules,
    dependency: &ModuleDependency,
    revision: Option<String>,
    sub_modules: &[(String, Option<String>)],
) -> Result<Option<usize>, YangError> {
    let Some((text, format)) = source.module_text(&dependency.name, revision.as_deref())? else {
        if dependency.kind == DependencyKind::Import
            && INTERNAL_MODULES.contains(&dependency.name.as_str())
        {
            return Ok(None);
        }
        return Err(YangError::ModuleMissing {
            name: dependency.name.clone(),
            revision,
        });
    };
    let analysis = parse_module(&text, format)?;
    if analysis.name != dependency.name {
        return Err(invalid(format!(
            "la source a rendu le texte du module {} à la place de {}",
            analysis.name, dependency.name
        )));
    }
    if revision.is_some() && analysis.revision != revision {
        return Err(invalid(format!(
            "la source a rendu le module {} à une autre révision que {}",
            dependency.name,
            revision.as_deref().unwrap_or_default()
        )));
    }
    if let Some(existing) = find_provided(supplied, &analysis.name, analysis.revision.as_deref()) {
        return Ok(Some(existing));
    }
    supplied.push(Provided {
        name: analysis.name,
        revision: analysis.revision,
        text,
        format,
        dependencies: analysis.dependencies,
        sub_modules: sub_modules.to_vec(),
        features: Vec::new(),
        set: false,
        implemented: false,
        used: true,
        processed: false,
    });
    Ok(Some(supplied.len() - 1))
}

/// Remplit le constructeur : modules implémentés (avec exactement leurs fonctionnalités), modules
/// mis à disposition des `import`.
fn assemble_builder(supplied: Vec<Provided>) -> Result<ContextBuilder, YangError> {
    let mut builder = ContextBuilder::new();
    for f in supplied {
        if f.set && !f.used {
            tracing::warn!(
                module = %f.name,
                "module importé seulement que personne n'importe : ignoré"
            );
            continue;
        }
        if f.implemented {
            builder = builder.add_module_text(&f.text, f.format)?;
            if !f.features.is_empty() {
                let names: Vec<&str> = f.features.iter().map(String::as_str).collect();
                builder = builder.activate_features(&f.name, &names);
            }
        } else {
            builder = builder.add_import_text(&f.text, f.format)?;
        }
    }
    Ok(builder)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(name: &str, revision: Option<&str>, conformance: Conformance) -> ModuleEntry {
        ModuleEntry::new_value(name, revision, conformance)
    }

    // exigence: RFC6020-5.6.4-MUST-1
    #[test]
    fn separate_capability_split_base_and_parameters() {
        let (base, params) = separate_capability("urn:x?module=a&&revision=&features");
        assert_eq!(base, "urn:x");
        assert_eq!(
            params,
            vec![("module", "a"), ("revision", ""), ("features", "")]
        );
        let (base, params) = separate_capability("urn:sans-requete");
        assert_eq!(base, "urn:sans-requete");
        assert!(params.is_empty());
    }

    // exigence: RFC6020-5.6.4-MUST-1
    #[test]
    fn percentage_decode_and_more_literal() {
        assert_eq!(decode_percentage("a%2Bb+c").unwrap(), "a+b+c");
        assert_eq!(decode_percentage("%C3%A9").unwrap(), "é");
        assert_eq!(decode_percentage("").unwrap(), "");
        for bad in ["%", "%a", "%zz", "a%2", "%FF"] {
            assert!(
                matches!(
                    decode_percentage(bad),
                    Err(YangError::InvalidLibrary { .. })
                ),
                "{bad}"
            );
        }
    }

    // exigence: RFC6020-5.6.4-MUST-1
    #[test]
    fn parameter_repeated_refused_unknown_ignored() {
        let params = vec![("module", "a"), ("module", "b"), ("x", "1"), ("x", "2")];
        assert!(parameter_unique(&params, "module").is_err());
        assert_eq!(parameter_unique(&params, "absent").unwrap(), None);
        let e = capacity_entry("urn:x?module=a&x=1&x=2").unwrap();
        assert_eq!(e.map(|e| e.name), Some("a".to_owned()));
    }

    // exigence: RFC6020-5.6.4-MUST-1
    #[test]
    fn empty_list_commas_and_separator_not_decoded() {
        let params = vec![("features", "a,,b%2Dc,"), ("deviations", "")];
        assert_eq!(
            parameter_list(&params, "features").unwrap(),
            vec!["a".to_owned(), "b-c".to_owned()]
        );
        assert!(parameter_list(&params, "deviations").unwrap().is_empty());
        assert!(parameter_list(&params, "absent").unwrap().is_empty());
        let (_, p) = separate_capability("urn:x?module=a%26b");
        assert_eq!(p, vec![("module", "a%26b")]);
        assert_eq!(decode_percentage("a%26b").unwrap(), "a&b");
    }

    // exigence: RFC7950-5.6.4-MUST-3
    #[test]
    fn capabilities_limits() {
        let too_much = vec!["x".to_owned(); CAPABILITIES_MAX + 1];
        assert!(verify_capabilities(&too_much).is_err());
        assert!(verify_capabilities(&[format!("u:{}", "a".repeat(CAPABILITY_MAX))]).is_err());
        assert!(verify_capabilities(&[format!("u:{}", "a".repeat(CAPABILITY_MAX - 2))]).is_ok());
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn merge_gathers_and_sorts() {
        let a = module("m", Some("2024-01-01"), Conformance::ImportOnly);
        let mut b = module("m", Some("2024-01-01"), Conformance::Implemented);
        b.namespace = Some("urn:m".to_owned());
        b.features = vec!["z".to_owned(), "a".to_owned()];
        let v = build_entries(vec![b, a], true).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].conformance, Conformance::Implemented);
        assert_eq!(v[0].namespace.as_deref(), Some("urn:m"));
        assert_eq!(v[0].features, vec!["a".to_owned(), "z".to_owned()]);
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn merge_rejects_two_namespaces() {
        let mut a = module("m", None, Conformance::Implemented);
        a.namespace = Some("urn:a".to_owned());
        let mut b = module("m", None, Conformance::Implemented);
        b.namespace = Some("urn:b".to_owned());
        match build_entries(vec![a, b], true) {
            Err(YangError::InvalidLibrary { reason }) => {
                assert!(reason.contains("namespace"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn revision_absent_sorted_before_others() {
        let v = build_entries(
            vec![
                module("m", Some("2024-01-01"), Conformance::ImportOnly),
                module("m", None, Conformance::ImportOnly),
                module("a", Some("2025-01-01"), Conformance::ImportOnly),
            ],
            false,
        )
        .unwrap();
        let order: Vec<(&str, Option<&str>)> = v
            .iter()
            .map(|e| (e.name.as_str(), e.revision.as_deref()))
            .collect();
        assert_eq!(
            order,
            vec![
                ("a", Some("2025-01-01")),
                ("m", None),
                ("m", Some("2024-01-01"))
            ]
        );
    }

    // exigence: RFC7950-5.6.5-MUST-1
    #[test]
    fn conflict_without_revision_is_named() {
        let e = build_entries(
            vec![
                module("m", None, Conformance::Implemented),
                module("m", Some("2024-01-01"), Conformance::Implemented),
            ],
            false,
        )
        .unwrap_err();
        assert_eq!(
            e,
            YangError::RevisionConflict {
                name: "m".to_owned(),
                revisions: vec!["2024-01-01".to_owned(), "sans-revision".to_owned()],
            }
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn detection_of_root() {
        let yl = "xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\"";
        let ok = format!("<modules-state {yl}><module-set-id>x</module-set-id></modules-state>");
        let d = Document::parse(&ok).unwrap();
        assert_eq!(d.libraries().unwrap(), (None, Some(0)));
        let data = format!("<data><yang-library {yl}/><autre/></data>");
        let d = Document::parse(&data).unwrap();
        assert_eq!(d.libraries().unwrap(), (Some(1), None));
        let reply = format!("<rpc-reply><ok/><data><x/><yang-library {yl}/></data></rpc-reply>");
        let d = Document::parse(&reply).unwrap();
        assert!(matches!(d.libraries().unwrap(), (Some(_), None)));
        let without_data = Document::parse("<rpc-reply><ok/></rpc-reply>").unwrap();
        assert!(without_data.libraries().is_err());
        let other = Document::parse("<autre/>").unwrap();
        assert!(other.libraries().is_err());
        let empty = Document::parse("<data><x/></data>").unwrap();
        assert_eq!(empty.libraries().unwrap(), (None, None));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn xml_entities_and_prefixes() {
        let d =
            Document::parse("<r xmlns:p=\"urn:p\"><p:a>x&amp;y&#65;<![CDATA[<z>]]></p:a></r>")
                .unwrap();
        assert_eq!(d.nodes[1].text, "x&yA<z>");
        assert_eq!(d.nodes[1].space.as_deref(), Some("urn:p"));
        for bad in [
            "<r><p:a/></r>",
            "<r>&inconnue;</r>",
            "<r/><s/>",
            "texte<r/>",
            "<r><a></r>",
            "",
        ] {
            assert!(
                matches!(
                    Document::parse(bad),
                    Err(YangError::InvalidLibrary { .. })
                ),
                "{bad}"
            );
        }
        let deep = "<a>".repeat(XML_MAX_DEPTH + 1);
        assert!(Document::parse(&deep).is_err());
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn identity_of_datastore() {
        let d = Document::parse(
            "<r xmlns:ds=\"urn:ietf:params:xml:ns:yang:ietf-datastores\"><a>ds:running</a><b>ietf-datastores:running</b><c>x</c></r>",
        )
        .unwrap();
        let expected = ("ietf-datastores".to_owned(), "running".to_owned());
        assert_eq!(d.identity(1), expected);
        assert_eq!(d.identity(2), expected);
        assert_eq!(d.identity(3), (String::new(), "x".to_owned()));
    }

    // exigence: RFC8525-3-MUST-1
    #[test]
    fn xml_escaping() {
        assert_eq!(escape("a&b<c>\"d"), "a&amp;b&lt;c&gt;&quot;d");
        let mut e = module("m", None, Conformance::ImportOnly);
        e.namespace = Some("urn:a&b".to_owned());
        let mut xml = String::new();
        write_module(&mut xml, &e);
        assert_eq!(
            xml,
            "<import-only-module><name>m</name><revision/><namespace>urn:a&amp;b</namespace></import-only-module>"
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn find_provided_prefers_implemented() {
        let f = |name: &str, rev: Option<&str>, implemented: bool| Provided {
            name: name.to_owned(),
            revision: rev.map(str::to_owned),
            text: String::new(),
            format: FormatSource::Yang,
            dependencies: Vec::new(),
            sub_modules: Vec::new(),
            features: Vec::new(),
            set: true,
            implemented,
            used: false,
            processed: false,
        };
        let v = vec![
            f("m", Some("2024-01-01"), true),
            f("m", Some("2025-01-01"), false),
            f("n", None, false),
        ];
        assert_eq!(find_provided(&v, "m", None), Some(0));
        assert_eq!(find_provided(&v, "m", Some("2025-01-01")), Some(1));
        assert_eq!(find_provided(&v, "m", Some("2000-01-01")), None);
        assert_eq!(find_provided(&v, "n", None), Some(2));
        assert_eq!(find_provided(&v, "z", None), None);
    }
    /// Source en mémoire : un texte par nom (la révision demandée est ignorée), appels notés.
    struct Memory {
        texts: Vec<(&'static str, &'static str)>,
        calls: std::sync::Mutex<Vec<(String, Option<String>)>>,
    }

    impl Memory {
        fn new_value(texts: Vec<(&'static str, &'static str)>) -> Memory {
            Memory {
                texts,
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<(String, Option<String>)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl SourceModules for Memory {
        fn module_text(
            &self,
            name: &str,
            revision: Option<&str>,
        ) -> Result<Option<(String, FormatSource)>, YangError> {
            self.calls
                .lock()
                .unwrap()
                .push((name.to_owned(), revision.map(str::to_owned)));
            Ok(self
                .texts
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, t)| ((*t).to_owned(), FormatSource::Yang)))
        }
    }

    const MOD_A: &str = "module a { namespace \"urn:a\"; prefix a; revision 2024-01-01;         import b { prefix b; } import c { prefix c; revision-date 2023-01-01; } }";
    const MOD_B: &str =
        "module b { namespace \"urn:b\"; prefix b; include bsub; revision 2023-06-06; }";
    const MOD_BSUB: &str = "submodule bsub { belongs-to b { prefix b; } revision 2023-06-06; }";
    const MOD_C: &str = "module c { namespace \"urn:c\"; prefix c; revision 2023-01-01; }";

    fn set_a() -> ModuleSet {
        ModuleSet::from_entries(vec![module(
            "a",
            Some("2024-01-01"),
            Conformance::Implemented,
        )])
        .unwrap()
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn from_set_closes_dependencies_once_each() {
        let source = Memory::new_value(vec![
            ("a", MOD_A),
            ("b", MOD_B),
            ("bsub", MOD_BSUB),
            ("c", MOD_C),
        ]);
        let builder = ContextBuilder::from_set(&set_a(), &source).unwrap();
        let mut requests = source.calls();
        requests.sort();
        assert_eq!(
            requests,
            vec![
                ("a".to_owned(), Some("2024-01-01".to_owned())),
                ("b".to_owned(), None),
                ("bsub".to_owned(), None),
                ("c".to_owned(), Some("2023-01-01".to_owned())),
            ]
        );
        let mut names: Vec<&str> = builder
            .texts()
            .iter()
            .map(|t| t.name.as_str())
            .collect();
        names.sort_unstable();
        assert_eq!(names, vec!["a", "b", "bsub", "c"]);
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn from_set_import_missing_outside_set() {
        let source = Memory::new_value(vec![("a", MOD_A), ("c", MOD_C)]);
        let e = ContextBuilder::from_set(&set_a(), &source).unwrap_err();
        assert_eq!(
            e,
            YangError::ModuleMissing {
                name: "b".to_owned(),
                revision: None,
            }
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn from_set_fallback_to_internal_module() {
        let text = "module a { namespace \"urn:a\"; prefix a; revision 2024-01-01;             import ietf-inet-types { prefix inet; } }";
        let source = Memory::new_value(vec![("a", text)]);
        let builder = ContextBuilder::from_set(&set_a(), &source).unwrap();
        assert!(
            source
                .calls()
                .contains(&("ietf-inet-types".to_owned(), None)),
            "la source est interrogée avant le repli"
        );
        assert_eq!(builder.texts().len(), 1);
        // Un `include` d'un nom interne n'a pas droit au repli.
        let text = "module a { namespace \"urn:a\"; prefix a; revision 2024-01-01;             include yang; }";
        let source = Memory::new_value(vec![("a", text)]);
        let e = ContextBuilder::from_set(&set_a(), &source).unwrap_err();
        assert!(matches!(e, YangError::ModuleMissing { .. }), "{e:?}");
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn from_set_refuses_other_name_or_revision() {
        let other_name = Memory::new_value(vec![("a", MOD_C)]);
        let e = ContextBuilder::from_set(&set_a(), &other_name).unwrap_err();
        assert!(
            matches!(&e, YangError::InvalidLibrary { reason } if reason.contains('c')),
            "{e:?}"
        );
        let text = "module a { namespace \"urn:a\"; prefix a; revision 2024-02-02; }";
        let other_revision = Memory::new_value(vec![("a", text)]);
        let e = ContextBuilder::from_set(&set_a(), &other_revision).unwrap_err();
        assert!(
            matches!(&e, YangError::InvalidLibrary { reason } if reason.contains("2024-01-01")),
            "{e:?}"
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn from_set_refuses_dependency_wrong_revision_or_name() {
        let c_recent = "module c { namespace \"urn:c\"; prefix c; revision 2024-05-05; }";
        let source = Memory::new_value(vec![
            ("a", MOD_A),
            ("b", MOD_B),
            ("bsub", MOD_BSUB),
            ("c", c_recent),
        ]);
        let e = ContextBuilder::from_set(&set_a(), &source).unwrap_err();
        assert!(
            matches!(&e, YangError::InvalidLibrary { reason } if reason.contains("2023-01-01")),
            "{e:?}"
        );
        let source = Memory::new_value(vec![("a", MOD_A), ("b", MOD_C), ("c", MOD_C)]);
        let e = ContextBuilder::from_set(&set_a(), &source).unwrap_err();
        assert!(
            matches!(e, YangError::InvalidLibrary { .. }),
            "{e:?}"
        );
    }
}
