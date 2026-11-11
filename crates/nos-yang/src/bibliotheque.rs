//! YANG library (RFC 8525 et RFC 7895), jeux de modules et sources de modules (contrat de WP101).
//!
//! Ce module fait le lien entre ce qu'un équipement **annonce** (YANG library, modules du
//! `<hello>`) et le contexte compilé qui sert à lire et écrire sa configuration.
//!
//! # Le jeu de modules
//!
//! Un [`JeuDeModules`] est une liste d'[`EntreeModule`] **triée** par nom, puis par révision
//! (révision absente avant les autres) et **sans doublon**. Invariants, garantis par tous les
//! constructeurs :
//!
//! - deux entrées n'ont jamais le même (nom, révision) ;
//! - au plus une révision `Implemente` par nom (RFC 7950 §5.6.5) : sinon `RevisionEnConflit` ;
//! - une entrée `ImportSeulement` n'a ni fonctionnalité ni déviation (RFC 8525 §3) ;
//! - les listes d'une entrée sont triées et sans doublon ;
//! - **validation** à la construction (`BibliothequeInvalide` sinon) : nom, fonctionnalités,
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
//! Voir [`JeuDeModules::depuis_bibliotheque_xml`]. Le lecteur refuse toute déclaration
//! `<!DOCTYPE` (aucune entité n'est développée) et ne panique jamais sur un document reçu.

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;

use crate::contexte::{
    ConstructeurContexte, ContexteYang, DependanceModule, EmpreinteSchema, FormatSource,
    GenreDependance, ModuleEmpreinte, TAILLE_MAX_MODULE, analyser_module, calculer_empreinte,
    identifiant_valide, revision_valide,
};
use crate::erreurs::ErreurYang;

/// Espace de noms de `ietf-yang-library` (le même pour la RFC 8525 et la RFC 7895).
const ESPACE_BIBLIOTHEQUE: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-library";
/// Espace de noms de `ietf-datastores`.
const ESPACE_DATASTORES: &str = "urn:ietf:params:xml:ns:yang:ietf-datastores";
/// Taille maximale d'un document XML de YANG library : 64 Mio.
const TAILLE_MAX_XML: usize = 64 * 1024 * 1024;
/// Nombre maximal d'entrées d'un jeu.
const ENTREES_MAX: usize = 100_000;
/// Longueur maximale d'une capacité du `<hello>`.
const CAPACITE_MAX: usize = 4096;
/// Nombre maximal de capacités du `<hello>`.
const CAPACITES_MAX: usize = 100_000;
/// Profondeur maximale d'imbrication d'un document XML de YANG library.
const PROFONDEUR_XML_MAX: usize = 64;
/// Nombre maximal d'éléments d'un document XML de YANG library.
const NOEUDS_XML_MAX: usize = 2_000_000;
/// Capacité `yang-library` de la RFC 7895.
const CAPACITE_YL_10: &str = "urn:ietf:params:netconf:capability:yang-library:1.0";
/// Capacité `yang-library` de la RFC 8525.
const CAPACITE_YL_11: &str = "urn:ietf:params:netconf:capability:yang-library:1.1";
/// Modules que libyang embarque : un `import` de l'un d'eux n'a pas besoin de texte.
const MODULES_INTERNES: [&str; 7] = [
    "ietf-yang-metadata",
    "yang",
    "ietf-inet-types",
    "ietf-yang-types",
    "ietf-datastores",
    "ietf-yang-schema-mount",
    "ietf-yang-structure-ext",
];

/// Erreur `BibliothequeInvalide` avec la raison donnée.
fn invalide(raison: impl Into<String>) -> ErreurYang {
    ErreurYang::BibliothequeInvalide {
        raison: raison.into(),
    }
}

/// Début d'une valeur reçue, pour les messages d'erreur (jamais le texte entier).
fn extrait(valeur: &str) -> String {
    valeur.chars().take(64).collect()
}

/// Rôle d'un module pour le serveur (RFC 8525 `module` / `import-only-module`, RFC 7895
/// `conformance-type`).
///
/// ```
/// use nos_yang::bibliotheque::Conformite;
/// assert_ne!(Conformite::Implemente, Conformite::ImportSeulement);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Conformite {
    /// Le serveur implémente le module (`implement`).
    Implemente,
    /// Le module n'est qu'importé (`import`, `import-only-module`) : types, groupings...
    ImportSeulement,
}

/// Format d'une YANG library lue ou produite.
///
/// ```
/// use nos_yang::bibliotheque::FormatBibliotheque;
/// assert_ne!(FormatBibliotheque::Rfc8525, FormatBibliotheque::Rfc7895);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FormatBibliotheque {
    /// `ietf-yang-library` de la RFC 8525 (`yang-library`, `content-id`).
    Rfc8525,
    /// Ancienne bibliothèque de la RFC 7895 (`modules-state`, `module-set-id`), utilisée par SR OS.
    Rfc7895,
}

/// Un module d'un jeu.
///
/// ```
/// use nos_yang::bibliotheque::{Conformite, EntreeModule};
/// let e = EntreeModule::nouvelle("ex-biblio", Some("2024-04-01"), Conformite::Implemente);
/// assert!(e.fonctionnalites.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntreeModule {
    /// Nom du module.
    pub nom: String,
    /// Révision (`AAAA-MM-JJ`) ; `None` si l'annonce n'en donne pas (YANG library : chaîne vide).
    pub revision: Option<String>,
    /// Espace de noms XML ; `None` quand la source ne le donne pas (modules du `<hello>` : c'est
    /// alors l'URI de la capacité qui le donne, voir `depuis_capacites`).
    pub espace_de_noms: Option<String>,
    /// Implémenté ou importé seulement.
    pub conformite: Conformite,
    /// Fonctionnalités actives, triées. Vide pour `ImportSeulement`.
    pub fonctionnalites: Vec<String>,
    /// Noms des modules de déviation, triés. Vide pour `ImportSeulement`.
    pub deviations: Vec<String>,
    /// Sous-modules `(nom, révision)`, triés.
    pub sous_modules: Vec<(String, Option<String>)>,
    /// Emplacements où l'on peut obtenir le texte (`location` de la RFC 8525, `schema` de la
    /// RFC 7895), triés.
    pub emplacements: Vec<String>,
}

impl EntreeModule {
    /// Entrée sans fonctionnalité, déviation, sous-module ni emplacement, et sans espace de noms.
    ///
    /// ```
    /// use nos_yang::bibliotheque::{Conformite, EntreeModule};
    /// let e = EntreeModule::nouvelle("m", None, Conformite::ImportSeulement);
    /// assert_eq!(e.revision, None);
    /// ```
    pub fn nouvelle(nom: &str, revision: Option<&str>, conformite: Conformite) -> EntreeModule {
        EntreeModule {
            nom: nom.to_owned(),
            revision: revision.map(str::to_owned),
            espace_de_noms: None,
            conformite,
            fonctionnalites: Vec::new(),
            deviations: Vec::new(),
            sous_modules: Vec::new(),
            emplacements: Vec::new(),
        }
    }
}

/// Jeu de modules d'un équipement (ou d'un contexte), avec l'identifiant de contenu annoncé.
///
/// `PartialEq` compare **tout** : entrées, identifiant et format.
///
/// ```no_run
/// use nos_yang::bibliotheque::JeuDeModules;
/// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
/// # let xml: Vec<u8> = Vec::new();
/// let jeu = JeuDeModules::depuis_bibliotheque_xml(&xml, "ietf-datastores:running")?;
/// for e in jeu.entrees() { println!("{} {:?}", e.nom, e.conformite); }
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JeuDeModules {
    entrees: Vec<EntreeModule>,
    identifiant_contenu: Option<String>,
    format_source: Option<FormatBibliotheque>,
}

impl JeuDeModules {
    /// Construit un jeu à partir d'entrées en ordre quelconque : trie, normalise les listes de
    /// chaque entrée (tri, sans doublon) et vérifie les invariants du module. `format_source` et
    /// `identifiant_contenu` du jeu rendu valent `None`.
    ///
    /// Validation et normalisation : voir la documentation du module (`Some("")` devient `None`).
    ///
    /// Erreurs : `RevisionEnConflit` (deux révisions implémentées d'un nom), `BibliothequeInvalide`
    /// (même (nom, révision) deux fois, ou `ImportSeulement` avec fonctionnalités ou déviations,
    /// ou identifiant, révision ou espace de noms invalide, ou nom vide).
    ///
    /// ```no_run
    /// use nos_yang::bibliotheque::{Conformite, EntreeModule, JeuDeModules};
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// let jeu = JeuDeModules::depuis_entrees(vec![
    ///     EntreeModule::nouvelle("b", Some("2024-01-01"), Conformite::Implemente),
    ///     EntreeModule::nouvelle("a", None, Conformite::ImportSeulement),
    /// ])?;
    /// assert_eq!(jeu.entrees()[0].nom, "a");
    /// # Ok(()) }
    /// ```
    pub fn depuis_entrees(entrees: Vec<EntreeModule>) -> Result<JeuDeModules, ErreurYang> {
        Ok(JeuDeModules {
            entrees: construire_entrees(entrees, false)?,
            identifiant_contenu: None,
            format_source: None,
        })
    }

    /// Les entrées, triées par nom puis révision.
    ///
    /// ```no_run
    /// # fn exemple(jeu: &nos_yang::bibliotheque::JeuDeModules) { let _n = jeu.entrees().len(); }
    /// ```
    pub fn entrees(&self) -> &[EntreeModule] {
        &self.entrees
    }

    /// `content-id` (RFC 8525) ou `module-set-id` (RFC 7895) **tel qu'annoncé** par la source.
    /// `None` pour un jeu venu de `depuis_capacites` ou de `depuis_entrees`.
    ///
    /// ```no_run
    /// # fn exemple(jeu: &nos_yang::bibliotheque::JeuDeModules) { let _id = jeu.identifiant_contenu(); }
    /// ```
    pub fn identifiant_contenu(&self) -> Option<&str> {
        self.identifiant_contenu.as_deref()
    }

    /// Format de la YANG library d'où vient le jeu ; `None` hors `depuis_bibliotheque_xml` et
    /// `ContexteYang::bibliotheque`.
    ///
    /// ```no_run
    /// # fn exemple(jeu: &nos_yang::bibliotheque::JeuDeModules) { let _f = jeu.format_source(); }
    /// ```
    pub fn format_source(&self) -> Option<FormatBibliotheque> {
        self.format_source
    }

    /// Lit une YANG library au format XML.
    ///
    /// # Entrée
    ///
    /// - `xml` : UTF-8. L'élément racine est `rpc-reply` (on lit son enfant `data`), `data`,
    ///   `yang-library` ou `modules-state`. `yang-library` et `modules-state` sont dans l'espace de
    ///   noms `urn:ietf:params:xml:ns:yang:ietf-yang-library` (le même pour les deux RFC), sinon
    ///   `BibliothequeInvalide`. Si les deux arbres sont présents, **RFC 8525 l'emporte**.
    /// - `datastore` : identité `module:nom` (`ietf-datastores:running`). Il choisit le schéma
    ///   RFC 8525 à utiliser (liste `datastore` -> `schema` -> union de ses `module-set`). Il est
    ///   **ignoré** pour RFC 7895. Dans le XML, le nom du datastore est une identityref : le préfixe
    ///   est résolu par les `xmlns` en portée ; l'espace de noms `ietf-datastores` donne le module
    ///   `ietf-datastores`, un préfixe inconnu est pris tel quel comme nom de module.
    ///
    /// # Sortie
    ///
    /// Un jeu dont `format_source()` est `Some(Rfc8525)` ou `Some(Rfc7895)`, `identifiant_contenu()`
    /// égal à `content-id` / `module-set-id` (`None` si `content-id` est absent : lecture tolérante).
    ///
    /// RFC 7895 : un module `import` qui porte des `feature` ou des `deviation` est lu **sans**
    /// elles (choix prudent : elles n'ont aucun effet sur un module non implémenté et un
    /// cible externe peut les annoncer) ; un événement `tracing` de niveau `warn` le signale.
    /// RFC 8525 : `module` donne `Implemente`, `import-only-module` donne `ImportSeulement`,
    /// `location` donne `emplacements`. RFC 7895 : `conformance-type` `implement` / `import`,
    /// `deviation` (nom, révision) donne `deviations` (noms), `schema` donne `emplacements`. Une
    /// révision vide est `None`. Un module présent dans plusieurs `module-set` du schéma est
    /// fusionné (mêmes règles que `completer_avec`).
    ///
    /// # Erreurs
    ///
    /// Toutes en `BibliothequeInvalide` dont la raison nomme l'élément fautif : XML mal formé,
    /// `<!DOCTYPE`, UTF-8 invalide, mauvais espace de noms, racine inconnue, aucune YANG library,
    /// `namespace` / `name` / `conformance-type` / `module-set-id` absent (la raison cite le champ
    /// **et** le module), datastore non déclaré (la raison cite le datastore), schéma ou
    /// `module-set` inconnu. Deux révisions implémentées d'un même module :
    /// `RevisionEnConflit { nom, revisions }`.
    ///
    /// L'ordre des éléments du document n'a aucune influence sur le résultat.
    ///
    /// ```no_run
    /// use nos_yang::bibliotheque::JeuDeModules;
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// let xml = std::fs::read("yang-library.xml").map_err(|e| nos_yang::erreurs::ErreurYang::Io {
    ///     chemin: "yang-library.xml".into(),
    ///     message: e.to_string(),
    /// })?;
    /// let jeu = JeuDeModules::depuis_bibliotheque_xml(&xml, "ietf-datastores:running")?;
    /// assert!(jeu.identifiant_contenu().is_some());
    /// # Ok(()) }
    /// ```
    pub fn depuis_bibliotheque_xml(
        xml: &[u8],
        datastore: &str,
    ) -> Result<JeuDeModules, ErreurYang> {
        if xml.len() > TAILLE_MAX_XML {
            return Err(invalide(format!(
                "le document XML dépasse la taille maximale de {TAILLE_MAX_XML} octets"
            )));
        }
        let texte = std::str::from_utf8(xml)
            .map_err(|_| invalide("le document XML n'est pas de l'UTF-8"))?;
        let document = Document::analyser(texte)?;
        let (rfc8525, rfc7895) = document.bibliotheques()?;
        match (rfc8525, rfc7895) {
            (Some(yl), _) => lire_rfc8525(&document, yl, datastore),
            (None, Some(ms)) => lire_rfc7895(&document, ms),
            (None, None) => Err(invalide(
                "aucune YANG library (yang-library ou modules-state) dans le document",
            )),
        }
    }

    /// Construit un jeu à partir des capacités du `<hello>` (RFC 6020 §5.6.4, RFC 7950 §5.6.4).
    ///
    /// - Une capacité contenant un paramètre `module=` est un module :
    ///   `<espace de noms>?module=<nom>&revision=<date>&features=<f1,f2>&deviations=<d1,d2>`. Les
    ///   valeurs sont décodées du pourcentage (UTF-8) ; `+` reste un `+` (pas une espace) ; les
    ///   capacités sont des chaînes **déjà décodées du XML** : `&amp;` n'est pas décodé une seconde
    ///   fois (le séparateur est le seul `&`). L'espace de noms (partie avant `?`) devient
    ///   `espace_de_noms` ; vide, c'est une erreur. `revision` vide ou absent donne `None` ; `features=` / `deviations=`
    ///   vides donnent aucune valeur ; les paramètres inconnus sont ignorés.
    /// - Toute capacité **sans** `module=` est ignorée (dont `yang-library`, voir
    ///   [`IdentifiantBibliotheque::depuis_capacites`]).
    /// - Tous les modules annoncés sont `Implemente` (le `<hello>` ne distingue pas les modules
    ///   importés). `format_source()` et `identifiant_contenu()` valent `None`.
    ///
    /// Erreurs `BibliothequeInvalide` : espace de noms vide, `module=` vide, paramètre répété dans une même URI,
    /// pourcentage mal formé ou non UTF-8. Deux capacités du même (nom, révision) sont fusionnées ;
    /// deux révisions différentes d'un module donnent `RevisionEnConflit`.
    ///
    /// ```no_run
    /// use nos_yang::bibliotheque::JeuDeModules;
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// let caps = vec![
    ///     "urn:ietf:params:netconf:base:1.1".to_owned(),
    ///     "urn:ex:biblio?module=ex-biblio-v10&revision=2023-05-05&features=f1,f2".to_owned(),
    /// ];
    /// let jeu = JeuDeModules::depuis_capacites(&caps)?;
    /// assert_eq!(jeu.entrees().len(), 1);
    /// # Ok(()) }
    /// ```
    pub fn depuis_capacites(capacites: &[String]) -> Result<JeuDeModules, ErreurYang> {
        verifier_capacites(capacites)?;
        let mut entrees = Vec::new();
        for capacite in capacites {
            if let Some(entree) = entree_de_capacite(capacite)? {
                entrees.push(entree);
            }
        }
        Ok(JeuDeModules {
            entrees: construire_entrees(entrees, true)?,
            identifiant_contenu: None,
            format_source: None,
        })
    }

    /// Ajoute à `self` les entrées de `autre` (union).
    ///
    /// - Même (nom, révision) : fusion en une seule entrée. `Implemente` l'emporte sur
    ///   `ImportSeulement` ; fonctionnalités, déviations, sous-modules et emplacements sont
    ///   réunis (triés, sans doublon) ; deux espaces de noms `Some` différents sont une erreur
    ///   `BibliothequeInvalide` ; `Some` l'emporte sur `None`.
    /// - Révisions différentes du même nom : toutes gardées, sauf si les deux sont `Implemente` :
    ///   `RevisionEnConflit { nom, revisions }` (révisions triées).
    /// - `identifiant_contenu` et `format_source` de `self` sont **conservés** tels quels : ils
    ///   disent ce que l'équipement a annoncé, pas le contenu du jeu (utiliser `empreinte`).
    ///
    /// En cas d'erreur `self` est **inchangé**.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// # let (mut a, b) = (nos_yang::bibliotheque::JeuDeModules::default(), nos_yang::bibliotheque::JeuDeModules::default());
    /// a.completer_avec(&b)?;
    /// # Ok(()) }
    /// ```
    pub fn completer_avec(&mut self, autre: &JeuDeModules) -> Result<(), ErreurYang> {
        let mut toutes = self.entrees.clone();
        toutes.extend(autre.entrees.iter().cloned());
        self.entrees = construire_entrees(toutes, true)?;
        Ok(())
    }

    /// Remplace la liste des fonctionnalités de l'entrée (nom, révision) : API de M6 (réglages d'un
    /// profil d'équipement). `revision: None` désigne l'entrée `Implemente` de ce nom, sinon
    /// l'unique entrée de ce nom ; plusieurs candidates : `BibliothequeInvalide` (ambigu). La
    /// liste est validée, triée, sans doublon. `identifiant_contenu` et `format_source` du jeu sont
    /// **conservés**.
    ///
    /// Erreurs : entrée absente `ModuleIntrouvable { nom, revision }` ; liste non vide pour une
    /// entrée `ImportSeulement` ou nom de fonctionnalité invalide `BibliothequeInvalide`. En cas
    /// d'erreur le jeu est inchangé.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// # let mut jeu = nos_yang::bibliotheque::JeuDeModules::default();
    /// jeu.definir_fonctionnalites("ex-biblio", None, &["option-a", "option-b"])?;
    /// # Ok(()) }
    /// ```
    pub fn definir_fonctionnalites(
        &mut self,
        nom: &str,
        revision: Option<&str>,
        fonctionnalites: &[&str],
    ) -> Result<(), ErreurYang> {
        let revision = revision.filter(|r| !r.is_empty());
        let position = self.position_entree(nom, revision)?;
        let mut liste: Vec<String> = Vec::with_capacity(fonctionnalites.len());
        for f in fonctionnalites {
            valider_identifiant("fonctionnalité", f)?;
            liste.push((*f).to_owned());
        }
        let liste = trie_sans_doublon(liste);
        let entree = &mut self.entrees[position];
        if entree.conformite == Conformite::ImportSeulement && !liste.is_empty() {
            return Err(invalide(format!(
                "le module {nom} n'est qu'importé : il ne peut pas avoir de fonctionnalité (RFC 8525 §3)"
            )));
        }
        entree.fonctionnalites = liste;
        Ok(())
    }

    /// Position de l'entrée désignée par `definir_fonctionnalites`.
    fn position_entree(&self, nom: &str, revision: Option<&str>) -> Result<usize, ErreurYang> {
        let introuvable = || ErreurYang::ModuleIntrouvable {
            nom: nom.to_owned(),
            revision: revision.map(str::to_owned),
        };
        if let Some(r) = revision {
            return self
                .entrees
                .iter()
                .position(|e| e.nom == nom && e.revision.as_deref() == Some(r))
                .ok_or_else(introuvable);
        }
        let candidates: Vec<usize> = self
            .entrees
            .iter()
            .enumerate()
            .filter(|(_, e)| e.nom == nom)
            .map(|(i, _)| i)
            .collect();
        let implementee = candidates
            .iter()
            .copied()
            .find(|&i| self.entrees[i].conformite == Conformite::Implemente);
        match (implementee, candidates.as_slice()) {
            (Some(i), _) => Ok(i),
            (None, [seule]) => Ok(*seule),
            (None, []) => Err(introuvable()),
            (None, _) => Err(invalide(format!(
                "plusieurs révisions du module {nom}, aucune n'est implémentée : précisez la révision"
            ))),
        }
    }

    /// Ne garde que les entrées pour lesquelles `f` rend `true` (ordre conservé). Ne vérifie pas
    /// que les modules retirés sont encore référencés (déviations, imports) : `depuis_jeu` s'en
    /// charge.
    ///
    /// ```no_run
    /// # fn exemple(jeu: &mut nos_yang::bibliotheque::JeuDeModules) {
    /// jeu.retenir(|e| !e.nom.ends_with("-dev"));
    /// # }
    /// ```
    pub fn retenir(&mut self, f: impl Fn(&EntreeModule) -> bool) {
        self.entrees.retain(f);
    }

    /// Empreinte du jeu : **même calcul** que `ContexteYang::empreinte` (voir [`EmpreinteSchema`]).
    /// `jeu.empreinte() == ctx.bibliotheque().empreinte()` pour le contexte `ctx` construit depuis
    /// ce jeu **sous les conditions** de `ConstructeurContexte::depuis_jeu` (jeu « fermé »).
    ///
    /// ```no_run
    /// # fn exemple(jeu: &nos_yang::bibliotheque::JeuDeModules) { println!("{}", jeu.empreinte()); }
    /// ```
    pub fn empreinte(&self) -> EmpreinteSchema {
        let lignes: Vec<ModuleEmpreinte<'_>> = self
            .entrees
            .iter()
            .map(|e| ModuleEmpreinte {
                nom: &e.nom,
                revision: e.revision.as_deref(),
                implemente: e.conformite == Conformite::Implemente,
                fonctionnalites: &e.fonctionnalites,
                deviations: &e.deviations,
            })
            .collect();
        calculer_empreinte(&lignes)
    }
}

/// Identifiant de YANG library annoncé par la capacité `yang-library` du `<hello>`
/// (RFC 7950 §5.6.4).
///
/// ```
/// use nos_yang::bibliotheque::IdentifiantBibliotheque;
/// let id = IdentifiantBibliotheque::Rfc7895 {
///     revision: "2016-06-21".to_owned(),
///     module_set_id: "m-042".to_owned(),
/// };
/// assert_eq!(id.identifiant(), "m-042");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IdentifiantBibliotheque {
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

impl IdentifiantBibliotheque {
    /// La valeur qui change quand le contenu change : `module_set_id` ou `content_id`.
    ///
    /// ```
    /// use nos_yang::bibliotheque::IdentifiantBibliotheque;
    /// let id = IdentifiantBibliotheque::Rfc8525 { revision: "2019-01-04".into(), content_id: "c-001".into() };
    /// assert_eq!(id.identifiant(), "c-001");
    /// ```
    pub fn identifiant(&self) -> &str {
        match self {
            IdentifiantBibliotheque::Rfc7895 { module_set_id, .. } => module_set_id,
            IdentifiantBibliotheque::Rfc8525 { content_id, .. } => content_id,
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
    ///   `content-id` en 1.1) : `BibliothequeInvalide` dont la raison **nomme le paramètre**
    ///   (RFC 7950 §5.6.4). Valeurs décodées du pourcentage.
    ///
    /// ```no_run
    /// use nos_yang::bibliotheque::IdentifiantBibliotheque;
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// let caps = vec![
    ///     "urn:ietf:params:netconf:capability:yang-library:1.0?revision=2016-06-21&module-set-id=m-042".to_owned(),
    /// ];
    /// let id = IdentifiantBibliotheque::depuis_capacites(&caps)?;
    /// assert_eq!(id.map(|i| i.identifiant().to_owned()), Some("m-042".to_owned()));
    /// # Ok(()) }
    /// ```
    pub fn depuis_capacites(
        capacites: &[String],
    ) -> Result<Option<IdentifiantBibliotheque>, ErreurYang> {
        verifier_capacites(capacites)?;
        if let Some(parametres) = parametres_de_capacite(capacites, CAPACITE_YL_11) {
            let revision = parametre_obligatoire(&parametres, "revision", CAPACITE_YL_11)?;
            let content_id = parametre_obligatoire(&parametres, "content-id", CAPACITE_YL_11)?;
            return Ok(Some(IdentifiantBibliotheque::Rfc8525 {
                revision,
                content_id,
            }));
        }
        if let Some(parametres) = parametres_de_capacite(capacites, CAPACITE_YL_10) {
            let revision = parametre_obligatoire(&parametres, "revision", CAPACITE_YL_10)?;
            let module_set_id =
                parametre_obligatoire(&parametres, "module-set-id", CAPACITE_YL_10)?;
            return Ok(Some(IdentifiantBibliotheque::Rfc7895 {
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
/// réservé aux pannes (`Io`, `Syntaxe` pour un texte illisible).
///
/// ```
/// use nos_yang::bibliotheque::SourceModules;
/// use nos_yang::contexte::FormatSource;
/// use nos_yang::erreurs::ErreurYang;
///
/// struct Vide;
/// impl SourceModules for Vide {
///     fn texte_module(&self, _nom: &str, _revision: Option<&str>)
///         -> Result<Option<(String, FormatSource)>, ErreurYang> { Ok(None) }
/// }
/// ```
pub trait SourceModules: Send + Sync {
    /// Texte du module `nom` à la révision demandée (`None` : la plus récente que la source
    /// connaît) et son format.
    ///
    /// ```no_run
    /// # fn exemple(source: &dyn nos_yang::bibliotheque::SourceModules) -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// let _t = source.texte_module("ex-biblio", Some("2024-04-01"))?;
    /// # Ok(()) }
    /// ```
    fn texte_module(
        &self,
        nom: &str,
        revision: Option<&str>,
    ) -> Result<Option<(String, FormatSource)>, ErreurYang>;
}

/// Source de modules qui lit un répertoire (non récursif).
///
/// # Recherche de `texte_module(nom, revision)`
///
/// 1. Un `nom` qui n'est pas un identifiant YANG, ou une `revision` qui n'est pas `AAAA-MM-JJ`,
///    donne `Ok(None)` sans toucher au disque (aucune traversée de répertoire possible).
/// 2. `revision: Some(r)` : `nom@r.yang`, puis `nom@r.yin`, puis `nom.yang`, puis `nom.yin`. Un
///    fichier sans révision dans son nom n'est accepté que si sa révision la plus récente
///    (lue par un `analyser_module` sans compilation) vaut `r`.
/// 3. `revision: None` : parmi les `nom@*.yang` / `nom@*.yin`, la plus grande révision (ordre
///    lexicographique ; YANG avant YIN à révision égale) ; sinon `nom.yang`, puis `nom.yin`.
/// 4. Un texte YIN avec `<!DOCTYPE` : `Err(Syntaxe)`. Rien trouvé : `Ok(None)`. Répertoire illisible ou fichier illisible : `Err(Io { chemin })`.
///    Contenu non UTF-8 : `Err(Syntaxe)`.
///
/// ```no_run
/// use std::path::PathBuf;
/// use nos_yang::bibliotheque::{RepertoireModules, SourceModules};
/// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
/// let src = RepertoireModules::nouveau(PathBuf::from("/modeles"));
/// let _t = src.texte_module("ex-biblio-v10", Some("2023-05-05"))?;
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct RepertoireModules {
    repertoire: PathBuf,
}

impl RepertoireModules {
    /// Crée la source ; ne lit rien (les erreurs viennent des recherches).
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_yang::bibliotheque::RepertoireModules;
    /// let _r = RepertoireModules::nouveau(PathBuf::from("/modeles"));
    /// ```
    pub fn nouveau(repertoire: PathBuf) -> RepertoireModules {
        RepertoireModules { repertoire }
    }
}

impl SourceModules for RepertoireModules {
    fn texte_module(
        &self,
        nom: &str,
        revision: Option<&str>,
    ) -> Result<Option<(String, FormatSource)>, ErreurYang> {
        if !identifiant_valide(nom) || revision.is_some_and(|r| !revision_valide(r)) {
            return Ok(None);
        }
        self.verifier_repertoire()?;
        match revision {
            Some(r) => self.chercher_revision(nom, r),
            None => self.chercher_derniere(nom),
        }
    }
}

// Méthodes qui touchent à la YANG library : placées ici (et non dans `contexte.rs`) pour que
// WP110 et WP111 aient des `owns` disjoints.

impl ConstructeurContexte {
    /// Prépare un constructeur à partir d'un jeu de modules.
    ///
    /// 1. Pour **chaque entrée** du jeu, dans l'ordre, `source.texte_module(nom, revision)` est
    ///    appelée **une fois** ; `Ok(None)` donne `ModuleIntrouvable { nom, revision }`. Une erreur
    ///    de la source est rendue telle quelle.
    /// 2. Les entrées `Implemente` sont ajoutées comme modules implémentés, avec **exactement**
    ///    leurs fonctionnalités (aucune autre) ; les `ImportSeulement` sont mises à disposition des
    ///    `import` sans être implémentées.
    /// 3. Fermeture des dépendances : pour chaque `import` / `include` des textes obtenus que le
    ///    jeu ne fournit pas (sous-modules, imports absents du jeu), la source est interrogée une
    ///    fois par couple (nom, révision) distinct, récursivement ; un `import` sans `revision-date`
    ///    est satisfait par toute révision déjà fournie du même nom (la plus récente). Introuvable :
    ///    `ModuleIntrouvable`. Ces modules supplémentaires ne sont pas implémentés (sous-modules
    ///    exceptés, qui suivent leur module). **Exception** : un `import` (pas un `include`) d'un
    ///    module interne de libyang (`MODULES_INTERNES` : `ietf-yang-metadata`, `yang`,
    ///    `ietf-inet-types`, `ietf-yang-types`, `ietf-datastores`, `ietf-yang-schema-mount`,
    ///    `ietf-yang-structure-ext`) que le jeu ne fournit pas et que la source ne connaît pas
    ///    (`Ok(None)`) n'est pas une erreur : libyang le fournit lui-même. Un texte rendu par la
    ///    source doit porter le nom demandé et, si l'`import` ou l'entrée donne une révision, cette
    ///    révision : sinon `BibliothequeInvalide`.
    /// 4. Chaque module de déviation cité par une entrée doit être une entrée `Implemente` du jeu ;
    ///    sinon `BibliothequeInvalide` nommant le module et sa déviation.
    ///
    /// Aucune fonctionnalité ni déviation n'est devinée. Les erreurs de syntaxe ou de compilation
    /// des textes sont rendues par `compiler()` (voir [`ConstructeurContexte`]). Une entrée
    /// `ImportSeulement` que personne n'importe (directement ou par fermeture) est ignorée avec un
    /// événement `tracing` `warn` : le contexte ne la liste pas.
    ///
    /// # Réseau et `CacheSchemas::remplir` (M6)
    ///
    /// La source est **synchrone** et `depuis_jeu` n'accède jamais au réseau. Règle pour M6 :
    /// `CacheSchemas::remplir` télécharge les textes des entrées retenues **puis** la fermeture de
    /// leurs dépendances, en lisant chaque texte avec [`analyser_module`] et en téléchargeant ce que
    /// ses `import` / `include` désignent hors du jeu ; un texte absent du cache donne `Ok(None)`
    /// donc `ModuleIntrouvable` ici.
    ///
    /// # Quand `jeu.empreinte() == ctx.empreinte()`
    ///
    /// Le contexte compilé depuis `jeu` a la même empreinte que `jeu` si et seulement si le jeu est
    /// **fermé** : (1) chaque `import` / `include` des modules est satisfait, avec la révision que
    /// le contexte choisira, par une entrée du jeu (les modules obtenus seulement par la fermeture
    /// de la source, hors jeu, s'ajoutent au contexte et changent l'empreinte) ; (2) la conformité
    /// de chaque entrée est l'état final : aucune entrée `ImportSeulement` n'est que libyang doive
    /// implémenter (cible d'`augment` ou de `deviation`, référence `leafref` / `when` / `must`) ;
    /// (3) toute entrée `ImportSeulement` est importée ; (4) les fonctionnalités et déviations de
    /// chaque entrée sont exactement celles que le contexte lira ; (5) les modules internes de
    /// libyang importés sont dans le jeu avec leur révision. Sinon, la relation exacte est
    /// `ctx.bibliotheque()` = le jeu **observé** du contexte (toujours vrai :
    /// `ctx.bibliotheque().empreinte() == ctx.empreinte()`).
    ///
    /// ```no_run
    /// use std::path::PathBuf;
    /// use nos_yang::bibliotheque::{JeuDeModules, RepertoireModules};
    /// use nos_yang::contexte::ConstructeurContexte;
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// # let jeu = JeuDeModules::default();
    /// let source = RepertoireModules::nouveau(PathBuf::from("/modeles"));
    /// let ctx = ConstructeurContexte::depuis_jeu(&jeu, &source)?.compiler()?;
    /// assert_eq!(ctx.empreinte(), jeu.empreinte());
    /// # Ok(()) }
    /// ```
    pub fn depuis_jeu(
        jeu: &JeuDeModules,
        source: &dyn SourceModules,
    ) -> Result<ConstructeurContexte, ErreurYang> {
        verifier_deviations(jeu)?;
        let mut fournis = lire_entrees_du_jeu(jeu, source)?;
        fermer_dependances(&mut fournis, source)?;
        assembler_constructeur(fournis)
    }
}

impl ContexteYang {
    /// Jeu de modules décrit par ce contexte, d'après [`ContexteYang::modules`] : une entrée par
    /// module listé, `espace_de_noms: Some(..)`, fonctionnalités actives, déviations,
    /// sous-modules, `emplacements` vide, `identifiant_contenu() == Some(empreinte en hexadécimal)`
    /// et `format_source() == Some(Rfc8525)`.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let jeu = ctx.bibliotheque();
    /// assert_eq!(jeu.empreinte(), ctx.empreinte());
    /// # }
    /// ```
    pub fn bibliotheque(&self) -> JeuDeModules {
        let mut entrees: Vec<EntreeModule> = self
            .modules_ref()
            .iter()
            .map(|m| EntreeModule {
                nom: m.nom.clone(),
                revision: m.revision.clone(),
                espace_de_noms: Some(m.espace_de_noms.clone()),
                conformite: if m.implemente {
                    Conformite::Implemente
                } else {
                    Conformite::ImportSeulement
                },
                fonctionnalites: trie_sans_doublon(m.fonctionnalites_actives.clone()),
                deviations: trie_sans_doublon(m.deviations.clone()),
                sous_modules: trie_sans_doublon(m.sous_modules.clone()),
                emplacements: Vec::new(),
            })
            .collect();
        entrees.sort_by(|a, b| (&a.nom, &a.revision).cmp(&(&b.nom, &b.revision)));
        JeuDeModules {
            entrees,
            identifiant_contenu: Some(self.empreinte().to_string()),
            format_source: Some(FormatBibliotheque::Rfc8525),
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
    /// Modules triés par nom puis révision, fonctionnalités, déviations et sous-modules triés ;
    /// `revision` omise si absente pour un `module` ; pour un `import-only-module`, la révision
    /// absente s'écrit `<revision/>` **vide** (clé de la RFC 8525) ; à la relecture, un `<revision/>`
    /// vide donne `None` ; les textes sont échappés (`&`, `<`, `>`, `"`). Un seul
    /// datastore, `running`, est déclaré. Relu par
    /// [`JeuDeModules::depuis_bibliotheque_xml`] avec `ietf-datastores:running`, il redonne un jeu
    /// égal à [`ContexteYang::bibliotheque`].
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let xml = ctx.bibliotheque_xml();
    /// assert!(xml.starts_with("<yang-library"));
    /// # }
    /// ```
    pub fn bibliotheque_xml(&self) -> String {
        let jeu = self.bibliotheque();
        let mut xml =
            format!("<yang-library xmlns=\"{ESPACE_BIBLIOTHEQUE}\"><module-set><name>nos</name>");
        for conformite in [Conformite::Implemente, Conformite::ImportSeulement] {
            for e in jeu.entrees().iter().filter(|e| e.conformite == conformite) {
                ecrire_module(&mut xml, e);
            }
        }
        xml.push_str(&format!(
            "</module-set><schema><name>nos</name><module-set>nos</module-set></schema>\
             <datastore><name xmlns:ds=\"{ESPACE_DATASTORES}\">ds:running</name>\
             <schema>nos</schema></datastore><content-id>{}</content-id></yang-library>",
            echapper(&self.empreinte().to_string())
        ));
        xml
    }
}

// ---------------------------------------------------------------------------------------------
// Validation, normalisation et fusion des entrées
// ---------------------------------------------------------------------------------------------

/// Trie et retire les doublons.
fn trie_sans_doublon<T: Ord>(mut valeurs: Vec<T>) -> Vec<T> {
    valeurs.sort();
    valeurs.dedup();
    valeurs
}

/// Un identifiant YANG de 255 octets au plus, sinon `BibliothequeInvalide`.
fn valider_identifiant(genre: &str, valeur: &str) -> Result<(), ErreurYang> {
    if identifiant_valide(valeur) {
        Ok(())
    } else {
        Err(invalide(format!(
            "{genre} « {} » : ce n'est pas un identifiant YANG valide",
            extrait(valeur)
        )))
    }
}

/// `Some("")` et `None` donnent `None` ; sinon la révision doit être `AAAA-MM-JJ`.
fn normaliser_revision(
    module: &str,
    revision: Option<String>,
) -> Result<Option<String>, ErreurYang> {
    match revision {
        None => Ok(None),
        Some(r) if r.is_empty() => Ok(None),
        Some(r) if revision_valide(&r) => Ok(Some(r)),
        Some(r) => Err(invalide(format!(
            "module {module} : la révision « {} » n'est pas de la forme AAAA-MM-JJ",
            extrait(&r)
        ))),
    }
}

/// Valide une entrée et trie ses listes.
fn normaliser_entree(mut e: EntreeModule) -> Result<EntreeModule, ErreurYang> {
    valider_identifiant("nom de module", &e.nom)?;
    e.revision = normaliser_revision(&e.nom, e.revision.take())?;
    if e.espace_de_noms
        .as_deref()
        .is_some_and(|ns| ns.trim().is_empty())
    {
        return Err(invalide(format!(
            "module {} : l'espace de noms (namespace) est vide",
            e.nom
        )));
    }
    for f in &e.fonctionnalites {
        valider_identifiant("fonctionnalité", f)?;
    }
    for d in &e.deviations {
        valider_identifiant("module de déviation", d)?;
    }
    let mut sous_modules = Vec::with_capacity(e.sous_modules.len());
    for (nom, revision) in std::mem::take(&mut e.sous_modules) {
        valider_identifiant("sous-module", &nom)?;
        let revision = normaliser_revision(&nom, revision)?;
        sous_modules.push((nom, revision));
    }
    e.sous_modules = trie_sans_doublon(sous_modules);
    e.fonctionnalites = trie_sans_doublon(e.fonctionnalites);
    e.deviations = trie_sans_doublon(e.deviations);
    e.emplacements = trie_sans_doublon(e.emplacements);
    Ok(e)
}

/// Ajoute à `a` le contenu de `b`, deux entrées du même (nom, révision).
fn fusionner_deux(a: &mut EntreeModule, b: EntreeModule) -> Result<(), ErreurYang> {
    match (&a.espace_de_noms, &b.espace_de_noms) {
        (Some(x), Some(y)) if x != y => {
            return Err(invalide(format!(
                "module {} : deux espaces de noms (namespace) différents, {} et {}",
                a.nom,
                extrait(x),
                extrait(y)
            )));
        }
        (None, Some(_)) => a.espace_de_noms = b.espace_de_noms,
        _ => {}
    }
    if b.conformite == Conformite::Implemente {
        a.conformite = Conformite::Implemente;
    }
    a.fonctionnalites =
        trie_sans_doublon([&a.fonctionnalites[..], &b.fonctionnalites[..]].concat());
    a.deviations = trie_sans_doublon([&a.deviations[..], &b.deviations[..]].concat());
    a.sous_modules = trie_sans_doublon([&a.sous_modules[..], &b.sous_modules[..]].concat());
    a.emplacements = trie_sans_doublon([&a.emplacements[..], &b.emplacements[..]].concat());
    Ok(())
}

/// Fusionne les entrées voisines de même (nom, révision) ; `entrees` est trié.
fn fusionner(entrees: Vec<EntreeModule>) -> Result<Vec<EntreeModule>, ErreurYang> {
    let mut sortie: Vec<EntreeModule> = Vec::with_capacity(entrees.len());
    for e in entrees {
        match sortie.last_mut() {
            Some(derniere) if derniere.nom == e.nom && derniere.revision == e.revision => {
                fusionner_deux(derniere, e)?;
            }
            _ => sortie.push(e),
        }
    }
    Ok(sortie)
}

/// Invariants d'un jeu trié et sans doublon : pas de fonctionnalité ni de déviation sur un
/// module importé, une seule révision implémentée par nom.
fn verifier_jeu(entrees: &[EntreeModule]) -> Result<(), ErreurYang> {
    for e in entrees {
        if e.conformite == Conformite::ImportSeulement
            && !(e.fonctionnalites.is_empty() && e.deviations.is_empty())
        {
            return Err(invalide(format!(
                "module {} : un module importé seulement n'a ni fonctionnalité ni déviation (RFC 8525 §3)",
                e.nom
            )));
        }
    }
    let mut debut = 0;
    while debut < entrees.len() {
        let nom = &entrees[debut].nom;
        let fin = entrees[debut..]
            .iter()
            .position(|e| e.nom != *nom)
            .map_or(entrees.len(), |p| debut + p);
        let mut revisions: Vec<String> = entrees[debut..fin]
            .iter()
            .filter(|e| e.conformite == Conformite::Implemente)
            .map(|e| {
                e.revision
                    .clone()
                    .unwrap_or_else(|| "sans-revision".to_owned())
            })
            .collect();
        if revisions.len() > 1 {
            revisions.sort();
            return Err(ErreurYang::RevisionEnConflit {
                nom: nom.clone(),
                revisions,
            });
        }
        debut = fin;
    }
    Ok(())
}

/// Normalise, trie et vérifie les entrées. `fusion` réunit les entrées de même (nom, révision) ;
/// sinon un doublon est une erreur.
fn construire_entrees(
    entrees: Vec<EntreeModule>,
    fusion: bool,
) -> Result<Vec<EntreeModule>, ErreurYang> {
    if entrees.len() > ENTREES_MAX {
        return Err(invalide(format!(
            "plus de {ENTREES_MAX} modules dans la YANG library"
        )));
    }
    let mut entrees = entrees
        .into_iter()
        .map(normaliser_entree)
        .collect::<Result<Vec<_>, _>>()?;
    entrees.sort_by(|a, b| (&a.nom, &a.revision).cmp(&(&b.nom, &b.revision)));
    let entrees = if fusion {
        fusionner(entrees)?
    } else {
        if let Some(d) = entrees
            .windows(2)
            .find(|p| p[0].nom == p[1].nom && p[0].revision == p[1].revision)
        {
            return Err(invalide(format!(
                "le module {} apparaît deux fois à la même révision",
                d[0].nom
            )));
        }
        entrees
    };
    verifier_jeu(&entrees)?;
    Ok(entrees)
}

// ---------------------------------------------------------------------------------------------
// Capacités du <hello>
// ---------------------------------------------------------------------------------------------

/// Paramètres d'une capacité : couples (clé, valeur brute).
type Parametres<'a> = Vec<(&'a str, &'a str)>;

/// Limites sur les capacités reçues.
fn verifier_capacites(capacites: &[String]) -> Result<(), ErreurYang> {
    if capacites.len() > CAPACITES_MAX {
        return Err(invalide(format!(
            "plus de {CAPACITES_MAX} capacités dans le hello"
        )));
    }
    if let Some(c) = capacites.iter().find(|c| c.len() > CAPACITE_MAX) {
        return Err(invalide(format!(
            "capacité de plus de {CAPACITE_MAX} octets : {}…",
            extrait(c)
        )));
    }
    Ok(())
}

/// Sépare une capacité en base (avant `?`) et paramètres (séparés par `&`, valeur après le
/// premier `=`). Rien n'est décodé.
fn separer_capacite(capacite: &str) -> (&str, Parametres<'_>) {
    let (base, requete) = capacite.split_once('?').unwrap_or((capacite, ""));
    let parametres = requete
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
        .collect();
    (base, parametres)
}

/// Valeur brute d'un paramètre ; répété, c'est une erreur.
fn parametre_unique<'a>(
    parametres: &[(&'a str, &'a str)],
    cle: &str,
) -> Result<Option<&'a str>, ErreurYang> {
    let mut valeurs = parametres
        .iter()
        .filter(|(k, _)| *k == cle)
        .map(|(_, v)| *v);
    let premiere = valeurs.next();
    if valeurs.next().is_some() {
        return Err(invalide(format!(
            "le paramètre « {cle} » est répété dans une même capacité"
        )));
    }
    Ok(premiere)
}

/// Chiffre hexadécimal.
fn chiffre_hexa(octet: Option<&u8>) -> Option<u8> {
    let valeur = char::from(*octet?).to_digit(16)?;
    u8::try_from(valeur).ok()
}

/// Décode `%XX` (octets UTF-8) ; `+` reste `+`.
fn decoder_pourcentage(valeur: &str) -> Result<String, ErreurYang> {
    let octets = valeur.as_bytes();
    let mut sortie: Vec<u8> = Vec::with_capacity(octets.len());
    let mut i = 0;
    while i < octets.len() {
        if octets[i] == b'%' {
            match (
                chiffre_hexa(octets.get(i + 1)),
                chiffre_hexa(octets.get(i + 2)),
            ) {
                (Some(haut), Some(bas)) => sortie.push(haut * 16 + bas),
                _ => {
                    return Err(invalide(format!(
                        "pourcentage mal formé dans « {} »",
                        extrait(valeur)
                    )));
                }
            }
            i += 3;
        } else {
            sortie.push(octets[i]);
            i += 1;
        }
    }
    String::from_utf8(sortie).map_err(|_| {
        invalide(format!(
            "« {} » décodé n'est pas de l'UTF-8",
            extrait(valeur)
        ))
    })
}

/// Valeur décodée d'un paramètre facultatif.
fn parametre_decode(parametres: &[(&str, &str)], cle: &str) -> Result<Option<String>, ErreurYang> {
    parametre_unique(parametres, cle)?
        .map(decoder_pourcentage)
        .transpose()
}

/// Liste séparée par des virgules (chaque élément décodé, éléments vides ignorés).
fn parametre_liste(parametres: &[(&str, &str)], cle: &str) -> Result<Vec<String>, ErreurYang> {
    match parametre_unique(parametres, cle)? {
        None => Ok(Vec::new()),
        Some(valeur) => valeur
            .split(',')
            .filter(|v| !v.is_empty())
            .map(decoder_pourcentage)
            .collect(),
    }
}

/// Paramètre obligatoire non vide de la capacité `yang-library`.
fn parametre_obligatoire(
    parametres: &[(&str, &str)],
    cle: &str,
    capacite: &str,
) -> Result<String, ErreurYang> {
    match parametre_decode(parametres, cle)? {
        Some(valeur) if !valeur.is_empty() => Ok(valeur),
        _ => Err(invalide(format!(
            "capacité {capacite} : le paramètre obligatoire « {cle} » est absent ou vide (RFC 7950 §5.6.4)"
        ))),
    }
}

/// Paramètres de la première capacité dont la base est `base`.
fn parametres_de_capacite<'a>(capacites: &'a [String], base: &str) -> Option<Parametres<'a>> {
    capacites.iter().find_map(|c| {
        let (b, parametres) = separer_capacite(c);
        (b == base).then_some(parametres)
    })
}

/// Module annoncé par une capacité, `None` si elle n'a pas de paramètre `module=`.
fn entree_de_capacite(capacite: &str) -> Result<Option<EntreeModule>, ErreurYang> {
    let (base, parametres) = separer_capacite(capacite);
    if !parametres.iter().any(|(k, _)| *k == "module") {
        return Ok(None);
    }
    let nom = parametre_decode(&parametres, "module")?.unwrap_or_default();
    if nom.is_empty() {
        return Err(invalide(format!(
            "capacité {} : le paramètre module est vide",
            extrait(capacite)
        )));
    }
    if base.is_empty() {
        return Err(invalide(format!(
            "capacité {} : l'espace de noms (namespace) est vide",
            extrait(capacite)
        )));
    }
    let mut entree = EntreeModule::nouvelle(&nom, None, Conformite::Implemente);
    entree.revision = parametre_decode(&parametres, "revision")?;
    entree.espace_de_noms = Some(base.to_owned());
    entree.fonctionnalites = parametre_liste(&parametres, "features")?;
    entree.deviations = parametre_liste(&parametres, "deviations")?;
    Ok(Some(entree))
}

// ---------------------------------------------------------------------------------------------
// Lecture XML d'une YANG library
// ---------------------------------------------------------------------------------------------

/// Élément d'un document XML (arène : `parent` et `enfants` sont des index).
struct Noeud {
    parent: Option<usize>,
    local: String,
    espace: Option<String>,
    /// Déclarations `xmlns` de l'élément : (préfixe, URI) ; préfixe vide pour `xmlns=`.
    declarations: Vec<(String, String)>,
    texte: String,
    enfants: Vec<usize>,
}

/// Document XML réduit à ce que la lecture d'une YANG library utilise. La racine est l'index 0.
struct Document {
    noeuds: Vec<Noeud>,
}

impl Document {
    /// Lit un document : refuse `<!DOCTYPE`, ne développe que les cinq entités prédéfinies et
    /// les références de caractère, vérifie les préfixes d'espaces de noms, la profondeur et le
    /// nombre d'éléments.
    fn analyser(texte: &str) -> Result<Document, ErreurYang> {
        use quick_xml::Reader;
        use quick_xml::events::Event;

        let texte = texte.strip_prefix('\u{feff}').unwrap_or(texte);
        let mut lecteur = Reader::from_str(texte);
        let mut document = Document { noeuds: Vec::new() };
        let mut pile: Vec<usize> = Vec::new();
        let mut racine_fermee = false;
        loop {
            let evenement = lecteur
                .read_event()
                .map_err(|e| invalide(format!("XML mal formé : {e}")))?;
            match evenement {
                Event::Eof => break,
                Event::DocType(_) => {
                    return Err(invalide(
                        "déclaration <!DOCTYPE refusée (aucune entité n'est développée)",
                    ));
                }
                Event::Start(e) => {
                    let index = document.ouvrir(&e, &pile, racine_fermee)?;
                    pile.push(index);
                }
                Event::Empty(e) => {
                    document.ouvrir(&e, &pile, racine_fermee)?;
                    racine_fermee |= pile.is_empty();
                }
                Event::End(_) => {
                    pile.pop();
                    racine_fermee |= pile.is_empty();
                }
                Event::Text(t) => document.ajouter_texte(&pile, &t.xml10_content())?,
                Event::CData(c) => document.ajouter_texte(&pile, &c)?,
                Event::GeneralRef(r) => {
                    let caractere = match &*r {
                        "lt" => '<',
                        "gt" => '>',
                        "amp" => '&',
                        "quot" => '"',
                        "apos" => '\'',
                        autre => match r.resolve_char_ref() {
                            Ok(Some(c)) => c,
                            _ => {
                                return Err(invalide(format!(
                                    "entité « {} » non définie",
                                    extrait(autre)
                                )));
                            }
                        },
                    };
                    let mut tampon = [0u8; 4];
                    document.ajouter_texte(&pile, caractere.encode_utf8(&mut tampon))?;
                }
                _ => {}
            }
        }
        if !pile.is_empty() {
            return Err(invalide(
                "document XML tronqué : un élément n'est pas fermé",
            ));
        }
        if document.noeuds.is_empty() {
            return Err(invalide("document XML vide : aucun élément"));
        }
        Ok(document)
    }

    /// Crée l'élément et le rattache à son parent.
    fn ouvrir(
        &mut self,
        e: &quick_xml::events::BytesStart<'_>,
        pile: &[usize],
        racine_fermee: bool,
    ) -> Result<usize, ErreurYang> {
        if pile.is_empty() && racine_fermee {
            return Err(invalide("le document a plusieurs éléments racine"));
        }
        if pile.len() >= PROFONDEUR_XML_MAX {
            return Err(invalide(format!(
                "imbrication de plus de {PROFONDEUR_XML_MAX} niveaux"
            )));
        }
        if self.noeuds.len() >= NOEUDS_XML_MAX {
            return Err(invalide(format!(
                "plus de {NOEUDS_XML_MAX} éléments dans le document"
            )));
        }
        let nom: String = e.name().as_ref().to_owned();
        let mut declarations = Vec::new();
        for attribut in e.attributes() {
            let attribut = attribut.map_err(|x| invalide(format!("XML mal formé : {x}")))?;
            let cle: &str = attribut.key.as_ref();
            let prefixe = if cle == "xmlns" {
                Some(String::new())
            } else {
                cle.strip_prefix("xmlns:").map(str::to_owned)
            };
            if let Some(prefixe) = prefixe {
                let valeur = attribut
                    .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                    .map_err(|x| invalide(format!("XML mal formé : {x}")))?;
                declarations.push((prefixe, valeur.into_owned()));
            }
        }
        let (prefixe, local) = nom.split_once(':').unwrap_or(("", nom.as_str()));
        let index = self.noeuds.len();
        self.noeuds.push(Noeud {
            parent: pile.last().copied(),
            local: local.to_owned(),
            espace: None,
            declarations,
            texte: String::new(),
            enfants: Vec::new(),
        });
        let espace = match self.resoudre(index, prefixe) {
            Some(uri) if !uri.is_empty() => Some(uri.to_owned()),
            Some(_) => None,
            None if prefixe.is_empty() => None,
            None => {
                return Err(invalide(format!(
                    "préfixe d'espace de noms (namespace) « {} » non déclaré",
                    extrait(prefixe)
                )));
            }
        };
        self.noeuds[index].espace = espace;
        if let Some(&parent) = pile.last() {
            self.noeuds[parent].enfants.push(index);
        }
        Ok(index)
    }

    /// Ajoute du texte à l'élément ouvert ; hors de la racine, seul l'espace blanc est permis.
    fn ajouter_texte(&mut self, pile: &[usize], texte: &str) -> Result<(), ErreurYang> {
        match pile.last() {
            Some(&index) => self.noeuds[index].texte.push_str(texte),
            None if texte.trim().is_empty() => {}
            None => return Err(invalide("du texte se trouve hors de l'élément racine")),
        }
        Ok(())
    }

    /// URI du préfixe (vide : espace par défaut) vu depuis l'élément `index`.
    fn resoudre(&self, index: usize, prefixe: &str) -> Option<&str> {
        let mut courant = Some(index);
        while let Some(i) = courant {
            let noeud = &self.noeuds[i];
            if let Some((_, uri)) = noeud.declarations.iter().find(|(p, _)| p == prefixe) {
                return Some(uri);
            }
            courant = noeud.parent;
        }
        None
    }

    /// Enfants de `index` nommés `nom` dans l'espace de noms de la YANG library, dans l'ordre du
    /// document.
    fn enfants<'a>(&'a self, index: usize, nom: &'a str) -> impl Iterator<Item = usize> + 'a {
        self.noeuds[index]
            .enfants
            .iter()
            .copied()
            .filter(move |&c| {
                let enfant = &self.noeuds[c];
                enfant.local == nom && enfant.espace.as_deref() == Some(ESPACE_BIBLIOTHEQUE)
            })
    }

    /// Premier enfant nommé `nom`.
    fn premier(&self, index: usize, nom: &str) -> Option<usize> {
        self.enfants(index, nom).next()
    }

    /// Texte de l'élément, sans espace blanc de part et d'autre.
    fn texte_de(&self, index: usize) -> &str {
        self.noeuds[index].texte.trim()
    }

    /// Texte du premier enfant nommé `nom`.
    fn valeur(&self, index: usize, nom: &str) -> Option<&str> {
        self.premier(index, nom).map(|c| self.texte_de(c))
    }

    /// Texte non vide du premier enfant nommé `nom`.
    fn valeur_non_vide(&self, index: usize, nom: &str) -> Option<&str> {
        self.valeur(index, nom).filter(|v| !v.is_empty())
    }

    /// Textes non vides de tous les enfants nommés `nom`.
    fn valeurs(&self, index: usize, nom: &str) -> Vec<String> {
        self.enfants(index, nom)
            .map(|c| self.texte_de(c))
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// Identité `module:nom` d'un identityref : le préfixe est résolu par les `xmlns` en portée ;
    /// l'espace de noms de `ietf-datastores` donne le module `ietf-datastores`, un préfixe
    /// inconnu est pris tel quel comme nom de module.
    fn identite(&self, index: usize) -> (String, String) {
        let texte = self.texte_de(index);
        let (prefixe, nom) = texte.split_once(':').unwrap_or(("", texte));
        let module = match self.resoudre(index, prefixe) {
            Some(ESPACE_DATASTORES) => "ietf-datastores".to_owned(),
            _ => prefixe.to_owned(),
        };
        (module, nom.to_owned())
    }

    /// Les éléments `yang-library` (RFC 8525) et `modules-state` (RFC 7895) du document, dont la
    /// racine est `rpc-reply` (on lit son enfant `data`), `data`, `yang-library` ou
    /// `modules-state`.
    fn bibliotheques(&self) -> Result<(Option<usize>, Option<usize>), ErreurYang> {
        let racine = &self.noeuds[0];
        let candidats: Vec<usize> = match racine.local.as_str() {
            "rpc-reply" => {
                let data = racine
                    .enfants
                    .iter()
                    .copied()
                    .find(|&c| self.noeuds[c].local == "data")
                    .ok_or_else(|| invalide("l'élément rpc-reply n'a pas d'enfant data"))?;
                self.noeuds[data].enfants.clone()
            }
            "data" => racine.enfants.clone(),
            "yang-library" | "modules-state" => vec![0],
            autre => {
                return Err(invalide(format!(
                    "élément racine « {} » inattendu (rpc-reply, data, yang-library ou modules-state attendu)",
                    extrait(autre)
                )));
            }
        };
        let mut rfc8525 = None;
        let mut rfc7895 = None;
        for index in candidats {
            let noeud = &self.noeuds[index];
            let cible = match noeud.local.as_str() {
                "yang-library" => &mut rfc8525,
                "modules-state" => &mut rfc7895,
                _ => continue,
            };
            if noeud.espace.as_deref() != Some(ESPACE_BIBLIOTHEQUE) {
                return Err(invalide(format!(
                    "l'élément {} n'est pas dans l'espace de noms (namespace) {ESPACE_BIBLIOTHEQUE}",
                    noeud.local
                )));
            }
            cible.get_or_insert(index);
        }
        Ok((rfc8525, rfc7895))
    }
}

/// Sous-modules d'un module : (nom, révision).
fn lire_sous_modules(
    document: &Document,
    module: usize,
    nom_module: &str,
) -> Result<Vec<(String, Option<String>)>, ErreurYang> {
    document
        .enfants(module, "submodule")
        .map(|s| {
            let nom = document.valeur_non_vide(s, "name").ok_or_else(|| {
                invalide(format!(
                    "élément « name » absent d'un sous-module du module {nom_module}"
                ))
            })?;
            let revision = document.valeur_non_vide(s, "revision").map(str::to_owned);
            Ok((nom.to_owned(), revision))
        })
        .collect()
}

/// Nom et espace de noms d'un module de la YANG library, tous deux obligatoires.
fn nom_et_espace(document: &Document, module: usize) -> Result<(&str, &str), ErreurYang> {
    let nom = document
        .valeur_non_vide(module, "name")
        .ok_or_else(|| invalide("élément « name » absent d'un module de la YANG library"))?;
    let espace = document
        .valeur_non_vide(module, "namespace")
        .ok_or_else(|| {
            invalide(format!(
                "élément « namespace » absent pour le module {}",
                extrait(nom)
            ))
        })?;
    Ok((nom, espace))
}

/// Un `module` ou `import-only-module` de la RFC 8525.
fn lire_module_rfc8525(
    document: &Document,
    module: usize,
    conformite: Conformite,
) -> Result<EntreeModule, ErreurYang> {
    let (nom, espace) = nom_et_espace(document, module)?;
    let mut entree = EntreeModule::nouvelle(nom, document.valeur(module, "revision"), conformite);
    entree.espace_de_noms = Some(espace.to_owned());
    entree.sous_modules = lire_sous_modules(document, module, nom)?;
    entree.emplacements = document.valeurs(module, "location");
    if conformite == Conformite::Implemente {
        entree.fonctionnalites = document.valeurs(module, "feature");
        entree.deviations = document.valeurs(module, "deviation");
    }
    Ok(entree)
}

/// Un `module` de la RFC 7895 (`modules-state`).
fn lire_module_rfc7895(document: &Document, module: usize) -> Result<EntreeModule, ErreurYang> {
    let (nom, espace) = nom_et_espace(document, module)?;
    let conformite = match document.valeur_non_vide(module, "conformance-type") {
        Some("implement") => Conformite::Implemente,
        Some("import") => Conformite::ImportSeulement,
        Some(autre) => {
            return Err(invalide(format!(
                "conformance-type « {} » inconnu pour le module {nom}",
                extrait(autre)
            )));
        }
        None => {
            return Err(invalide(format!(
                "élément « conformance-type » absent pour le module {nom}"
            )));
        }
    };
    let mut entree = EntreeModule::nouvelle(nom, document.valeur(module, "revision"), conformite);
    entree.espace_de_noms = Some(espace.to_owned());
    entree.sous_modules = lire_sous_modules(document, module, nom)?;
    entree.emplacements = document.valeurs(module, "schema");
    let fonctionnalites = document.valeurs(module, "feature");
    let mut deviations = Vec::new();
    for d in document.enfants(module, "deviation") {
        let deviation = document.valeur_non_vide(d, "name").ok_or_else(|| {
            invalide(format!(
                "élément « name » absent d'une deviation du module {nom}"
            ))
        })?;
        deviations.push(deviation.to_owned());
    }
    if conformite == Conformite::Implemente {
        entree.fonctionnalites = fonctionnalites;
        entree.deviations = deviations;
    } else if !(fonctionnalites.is_empty() && deviations.is_empty()) {
        tracing::warn!(
            module = %nom,
            "module importé seulement : fonctionnalités et déviations annoncées ignorées"
        );
    }
    Ok(entree)
}

/// Lit `modules-state` (RFC 7895). Le datastore n'intervient pas.
fn lire_rfc7895(document: &Document, etat: usize) -> Result<JeuDeModules, ErreurYang> {
    let identifiant = document
        .valeur_non_vide(etat, "module-set-id")
        .ok_or_else(|| invalide("élément « module-set-id » absent de modules-state"))?
        .to_owned();
    let mut entrees = Vec::new();
    for module in document.enfants(etat, "module") {
        entrees.push(lire_module_rfc7895(document, module)?);
    }
    Ok(JeuDeModules {
        entrees: construire_entrees(entrees, true)?,
        identifiant_contenu: Some(identifiant),
        format_source: Some(FormatBibliotheque::Rfc7895),
    })
}

/// Modules d'un `module-set` de la RFC 8525.
fn lire_module_set(document: &Document, ensemble: usize) -> Result<Vec<EntreeModule>, ErreurYang> {
    let mut entrees = Vec::new();
    for module in document.enfants(ensemble, "module") {
        entrees.push(lire_module_rfc8525(
            document,
            module,
            Conformite::Implemente,
        )?);
    }
    for module in document.enfants(ensemble, "import-only-module") {
        entrees.push(lire_module_rfc8525(
            document,
            module,
            Conformite::ImportSeulement,
        )?);
    }
    Ok(entrees)
}

/// Lit `yang-library` (RFC 8525) pour le datastore donné : liste `datastore`, puis `schema`, puis
/// union de ses `module-set`.
fn lire_rfc8525(
    document: &Document,
    bibliotheque: usize,
    datastore: &str,
) -> Result<JeuDeModules, ErreurYang> {
    let cible = datastore
        .split_once(':')
        .filter(|(m, n)| !m.is_empty() && !n.is_empty())
        .map(|(m, n)| (m.to_owned(), n.to_owned()))
        .ok_or_else(|| {
            invalide(format!(
                "datastore « {} » : la forme attendue est module:nom, par exemple ietf-datastores:running",
                extrait(datastore)
            ))
        })?;
    let declare = document
        .enfants(bibliotheque, "datastore")
        .find(|&d| {
            document
                .premier(d, "name")
                .is_some_and(|n| document.identite(n) == cible)
        })
        .ok_or_else(|| {
            invalide(format!(
                "le datastore {} n'est pas déclaré dans la YANG library",
                extrait(datastore)
            ))
        })?;
    let nom_schema = document.valeur_non_vide(declare, "schema").ok_or_else(|| {
        invalide(format!(
            "élément « schema » absent du datastore {}",
            extrait(datastore)
        ))
    })?;
    let schema = document
        .enfants(bibliotheque, "schema")
        .find(|&s| document.valeur(s, "name") == Some(nom_schema))
        .ok_or_else(|| {
            invalide(format!(
                "schéma « {} » inconnu (référencé par le datastore {})",
                extrait(nom_schema),
                extrait(datastore)
            ))
        })?;
    let mut entrees = Vec::new();
    for reference in document.enfants(schema, "module-set") {
        let nom_ensemble = document.texte_de(reference);
        let ensemble = document
            .enfants(bibliotheque, "module-set")
            .find(|&m| document.valeur(m, "name") == Some(nom_ensemble))
            .ok_or_else(|| {
                invalide(format!(
                    "module-set « {} » inconnu (référencé par le schéma {})",
                    extrait(nom_ensemble),
                    extrait(nom_schema)
                ))
            })?;
        entrees.extend(lire_module_set(document, ensemble)?);
    }
    Ok(JeuDeModules {
        entrees: construire_entrees(entrees, true)?,
        identifiant_contenu: document
            .valeur_non_vide(bibliotheque, "content-id")
            .map(str::to_owned),
        format_source: Some(FormatBibliotheque::Rfc8525),
    })
}

// ---------------------------------------------------------------------------------------------
// Écriture XML (RFC 8525)
// ---------------------------------------------------------------------------------------------

/// Échappe `&`, `<`, `>` et `"`.
fn echapper(texte: &str) -> String {
    let mut sortie = String::with_capacity(texte.len());
    for c in texte.chars() {
        match c {
            '&' => sortie.push_str("&amp;"),
            '<' => sortie.push_str("&lt;"),
            '>' => sortie.push_str("&gt;"),
            '"' => sortie.push_str("&quot;"),
            autre => sortie.push(autre),
        }
    }
    sortie
}

/// Écrit un `module` ou un `import-only-module`.
fn ecrire_module(xml: &mut String, e: &EntreeModule) {
    let implemente = e.conformite == Conformite::Implemente;
    let balise = if implemente {
        "module"
    } else {
        "import-only-module"
    };
    xml.push_str(&format!("<{balise}><name>{}</name>", echapper(&e.nom)));
    match (&e.revision, implemente) {
        (Some(r), _) => xml.push_str(&format!("<revision>{}</revision>", echapper(r))),
        (None, false) => xml.push_str("<revision/>"),
        (None, true) => {}
    }
    xml.push_str(&format!(
        "<namespace>{}</namespace>",
        echapper(e.espace_de_noms.as_deref().unwrap_or_default())
    ));
    for (nom, revision) in &e.sous_modules {
        xml.push_str(&format!("<submodule><name>{}</name>", echapper(nom)));
        if let Some(r) = revision {
            xml.push_str(&format!("<revision>{}</revision>", echapper(r)));
        }
        xml.push_str("</submodule>");
    }
    if implemente {
        for f in &e.fonctionnalites {
            xml.push_str(&format!("<feature>{}</feature>", echapper(f)));
        }
        for d in &e.deviations {
            xml.push_str(&format!("<deviation>{}</deviation>", echapper(d)));
        }
    }
    xml.push_str(&format!("</{balise}>"));
}

// ---------------------------------------------------------------------------------------------
// Répertoire de modules
// ---------------------------------------------------------------------------------------------

impl RepertoireModules {
    /// Le répertoire existe et est un répertoire.
    fn verifier_repertoire(&self) -> Result<(), ErreurYang> {
        let meta = std::fs::metadata(&self.repertoire).map_err(|e| ErreurYang::Io {
            chemin: self.repertoire.clone(),
            message: e.to_string(),
        })?;
        if meta.is_dir() {
            Ok(())
        } else {
            Err(ErreurYang::Io {
                chemin: self.repertoire.clone(),
                message: "ce n'est pas un répertoire".to_owned(),
            })
        }
    }

    /// Texte du fichier `fichier` du répertoire ; `Ok(None)` s'il n'existe pas. Un texte YIN est
    /// lu une fois par l'analyse d'en-tête (refus de `<!DOCTYPE`).
    fn lire_fichier(
        &self,
        fichier: &str,
        module: &str,
        format: FormatSource,
    ) -> Result<Option<String>, ErreurYang> {
        let chemin = self.repertoire.join(fichier);
        let io = |e: std::io::Error| ErreurYang::Io {
            chemin: chemin.clone(),
            message: e.to_string(),
        };
        let syntaxe = |message: String| ErreurYang::Syntaxe {
            module: module.to_owned(),
            ligne: None,
            message,
        };
        let meta = match std::fs::metadata(&chemin) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        if usize::try_from(meta.len()).map_or(true, |n| n > TAILLE_MAX_MODULE) {
            return Err(syntaxe(format!(
                "le fichier dépasse la taille maximale de {TAILLE_MAX_MODULE} octets"
            )));
        }
        let octets = match std::fs::read(&chemin) {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        let texte = String::from_utf8(octets)
            .map_err(|_| syntaxe("le contenu du fichier n'est pas de l'UTF-8".to_owned()))?;
        if format == FormatSource::Yin {
            analyser_module(&texte, format)?;
        }
        Ok(Some(texte))
    }

    /// `nom@r.yang`, `nom@r.yin`, puis `nom.yang` et `nom.yin` si leur révision la plus récente
    /// est `r`.
    fn chercher_revision(
        &self,
        nom: &str,
        revision: &str,
    ) -> Result<Option<(String, FormatSource)>, ErreurYang> {
        const FORMATS: [(&str, FormatSource); 2] =
            [("yang", FormatSource::Yang), ("yin", FormatSource::Yin)];
        for (extension, format) in FORMATS {
            if let Some(t) =
                self.lire_fichier(&format!("{nom}@{revision}.{extension}"), nom, format)?
            {
                return Ok(Some((t, format)));
            }
        }
        for (extension, format) in FORMATS {
            if let Some(t) = self.lire_fichier(&format!("{nom}.{extension}"), nom, format)?
                && analyser_module(&t, format)?.revision.as_deref() == Some(revision)
            {
                return Ok(Some((t, format)));
            }
        }
        Ok(None)
    }

    /// La plus grande révision parmi les `nom@*.yang` et `nom@*.yin` (YANG avant YIN à révision
    /// égale), sinon `nom.yang`, puis `nom.yin`.
    fn chercher_derniere(&self, nom: &str) -> Result<Option<(String, FormatSource)>, ErreurYang> {
        let io = |e: std::io::Error| ErreurYang::Io {
            chemin: self.repertoire.clone(),
            message: e.to_string(),
        };
        let prefixe = format!("{nom}@");
        // (révision, fichier, format)
        let mut candidats: Vec<(String, String, FormatSource)> = Vec::new();
        for entree in std::fs::read_dir(&self.repertoire).map_err(io)? {
            let entree = entree.map_err(io)?;
            let Some(fichier) = entree.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(reste) = fichier.strip_prefix(&prefixe) else {
                continue;
            };
            let (revision, format) = if let Some(r) = reste.strip_suffix(".yang") {
                (r, FormatSource::Yang)
            } else if let Some(r) = reste.strip_suffix(".yin") {
                (r, FormatSource::Yin)
            } else {
                continue;
            };
            if revision_valide(revision) {
                candidats.push((revision.to_owned(), fichier.clone(), format));
            }
        }
        // Révision décroissante ; à révision égale, YANG avant YIN.
        candidats.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then((a.2 == FormatSource::Yin).cmp(&(b.2 == FormatSource::Yin)))
        });
        for (_, fichier, format) in candidats {
            if let Some(t) = self.lire_fichier(&fichier, nom, format)? {
                return Ok(Some((t, format)));
            }
        }
        for (extension, format) in [("yang", FormatSource::Yang), ("yin", FormatSource::Yin)] {
            if let Some(t) = self.lire_fichier(&format!("{nom}.{extension}"), nom, format)? {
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
struct Fourni {
    nom: String,
    revision: Option<String>,
    texte: String,
    format: FormatSource,
    dependances: Vec<DependanceModule>,
    /// Sous-modules annoncés par l'entrée du jeu d'où vient ce texte.
    sous_modules: Vec<(String, Option<String>)>,
    /// Fonctionnalités à activer (entrée `Implemente` du jeu).
    fonctionnalites: Vec<String>,
    /// Vient d'une entrée du jeu (et non de la fermeture des dépendances).
    du_jeu: bool,
    implemente: bool,
    /// Atteint depuis un module implémenté.
    utilise: bool,
    traite: bool,
}

/// Chaque module cité en déviation est une entrée `Implemente` du jeu.
fn verifier_deviations(jeu: &JeuDeModules) -> Result<(), ErreurYang> {
    for e in jeu.entrees() {
        for d in &e.deviations {
            let presente = jeu
                .entrees()
                .iter()
                .any(|a| a.nom == *d && a.conformite == Conformite::Implemente);
            if !presente {
                return Err(invalide(format!(
                    "le module {} cite la déviation {d}, qui n'est pas un module implémenté du jeu",
                    e.nom
                )));
            }
        }
    }
    Ok(())
}

/// Une demande à la source par entrée du jeu.
fn lire_entrees_du_jeu(
    jeu: &JeuDeModules,
    source: &dyn SourceModules,
) -> Result<Vec<Fourni>, ErreurYang> {
    let mut fournis = Vec::with_capacity(jeu.entrees().len());
    for e in jeu.entrees() {
        let (texte, format) = source
            .texte_module(&e.nom, e.revision.as_deref())?
            .ok_or_else(|| ErreurYang::ModuleIntrouvable {
                nom: e.nom.clone(),
                revision: e.revision.clone(),
            })?;
        let analyse = analyser_module(&texte, format)?;
        if analyse.nom != e.nom {
            return Err(invalide(format!(
                "la source a rendu le texte du module {} à la place de {}",
                analyse.nom, e.nom
            )));
        }
        if e.revision.is_some() && analyse.revision != e.revision {
            return Err(invalide(format!(
                "la source a rendu le module {} à une autre révision que {}",
                e.nom,
                e.revision.as_deref().unwrap_or_default()
            )));
        }
        let implemente = e.conformite == Conformite::Implemente;
        fournis.push(Fourni {
            nom: e.nom.clone(),
            revision: e.revision.clone(),
            texte,
            format,
            dependances: analyse.dependances,
            sous_modules: e.sous_modules.clone(),
            fonctionnalites: e.fonctionnalites.clone(),
            du_jeu: true,
            implemente,
            utilise: implemente,
            traite: false,
        });
    }
    Ok(fournis)
}

/// Texte déjà fourni pour (nom, révision). Sans révision : le module implémenté, sinon le plus
/// récent.
fn chercher_fourni(fournis: &[Fourni], nom: &str, revision: Option<&str>) -> Option<usize> {
    match revision {
        Some(r) => fournis
            .iter()
            .position(|f| f.nom == nom && f.revision.as_deref() == Some(r)),
        None => fournis
            .iter()
            .enumerate()
            .filter(|(_, f)| f.nom == nom)
            .max_by_key(|(_, f)| (f.implemente, f.revision.clone()))
            .map(|(i, _)| i),
    }
}

/// Ajoute les modules que les `import` / `include` désignent hors du jeu, en interrogeant la
/// source une fois par couple (nom, révision), et marque les entrées atteintes.
fn fermer_dependances(
    fournis: &mut Vec<Fourni>,
    source: &dyn SourceModules,
) -> Result<(), ErreurYang> {
    let mut demandes: HashSet<(String, Option<String>)> = HashSet::new();
    let mut file: VecDeque<usize> = (0..fournis.len())
        .filter(|&i| fournis[i].implemente)
        .collect();
    while let Some(i) = file.pop_front() {
        if fournis[i].traite {
            continue;
        }
        fournis[i].traite = true;
        let dependances = fournis[i].dependances.clone();
        let sous_modules = fournis[i].sous_modules.clone();
        for dependance in dependances {
            let revision = match (&dependance.revision, dependance.genre) {
                (None, GenreDependance::Inclusion) => sous_modules
                    .iter()
                    .find(|(n, _)| *n == dependance.nom)
                    .and_then(|(_, r)| r.clone()),
                (r, _) => r.clone(),
            };
            let trouve = match chercher_fourni(fournis, &dependance.nom, revision.as_deref()) {
                Some(j) => Some(j),
                None if demandes.insert((dependance.nom.clone(), revision.clone())) => {
                    demander_dependance(fournis, source, &dependance, revision, &sous_modules)?
                }
                None => None,
            };
            if let Some(j) = trouve {
                fournis[j].utilise = true;
                file.push_back(j);
            }
        }
    }
    Ok(())
}

/// Interroge la source pour une dépendance absente du jeu et ajoute son texte.
fn demander_dependance(
    fournis: &mut Vec<Fourni>,
    source: &dyn SourceModules,
    dependance: &DependanceModule,
    revision: Option<String>,
    sous_modules: &[(String, Option<String>)],
) -> Result<Option<usize>, ErreurYang> {
    let Some((texte, format)) = source.texte_module(&dependance.nom, revision.as_deref())? else {
        if dependance.genre == GenreDependance::Import
            && MODULES_INTERNES.contains(&dependance.nom.as_str())
        {
            return Ok(None);
        }
        return Err(ErreurYang::ModuleIntrouvable {
            nom: dependance.nom.clone(),
            revision,
        });
    };
    let analyse = analyser_module(&texte, format)?;
    if analyse.nom != dependance.nom {
        return Err(invalide(format!(
            "la source a rendu le texte du module {} à la place de {}",
            analyse.nom, dependance.nom
        )));
    }
    if revision.is_some() && analyse.revision != revision {
        return Err(invalide(format!(
            "la source a rendu le module {} à une autre révision que {}",
            dependance.nom,
            revision.as_deref().unwrap_or_default()
        )));
    }
    if let Some(existant) = chercher_fourni(fournis, &analyse.nom, analyse.revision.as_deref()) {
        return Ok(Some(existant));
    }
    fournis.push(Fourni {
        nom: analyse.nom,
        revision: analyse.revision,
        texte,
        format,
        dependances: analyse.dependances,
        sous_modules: sous_modules.to_vec(),
        fonctionnalites: Vec::new(),
        du_jeu: false,
        implemente: false,
        utilise: true,
        traite: false,
    });
    Ok(Some(fournis.len() - 1))
}

/// Remplit le constructeur : modules implémentés (avec exactement leurs fonctionnalités), modules
/// mis à disposition des `import`.
fn assembler_constructeur(fournis: Vec<Fourni>) -> Result<ConstructeurContexte, ErreurYang> {
    let mut constructeur = ConstructeurContexte::nouveau();
    for f in fournis {
        if f.du_jeu && !f.utilise {
            tracing::warn!(
                module = %f.nom,
                "module importé seulement que personne n'importe : ignoré"
            );
            continue;
        }
        if f.implemente {
            constructeur = constructeur.ajouter_module_texte(&f.texte, f.format)?;
            if !f.fonctionnalites.is_empty() {
                let noms: Vec<&str> = f.fonctionnalites.iter().map(String::as_str).collect();
                constructeur = constructeur.activer_fonctionnalites(&f.nom, &noms);
            }
        } else {
            constructeur = constructeur.ajouter_import_texte(&f.texte, f.format)?;
        }
    }
    Ok(constructeur)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(nom: &str, revision: Option<&str>, conformite: Conformite) -> EntreeModule {
        EntreeModule::nouvelle(nom, revision, conformite)
    }

    // exigence: RFC6020-5.6.4-MUST-1
    #[test]
    fn separer_capacite_decoupe_base_et_parametres() {
        let (base, params) = separer_capacite("urn:x?module=a&&revision=&features");
        assert_eq!(base, "urn:x");
        assert_eq!(
            params,
            vec![("module", "a"), ("revision", ""), ("features", "")]
        );
        let (base, params) = separer_capacite("urn:sans-requete");
        assert_eq!(base, "urn:sans-requete");
        assert!(params.is_empty());
    }

    // exigence: RFC6020-5.6.4-MUST-1
    #[test]
    fn pourcentage_decode_et_plus_litteral() {
        assert_eq!(decoder_pourcentage("a%2Bb+c").unwrap(), "a+b+c");
        assert_eq!(decoder_pourcentage("%C3%A9").unwrap(), "é");
        assert_eq!(decoder_pourcentage("").unwrap(), "");
        for mauvais in ["%", "%a", "%zz", "a%2", "%FF"] {
            assert!(
                matches!(
                    decoder_pourcentage(mauvais),
                    Err(ErreurYang::BibliothequeInvalide { .. })
                ),
                "{mauvais}"
            );
        }
    }

    // exigence: RFC6020-5.6.4-MUST-1
    #[test]
    fn parametre_repete_refuse_inconnu_ignore() {
        let params = vec![("module", "a"), ("module", "b"), ("x", "1"), ("x", "2")];
        assert!(parametre_unique(&params, "module").is_err());
        assert_eq!(parametre_unique(&params, "absent").unwrap(), None);
        let e = entree_de_capacite("urn:x?module=a&x=1&x=2").unwrap();
        assert_eq!(e.map(|e| e.nom), Some("a".to_owned()));
    }

    // exigence: RFC6020-5.6.4-MUST-1
    #[test]
    fn liste_vide_virgules_et_separateur_non_decode() {
        let params = vec![("features", "a,,b%2Dc,"), ("deviations", "")];
        assert_eq!(
            parametre_liste(&params, "features").unwrap(),
            vec!["a".to_owned(), "b-c".to_owned()]
        );
        assert!(parametre_liste(&params, "deviations").unwrap().is_empty());
        assert!(parametre_liste(&params, "absent").unwrap().is_empty());
        let (_, p) = separer_capacite("urn:x?module=a%26b");
        assert_eq!(p, vec![("module", "a%26b")]);
        assert_eq!(decoder_pourcentage("a%26b").unwrap(), "a&b");
    }

    // exigence: RFC7950-5.6.4-MUST-3
    #[test]
    fn capacites_limites() {
        let trop = vec!["x".to_owned(); CAPACITES_MAX + 1];
        assert!(verifier_capacites(&trop).is_err());
        assert!(verifier_capacites(&[format!("u:{}", "a".repeat(CAPACITE_MAX))]).is_err());
        assert!(verifier_capacites(&[format!("u:{}", "a".repeat(CAPACITE_MAX - 2))]).is_ok());
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn fusion_reunit_et_trie() {
        let a = module("m", Some("2024-01-01"), Conformite::ImportSeulement);
        let mut b = module("m", Some("2024-01-01"), Conformite::Implemente);
        b.espace_de_noms = Some("urn:m".to_owned());
        b.fonctionnalites = vec!["z".to_owned(), "a".to_owned()];
        let v = construire_entrees(vec![b, a], true).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].conformite, Conformite::Implemente);
        assert_eq!(v[0].espace_de_noms.as_deref(), Some("urn:m"));
        assert_eq!(v[0].fonctionnalites, vec!["a".to_owned(), "z".to_owned()]);
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn fusion_refuse_deux_espaces_de_noms() {
        let mut a = module("m", None, Conformite::Implemente);
        a.espace_de_noms = Some("urn:a".to_owned());
        let mut b = module("m", None, Conformite::Implemente);
        b.espace_de_noms = Some("urn:b".to_owned());
        match construire_entrees(vec![a, b], true) {
            Err(ErreurYang::BibliothequeInvalide { raison }) => {
                assert!(raison.contains("namespace"), "{raison}");
            }
            autre => panic!("{autre:?}"),
        }
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn revision_absente_triee_avant_les_autres() {
        let v = construire_entrees(
            vec![
                module("m", Some("2024-01-01"), Conformite::ImportSeulement),
                module("m", None, Conformite::ImportSeulement),
                module("a", Some("2025-01-01"), Conformite::ImportSeulement),
            ],
            false,
        )
        .unwrap();
        let ordre: Vec<(&str, Option<&str>)> = v
            .iter()
            .map(|e| (e.nom.as_str(), e.revision.as_deref()))
            .collect();
        assert_eq!(
            ordre,
            vec![
                ("a", Some("2025-01-01")),
                ("m", None),
                ("m", Some("2024-01-01"))
            ]
        );
    }

    // exigence: RFC7950-5.6.5-MUST-1
    #[test]
    fn conflit_sans_revision_est_nomme() {
        let e = construire_entrees(
            vec![
                module("m", None, Conformite::Implemente),
                module("m", Some("2024-01-01"), Conformite::Implemente),
            ],
            false,
        )
        .unwrap_err();
        assert_eq!(
            e,
            ErreurYang::RevisionEnConflit {
                nom: "m".to_owned(),
                revisions: vec!["2024-01-01".to_owned(), "sans-revision".to_owned()],
            }
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn detection_de_la_racine() {
        let yl = "xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\"";
        let ok = format!("<modules-state {yl}><module-set-id>x</module-set-id></modules-state>");
        let d = Document::analyser(&ok).unwrap();
        assert_eq!(d.bibliotheques().unwrap(), (None, Some(0)));
        let data = format!("<data><yang-library {yl}/><autre/></data>");
        let d = Document::analyser(&data).unwrap();
        assert_eq!(d.bibliotheques().unwrap(), (Some(1), None));
        let reply = format!("<rpc-reply><ok/><data><x/><yang-library {yl}/></data></rpc-reply>");
        let d = Document::analyser(&reply).unwrap();
        assert!(matches!(d.bibliotheques().unwrap(), (Some(_), None)));
        let sans_data = Document::analyser("<rpc-reply><ok/></rpc-reply>").unwrap();
        assert!(sans_data.bibliotheques().is_err());
        let autre = Document::analyser("<autre/>").unwrap();
        assert!(autre.bibliotheques().is_err());
        let vide = Document::analyser("<data><x/></data>").unwrap();
        assert_eq!(vide.bibliotheques().unwrap(), (None, None));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn xml_entites_et_prefixes() {
        let d =
            Document::analyser("<r xmlns:p=\"urn:p\"><p:a>x&amp;y&#65;<![CDATA[<z>]]></p:a></r>")
                .unwrap();
        assert_eq!(d.noeuds[1].texte, "x&yA<z>");
        assert_eq!(d.noeuds[1].espace.as_deref(), Some("urn:p"));
        for mauvais in [
            "<r><p:a/></r>",
            "<r>&inconnue;</r>",
            "<r/><s/>",
            "texte<r/>",
            "<r><a></r>",
            "",
        ] {
            assert!(
                matches!(
                    Document::analyser(mauvais),
                    Err(ErreurYang::BibliothequeInvalide { .. })
                ),
                "{mauvais}"
            );
        }
        let profond = "<a>".repeat(PROFONDEUR_XML_MAX + 1);
        assert!(Document::analyser(&profond).is_err());
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn identite_du_datastore() {
        let d = Document::analyser(
            "<r xmlns:ds=\"urn:ietf:params:xml:ns:yang:ietf-datastores\"><a>ds:running</a><b>ietf-datastores:running</b><c>x</c></r>",
        )
        .unwrap();
        let attendu = ("ietf-datastores".to_owned(), "running".to_owned());
        assert_eq!(d.identite(1), attendu);
        assert_eq!(d.identite(2), attendu);
        assert_eq!(d.identite(3), (String::new(), "x".to_owned()));
    }

    // exigence: RFC8525-3-MUST-1
    #[test]
    fn echappement_xml() {
        assert_eq!(echapper("a&b<c>\"d"), "a&amp;b&lt;c&gt;&quot;d");
        let mut e = module("m", None, Conformite::ImportSeulement);
        e.espace_de_noms = Some("urn:a&b".to_owned());
        let mut xml = String::new();
        ecrire_module(&mut xml, &e);
        assert_eq!(
            xml,
            "<import-only-module><name>m</name><revision/><namespace>urn:a&amp;b</namespace></import-only-module>"
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn chercher_fourni_prefere_l_implemente() {
        let f = |nom: &str, rev: Option<&str>, implemente: bool| Fourni {
            nom: nom.to_owned(),
            revision: rev.map(str::to_owned),
            texte: String::new(),
            format: FormatSource::Yang,
            dependances: Vec::new(),
            sous_modules: Vec::new(),
            fonctionnalites: Vec::new(),
            du_jeu: true,
            implemente,
            utilise: false,
            traite: false,
        };
        let v = vec![
            f("m", Some("2024-01-01"), true),
            f("m", Some("2025-01-01"), false),
            f("n", None, false),
        ];
        assert_eq!(chercher_fourni(&v, "m", None), Some(0));
        assert_eq!(chercher_fourni(&v, "m", Some("2025-01-01")), Some(1));
        assert_eq!(chercher_fourni(&v, "m", Some("2000-01-01")), None);
        assert_eq!(chercher_fourni(&v, "n", None), Some(2));
        assert_eq!(chercher_fourni(&v, "z", None), None);
    }
    /// Source en mémoire : un texte par nom (la révision demandée est ignorée), appels notés.
    struct Memoire {
        textes: Vec<(&'static str, &'static str)>,
        appels: std::sync::Mutex<Vec<(String, Option<String>)>>,
    }

    impl Memoire {
        fn nouvelle(textes: Vec<(&'static str, &'static str)>) -> Memoire {
            Memoire {
                textes,
                appels: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn appels(&self) -> Vec<(String, Option<String>)> {
            self.appels.lock().unwrap().clone()
        }
    }

    impl SourceModules for Memoire {
        fn texte_module(
            &self,
            nom: &str,
            revision: Option<&str>,
        ) -> Result<Option<(String, FormatSource)>, ErreurYang> {
            self.appels
                .lock()
                .unwrap()
                .push((nom.to_owned(), revision.map(str::to_owned)));
            Ok(self
                .textes
                .iter()
                .find(|(n, _)| *n == nom)
                .map(|(_, t)| ((*t).to_owned(), FormatSource::Yang)))
        }
    }

    const MOD_A: &str = "module a { namespace \"urn:a\"; prefix a; revision 2024-01-01;         import b { prefix b; } import c { prefix c; revision-date 2023-01-01; } }";
    const MOD_B: &str =
        "module b { namespace \"urn:b\"; prefix b; include bsub; revision 2023-06-06; }";
    const MOD_BSUB: &str = "submodule bsub { belongs-to b { prefix b; } revision 2023-06-06; }";
    const MOD_C: &str = "module c { namespace \"urn:c\"; prefix c; revision 2023-01-01; }";

    fn jeu_a() -> JeuDeModules {
        JeuDeModules::depuis_entrees(vec![module(
            "a",
            Some("2024-01-01"),
            Conformite::Implemente,
        )])
        .unwrap()
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn depuis_jeu_ferme_les_dependances_une_fois_chacune() {
        let source = Memoire::nouvelle(vec![
            ("a", MOD_A),
            ("b", MOD_B),
            ("bsub", MOD_BSUB),
            ("c", MOD_C),
        ]);
        let constructeur = ConstructeurContexte::depuis_jeu(&jeu_a(), &source).unwrap();
        let mut demandes = source.appels();
        demandes.sort();
        assert_eq!(
            demandes,
            vec![
                ("a".to_owned(), Some("2024-01-01".to_owned())),
                ("b".to_owned(), None),
                ("bsub".to_owned(), None),
                ("c".to_owned(), Some("2023-01-01".to_owned())),
            ]
        );
        let mut noms: Vec<&str> = constructeur
            .textes()
            .iter()
            .map(|t| t.nom.as_str())
            .collect();
        noms.sort_unstable();
        assert_eq!(noms, vec!["a", "b", "bsub", "c"]);
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn depuis_jeu_import_introuvable_hors_jeu() {
        let source = Memoire::nouvelle(vec![("a", MOD_A), ("c", MOD_C)]);
        let e = ConstructeurContexte::depuis_jeu(&jeu_a(), &source).unwrap_err();
        assert_eq!(
            e,
            ErreurYang::ModuleIntrouvable {
                nom: "b".to_owned(),
                revision: None,
            }
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn depuis_jeu_repli_sur_un_module_interne() {
        let texte = "module a { namespace \"urn:a\"; prefix a; revision 2024-01-01;             import ietf-inet-types { prefix inet; } }";
        let source = Memoire::nouvelle(vec![("a", texte)]);
        let constructeur = ConstructeurContexte::depuis_jeu(&jeu_a(), &source).unwrap();
        assert!(
            source
                .appels()
                .contains(&("ietf-inet-types".to_owned(), None)),
            "la source est interrogée avant le repli"
        );
        assert_eq!(constructeur.textes().len(), 1);
        // Un `include` d'un nom interne n'a pas droit au repli.
        let texte = "module a { namespace \"urn:a\"; prefix a; revision 2024-01-01;             include yang; }";
        let source = Memoire::nouvelle(vec![("a", texte)]);
        let e = ConstructeurContexte::depuis_jeu(&jeu_a(), &source).unwrap_err();
        assert!(matches!(e, ErreurYang::ModuleIntrouvable { .. }), "{e:?}");
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn depuis_jeu_refuse_un_autre_nom_ou_une_autre_revision() {
        let autre_nom = Memoire::nouvelle(vec![("a", MOD_C)]);
        let e = ConstructeurContexte::depuis_jeu(&jeu_a(), &autre_nom).unwrap_err();
        assert!(
            matches!(&e, ErreurYang::BibliothequeInvalide { raison } if raison.contains('c')),
            "{e:?}"
        );
        let texte = "module a { namespace \"urn:a\"; prefix a; revision 2024-02-02; }";
        let autre_revision = Memoire::nouvelle(vec![("a", texte)]);
        let e = ConstructeurContexte::depuis_jeu(&jeu_a(), &autre_revision).unwrap_err();
        assert!(
            matches!(&e, ErreurYang::BibliothequeInvalide { raison } if raison.contains("2024-01-01")),
            "{e:?}"
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn depuis_jeu_refuse_une_dependance_a_la_mauvaise_revision_ou_au_mauvais_nom() {
        let c_recent = "module c { namespace \"urn:c\"; prefix c; revision 2024-05-05; }";
        let source = Memoire::nouvelle(vec![
            ("a", MOD_A),
            ("b", MOD_B),
            ("bsub", MOD_BSUB),
            ("c", c_recent),
        ]);
        let e = ConstructeurContexte::depuis_jeu(&jeu_a(), &source).unwrap_err();
        assert!(
            matches!(&e, ErreurYang::BibliothequeInvalide { raison } if raison.contains("2023-01-01")),
            "{e:?}"
        );
        let source = Memoire::nouvelle(vec![("a", MOD_A), ("b", MOD_C), ("c", MOD_C)]);
        let e = ConstructeurContexte::depuis_jeu(&jeu_a(), &source).unwrap_err();
        assert!(
            matches!(e, ErreurYang::BibliothequeInvalide { .. }),
            "{e:?}"
        );
    }
}
