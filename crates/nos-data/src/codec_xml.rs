//! Codec XML des données YANG, avec `quick-xml` (contrat de WP102).
//!
//! Quatre fonctions : [`decoder_xml`] et [`encoder_xml`] pour les arbres de données (`<data>`,
//! `<config>`), [`decoder_edition_xml`] et [`encoder_edition_xml`] pour les éditions
//! (`<edit-config>`). Invariants :
//!
//! - **I12** `decoder_xml(encoder_xml(a)) == a`, et `encoder_xml` est stable (ré-encoder l'arbre
//!   décodé de la sortie donne les mêmes octets). Le décodage se fait avec `portee: Tout` si l'arbre
//!   contient des nœuds `config false` (avec `Config` ils sont refusés : `NoeudNonConfig`), et avec
//!   `attribut_defaut: true` si l'encodage a eu `marquer_defauts: true` (les marques font alors
//!   l'aller-retour) ;
//! - **I13** pour une édition canonique `e` (voir `fusion.rs`) :
//!   `decoder_edition_xml(schema, encoder_edition_xml(&e, o)?.as_bytes(), d) == e` (égalité de
//!   `Edition`, c'est-à-dire des `racines`). Exceptions connues : un nœud `delete` / `remove` portant
//!   `valeur: Some(Chaine(""))` (relu avec `None`, voir le décodeur) ; une édition dont une valeur de
//!   `yang:key` / `yang:value` contient à la fois `'` et `"` (l'encodage échoue, voir
//!   [`encoder_edition_xml`]) ; une édition non canonique.
//!
//! Précondition de [`encoder_xml`] : l'arbre respecte I1 (toutes ses valeurs sont conformes). M1 ne
//! dit rien d'un `instance-identifier` dont une valeur de clé mêle `'` et `"` (non représentable en
//! XPath 1.0) : `Valeur::conforme_a` de `nos-data` le refuse (`ValeurInvalide`), donc un arbre valide
//! n'en contient pas et la sortie n'est jamais fausse.
//!
//! # Entrée
//!
//! - Une suite d'éléments de premier niveau, ou un seul `<config>` / `<data>` de l'espace de noms
//!   `urn:ietf:params:xml:ns:netconf:base:1.0` qui les contient. Si le premier élément est cette
//!   enveloppe, c'est le seul élément de premier niveau (sinon `XmlMalForme`). Une enveloppe vide, ou
//!   un document sans élément (octets vides ou blancs), donne un arbre (une édition) vide.
//! - UTF-8 obligatoire (un BOM UTF-8 est toléré) ; une déclaration XML est acceptée si son
//!   `encoding` est absent ou vaut `UTF-8` (sans tenir compte de la casse), sinon `XmlMalForme`.
//! - `<!DOCTYPE` : `DoctypeInterdit`. Seules les cinq entités prédéfinies et les références de
//!   caractères sont reconnues ; toute autre entité : `XmlMalForme`. Les sections CDATA sont du texte.
//!   Commentaires et instructions de traitement sont ignorés.
//! - Profondeur d'imbrication supérieure à `profondeur_max` : `ProfondeurExcessive`. Le décodeur ne
//!   doit jamais paniquer, quelle que soit l'entrée.
//! - L'espace de noms de chaque élément est résolu par les `xmlns` en portée ; il désigne le module
//!   (`ContexteYang::module_par_espace_de_noms`). Inconnu : `EspaceDeNomsInconnu` (ou élément ignoré
//!   avec `Inconnus::Ignorer`). Un élément enfant peut changer d'espace de noms (`augment`).
//! - Élément inconnu sous son parent : `CheminInconnu` (ou ignoré, avec son contenu, avec
//!   `Inconnus::Ignorer`). Attribut inconnu : `AttributInconnu` (ou ignoré avec `Ignorer`) ; les
//!   déclarations `xmlns` sont toujours permises.
//! - Texte d'une feuille pris tel quel, sans suppression d'espaces. Texte non blanc dans un
//!   conteneur ou une liste, ou élément enfant ouvert dans une feuille ou liste de feuilles :
//!   `GenreIncompatible`. Ordre des contrôles : lorsqu'un élément enfant s'ouvre sous un parent
//!   de genre feuille ou liste de feuilles, l'incompatibilité de genre (`GenreIncompatible`) est
//!   contrôlée et rejetée en priorité, avant même la vérification de l'espace de noms de l'enfant
//!   (y compris si son espace de noms est inconnu ou si l'option `Inconnus::Ignorer` est active).
//!   Blancs entre éléments ignorés.
//! - Valeur invalide : `ValeurInvalide`. Entrée de liste sans toutes ses clés : `ClesManquantes`.
//!   Clés acceptées à n'importe quelle place dans l'entrée. Même nœud deux fois (feuille, conteneur,
//!   entrée de même clés, entrée de liste de feuilles de même valeur) : `ElementDuplique`. Nœuds de
//!   plusieurs cas d'un choix : `CasMultiples`. Nœud `config false` avec `portee: Config` :
//!   `NoeudNonConfig`.
//! - Valeurs qui dépendent du XML : une `identityref` `pref:nom` (préfixe lié par un `xmlns` en
//!   portée à un espace de noms de module ; sans préfixe : espace de noms par défaut en portée) est
//!   traduite en `module:nom` avant `Valeur::depuis_lexical` ; un préfixe non lié donne
//!   `ValeurInvalide`. Un `instance-identifier` voit chaque `pref:nom` traduit en `module:nom`, y
//!   compris dans les prédicats (RFC 7950 §9.13.2).
//!
//! # Sortie canonique (octet pour octet)
//!
//! - Pas de déclaration XML. Guillemets doubles. Aucun espace superflu dans une balise.
//! - Chaque élément de premier niveau, et chaque élément qui change de module par rapport à son
//!   parent, porte `xmlns="<espace de noms du module>"`. Les autres n'en portent pas.
//! - Les préfixes dont une valeur a besoin (`identityref`, `instance-identifier`) sont déclarés sur
//!   l'élément feuille lui-même sous la forme `xmlns:<préfixe YANG du module>="<espace de noms>"`
//!   (préfixe de `InfoModule::prefixe`) ; si deux modules d'une même valeur ont le même préfixe, le
//!   second reçoit le préfixe suivi de `2`, puis `3`... dans l'ordre de première utilisation. Dans un
//!   `instance-identifier`, tous les noms (pas et clés des prédicats) sont préfixés. Une
//!   `identityref` est écrite `préfixe:nom`.
//! - **Préfixes réservés** : `nc`, `yang`, `wd`, `xml` et `xmlns` ne sont jamais attribués à un module.
//!   Si le préfixe YANG d'un module est l'un d'eux (ou ressemble à un préfixe déjà pris dans la
//!   même valeur), la règle de collision s'applique : on ajoute `2`, puis `3`... (`nc` donne `nc2`).
//! - **`yang:key` et `yang:value`** (éditions) : leurs valeurs `identityref` s'écrivent `préfixe:nom`
//!   et `instance-identifier` comme dans un texte de feuille (noms préfixés) ; les `xmlns:préfixe`
//!   nécessaires sont déclarés **sur l'élément qui porte l'attribut** (donc triés avec ses autres
//!   `xmlns:*`). Au décodage, les préfixes sont résolus avec les `xmlns` en portée sur cet élément et
//!   traduits en `module:nom` avant `depuis_lexical`. Les noms de clés de `yang:key` sont écrits sans
//!   préfixe ; au décodage, un préfixe doit désigner le module de la liste. L'ordre des clés dans
//!   `yang:key` est imposé : il doit suivre strictement l'ordre de la clause `key` du schéma YANG.
//! - **Littéraux de `yang:key` / `yang:value`** : syntaxe XPath 1.0, sans échappement : valeur entre
//!   apostrophes, ou entre guillemets si elle contient une apostrophe. Une valeur qui contient les
//!   deux sortes de guillemets n'est pas représentable : au décodage `AttributInvalide` ; à
//!   l'encodage `encoder_edition_xml` rend `Err(AttributInvalide)` (jamais une sortie fausse).
//! - Les préfixes `nc` (`urn:ietf:params:xml:ns:netconf:base:1.0`), `yang`
//!   (`urn:ietf:params:xml:ns:yang:1`) et `wd` (`urn:ietf:params:xml:ns:netconf:default:1.0`) sont
//!   déclarés sur l'élément de premier niveau dont un descendant (ou lui-même) en a besoin.
//! - Ordre des attributs : `xmlns`, puis les `xmlns:*` triés par préfixe (ordre des octets), puis
//!   `nc:operation`, `yang:insert`, `yang:key` / `yang:value`, `wd:default`.
//! - Échappement : `&` `<` `>` dans le texte ; `&` `<` `"` dans les attributs ; `\r` écrit `&#13;`
//!   (texte et attributs). Rien d'autre n'est échappé.
//! - Élément sans contenu : `<nom/>` (conteneur sans enfant, feuille `empty`, chaîne vide).
//! - Ordre des enfants : I5. Une liste `ordered-by user` suit l'ordre de l'arbre.
//! - Mode indenté (`indentation: Some(n)`) : un élément par ligne, `n` espaces par niveau,
//!   séparateur `\n`, pas de `\n` final ; une feuille tient sur une ligne. Mode compact : aucune
//!   espace ni `\n`.
//! - `Enveloppe::Config` / `Data` : `<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">…</config>`
//!   (`data` de même). Arbre vide sans enveloppe : chaîne vide ; avec enveloppe : `<data xmlns="…"/>`.
//! - `marquer_defauts: true` : les nœuds `est_defaut()` portent `wd:default="true"` (RFC 6243 §6).
//!   Sinon, la marque n'est pas écrite.
//!
//! Exemples chiffrés : proposition de contrat, §« codec XML ».

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use nos_yang::contexte::{ContexteYang, IdNoeudSchema};
use nos_yang::schema::{GenreNoeud, GenreType, NoeudSchema};
use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};

use crate::arbre::{ArbreDonnees, Position, VueNoeud};
use crate::chemin::{CheminDonnees, Etape, Predicat};
use crate::erreurs::ErreurDonnees;
use crate::fusion::{Edition, GenreOperation, Insertion, NoeudEdition};
use crate::valeur::Valeur;
use crate::validation::Portee;

const NS_NETCONF_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const NS_YANG_1: &str = "urn:ietf:params:xml:ns:yang:1";
const NS_WITH_DEFAULTS: &str = "urn:ietf:params:xml:ns:netconf:default:1.0";
const RESERVED_PREFIXES: &[&str] = &["nc", "yang", "wd", "xml", "xmlns"];

/// Que faire des éléments et attributs inconnus du schéma.
///
/// ```
/// use nos_data::codec_xml::Inconnus;
///
/// assert_eq!(Inconnus::default(), Inconnus::Rejeter);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Inconnus {
    /// Erreur (`CheminInconnu`, `EspaceDeNomsInconnu`, `AttributInconnu`).
    #[default]
    Rejeter,
    /// Ignorer l'élément (avec son contenu) ou l'attribut.
    Ignorer,
}

/// Enveloppe NETCONF écrite autour des données.
///
/// ```
/// use nos_data::codec_xml::Enveloppe;
///
/// assert_ne!(Enveloppe::Config, Enveloppe::Data);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Enveloppe {
    /// `<config>` (contenu d'un `<edit-config>` ou d'un `<copy-config>`).
    Config,
    /// `<data>` (réponse à `<get>` / `<get-config>`).
    Data,
}

/// Options de décodage.
///
/// ```
/// use nos_data::codec_xml::{Inconnus, OptionsDecodage};
/// use nos_data::validation::Portee;
///
/// let o = OptionsDecodage::default();
/// assert_eq!((o.portee, o.inconnus, o.attribut_defaut, o.profondeur_max), (Portee::Config, Inconnus::Rejeter, false, 256));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OptionsDecodage {
    /// `Config` : un nœud `config false` est refusé (`NoeudNonConfig`). `Tout` : permis.
    pub portee: Portee,
    /// Traitement des éléments et attributs inconnus. **Recommandation : `Rejeter` pour toute
    /// synchronisation ou détection d'écarts** (un élément ignoré est une donnée perdue en silence) ;
    /// `Ignorer` est réservé à l'exploration, avec les fonctions `*_detaille` qui rendent la liste
    /// des éléments ignorés.
    pub inconnus: Inconnus,
    /// Lire l'attribut `wd:default` des **arbres** (RFC 6243 §6, valeurs `true`, `false`, `1`, `0`,
    /// autre : `AttributInvalide`) : `true` / `1` marque le nœud par `definir_defaut` (sa valeur doit
    /// être un défaut effectif du nœud, sinon `ValeurInvalide`). Si `false`, l'attribut est traité
    /// comme un attribut inconnu. **Éditions** : en J1, `wd:default` est toujours refusé
    /// (`AttributInconnu`), quelle que soit cette option (RFC 6243 §2.3.3 ne concerne que les
    /// serveurs ; à reprendre si un équipement l'exige).
    pub attribut_defaut: bool,
    /// Imbrication maximale des éléments (l'enveloppe ne compte pas).
    pub profondeur_max: usize,
}

impl Default for OptionsDecodage {
    /// `Config`, `Rejeter`, `attribut_defaut: false`, `profondeur_max: 256`.
    fn default() -> OptionsDecodage {
        OptionsDecodage {
            portee: Portee::Config,
            inconnus: Inconnus::Rejeter,
            attribut_defaut: false,
            profondeur_max: 256,
        }
    }
}

/// Options d'encodage.
///
/// ```
/// use nos_data::codec_xml::OptionsEncodage;
///
/// let o = OptionsEncodage::default();
/// assert_eq!((o.indentation, o.enveloppe, o.marquer_defauts), (None, None, false));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct OptionsEncodage {
    /// `None` : compact. `Some(n)` : indenté de `n` espaces par niveau.
    pub indentation: Option<u8>,
    /// Enveloppe à écrire, ou `None`.
    pub enveloppe: Option<Enveloppe>,
    /// Écrire `wd:default="true"` sur les nœuds marqués (arbres seulement).
    pub marquer_defauts: bool,
}

/// Élément ou attribut ignoré par un décodage avec `Inconnus::Ignorer`.
///
/// ```
/// use nos_data::chemin::CheminDonnees;
/// use nos_data::codec_xml::ElementIgnore;
///
/// let e = ElementIgnore {
///     parent: CheminDonnees::racine(),
///     espace: "urn:autre".to_owned(),
///     nom: "inconnu".to_owned(),
///     est_attribut: false,
/// };
/// assert!(!e.est_attribut);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ElementIgnore {
    /// Chemin du nœud qui contenait l'élément ignoré (pour un attribut : du nœud qui le portait ; la
    /// racine pour un élément de premier niveau).
    pub parent: CheminDonnees,
    /// URI de l'espace de noms ; chaîne vide s'il n'y en a pas.
    pub espace: String,
    /// Nom local de l'élément ou de l'attribut.
    pub nom: String,
    /// `true` pour un attribut, `false` pour un élément.
    pub est_attribut: bool,
}

// -------------------------------------------------------------------------------------------------
// Gestion des espaces de noms XML et préfixes
// -------------------------------------------------------------------------------------------------

#[derive(Default, Clone)]
struct PorteeEspace {
    par_defaut: Option<String>,
    liaisons: Vec<(String, String)>,
}

#[derive(Default)]
struct SuiviEspaces {
    piles: Vec<PorteeEspace>,
}

impl SuiviEspaces {
    fn ouvrir(&mut self) {
        self.piles.push(PorteeEspace::default());
    }

    fn fermer(&mut self) {
        self.piles.pop();
    }

    fn fixer_par_defaut(&mut self, uri: String) {
        if let Some(derniere) = self.piles.last_mut() {
            derniere.par_defaut = Some(uri);
        }
    }

    fn lier_prefixe(&mut self, prefixe: String, uri: String) {
        if let Some(derniere) = self.piles.last_mut() {
            derniere.liaisons.push((prefixe, uri));
        }
    }

    fn espace_par_defaut(&self) -> &str {
        for portee in self.piles.iter().rev() {
            if let Some(ref d) = portee.par_defaut {
                return d.as_str();
            }
        }
        ""
    }

    fn resoudre_prefixe(&self, prefixe: &str) -> Option<&str> {
        if prefixe == "xml" {
            return Some("http://www.w3.org/XML/1998/namespace");
        }
        for portee in self.piles.iter().rev() {
            for (p, u) in portee.liaisons.iter().rev() {
                if p == prefixe {
                    return Some(u.as_str());
                }
            }
        }
        None
    }
}

// -------------------------------------------------------------------------------------------------
// Échappements et allocations de préfixes
// -------------------------------------------------------------------------------------------------

fn echapper_texte(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#13;"),
            _ => out.push(c),
        }
    }
    out
}

fn echapper_attribut(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\r' => out.push_str("&#13;"),
            _ => out.push(c),
        }
    }
    out
}

fn position_dans_texte(octets: &[u8], offset: usize) -> (u32, u32) {
    let offset = offset.min(octets.len());
    let mut ligne = 1u32;
    let mut debut_ligne = 0usize;
    for (i, &b) in octets[..offset].iter().enumerate() {
        if b == b'\n' {
            ligne += 1;
            debut_ligne = i + 1;
        }
    }
    let colonne = (offset - debut_ligne + 1) as u32;
    (ligne, colonne)
}

fn allouer_prefixes(
    modules: &[&str],
    ctx: &ContexteYang,
) -> (Vec<(String, String)>, BTreeMap<String, String>) {
    let mut module_vers_prefixe = BTreeMap::new();
    let mut prefixes_pris = HashSet::new();

    for &m in modules {
        if module_vers_prefixe.contains_key(m) {
            continue;
        }
        let base_pref = match ctx.module_ref(m) {
            Some(info) => info.prefixe.as_str(),
            None => m,
        };

        let est_reserve = RESERVED_PREFIXES.contains(&base_pref);
        let mut candidat = if est_reserve {
            format!("{base_pref}2")
        } else {
            base_pref.to_owned()
        };

        let mut compteur = if est_reserve { 2 } else { 1 };
        while prefixes_pris.contains(&candidat) {
            compteur += 1;
            candidat = format!("{base_pref}{compteur}");
        }

        prefixes_pris.insert(candidat.clone());
        module_vers_prefixe.insert(m.to_owned(), candidat);
    }

    let mut declarations = Vec::new();
    for (m, pref) in &module_vers_prefixe {
        let uri = match ctx.module_ref(m) {
            Some(info) => info.espace_de_noms.clone(),
            None => String::new(),
        };
        declarations.push((pref.clone(), uri));
    }
    declarations.sort_by(|a, b| a.0.cmp(&b.0));

    (declarations, module_vers_prefixe)
}

fn resoudre_valeur_texte(
    schema: NoeudSchema<'_>,
    texte: &str,
    espaces: &SuiviEspaces,
    chemin_noeud: &CheminDonnees,
    ctx: &ContexteYang,
) -> Result<String, ErreurDonnees> {
    let Some(tf) = schema.type_feuille() else {
        return Ok(texte.to_owned());
    };

    match tf.genre() {
        GenreType::Identityref => traduire_identityref_lexical(texte, espaces, chemin_noeud, ctx),
        GenreType::InstanceIdentifier => {
            traduire_instance_identifier_lexical(texte, espaces, chemin_noeud, ctx)
        }
        GenreType::Union => {
            let a_identity = tf
                .membres_union()
                .iter()
                .any(|m| m.genre() == GenreType::Identityref);
            if let Some(trad) = a_identity
                .then(|| {
                    traduire_identityref_lexical(texte, espaces, chemin_noeud, ctx)
                        .ok()
                        .filter(|t| Valeur::depuis_lexical(schema, t).is_ok())
                })
                .flatten()
            {
                return Ok(trad);
            }
            let a_instance = tf
                .membres_union()
                .iter()
                .any(|m| m.genre() == GenreType::InstanceIdentifier);
            if let Some(trad) = a_instance
                .then(|| {
                    traduire_instance_identifier_lexical(texte, espaces, chemin_noeud, ctx)
                        .ok()
                        .filter(|t| Valeur::depuis_lexical(schema, t).is_ok())
                })
                .flatten()
            {
                return Ok(trad);
            }
            Ok(texte.to_owned())
        }
        _ => Ok(texte.to_owned()),
    }
}

fn traduire_identityref_lexical(
    texte: &str,
    espaces: &SuiviEspaces,
    chemin_noeud: &CheminDonnees,
    ctx: &ContexteYang,
) -> Result<String, ErreurDonnees> {
    let (prefixe_opt, nom) = match texte.split_once(':') {
        Some((p, n)) => (Some(p), n),
        None => (None, texte),
    };

    let espace = match prefixe_opt {
        Some(p) => match espaces.resoudre_prefixe(p) {
            Some(uri) => uri,
            None => {
                return Err(ErreurDonnees::ValeurInvalide {
                    chemin: chemin_noeud.clone(),
                    valeur: texte.to_owned(),
                    raison: format!("préfixe XML « {p} » non déclaré"),
                    etiquette_app: None,
                });
            }
        },
        None => {
            let def = espaces.espace_par_defaut();
            if def.is_empty() {
                return Err(ErreurDonnees::ValeurInvalide {
                    chemin: chemin_noeud.clone(),
                    valeur: texte.to_owned(),
                    raison: "aucun espace de noms par défaut pour l'identité".to_owned(),
                    etiquette_app: None,
                });
            }
            def
        }
    };

    let Some(info) = ctx.module_par_espace_de_noms(espace) else {
        return Err(ErreurDonnees::ValeurInvalide {
            chemin: chemin_noeud.clone(),
            valeur: texte.to_owned(),
            raison: format!("aucun module pour l'espace de noms « {espace} »"),
            etiquette_app: None,
        });
    };

    Ok(format!("{}:{}", info.nom, nom))
}

fn traduire_instance_identifier_lexical(
    texte: &str,
    espaces: &SuiviEspaces,
    chemin_noeud: &CheminDonnees,
    ctx: &ContexteYang,
) -> Result<String, ErreurDonnees> {
    if !texte.starts_with('/') {
        return Err(ErreurDonnees::ValeurInvalide {
            chemin: chemin_noeud.clone(),
            valeur: texte.to_owned(),
            raison: "un instance-identifier doit commencer par « / »".to_owned(),
            etiquette_app: None,
        });
    }

    let mut out = String::with_capacity(texte.len() + 16);
    let mut reste = texte;

    while let Some(apres_slash) = reste.strip_prefix('/') {
        out.push('/');
        let fin_pas = apres_slash
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | ':')))
            .unwrap_or(apres_slash.len());
        let (pas_str, suite) = apres_slash.split_at(fin_pas);
        if pas_str.is_empty() {
            return Err(ErreurDonnees::ValeurInvalide {
                chemin: chemin_noeud.clone(),
                valeur: texte.to_owned(),
                raison: "pas vide dans l'instance-identifier".to_owned(),
                etiquette_app: None,
            });
        }

        let (prefix_opt, local_nom) = match pas_str.split_once(':') {
            Some((p, n)) => (Some(p), n),
            None => (None, pas_str),
        };

        if let Some(p) = prefix_opt {
            let Some(uri) = espaces.resoudre_prefixe(p) else {
                return Err(ErreurDonnees::ValeurInvalide {
                    chemin: chemin_noeud.clone(),
                    valeur: texte.to_owned(),
                    raison: format!("préfixe XML « {p} » non déclaré dans l'instance-identifier"),
                    etiquette_app: None,
                });
            };
            let Some(info) = ctx.module_par_espace_de_noms(uri) else {
                return Err(ErreurDonnees::ValeurInvalide {
                    chemin: chemin_noeud.clone(),
                    valeur: texte.to_owned(),
                    raison: format!("module introuvable pour « {uri} »"),
                    etiquette_app: None,
                });
            };
            out.push_str(&info.nom);
            out.push(':');
            out.push_str(local_nom);
        } else {
            let def = espaces.espace_par_defaut();
            if let Some(info) = (!def.is_empty())
                .then(|| ctx.module_par_espace_de_noms(def))
                .flatten()
            {
                out.push_str(&info.nom);
                out.push(':');
            }
            out.push_str(local_nom);
        }

        let mut apres_pas = suite;
        while apres_pas.starts_with('[') {
            let mut dans_guillemet: Option<char> = None;
            let mut fin_crochet = None;
            for (idx, ch) in apres_pas.char_indices().skip(1) {
                if let Some(q) = dans_guillemet {
                    if ch == q {
                        dans_guillemet = None;
                    }
                } else if ch == '\'' || ch == '"' {
                    dans_guillemet = Some(ch);
                } else if ch == ']' {
                    fin_crochet = Some(idx);
                    break;
                }
            }

            let Some(fin_crochet) = fin_crochet else {
                return Err(ErreurDonnees::ValeurInvalide {
                    chemin: chemin_noeud.clone(),
                    valeur: texte.to_owned(),
                    raison: "prédicat non fermé dans l'instance-identifier".to_owned(),
                    etiquette_app: None,
                });
            };
            let predicat_corps = &apres_pas[1..fin_crochet];
            out.push('[');

            if let Some((gauche, droite)) = predicat_corps.split_once('=') {
                let gauche_trim = gauche.trim();
                let droite_trim = droite.trim();
                if let Some((p, n)) = gauche_trim.split_once(':') {
                    let Some(uri) = espaces.resoudre_prefixe(p) else {
                        return Err(ErreurDonnees::ValeurInvalide {
                            chemin: chemin_noeud.clone(),
                            valeur: texte.to_owned(),
                            raison: format!("préfixe XML « {p} » non déclaré"),
                            etiquette_app: None,
                        });
                    };
                    let Some(info) = ctx.module_par_espace_de_noms(uri) else {
                        return Err(ErreurDonnees::ValeurInvalide {
                            chemin: chemin_noeud.clone(),
                            valeur: texte.to_owned(),
                            raison: format!("module introuvable pour « {uri} »"),
                            etiquette_app: None,
                        });
                    };
                    out.push_str(&info.nom);
                    out.push(':');
                    out.push_str(n);
                } else {
                    out.push_str(gauche_trim);
                }
                out.push('=');
                out.push_str(droite_trim);
            } else {
                out.push_str(predicat_corps.trim());
            }

            out.push(']');
            apres_pas = &apres_pas[fin_crochet + 1..];
        }

        reste = apres_pas;
    }

    if !reste.is_empty() {
        return Err(ErreurDonnees::ValeurInvalide {
            chemin: chemin_noeud.clone(),
            valeur: texte.to_owned(),
            raison: format!("caractères inattendus dans l'instance-identifier : « {reste} »"),
            etiquette_app: None,
        });
    }

    Ok(out)
}

fn analyser_yang_key(
    valeur_attr: &str,
    list_schema: NoeudSchema<'_>,
    espaces: &SuiviEspaces,
    chemin_elem: &CheminDonnees,
    ctx: &ContexteYang,
) -> Result<Predicat, ErreurDonnees> {
    let err_invalide = || ErreurDonnees::AttributInvalide {
        chemin: chemin_elem.clone(),
        attribut: "key".to_owned(),
        valeur: valeur_attr.to_owned(),
    };

    let cles_schema = list_schema.cles();
    let mut reste = valeur_attr.trim();
    let mut cles_parsed = Vec::new();

    while !reste.is_empty() {
        if !reste.starts_with('[') {
            return Err(err_invalide());
        }
        let bytes = reste.as_bytes();
        let mut i = 1;

        let mut eq_pos = None;
        while i < bytes.len() {
            if bytes[i] == b'=' {
                eq_pos = Some(i);
                i += 1;
                break;
            } else if bytes[i] == b']' {
                return Err(err_invalide());
            }
            i += 1;
        }
        let Some(eq) = eq_pos else {
            return Err(err_invalide());
        };
        let nom_cle_brut = reste[1..eq].trim();

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(err_invalide());
        }
        let delim = bytes[i];
        if delim != b'\'' && delim != b'"' {
            return Err(err_invalide());
        }
        let val_debut = i + 1;
        i += 1;

        while i < bytes.len() && bytes[i] != delim {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(err_invalide());
        }
        let val_fin = i;
        i += 1;

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b']' {
            return Err(err_invalide());
        }
        i += 1;

        let val_str = &reste[val_debut..val_fin];

        let (prefix_opt, local_nom) = match nom_cle_brut.split_once(':') {
            Some((p, n)) => (Some(p), n),
            None => (None, nom_cle_brut),
        };
        if let Some(p) = prefix_opt {
            let est_module_courant = p == list_schema.module()
                || espaces
                    .resoudre_prefixe(p)
                    .is_some_and(|ns| ns == list_schema.espace_de_noms());
            if !est_module_courant {
                return Err(err_invalide());
            }
        }

        cles_parsed.push((local_nom.to_owned(), val_str.to_owned()));
        reste = reste[i..].trim();
    }

    if cles_parsed.len() != cles_schema.len() {
        return Err(err_invalide());
    }

    let mut result_cles = Vec::new();
    for (schema_cle, (nom_cle, val_str)) in cles_schema.iter().zip(cles_parsed) {
        if schema_cle.nom() != nom_cle {
            return Err(err_invalide());
        }
        let val_resolue = resoudre_valeur_texte(*schema_cle, &val_str, espaces, chemin_elem, ctx)
            .map_err(|_| err_invalide())?;
        let canonique = match Valeur::depuis_lexical(*schema_cle, &val_resolue) {
            Ok(v) => v.canonique(),
            Err(_) => return Err(err_invalide()),
        };
        result_cles.push((nom_cle, canonique));
    }

    Ok(Predicat::Cles(result_cles))
}

// -------------------------------------------------------------------------------------------------
// Arbre intermédiaire pour le décodage
// -------------------------------------------------------------------------------------------------

enum DonneeLue<'s> {
    Feuille {
        schema: NoeudSchema<'s>,
        nom: String,
        module: String,
        valeur: Valeur,
        est_defaut: bool,
    },
    ListeFeuilles {
        schema: NoeudSchema<'s>,
        nom: String,
        module: String,
        valeur: Valeur,
        est_defaut: bool,
    },
    Conteneur {
        schema: NoeudSchema<'s>,
        nom: String,
        module: String,
        est_presence: bool,
        enfants: Vec<DonneeLue<'s>>,
    },
    EntreeListe {
        schema: NoeudSchema<'s>,
        nom: String,
        module: String,
        cles: Vec<(String, Valeur)>,
        enfants: Vec<DonneeLue<'s>>,
    },
}

impl<'s> DonneeLue<'s> {
    fn nom(&self) -> &str {
        match self {
            DonneeLue::Feuille { nom, .. }
            | DonneeLue::ListeFeuilles { nom, .. }
            | DonneeLue::Conteneur { nom, .. }
            | DonneeLue::EntreeListe { nom, .. } => nom.as_str(),
        }
    }

    fn module(&self) -> &str {
        match self {
            DonneeLue::Feuille { module, .. }
            | DonneeLue::ListeFeuilles { module, .. }
            | DonneeLue::Conteneur { module, .. }
            | DonneeLue::EntreeListe { module, .. } => module.as_str(),
        }
    }
}

struct CadreElem<'s> {
    schema_noeud: Option<NoeudSchema<'s>>,
    nom: String,
    module: String,
    chemin: CheminDonnees,
    est_enveloppe: bool,
    est_ignore: bool,
    texte_acc: String,
    a_texte: bool,
    enfants_vus: HashSet<CheminDonnees>,
    choix_vus: HashMap<IdNoeudSchema, IdNoeudSchema>,
    enfants: Vec<DonneeLue<'s>>,
    cles_recoltees: Vec<(String, Valeur)>,
    est_defaut: bool,
    operation: Option<GenreOperation>,
    insertion: Option<Insertion>,
    edition_enfants: Vec<NoeudEdition>,
    attr_insert: Option<String>,
    attr_key: Option<String>,
    attr_val: Option<String>,
}

fn maj_chemins_edition(
    noeuds: &mut [NoeudEdition],
    ancienne: &CheminDonnees,
    nouvelle: &CheminDonnees,
) {
    for ed in noeuds {
        if ancienne.est_prefixe_de(&ed.chemin) {
            let reste = &ed.chemin.etapes()[ancienne.profondeur()..];
            let mut n_etapes = nouvelle.etapes().to_vec();
            n_etapes.extend_from_slice(reste);
            ed.chemin = CheminDonnees::depuis_etapes(n_etapes);
        }
        maj_chemins_edition(&mut ed.enfants, ancienne, nouvelle);
    }
}

// -------------------------------------------------------------------------------------------------
// Décodeur principal
// -------------------------------------------------------------------------------------------------

struct Decodeur<'s> {
    schema: &'s Arc<ContexteYang>,
    options: &'s OptionsDecodage,
    espaces: SuiviEspaces,
    pile: Vec<CadreElem<'s>>,
    ignores: Vec<ElementIgnore>,
    profondeur: usize,
    profondeur_ignoree: usize,
    enveloppe_vue: bool,
    enveloppe_fermee: bool,
    premier_element_vu: bool,
    mode_edition: bool,
    racines_arbres: Vec<DonneeLue<'s>>,
    racines_edition: Vec<NoeudEdition>,
}

impl<'s> Decodeur<'s> {
    fn nouveau(
        schema: &'s Arc<ContexteYang>,
        options: &'s OptionsDecodage,
        mode_edition: bool,
    ) -> Self {
        Decodeur {
            schema,
            options,
            espaces: SuiviEspaces::default(),
            pile: Vec::new(),
            ignores: Vec::new(),
            profondeur: 0,
            profondeur_ignoree: 0,
            enveloppe_vue: false,
            enveloppe_fermee: false,
            premier_element_vu: false,
            mode_edition,
            racines_arbres: Vec::new(),
            racines_edition: Vec::new(),
        }
    }

    fn chemin_parent_courant(&self) -> CheminDonnees {
        for cadre in self.pile.iter().rev() {
            if !cadre.est_enveloppe && !cadre.est_ignore {
                return cadre.chemin.clone();
            }
        }
        CheminDonnees::racine()
    }

    fn parent_schema_courant(&self) -> Option<NoeudSchema<'s>> {
        for cadre in self.pile.iter().rev() {
            if !cadre.est_enveloppe && !cadre.est_ignore {
                return cadre.schema_noeud;
            }
        }
        None
    }

    fn ouvrir_element(
        &mut self,
        e: &quick_xml::events::BytesStart<'_>,
        octets: &[u8],
        pos: usize,
    ) -> Result<(), ErreurDonnees> {
        let err_mal_forme = |raison: String| {
            let (ligne, colonne) = position_dans_texte(octets, pos);
            ErreurDonnees::XmlMalForme {
                ligne,
                colonne,
                raison,
            }
        };

        if self.enveloppe_fermee {
            return Err(err_mal_forme(
                "élément après la fermeture de l'enveloppe NETCONF".to_owned(),
            ));
        }

        self.espaces.ouvrir();

        let mut attributs_bruts = Vec::new();
        for a_res in e.attributes() {
            let a = a_res.map_err(|err| err_mal_forme(err.to_string()))?;
            let k_str = a.key.as_ref();
            let v_str = a
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|err| err_mal_forme(err.to_string()))?;

            if k_str == "xmlns" {
                self.espaces.fixer_par_defaut(v_str.into_owned());
            } else if let Some(pref) = k_str.strip_prefix("xmlns:") {
                self.espaces
                    .lier_prefixe(pref.to_owned(), v_str.into_owned());
            } else {
                attributs_bruts.push((k_str.to_owned(), v_str.into_owned()));
            }
        }

        let qname = e.name();
        let raw_tag = qname.as_ref();
        let (pref_elem, local_tag) = match raw_tag.split_once(':') {
            Some((p, n)) => (Some(p), n),
            None => (None, raw_tag),
        };

        let uri_elem = match pref_elem {
            Some(p) => match self.espaces.resoudre_prefixe(p) {
                Some(u) => u.to_owned(),
                None => {
                    return Err(err_mal_forme(format!("préfixe XML « {p} » non déclaré")));
                }
            },
            None => self.espaces.espace_par_defaut().to_owned(),
        };

        let est_premier = !self.premier_element_vu;
        self.premier_element_vu = true;

        let est_enveloppe = est_premier
            && uri_elem == NS_NETCONF_BASE
            && (local_tag == "config" || local_tag == "data");

        if est_enveloppe {
            self.enveloppe_vue = true;
            if let Some((attr_k, _)) = attributs_bruts.into_iter().next() {
                return Err(ErreurDonnees::AttributInconnu {
                    chemin: CheminDonnees::racine(),
                    attribut: attr_k,
                });
            }
            self.pile.push(CadreElem {
                schema_noeud: None,
                nom: local_tag.to_owned(),
                module: String::new(),
                chemin: CheminDonnees::racine(),
                est_enveloppe: true,
                est_ignore: false,
                texte_acc: String::new(),
                a_texte: false,
                enfants_vus: HashSet::new(),
                choix_vus: HashMap::new(),
                enfants: Vec::new(),
                cles_recoltees: Vec::new(),
                est_defaut: false,
                operation: None,
                insertion: None,
                edition_enfants: Vec::new(),
                attr_insert: None,
                attr_key: None,
                attr_val: None,
            });
            return Ok(());
        }

        self.profondeur += 1;
        if self.profondeur > self.options.profondeur_max {
            return Err(ErreurDonnees::ProfondeurExcessive {
                limite: self.options.profondeur_max,
            });
        }

        if self.profondeur_ignoree > 0 {
            self.profondeur_ignoree += 1;
            self.pile.push(CadreElem {
                schema_noeud: None,
                nom: local_tag.to_owned(),
                module: String::new(),
                chemin: self.chemin_parent_courant(),
                est_enveloppe: false,
                est_ignore: true,
                texte_acc: String::new(),
                a_texte: false,
                enfants_vus: HashSet::new(),
                choix_vus: HashMap::new(),
                enfants: Vec::new(),
                cles_recoltees: Vec::new(),
                est_defaut: false,
                operation: None,
                insertion: None,
                edition_enfants: Vec::new(),
                attr_insert: None,
                attr_key: None,
                attr_val: None,
            });
            return Ok(());
        }

        let parent_chemin = self.chemin_parent_courant();
        if self
            .parent_schema_courant()
            .is_some_and(|p| matches!(p.genre(), GenreNoeud::Feuille | GenreNoeud::ListeFeuilles))
        {
            return Err(ErreurDonnees::GenreIncompatible {
                chemin: parent_chemin,
                raison: format!(
                    "un élément enfant « {local_tag} » ne peut pas être imbriqué dans une feuille ou liste de feuilles",
                ),
            });
        }
        let module_info = self.schema.module_par_espace_de_noms(&uri_elem);

        let Some(mod_info) = module_info else {
            if self.options.inconnus == Inconnus::Rejeter {
                return Err(ErreurDonnees::EspaceDeNomsInconnu { espace: uri_elem });
            } else {
                self.profondeur_ignoree = 1;
                self.ignores.push(ElementIgnore {
                    parent: parent_chemin.clone(),
                    espace: uri_elem,
                    nom: local_tag.to_owned(),
                    est_attribut: false,
                });
                self.pile.push(CadreElem {
                    schema_noeud: None,
                    nom: local_tag.to_owned(),
                    module: String::new(),
                    chemin: parent_chemin,
                    est_enveloppe: false,
                    est_ignore: true,
                    texte_acc: String::new(),
                    a_texte: false,
                    enfants_vus: HashSet::new(),
                    choix_vus: HashMap::new(),
                    enfants: Vec::new(),
                    cles_recoltees: Vec::new(),
                    est_defaut: false,
                    operation: None,
                    insertion: None,
                    edition_enfants: Vec::new(),
                    attr_insert: None,
                    attr_key: None,
                    attr_val: None,
                });
                return Ok(());
            }
        };

        let schema_noeud = match self.parent_schema_courant() {
            None => self
                .schema
                .racines()
                .into_iter()
                .find(|r| r.module() == mod_info.nom && r.nom() == local_tag),
            Some(parent_s) => parent_s.enfant(Some(&mod_info.nom), local_tag),
        };

        let Some(s_noeud) = schema_noeud else {
            let chemin_inconnu =
                parent_chemin.joindre(Etape::simple(Some(&mod_info.nom), local_tag));
            if self.options.inconnus == Inconnus::Rejeter {
                return Err(ErreurDonnees::CheminInconnu {
                    chemin: chemin_inconnu,
                });
            } else {
                self.profondeur_ignoree = 1;
                self.ignores.push(ElementIgnore {
                    parent: parent_chemin.clone(),
                    espace: uri_elem,
                    nom: local_tag.to_owned(),
                    est_attribut: false,
                });
                self.pile.push(CadreElem {
                    schema_noeud: None,
                    nom: local_tag.to_owned(),
                    module: mod_info.nom,
                    chemin: parent_chemin,
                    est_enveloppe: false,
                    est_ignore: true,
                    texte_acc: String::new(),
                    a_texte: false,
                    enfants_vus: HashSet::new(),
                    choix_vus: HashMap::new(),
                    enfants: Vec::new(),
                    cles_recoltees: Vec::new(),
                    est_defaut: false,
                    operation: None,
                    insertion: None,
                    edition_enfants: Vec::new(),
                    attr_insert: None,
                    attr_key: None,
                    attr_val: None,
                });
                return Ok(());
            }
        };

        let chemin_elem_base =
            parent_chemin.joindre(Etape::simple(Some(s_noeud.module()), s_noeud.nom()));

        if self.options.portee == Portee::Config && !s_noeud.est_config() {
            return Err(ErreurDonnees::NoeudNonConfig {
                chemin: chemin_elem_base,
            });
        }

        let genre = s_noeud.genre();
        let est_valide = match genre {
            GenreNoeud::Feuille | GenreNoeud::ListeFeuilles | GenreNoeud::Conteneur { .. } => true,
            GenreNoeud::Liste => !s_noeud.cles().is_empty(),
            _ => false,
        };

        if !est_valide {
            if self.options.inconnus == Inconnus::Rejeter {
                return Err(ErreurDonnees::GenreIncompatible {
                    chemin: chemin_elem_base,
                    raison: "genre non pris en charge en J1".to_owned(),
                });
            } else {
                self.profondeur_ignoree = 1;
                self.ignores.push(ElementIgnore {
                    parent: parent_chemin.clone(),
                    espace: uri_elem,
                    nom: local_tag.to_owned(),
                    est_attribut: false,
                });
                self.pile.push(CadreElem {
                    schema_noeud: None,
                    nom: local_tag.to_owned(),
                    module: s_noeud.module().to_owned(),
                    chemin: parent_chemin,
                    est_enveloppe: false,
                    est_ignore: true,
                    texte_acc: String::new(),
                    a_texte: false,
                    enfants_vus: HashSet::new(),
                    choix_vus: HashMap::new(),
                    enfants: Vec::new(),
                    cles_recoltees: Vec::new(),
                    est_defaut: false,
                    operation: None,
                    insertion: None,
                    edition_enfants: Vec::new(),
                    attr_insert: None,
                    attr_key: None,
                    attr_val: None,
                });
                return Ok(());
            }
        }

        let mut est_defaut = false;
        let mut op_opt = None;
        let mut ins_opt = None;
        let mut key_attr = None;
        let mut val_attr = None;
        let mut vus_attributs: HashSet<(String, String)> = HashSet::new();

        for (k_str, v_str) in attributs_bruts {
            let (a_pref, a_local) = match k_str.split_once(':') {
                Some((p, n)) => (Some(p), n),
                None => (None, k_str.as_str()),
            };
            let a_uri = match a_pref {
                Some(p) => match self.espaces.resoudre_prefixe(p) {
                    Some(u) => u,
                    None => {
                        return Err(err_mal_forme(format!("préfixe XML « {p} » non déclaré")));
                    }
                },
                None => "",
            };

            if !vus_attributs.insert((a_uri.to_owned(), a_local.to_owned())) {
                return Err(err_mal_forme(format!(
                    "attribut « {a_local} » dupliqué dans l'espace de noms « {a_uri} »"
                )));
            }

            if !self.mode_edition {
                if a_uri == NS_WITH_DEFAULTS && a_local == "default" {
                    if self.options.attribut_defaut {
                        match v_str.as_str() {
                            "true" | "1" => est_defaut = true,
                            "false" | "0" => est_defaut = false,
                            _ => {
                                return Err(ErreurDonnees::AttributInvalide {
                                    chemin: chemin_elem_base,
                                    attribut: "default".to_owned(),
                                    valeur: v_str,
                                });
                            }
                        }
                    } else if self.options.inconnus == Inconnus::Rejeter {
                        return Err(ErreurDonnees::AttributInconnu {
                            chemin: chemin_elem_base,
                            attribut: "default".to_owned(),
                        });
                    } else {
                        self.ignores.push(ElementIgnore {
                            parent: chemin_elem_base.clone(),
                            espace: NS_WITH_DEFAULTS.to_owned(),
                            nom: "default".to_owned(),
                            est_attribut: true,
                        });
                    }
                } else if self.options.inconnus == Inconnus::Rejeter {
                    return Err(ErreurDonnees::AttributInconnu {
                        chemin: chemin_elem_base,
                        attribut: a_local.to_owned(),
                    });
                } else {
                    self.ignores.push(ElementIgnore {
                        parent: chemin_elem_base.clone(),
                        espace: a_uri.to_owned(),
                        nom: a_local.to_owned(),
                        est_attribut: true,
                    });
                }
            } else {
                if a_local == "default" {
                    return Err(ErreurDonnees::AttributInconnu {
                        chemin: chemin_elem_base,
                        attribut: "default".to_owned(),
                    });
                } else if a_uri == NS_NETCONF_BASE && a_local == "operation" {
                    let genre_op = GenreOperation::depuis_xml(&v_str);
                    let Some(g) = genre_op else {
                        return Err(ErreurDonnees::AttributInvalide {
                            chemin: chemin_elem_base,
                            attribut: "operation".to_owned(),
                            valeur: v_str,
                        });
                    };
                    op_opt = Some(g);
                } else if a_uri == NS_YANG_1 && a_local == "insert" {
                    ins_opt = Some(v_str);
                } else if a_uri == NS_YANG_1 && a_local == "key" {
                    key_attr = Some(v_str);
                } else if a_uri == NS_YANG_1 && a_local == "value" {
                    val_attr = Some(v_str);
                } else if self.options.inconnus == Inconnus::Rejeter {
                    return Err(ErreurDonnees::AttributInconnu {
                        chemin: chemin_elem_base,
                        attribut: a_local.to_owned(),
                    });
                } else {
                    self.ignores.push(ElementIgnore {
                        parent: chemin_elem_base.clone(),
                        espace: a_uri.to_owned(),
                        nom: a_local.to_owned(),
                        est_attribut: true,
                    });
                }
            }
        }

        let insertion_finale = if self.mode_edition {
            if s_noeud.genre() == GenreNoeud::Feuille
                || matches!(s_noeud.genre(), GenreNoeud::Conteneur { .. })
            {
                if ins_opt.is_some() {
                    return Err(ErreurDonnees::AttributInconnu {
                        chemin: chemin_elem_base,
                        attribut: "insert".to_owned(),
                    });
                }
                if key_attr.is_some() {
                    return Err(ErreurDonnees::AttributInconnu {
                        chemin: chemin_elem_base,
                        attribut: "key".to_owned(),
                    });
                }
                if val_attr.is_some() {
                    return Err(ErreurDonnees::AttributInconnu {
                        chemin: chemin_elem_base,
                        attribut: "value".to_owned(),
                    });
                }
                None
            } else {
                // Pour Liste et ListeFeuilles, validé dans fermer_element
                None
            }
        } else {
            None
        };

        self.pile.push(CadreElem {
            schema_noeud: Some(s_noeud),
            nom: local_tag.to_owned(),
            module: s_noeud.module().to_owned(),
            chemin: chemin_elem_base,
            est_enveloppe: false,
            est_ignore: false,
            texte_acc: String::new(),
            a_texte: false,
            enfants_vus: HashSet::new(),
            choix_vus: HashMap::new(),
            enfants: Vec::new(),
            cles_recoltees: Vec::new(),
            est_defaut,
            operation: op_opt,
            insertion: insertion_finale,
            edition_enfants: Vec::new(),
            attr_insert: ins_opt,
            attr_key: key_attr,
            attr_val: val_attr,
        });

        Ok(())
    }

    fn ajouter_texte(&mut self, s: &str, octets: &[u8], pos: usize) -> Result<(), ErreurDonnees> {
        let Some(cadre) = self.pile.last_mut() else {
            if !s.trim().is_empty() {
                let (ligne, colonne) = position_dans_texte(octets, pos);
                return Err(ErreurDonnees::XmlMalForme {
                    ligne,
                    colonne,
                    raison: "texte non blanc hors de tout élément".to_owned(),
                });
            }
            return Ok(());
        };

        if cadre.est_enveloppe {
            if !s.trim().is_empty() {
                let (ligne, colonne) = position_dans_texte(octets, pos);
                return Err(ErreurDonnees::XmlMalForme {
                    ligne,
                    colonne,
                    raison: "texte non blanc directement dans l'enveloppe".to_owned(),
                });
            }
            return Ok(());
        }

        if cadre.est_ignore {
            return Ok(());
        }

        let Some(s_noeud) = cadre.schema_noeud else {
            return Ok(());
        };

        match s_noeud.genre() {
            GenreNoeud::Conteneur { .. } | GenreNoeud::Liste => {
                if !s.trim().is_empty() {
                    return Err(ErreurDonnees::GenreIncompatible {
                        chemin: cadre.chemin.clone(),
                        raison: "texte dans un conteneur ou une liste".to_owned(),
                    });
                }
            }
            GenreNoeud::Feuille | GenreNoeud::ListeFeuilles => {
                cadre.a_texte = true;
                cadre.texte_acc.push_str(s);
            }
            _ => {}
        }

        Ok(())
    }

    fn fermer_element(&mut self) -> Result<(), ErreurDonnees> {
        let Some(mut cadre) = self.pile.pop() else {
            return Ok(());
        };

        if cadre.est_enveloppe {
            self.espaces.fermer();
            self.enveloppe_fermee = true;
            return Ok(());
        }

        self.profondeur = self.profondeur.saturating_sub(1);

        if cadre.est_ignore {
            self.espaces.fermer();
            if self.profondeur_ignoree > 0 {
                self.profondeur_ignoree -= 1;
            }
            return Ok(());
        }

        let s_noeud = match cadre.schema_noeud {
            Some(s) => s,
            None => {
                self.espaces.fermer();
                return Ok(());
            }
        };

        let est_vide_type = s_noeud
            .type_feuille()
            .is_some_and(|tf| tf.genre() == GenreType::Vide);

        match s_noeud.genre() {
            GenreNoeud::Feuille => {
                let valeur = if est_vide_type {
                    if !cadre.texte_acc.is_empty() {
                        return Err(ErreurDonnees::ValeurInvalide {
                            chemin: cadre.chemin.clone(),
                            valeur: cadre.texte_acc,
                            raison: "le type empty ne doit contenir aucun texte".to_owned(),
                            etiquette_app: None,
                        });
                    }
                    Valeur::Vide
                } else if self.mode_edition
                    && (cadre.operation == Some(GenreOperation::Effacement)
                        || cadre.operation == Some(GenreOperation::Retrait))
                    && !cadre.a_texte
                {
                    Valeur::Chaine(String::new())
                } else {
                    let resolu = resoudre_valeur_texte(
                        s_noeud,
                        &cadre.texte_acc,
                        &self.espaces,
                        &cadre.chemin,
                        self.schema,
                    )?;
                    match Valeur::depuis_lexical(s_noeud, &resolu) {
                        Ok(v) => v,
                        Err(ErreurDonnees::ValeurInvalide {
                            valeur,
                            raison,
                            etiquette_app,
                            ..
                        }) => {
                            return Err(ErreurDonnees::ValeurInvalide {
                                chemin: cadre.chemin.clone(),
                                valeur,
                                raison,
                                etiquette_app,
                            });
                        }
                        Err(autre) => return Err(autre),
                    }
                };

                let ch_feuille = cadre.chemin.clone();

                if let Some(parent) = self
                    .pile
                    .last_mut()
                    .filter(|p| !p.est_enveloppe && !p.est_ignore)
                {
                    verifier_choix_et_doublon(parent, s_noeud, &ch_feuille)?;

                    if s_noeud.est_cle() {
                        parent
                            .cles_recoltees
                            .push((cadre.nom.clone(), valeur.clone()));
                    }

                    if self.mode_edition {
                        let effacement_sans_texte = !cadre.a_texte
                            && (cadre.operation == Some(GenreOperation::Effacement)
                                || cadre.operation == Some(GenreOperation::Retrait));
                        let val_ed = if effacement_sans_texte {
                            None
                        } else {
                            Some(valeur)
                        };

                        parent.edition_enfants.push(NoeudEdition {
                            chemin: ch_feuille,
                            valeur: val_ed,
                            operation: cadre.operation,
                            insertion: cadre.insertion,
                            enfants: Vec::new(),
                        });
                    } else {
                        parent.enfants.push(DonneeLue::Feuille {
                            schema: s_noeud,
                            nom: cadre.nom,
                            module: cadre.module,
                            valeur,
                            est_defaut: cadre.est_defaut,
                        });
                    }

                    if s_noeud.est_cle() {
                        let cles_attendues = parent
                            .schema_noeud
                            .filter(|p| p.genre() == GenreNoeud::Liste)
                            .map(|p| p.cles());
                        if let Some(cles_attendues) = cles_attendues {
                            let toutes = cles_attendues
                                .iter()
                                .all(|k| parent.cles_recoltees.iter().any(|(n, _)| n == k.nom()));
                            if toutes {
                                let cles_predicat: Vec<(String, String)> = cles_attendues
                                    .iter()
                                    .filter_map(|k| {
                                        parent
                                            .cles_recoltees
                                            .iter()
                                            .find(|(n, _)| n == k.nom())
                                            .map(|(n, v)| (n.clone(), v.canonique()))
                                    })
                                    .collect();
                                let mut etapes = parent.chemin.etapes().to_vec();
                                if let Some(derniere) = etapes.last_mut() {
                                    derniere.predicat = Predicat::Cles(cles_predicat);
                                }
                                let ancienne_ch = parent.chemin.clone();
                                let nouvelle_ch = CheminDonnees::depuis_etapes(etapes);
                                maj_chemins_edition(
                                    &mut parent.edition_enfants,
                                    &ancienne_ch,
                                    &nouvelle_ch,
                                );
                                parent.chemin = nouvelle_ch;
                            }
                        }
                    }
                } else if self.mode_edition {
                    let effacement_sans_texte = !cadre.a_texte
                        && (cadre.operation == Some(GenreOperation::Effacement)
                            || cadre.operation == Some(GenreOperation::Retrait));
                    let val_ed = if effacement_sans_texte {
                        None
                    } else {
                        Some(valeur)
                    };

                    self.racines_edition.push(NoeudEdition {
                        chemin: ch_feuille,
                        valeur: val_ed,
                        operation: cadre.operation,
                        insertion: cadre.insertion,
                        enfants: Vec::new(),
                    });
                } else {
                    self.racines_arbres.push(DonneeLue::Feuille {
                        schema: s_noeud,
                        nom: cadre.nom,
                        module: cadre.module,
                        valeur,
                        est_defaut: cadre.est_defaut,
                    });
                }
            }

            GenreNoeud::ListeFeuilles => {
                let resolu = resoudre_valeur_texte(
                    s_noeud,
                    &cadre.texte_acc,
                    &self.espaces,
                    &cadre.chemin,
                    self.schema,
                )?;
                let valeur = match Valeur::depuis_lexical(s_noeud, &resolu) {
                    Ok(v) => v,
                    Err(ErreurDonnees::ValeurInvalide {
                        valeur,
                        raison,
                        etiquette_app,
                        ..
                    }) => {
                        return Err(ErreurDonnees::ValeurInvalide {
                            chemin: cadre.chemin.clone(),
                            valeur,
                            raison,
                            etiquette_app,
                        });
                    }
                    Err(autre) => return Err(autre),
                };

                let ch_item = self.chemin_parent_courant().joindre(Etape::nouvelle(
                    Some(s_noeud.module()),
                    s_noeud.nom(),
                    Predicat::Valeur(valeur.canonique()),
                ));

                if self.mode_edition {
                    if cadre.attr_key.is_some() {
                        return Err(ErreurDonnees::AttributInconnu {
                            chemin: ch_item.clone(),
                            attribut: "key".to_owned(),
                        });
                    }
                    if let Some(ref ins) = cadre.attr_insert {
                        if !s_noeud.ordonne_par_utilisateur() {
                            return Err(ErreurDonnees::AttributInconnu {
                                chemin: ch_item.clone(),
                                attribut: "insert".to_owned(),
                            });
                        }
                        match ins.as_str() {
                            "first" => {
                                if cadre.attr_val.is_some() {
                                    return Err(ErreurDonnees::AttributInconnu {
                                        chemin: ch_item.clone(),
                                        attribut: "value".to_owned(),
                                    });
                                }
                                cadre.insertion = Some(Insertion {
                                    position: Position::Premier,
                                });
                            }
                            "last" => {
                                if cadre.attr_val.is_some() {
                                    return Err(ErreurDonnees::AttributInconnu {
                                        chemin: ch_item.clone(),
                                        attribut: "value".to_owned(),
                                    });
                                }
                                cadre.insertion = Some(Insertion {
                                    position: Position::Dernier,
                                });
                            }
                            "before" | "after" => {
                                let Some(ref v_val) = cadre.attr_val else {
                                    return Err(ErreurDonnees::AttributManquant {
                                        chemin: ch_item.clone(),
                                        attribut: "value".to_owned(),
                                    });
                                };
                                let v_resolu = resoudre_valeur_texte(
                                    s_noeud,
                                    v_val,
                                    &self.espaces,
                                    &ch_item,
                                    self.schema,
                                )
                                .map_err(|_| {
                                    ErreurDonnees::AttributInvalide {
                                        chemin: ch_item.clone(),
                                        attribut: "value".to_owned(),
                                        valeur: v_val.clone(),
                                    }
                                })?;
                                let val_parsed = Valeur::depuis_lexical(s_noeud, &v_resolu)
                                    .map_err(|_| ErreurDonnees::AttributInvalide {
                                        chemin: ch_item.clone(),
                                        attribut: "value".to_owned(),
                                        valeur: v_val.clone(),
                                    })?;
                                let pred = Predicat::Valeur(val_parsed.canonique());
                                let pos = if ins == "before" {
                                    Position::Avant(pred)
                                } else {
                                    Position::Apres(pred)
                                };
                                cadre.insertion = Some(Insertion { position: pos });
                            }
                            autre => {
                                return Err(ErreurDonnees::AttributInvalide {
                                    chemin: ch_item.clone(),
                                    attribut: "insert".to_owned(),
                                    valeur: autre.to_owned(),
                                });
                            }
                        }
                    } else if cadre.attr_val.is_some() {
                        return Err(ErreurDonnees::AttributInconnu {
                            chemin: ch_item.clone(),
                            attribut: "value".to_owned(),
                        });
                    }
                }

                if let Some(parent) = self
                    .pile
                    .last_mut()
                    .filter(|p| !p.est_enveloppe && !p.est_ignore)
                {
                    verifier_choix_et_doublon(parent, s_noeud, &ch_item)?;

                    if self.mode_edition {
                        parent.edition_enfants.push(NoeudEdition {
                            chemin: ch_item,
                            valeur: Some(valeur),
                            operation: cadre.operation,
                            insertion: cadre.insertion,
                            enfants: Vec::new(),
                        });
                    } else {
                        parent.enfants.push(DonneeLue::ListeFeuilles {
                            schema: s_noeud,
                            nom: cadre.nom,
                            module: cadre.module,
                            valeur,
                            est_defaut: cadre.est_defaut,
                        });
                    }
                } else if self.mode_edition {
                    self.racines_edition.push(NoeudEdition {
                        chemin: ch_item,
                        valeur: Some(valeur),
                        operation: cadre.operation,
                        insertion: cadre.insertion,
                        enfants: Vec::new(),
                    });
                } else {
                    self.racines_arbres.push(DonneeLue::ListeFeuilles {
                        schema: s_noeud,
                        nom: cadre.nom,
                        module: cadre.module,
                        valeur,
                        est_defaut: cadre.est_defaut,
                    });
                }
            }

            GenreNoeud::Conteneur { presence } => {
                let ch_cont = cadre.chemin.clone();
                if let Some(parent) = self
                    .pile
                    .last_mut()
                    .filter(|p| !p.est_enveloppe && !p.est_ignore)
                {
                    verifier_choix_et_doublon(parent, s_noeud, &ch_cont)?;

                    if self.mode_edition {
                        parent.edition_enfants.push(NoeudEdition {
                            chemin: ch_cont,
                            valeur: None,
                            operation: cadre.operation,
                            insertion: cadre.insertion,
                            enfants: cadre.edition_enfants,
                        });
                    } else {
                        parent.enfants.push(DonneeLue::Conteneur {
                            schema: s_noeud,
                            nom: cadre.nom,
                            module: cadre.module,
                            est_presence: presence,
                            enfants: cadre.enfants,
                        });
                    }
                } else if self.mode_edition {
                    self.racines_edition.push(NoeudEdition {
                        chemin: ch_cont,
                        valeur: None,
                        operation: cadre.operation,
                        insertion: cadre.insertion,
                        enfants: cadre.edition_enfants,
                    });
                } else {
                    self.racines_arbres.push(DonneeLue::Conteneur {
                        schema: s_noeud,
                        nom: cadre.nom,
                        module: cadre.module,
                        est_presence: presence,
                        enfants: cadre.enfants,
                    });
                }
            }

            GenreNoeud::Liste => {
                let cles_attendues = s_noeud.cles();
                let mut manquantes = Vec::new();
                let mut cles_triees = Vec::new();

                for cle_schema in &cles_attendues {
                    let nom_k = cle_schema.nom();
                    if let Some((_, v)) = cadre.cles_recoltees.iter().find(|(k, _)| k == nom_k) {
                        cles_triees.push((nom_k.to_owned(), v.clone()));
                    } else {
                        manquantes.push(nom_k.to_owned());
                    }
                }

                if !manquantes.is_empty() {
                    return Err(ErreurDonnees::ClesManquantes {
                        chemin: cadre.chemin,
                        cles: manquantes,
                    });
                }

                let cles_predicat = cles_triees
                    .iter()
                    .map(|(k, v)| (k.clone(), v.canonique()))
                    .collect();

                let ch_entree = self.chemin_parent_courant().joindre(Etape::nouvelle(
                    Some(s_noeud.module()),
                    s_noeud.nom(),
                    Predicat::Cles(cles_predicat),
                ));

                if self.mode_edition {
                    if let Some(ref ins) = cadre.attr_insert {
                        if !s_noeud.ordonne_par_utilisateur() {
                            return Err(ErreurDonnees::AttributInconnu {
                                chemin: ch_entree.clone(),
                                attribut: "insert".to_owned(),
                            });
                        }
                        if cadre.attr_val.is_some() {
                            return Err(ErreurDonnees::AttributInconnu {
                                chemin: ch_entree.clone(),
                                attribut: "value".to_owned(),
                            });
                        }
                        match ins.as_str() {
                            "first" => {
                                if cadre.attr_key.is_some() {
                                    return Err(ErreurDonnees::AttributInconnu {
                                        chemin: ch_entree.clone(),
                                        attribut: "key".to_owned(),
                                    });
                                }
                                cadre.insertion = Some(Insertion {
                                    position: Position::Premier,
                                });
                            }
                            "last" => {
                                if cadre.attr_key.is_some() {
                                    return Err(ErreurDonnees::AttributInconnu {
                                        chemin: ch_entree.clone(),
                                        attribut: "key".to_owned(),
                                    });
                                }
                                cadre.insertion = Some(Insertion {
                                    position: Position::Dernier,
                                });
                            }
                            "before" | "after" => {
                                let Some(ref k_val) = cadre.attr_key else {
                                    return Err(ErreurDonnees::AttributManquant {
                                        chemin: ch_entree.clone(),
                                        attribut: "key".to_owned(),
                                    });
                                };
                                let pred = analyser_yang_key(
                                    k_val,
                                    s_noeud,
                                    &self.espaces,
                                    &ch_entree,
                                    self.schema,
                                )?;
                                let pos = if ins == "before" {
                                    Position::Avant(pred)
                                } else {
                                    Position::Apres(pred)
                                };
                                cadre.insertion = Some(Insertion { position: pos });
                            }
                            autre => {
                                return Err(ErreurDonnees::AttributInvalide {
                                    chemin: ch_entree.clone(),
                                    attribut: "insert".to_owned(),
                                    valeur: autre.to_owned(),
                                });
                            }
                        }
                    } else {
                        if cadre.attr_key.is_some() {
                            return Err(ErreurDonnees::AttributInconnu {
                                chemin: ch_entree.clone(),
                                attribut: "key".to_owned(),
                            });
                        }
                        if cadre.attr_val.is_some() {
                            return Err(ErreurDonnees::AttributInconnu {
                                chemin: ch_entree.clone(),
                                attribut: "value".to_owned(),
                            });
                        }
                    }

                    if cadre.chemin != ch_entree {
                        maj_chemins_edition(&mut cadre.edition_enfants, &cadre.chemin, &ch_entree);
                    }
                }

                if let Some(parent) = self
                    .pile
                    .last_mut()
                    .filter(|p| !p.est_enveloppe && !p.est_ignore)
                {
                    verifier_choix_et_doublon(parent, s_noeud, &ch_entree)?;

                    if self.mode_edition {
                        let mut enfants_ordonnes = Vec::with_capacity(cadre.edition_enfants.len());
                        for (nom_k, val_k) in &cles_triees {
                            let ch_k =
                                ch_entree.joindre(Etape::simple(Some(s_noeud.module()), nom_k));
                            enfants_ordonnes.push(NoeudEdition {
                                chemin: ch_k,
                                valeur: Some(val_k.clone()),
                                operation: None,
                                insertion: None,
                                enfants: Vec::new(),
                            });
                        }

                        for enfant in cadre.edition_enfants {
                            let est_cle = cles_attendues.iter().any(|k| {
                                k.nom()
                                    == enfant
                                        .chemin
                                        .derniere_etape()
                                        .map(|e| e.nom.as_str())
                                        .unwrap_or("")
                            });
                            if !est_cle {
                                enfants_ordonnes.push(enfant);
                            }
                        }

                        parent.edition_enfants.push(NoeudEdition {
                            chemin: ch_entree,
                            valeur: None,
                            operation: cadre.operation,
                            insertion: cadre.insertion,
                            enfants: enfants_ordonnes,
                        });
                    } else {
                        parent.enfants.push(DonneeLue::EntreeListe {
                            schema: s_noeud,
                            nom: cadre.nom,
                            module: cadre.module,
                            cles: cles_triees,
                            enfants: cadre.enfants,
                        });
                    }
                } else if self.mode_edition {
                    let mut enfants_ordonnes = Vec::with_capacity(cadre.edition_enfants.len());
                    for (nom_k, val_k) in &cles_triees {
                        let ch_k = ch_entree.joindre(Etape::simple(Some(s_noeud.module()), nom_k));
                        enfants_ordonnes.push(NoeudEdition {
                            chemin: ch_k,
                            valeur: Some(val_k.clone()),
                            operation: None,
                            insertion: None,
                            enfants: Vec::new(),
                        });
                    }
                    for enfant in cadre.edition_enfants {
                        let est_cle = cles_attendues.iter().any(|k| {
                            k.nom()
                                == enfant
                                    .chemin
                                    .derniere_etape()
                                    .map(|e| e.nom.as_str())
                                    .unwrap_or("")
                        });
                        if !est_cle {
                            enfants_ordonnes.push(enfant);
                        }
                    }

                    self.racines_edition.push(NoeudEdition {
                        chemin: ch_entree,
                        valeur: None,
                        operation: cadre.operation,
                        insertion: cadre.insertion,
                        enfants: enfants_ordonnes,
                    });
                } else {
                    self.racines_arbres.push(DonneeLue::EntreeListe {
                        schema: s_noeud,
                        nom: cadre.nom,
                        module: cadre.module,
                        cles: cles_triees,
                        enfants: cadre.enfants,
                    });
                }
            }

            _ => {}
        }

        self.espaces.fermer();
        Ok(())
    }
}

fn verifier_choix_et_doublon(
    parent: &mut CadreElem<'_>,
    s_noeud: NoeudSchema<'_>,
    ch_enfant: &CheminDonnees,
) -> Result<(), ErreurDonnees> {
    if let Some((choix, cas)) = s_noeud.choix_parent() {
        if let Some(&cas_deja) = parent.choix_vus.get(&choix.id()) {
            if cas_deja != cas.id() {
                return Err(ErreurDonnees::CasMultiples {
                    chemin: parent.chemin.clone(),
                });
            }
        } else {
            parent.choix_vus.insert(choix.id(), cas.id());
        }
    }

    if parent.enfants_vus.contains(ch_enfant) {
        return Err(ErreurDonnees::ElementDuplique {
            chemin: ch_enfant.clone(),
        });
    }
    parent.enfants_vus.insert(ch_enfant.clone());
    Ok(())
}

fn inserer_donnee_dans_arbre(
    arbre: &mut ArbreDonnees,
    parent_ch: &CheminDonnees,
    d: DonneeLue<'_>,
) -> Result<(), ErreurDonnees> {
    match d {
        DonneeLue::Feuille {
            schema,
            valeur,
            est_defaut,
            ..
        } => {
            let ch = parent_ch.joindre(Etape::simple(Some(schema.module()), schema.nom()));
            if est_defaut {
                arbre.definir_defaut(&ch, valeur)?;
            } else {
                arbre.definir_feuille(&ch, valeur)?;
            }
        }
        DonneeLue::ListeFeuilles {
            schema,
            valeur,
            est_defaut,
            ..
        } => {
            let ch = parent_ch.joindre(Etape::nouvelle(
                Some(schema.module()),
                schema.nom(),
                Predicat::Valeur(valeur.canonique()),
            ));
            if est_defaut {
                arbre.definir_defaut(&ch, valeur)?;
            } else {
                arbre.definir_feuille(&ch, valeur)?;
            }
        }
        DonneeLue::Conteneur {
            schema,
            est_presence,
            enfants,
            ..
        } => {
            let ch = parent_ch.joindre(Etape::simple(Some(schema.module()), schema.nom()));
            if est_presence {
                arbre.creer(&ch)?;
            }
            for enfant in enfants {
                inserer_donnee_dans_arbre(arbre, &ch, enfant)?;
            }
        }
        DonneeLue::EntreeListe {
            schema,
            cles,
            enfants,
            ..
        } => {
            let pred_cles = cles
                .iter()
                .map(|(k, v)| (k.clone(), v.canonique()))
                .collect();
            let ch = parent_ch.joindre(Etape::nouvelle(
                Some(schema.module()),
                schema.nom(),
                Predicat::Cles(pred_cles),
            ));

            for (cle_nom, cle_val) in cles {
                let ch_cle = ch.joindre(Etape::simple(Some(schema.module()), &cle_nom));
                arbre.definir_feuille(&ch_cle, cle_val)?;
            }

            for enfant in enfants {
                let est_cle = schema
                    .cles()
                    .iter()
                    .any(|k| k.nom() == enfant.nom() && k.module() == enfant.module());
                if !est_cle {
                    inserer_donnee_dans_arbre(arbre, &ch, enfant)?;
                }
            }
        }
    }
    Ok(())
}

fn parser_flux_xml<'s>(
    schema: &'s Arc<ContexteYang>,
    octets: &[u8],
    options: &'s OptionsDecodage,
    mode_edition: bool,
) -> Result<Decodeur<'s>, ErreurDonnees> {
    let (octets_sans_bom, _has_bom) = if octets.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (&octets[3..], true)
    } else {
        (octets, false)
    };

    if std::str::from_utf8(octets_sans_bom).is_err() {
        return Err(ErreurDonnees::XmlMalForme {
            ligne: 0,
            colonne: 0,
            raison: "flux non UTF-8".to_owned(),
        });
    }

    if octets_sans_bom.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(Decodeur::nouveau(schema, options, mode_edition));
    }

    let mut dec = Decodeur::nouveau(schema, options, mode_edition);
    let mut reader = Reader::from_reader(octets_sans_bom);
    reader.config_mut().trim_text(false);

    let mut buf = Vec::new();
    loop {
        let pos = reader.buffer_position() as usize;
        match reader.read_event_into(&mut buf) {
            Ok(Event::Decl(decl)) => match decl.encoding() {
                Some(Ok(enc)) => {
                    if !enc.as_bytes().eq_ignore_ascii_case(b"UTF-8") {
                        let (ligne, colonne) = position_dans_texte(octets_sans_bom, pos);
                        return Err(ErreurDonnees::XmlMalForme {
                            ligne,
                            colonne,
                            raison: format!("encodage XML non supporté : {enc}"),
                        });
                    }
                }
                Some(Err(e)) => {
                    let (ligne, colonne) = position_dans_texte(octets_sans_bom, pos);
                    return Err(ErreurDonnees::XmlMalForme {
                        ligne,
                        colonne,
                        raison: e.to_string(),
                    });
                }
                None => {}
            },
            Ok(Event::DocType(_)) => {
                return Err(ErreurDonnees::DoctypeInterdit);
            }
            Ok(Event::Start(ref e)) => {
                dec.ouvrir_element(e, octets_sans_bom, pos)?;
            }
            Ok(Event::Empty(ref e)) => {
                dec.ouvrir_element(e, octets_sans_bom, pos)?;
                dec.fermer_element()?;
            }
            Ok(Event::Text(ref t)) => {
                let s = quick_xml::escape::unescape(t).map_err(|e| {
                    let (ligne, colonne) = position_dans_texte(octets_sans_bom, pos);
                    ErreurDonnees::XmlMalForme {
                        ligne,
                        colonne,
                        raison: e.to_string(),
                    }
                })?;
                dec.ajouter_texte(s.as_ref(), octets_sans_bom, pos)?;
            }
            Ok(Event::CData(ref c)) => {
                dec.ajouter_texte(c, octets_sans_bom, pos)?;
            }
            Ok(Event::GeneralRef(ref r)) => {
                let ref_str = format!("&{};", r.as_ref());
                let s = quick_xml::escape::unescape(&ref_str).map_err(|e| {
                    let (ligne, colonne) = position_dans_texte(octets_sans_bom, pos);
                    ErreurDonnees::XmlMalForme {
                        ligne,
                        colonne,
                        raison: e.to_string(),
                    }
                })?;
                dec.ajouter_texte(s.as_ref(), octets_sans_bom, pos)?;
            }
            Ok(Event::End(_)) => {
                dec.fermer_element()?;
            }
            Ok(Event::Comment(_)) | Ok(Event::PI(_)) => {}
            Ok(Event::Eof) => break,
            Err(e) => {
                let (ligne, colonne) = position_dans_texte(octets_sans_bom, pos);
                return Err(ErreurDonnees::XmlMalForme {
                    ligne,
                    colonne,
                    raison: e.to_string(),
                });
            }
        }
        buf.clear();
    }

    if !dec.pile.is_empty() {
        let (ligne, colonne) = position_dans_texte(octets_sans_bom, octets_sans_bom.len());
        return Err(ErreurDonnees::XmlMalForme {
            ligne,
            colonne,
            raison: "balises non fermées à la fin du document".to_owned(),
        });
    }

    Ok(dec)
}

// -------------------------------------------------------------------------------------------------
// Fonctions publiques de décodage
// -------------------------------------------------------------------------------------------------

/// Décode des données XML en arbre (règles d'entrée dans la documentation du module).
///
/// Ordre des contrôles pour chaque élément : espace de noms (`EspaceDeNomsInconnu`), nom
/// (`CheminInconnu`), puis `NoeudNonConfig` (portée), puis `GenreIncompatible` (genre non pris en
/// charge ou contenu incohérent), puis attributs, puis valeur (`ValeurInvalide`).
///
/// Les nœuds `wd:default` ne sont lus que si `options.attribut_defaut`. Avec `Inconnus::Ignorer`,
/// les éléments et attributs ignorés ne sont pas signalés (voir [`decoder_xml_detaille`]).
/// Complexité O(taille du document) ; lecture en flux, la pile de contexte est bornée par
/// `profondeur_max`.
///
/// Erreurs : `XmlMalForme`, `DoctypeInterdit`, `ProfondeurExcessive`, `EspaceDeNomsInconnu`,
/// `CheminInconnu`, `ClesManquantes`, `ValeurInvalide`, `GenreIncompatible`, `ElementDuplique`,
/// `CasMultiples`, `NoeudNonConfig`, `AttributInconnu`, `AttributInvalide`.
///
/// ```no_run
/// use nos_data::codec_xml::{decoder_xml, OptionsDecodage};
/// # fn exemple(ctx: &std::sync::Arc<nos_yang::contexte::ContexteYang>) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let xml = br#"<reseau xmlns="urn:example:ex-reseau"><description>coeur</description></reseau>"#;
/// let arbre = decoder_xml(ctx, xml, &OptionsDecodage::default())?;
/// assert_eq!(arbre.taille(), 2);
/// # Ok(()) }
/// ```
pub fn decoder_xml(
    schema: &Arc<ContexteYang>,
    octets: &[u8],
    options: &OptionsDecodage,
) -> Result<ArbreDonnees, ErreurDonnees> {
    let (arbre, _) = decoder_xml_detaille(schema, octets, options)?;
    Ok(arbre)
}

/// Comme [`decoder_xml`], et rend en plus la liste des éléments et attributs ignorés (toujours vide
/// avec `Inconnus::Rejeter`), dans l'ordre du document.
///
/// ```no_run
/// use nos_data::codec_xml::{decoder_xml_detaille, Inconnus, OptionsDecodage};
/// # fn exemple(ctx: &std::sync::Arc<nos_yang::contexte::ContexteYang>, xml: &[u8]) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let opt = OptionsDecodage { inconnus: Inconnus::Ignorer, ..OptionsDecodage::default() };
/// let (arbre, ignores) = decoder_xml_detaille(ctx, xml, &opt)?;
/// println!("{} nœuds, {} ignorés", arbre.taille(), ignores.len());
/// # Ok(()) }
/// ```
pub fn decoder_xml_detaille(
    schema: &Arc<ContexteYang>,
    octets: &[u8],
    options: &OptionsDecodage,
) -> Result<(ArbreDonnees, Vec<ElementIgnore>), ErreurDonnees> {
    let dec = parser_flux_xml(schema, octets, options, false)?;
    let mut arbre = ArbreDonnees::nouveau(schema.clone());

    let mut racines_vues = HashSet::new();
    for racine in dec.racines_arbres {
        // Une liste (ou liste de feuilles) de premier niveau a plusieurs entrées : le doublon se
        // juge sur les clés (ou la valeur), comme sous un parent (`verifier_choix_et_doublon`).
        let etape = match &racine {
            DonneeLue::EntreeListe {
                module, nom, cles, ..
            } => Etape::nouvelle(
                Some(module.as_str()),
                nom.as_str(),
                Predicat::Cles(
                    cles.iter()
                        .map(|(k, v)| (k.clone(), v.canonique()))
                        .collect(),
                ),
            ),
            DonneeLue::ListeFeuilles {
                module,
                nom,
                valeur,
                ..
            } => Etape::nouvelle(
                Some(module.as_str()),
                nom.as_str(),
                Predicat::Valeur(valeur.canonique()),
            ),
            _ => Etape::simple(Some(racine.module()), racine.nom()),
        };
        let ch = CheminDonnees::racine().joindre(etape);
        if racines_vues.contains(&ch) {
            return Err(ErreurDonnees::ElementDuplique { chemin: ch });
        }
        racines_vues.insert(ch);
        inserer_donnee_dans_arbre(&mut arbre, &CheminDonnees::racine(), racine)?;
    }

    Ok((arbre, dec.ignores))
}

/// Décode une édition `<edit-config>` (contenu d'un `<config>`). Mêmes règles d'entrée que
/// [`decoder_xml`], plus :
///
/// - attributs permis : `nc:operation` (espace de noms `urn:ietf:params:xml:ns:netconf:base:1.0`
///   obligatoire ; un `operation` sans espace de noms est un attribut inconnu), `yang:insert`,
///   `yang:key`, `yang:value` (espace de noms `urn:ietf:params:xml:ns:yang:1`) ; `wd:default` est
///   refusé (`AttributInconnu`, voir `OptionsDecodage::attribut_defaut`) ;
/// - `operation` : `merge`, `replace`, `create`, `delete`, `remove` (sinon `AttributInvalide`) ;
/// - `insert` : `first`, `last`, `before`, `after` (sinon `AttributInvalide`), permis seulement sur
///   une entrée de liste ou de liste de feuilles `ordered-by user` (sinon `AttributInconnu`) ;
///   `before` / `after` exigent `key` (liste) ou `value` (liste de feuilles) : `AttributManquant` ;
///   `key` ou `value` sans `before` / `after`, ou du mauvais genre : `AttributInconnu` ; `key` doit
///   donner exactement les clés de la liste sous la forme `[cle='v']...` (noms avec ou sans
///   préfixe : le préfixe doit désigner le module de la liste ; littéraux XPath 1.0 sans échappement
///   ; valeurs `identityref` / `instance-identifier` traduites comme dans le texte d'une feuille),
///   valeurs valides pour les types : sinon `AttributInvalide` (y compris pour une valeur qui
///   mélange `'` et `"` dans un littéral) ;
/// - l'attribut `operation` sur l'enveloppe elle-même est refusé (`AttributInconnu`) ;
/// - les feuilles clés d'une entrée sont replacées en tête, dans l'ordre de `key` (E2) ; une clé
///   manquante : `ClesManquantes` ; le prédicat du chemin de l'entrée est construit à partir d'elles ;
/// - un élément `delete` / `remove` de feuille sans texte donne `valeur: None` ; avec texte,
///   `Some(..)` ; les autres feuilles ont toujours `Some(..)` (texte vide inclus) ;
/// - la valeur de `yang:key` n'est contrôlée contre l'existence de l'entrée qu'à l'application
///   (`InstanceManquante`).
///
/// L'édition rendue est canonique (voir `fusion.rs`) et vérifie I13.
///
/// ```no_run
/// use nos_data::codec_xml::{decoder_edition_xml, OptionsDecodage};
/// # fn exemple(ctx: &std::sync::Arc<nos_yang::contexte::ContexteYang>, xml: &[u8]) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let e = decoder_edition_xml(ctx, xml, &OptionsDecodage::default())?;
/// println!("{} racine(s)", e.racines.len());
/// # Ok(()) }
/// ```
pub fn decoder_edition_xml(
    schema: &Arc<ContexteYang>,
    octets: &[u8],
    options: &OptionsDecodage,
) -> Result<Edition, ErreurDonnees> {
    let (ed, _) = decoder_edition_xml_detaille(schema, octets, options)?;
    Ok(ed)
}

/// Comme [`decoder_edition_xml`], et rend en plus les éléments et attributs ignorés.
///
/// ```no_run
/// use nos_data::codec_xml::{decoder_edition_xml_detaille, OptionsDecodage};
/// # fn exemple(ctx: &std::sync::Arc<nos_yang::contexte::ContexteYang>, xml: &[u8]) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let (e, ignores) = decoder_edition_xml_detaille(ctx, xml, &OptionsDecodage::default())?;
/// assert!(ignores.is_empty() || !e.est_vide() || e.est_vide());
/// # Ok(()) }
/// ```
pub fn decoder_edition_xml_detaille(
    schema: &Arc<ContexteYang>,
    octets: &[u8],
    options: &OptionsDecodage,
) -> Result<(Edition, Vec<ElementIgnore>), ErreurDonnees> {
    let dec = parser_flux_xml(schema, octets, options, true)?;
    let ed = Edition {
        schema: schema.clone(),
        racines: dec.racines_edition,
    };
    Ok((ed, dec.ignores))
}

// -------------------------------------------------------------------------------------------------
// Fonctions d'encodage
// -------------------------------------------------------------------------------------------------

fn vue_a_besoin_de_wd(vue: &VueNoeud<'_>) -> bool {
    if vue.est_defaut() {
        return true;
    }
    for enfant in vue.enfants() {
        if vue_a_besoin_de_wd(&enfant) {
            return true;
        }
    }
    false
}

fn noeud_edition_a_besoin_de_nc(n: &NoeudEdition) -> bool {
    if n.operation.is_some() {
        return true;
    }
    for enfant in &n.enfants {
        if noeud_edition_a_besoin_de_nc(enfant) {
            return true;
        }
    }
    false
}

fn noeud_edition_a_besoin_de_yang(n: &NoeudEdition) -> bool {
    if n.insertion.is_some() {
        return true;
    }
    for enfant in &n.enfants {
        if noeud_edition_a_besoin_de_yang(enfant) {
            return true;
        }
    }
    false
}

fn extraire_modules_valeur(val: &Valeur) -> Vec<&str> {
    match val {
        Valeur::Identityref(id) => vec![id.module.as_str()],
        Valeur::InstanceIdentifier(chemin) => {
            let mut mods = Vec::new();
            for etape in chemin.etapes() {
                if let Some(ref m) = etape.module {
                    mods.push(m.as_str());
                }
            }
            mods
        }
        _ => Vec::new(),
    }
}

fn formater_valeur_avec_prefixes(
    val: &Valeur,
    prefixes: &BTreeMap<String, String>,
) -> Result<String, String> {
    match val {
        Valeur::Identityref(id) => {
            let pref = prefixes
                .get(&id.module)
                .cloned()
                .unwrap_or_else(|| id.module.clone());
            Ok(format!("{pref}:{}", id.nom))
        }
        Valeur::InstanceIdentifier(chemin) => {
            let mut out = String::new();
            for etape in chemin.etapes() {
                out.push('/');
                if let Some(ref m) = etape.module {
                    let pref = prefixes.get(m).cloned().unwrap_or_else(|| m.clone());
                    out.push_str(&pref);
                    out.push(':');
                }
                out.push_str(&etape.nom);

                match &etape.predicat {
                    Predicat::Aucun => {}
                    Predicat::Valeur(v) => {
                        let a_apostrophe = v.contains('\'');
                        let a_guillemet = v.contains('"');
                        if a_apostrophe && a_guillemet {
                            return Err(format!("valeur mêlant les deux guillemets : {v}"));
                        }
                        out.push_str("[.=");
                        if a_apostrophe {
                            out.push('"');
                            out.push_str(v);
                            out.push('"');
                        } else {
                            out.push('\'');
                            out.push_str(v);
                            out.push('\'');
                        }
                        out.push(']');
                    }
                    Predicat::Cles(cles) => {
                        for (k, v) in cles {
                            let a_apostrophe = v.contains('\'');
                            let a_guillemet = v.contains('"');
                            if a_apostrophe && a_guillemet {
                                return Err(format!("clé mêlant les deux guillemets : {v}"));
                            }
                            out.push('[');
                            if let Some(ref m) = etape.module {
                                let pref = prefixes.get(m).cloned().unwrap_or_else(|| m.clone());
                                out.push_str(&pref);
                                out.push(':');
                            }
                            out.push_str(k);
                            out.push('=');
                            if a_apostrophe {
                                out.push('"');
                                out.push_str(v);
                                out.push('"');
                            } else {
                                out.push('\'');
                                out.push_str(v);
                                out.push('\'');
                            }
                            out.push(']');
                        }
                    }
                }
            }
            Ok(out)
        }
        _ => Ok(val.canonique()),
    }
}

fn trouver_schema_noeud<'c>(
    chemin: &CheminDonnees,
    ctx: &'c ContexteYang,
) -> Option<NoeudSchema<'c>> {
    let mut courant: Option<NoeudSchema<'c>> = None;
    for etape in chemin.etapes() {
        match courant {
            None => {
                let mod_nom = etape.module.as_deref()?;
                courant = ctx
                    .racines()
                    .into_iter()
                    .find(|r| r.module() == mod_nom && r.nom() == etape.nom);
            }
            Some(parent) => {
                courant = parent.enfant(etape.module.as_deref(), &etape.nom);
            }
        }
        courant?;
    }
    courant
}

fn extraire_modules_predicat(pred: &Predicat, s_noeud: Option<NoeudSchema<'_>>) -> Vec<String> {
    let mut mods = Vec::new();
    let Some(s) = s_noeud else {
        return mods;
    };
    match pred {
        Predicat::Valeur(v) => {
            if let Ok(val) = Valeur::depuis_lexical(s, v) {
                for m in extraire_modules_valeur(&val) {
                    mods.push(m.to_owned());
                }
            }
        }
        Predicat::Cles(cles) => {
            let cles_schema = s.cles();
            for (k, v) in cles {
                if let Some(val) = cles_schema
                    .iter()
                    .find(|c| c.nom() == k)
                    .and_then(|cle_s| Valeur::depuis_lexical(*cle_s, v).ok())
                {
                    for m in extraire_modules_valeur(&val) {
                        mods.push(m.to_owned());
                    }
                }
            }
        }
        Predicat::Aucun => {}
    }
    mods
}

fn formater_valeur_insertion(
    v: &str,
    s_noeud: Option<NoeudSchema<'_>>,
    prefixes_map: &BTreeMap<String, String>,
    chemin: &CheminDonnees,
) -> Result<String, ErreurDonnees> {
    if let Some(val) = s_noeud.and_then(|s| Valeur::depuis_lexical(s, v).ok()) {
        return formater_valeur_avec_prefixes(&val, prefixes_map).map_err(|_| {
            ErreurDonnees::AttributInvalide {
                chemin: chemin.clone(),
                attribut: "value".to_owned(),
                valeur: v.to_owned(),
            }
        });
    }
    Ok(v.to_owned())
}

fn formater_yang_key(
    cles: &[(String, String)],
    chemin: &CheminDonnees,
    list_schema: Option<NoeudSchema<'_>>,
    prefixes: &BTreeMap<String, String>,
) -> Result<String, ErreurDonnees> {
    let mut out = String::new();
    let cles_schema = list_schema.map(|s| s.cles());
    for (k, v) in cles {
        let val_resolue = if let Some(ref cs) = cles_schema {
            if let Some(cle_s) = cs.iter().find(|c| c.nom() == k) {
                if let Ok(val) = Valeur::depuis_lexical(*cle_s, v) {
                    formater_valeur_avec_prefixes(&val, prefixes).map_err(|_| {
                        ErreurDonnees::AttributInvalide {
                            chemin: chemin.clone(),
                            attribut: "key".to_owned(),
                            valeur: v.clone(),
                        }
                    })?
                } else {
                    v.clone()
                }
            } else {
                v.clone()
            }
        } else {
            v.clone()
        };

        let a_apostrophe = val_resolue.contains('\'');
        let a_guillemet = val_resolue.contains('"');
        if a_apostrophe && a_guillemet {
            return Err(ErreurDonnees::AttributInvalide {
                chemin: chemin.clone(),
                attribut: "key".to_owned(),
                valeur: val_resolue,
            });
        }
        out.push('[');
        out.push_str(k);
        out.push('=');
        if a_apostrophe {
            out.push_str("&quot;");
            out.push_str(&echapper_attribut(&val_resolue));
            out.push_str("&quot;");
        } else {
            out.push('\'');
            out.push_str(&echapper_attribut(&val_resolue));
            out.push('\'');
        }
        out.push(']');
    }
    Ok(out)
}

fn ecrire_arbre_noeud(
    vue: &VueNoeud<'_>,
    parent_module: Option<&str>,
    est_racine: bool,
    niveau: usize,
    options: &OptionsEncodage,
    ctx: &ContexteYang,
    out: &mut String,
) {
    let indent_spaces = options.indentation;
    if let Some(sp) = indent_spaces {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&" ".repeat(niveau * sp as usize));
    }

    let nom = vue.nom();
    let module = vue.module();

    out.push('<');
    out.push_str(nom);

    let besoin_xmlns = est_racine || parent_module != Some(module);
    if let Some(info) = ctx.module_ref(module).filter(|_| besoin_xmlns) {
        out.push_str(" xmlns=\"");
        out.push_str(&info.espace_de_noms);
        out.push('"');
    }

    let mut decls_prefixe = Vec::new();
    let mut prefixes_map = BTreeMap::new();
    if let Some(val) = vue.valeur() {
        let mods = extraire_modules_valeur(val);
        if !mods.is_empty() {
            let (decls, map) = allouer_prefixes(&mods, ctx);
            decls_prefixe = decls;
            prefixes_map = map;
        }
    }

    let mut tous_prefixes: Vec<(String, String)> = Vec::new();
    if est_racine && options.marquer_defauts && vue_a_besoin_de_wd(vue) {
        tous_prefixes.push(("wd".to_owned(), NS_WITH_DEFAULTS.to_owned()));
    }
    tous_prefixes.extend(decls_prefixe);
    tous_prefixes.sort_by(|a, b| a.0.cmp(&b.0));

    for (pref, uri) in tous_prefixes {
        out.push_str(" xmlns:");
        out.push_str(&pref);
        out.push_str("=\"");
        out.push_str(&uri);
        out.push('"');
    }

    if options.marquer_defauts && vue.est_defaut() {
        out.push_str(" wd:default=\"true\"");
    }

    let enfants = vue.enfants();
    let val_opt = vue.valeur();

    if let Some(val) = val_opt {
        let texte_brut = formater_valeur_avec_prefixes(val, &prefixes_map).unwrap_or_default();
        if texte_brut.is_empty() {
            out.push_str("/>");
        } else {
            out.push('>');
            out.push_str(&echapper_texte(&texte_brut));
            out.push_str("</");
            out.push_str(nom);
            out.push('>');
        }
    } else if enfants.is_empty() {
        out.push_str("/>");
    } else {
        out.push('>');
        for enfant in enfants {
            ecrire_arbre_noeud(&enfant, Some(module), false, niveau + 1, options, ctx, out);
        }
        if let Some(sp) = indent_spaces {
            out.push('\n');
            out.push_str(&" ".repeat(niveau * sp as usize));
        }
        out.push_str("</");
        out.push_str(nom);
        out.push('>');
    }
}

/// Encode un arbre en XML canonique (règles de sortie dans la documentation du module). Ne peut pas
/// échouer (précondition : I1, voir le module). Déterministe. Complexité O(n).
///
/// ```no_run
/// use nos_data::codec_xml::{encoder_xml, OptionsEncodage};
/// # fn exemple(a: &nos_data::arbre::ArbreDonnees) {
/// let compact = encoder_xml(a, &OptionsEncodage::default());
/// let indente = encoder_xml(a, &OptionsEncodage { indentation: Some(2), ..OptionsEncodage::default() });
/// assert!(indente.len() >= compact.len());
/// # }
/// ```
pub fn encoder_xml(arbre: &ArbreDonnees, options: &OptionsEncodage) -> String {
    let racines = arbre.racines();
    if racines.is_empty() {
        return match options.enveloppe {
            Some(Enveloppe::Config) => {
                format!("<config xmlns=\"{NS_NETCONF_BASE}\"/>")
            }
            Some(Enveloppe::Data) => {
                format!("<data xmlns=\"{NS_NETCONF_BASE}\"/>")
            }
            None => String::new(),
        };
    }

    let mut out = String::new();
    let ctx = arbre.schema();

    let niveau_racine = match options.enveloppe {
        Some(Enveloppe::Config) => {
            out.push_str("<config xmlns=\"");
            out.push_str(NS_NETCONF_BASE);
            out.push_str("\">");
            1
        }
        Some(Enveloppe::Data) => {
            out.push_str("<data xmlns=\"");
            out.push_str(NS_NETCONF_BASE);
            out.push_str("\">");
            1
        }
        None => 0,
    };

    for r in &racines {
        ecrire_arbre_noeud(r, None, true, niveau_racine, options, ctx, &mut out);
    }

    if let Some(env) = options.enveloppe {
        let tag = match env {
            Enveloppe::Config => "config",
            Enveloppe::Data => "data",
        };
        if let Some(sp) = options.indentation {
            out.push('\n');
            let _ = sp;
        }
        out.push_str("</");
        out.push_str(tag);
        out.push('>');
    }

    out
}

fn ecrire_edition_noeud(
    n: &NoeudEdition,
    parent_module: Option<&str>,
    est_racine: bool,
    niveau: usize,
    options: &OptionsEncodage,
    ctx: &ContexteYang,
    out: &mut String,
) -> Result<(), ErreurDonnees> {
    let indent_spaces = options.indentation;
    if let Some(sp) = indent_spaces {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&" ".repeat(niveau * sp as usize));
    }

    let derniere = n
        .chemin
        .derniere_etape()
        .ok_or_else(|| ErreurDonnees::GenreIncompatible {
            chemin: n.chemin.clone(),
            raison: "chemin d'édition vide".to_owned(),
        })?;

    let nom = &derniere.nom;
    let module = derniere.module.as_deref().unwrap_or("");

    out.push('<');
    out.push_str(nom);

    let besoin_xmlns = est_racine || parent_module != Some(module);
    if let Some(info) = ctx.module_ref(module).filter(|_| besoin_xmlns) {
        out.push_str(" xmlns=\"");
        out.push_str(&info.espace_de_noms);
        out.push('"');
    }

    let s_noeud = trouver_schema_noeud(&n.chemin, ctx);

    let mut modules_besoin: Vec<String> = Vec::new();
    if let Some(ref val) = n.valeur {
        for m in extraire_modules_valeur(val) {
            modules_besoin.push(m.to_owned());
        }
    }
    if let Some(ref ins) = n.insertion {
        match &ins.position {
            Position::Avant(pred) | Position::Apres(pred) => {
                modules_besoin.extend(extraire_modules_predicat(pred, s_noeud));
            }
            Position::Premier | Position::Dernier => {}
        }
    }

    let mut decls_prefixe = Vec::new();
    let mut prefixes_map = BTreeMap::new();
    if !modules_besoin.is_empty() {
        let mods_ref: Vec<&str> = modules_besoin.iter().map(|s| s.as_str()).collect();
        let (decls, map) = allouer_prefixes(&mods_ref, ctx);
        decls_prefixe = decls;
        prefixes_map = map;
    }

    let mut tous_prefixes: Vec<(String, String)> = Vec::new();
    if est_racine {
        if noeud_edition_a_besoin_de_nc(n) {
            tous_prefixes.push(("nc".to_owned(), NS_NETCONF_BASE.to_owned()));
        }
        if noeud_edition_a_besoin_de_yang(n) {
            tous_prefixes.push(("yang".to_owned(), NS_YANG_1.to_owned()));
        }
    }
    tous_prefixes.extend(decls_prefixe);
    tous_prefixes.sort_by(|a, b| a.0.cmp(&b.0));

    for (pref, uri) in tous_prefixes {
        out.push_str(" xmlns:");
        out.push_str(&pref);
        out.push_str("=\"");
        out.push_str(&uri);
        out.push('"');
    }

    if let Some(op) = n.operation {
        out.push_str(" nc:operation=\"");
        out.push_str(op.nom_xml());
        out.push('"');
    }

    if let Some(ref ins) = n.insertion {
        match &ins.position {
            Position::Premier => {
                out.push_str(" yang:insert=\"first\"");
            }
            Position::Dernier => {
                out.push_str(" yang:insert=\"last\"");
            }
            Position::Avant(pred) => {
                out.push_str(" yang:insert=\"before\"");
                match pred {
                    Predicat::Cles(cles) => {
                        let k_str = formater_yang_key(cles, &n.chemin, s_noeud, &prefixes_map)?;
                        out.push_str(" yang:key=\"");
                        out.push_str(&k_str);
                        out.push('"');
                    }
                    Predicat::Valeur(v) => {
                        let val_formatee =
                            formater_valeur_insertion(v, s_noeud, &prefixes_map, &n.chemin)?;
                        out.push_str(" yang:value=\"");
                        out.push_str(&echapper_attribut(&val_formatee));
                        out.push('"');
                    }
                    Predicat::Aucun => {}
                }
            }
            Position::Apres(pred) => {
                out.push_str(" yang:insert=\"after\"");
                match pred {
                    Predicat::Cles(cles) => {
                        let k_str = formater_yang_key(cles, &n.chemin, s_noeud, &prefixes_map)?;
                        out.push_str(" yang:key=\"");
                        out.push_str(&k_str);
                        out.push('"');
                    }
                    Predicat::Valeur(v) => {
                        let val_formatee =
                            formater_valeur_insertion(v, s_noeud, &prefixes_map, &n.chemin)?;
                        out.push_str(" yang:value=\"");
                        out.push_str(&echapper_attribut(&val_formatee));
                        out.push('"');
                    }
                    Predicat::Aucun => {}
                }
            }
        }
    }

    if let Some(ref val) = n.valeur {
        let texte_brut = formater_valeur_avec_prefixes(val, &prefixes_map).map_err(|raison| {
            ErreurDonnees::ValeurInvalide {
                chemin: n.chemin.clone(),
                valeur: val.canonique(),
                raison,
                etiquette_app: None,
            }
        })?;

        if texte_brut.is_empty() {
            out.push_str("/>");
        } else {
            out.push('>');
            out.push_str(&echapper_texte(&texte_brut));
            out.push_str("</");
            out.push_str(nom);
            out.push('>');
        }
    } else if n.enfants.is_empty() {
        out.push_str("/>");
    } else {
        out.push('>');
        for enfant in &n.enfants {
            ecrire_edition_noeud(enfant, Some(module), false, niveau + 1, options, ctx, out)?;
        }
        if let Some(sp) = indent_spaces {
            out.push('\n');
            out.push_str(&" ".repeat(niveau * sp as usize));
        }
        out.push_str("</");
        out.push_str(nom);
        out.push('>');
    }

    Ok(())
}

/// Encode une édition en XML canonique : mêmes règles que [`encoder_xml`], plus `nc:operation`
/// (valeur de `GenreOperation::nom_xml`), `yang:insert` (`first`, `last`, `before`, `after`) et
/// `yang:key` (forme `[cle='v'][cle2='w']`, noms de clés **sans préfixe**, littéraux XPath 1.0 : entre
/// apostrophes ou, si la valeur en contient une, entre guillemets ; le `"` est écrit `&quot;` dans
/// l'attribut) / `yang:value` (valeur canonique). Les enfants sont écrits dans l'ordre de `racines`
/// / `enfants` ; le champ `marquer_defauts` est ignoré. Une valeur `None` donne un élément sans
/// texte.
///
/// **Rend un `Result`** (écart avec une signature qui rendrait `String`, choix de WP102 : jamais de
/// sortie fausse). Erreur `AttributInvalide { chemin, attribut: "key" | "value", valeur }` si une
/// valeur de `yang:key` / `yang:value` contient à la fois `'` et `"` (non représentable en
/// XPath 1.0), et `ValeurInvalide` si le texte d'une feuille `instance-identifier` mêle les deux
/// sortes de guillemets dans une valeur de clé. Une édition non canonique donne une sortie sans
/// garantie. Vérifie I13.
///
/// ```no_run
/// use nos_data::codec_xml::{encoder_edition_xml, OptionsEncodage};
/// # fn exemple(e: &nos_data::fusion::Edition) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let xml = encoder_edition_xml(e, &OptionsEncodage::default())?;
/// # let _ = xml; Ok(()) }
/// ```
pub fn encoder_edition_xml(
    edition: &Edition,
    options: &OptionsEncodage,
) -> Result<String, ErreurDonnees> {
    if edition.racines.is_empty() {
        return Ok(match options.enveloppe {
            Some(Enveloppe::Config) => {
                format!("<config xmlns=\"{NS_NETCONF_BASE}\"/>")
            }
            Some(Enveloppe::Data) => {
                format!("<data xmlns=\"{NS_NETCONF_BASE}\"/>")
            }
            None => String::new(),
        });
    }

    let mut out = String::new();
    let ctx = &edition.schema;

    let niveau_racine = match options.enveloppe {
        Some(Enveloppe::Config) => {
            out.push_str("<config xmlns=\"");
            out.push_str(NS_NETCONF_BASE);
            out.push_str("\">");
            1
        }
        Some(Enveloppe::Data) => {
            out.push_str("<data xmlns=\"");
            out.push_str(NS_NETCONF_BASE);
            out.push_str("\">");
            1
        }
        None => 0,
    };

    for r in &edition.racines {
        ecrire_edition_noeud(r, None, true, niveau_racine, options, ctx, &mut out)?;
    }

    if let Some(env) = options.enveloppe {
        let tag = match env {
            Enveloppe::Config => "config",
            Enveloppe::Data => "data",
        };
        if let Some(sp) = options.indentation {
            out.push('\n');
            let _ = sp;
        }
        out.push_str("</");
        out.push_str(tag);
        out.push('>');
    }

    Ok(out)
}

// -------------------------------------------------------------------------------------------------
// Tests unitaires du module
// -------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_table_prefixes_portee() {
        let mut s = SuiviEspaces::default();
        assert_eq!(s.espace_par_defaut(), "");
        assert_eq!(s.resoudre_prefixe("p"), None);

        s.ouvrir();
        s.fixer_par_defaut("urn:test:racine".to_owned());
        s.lier_prefixe("p".to_owned(), "urn:test:p1".to_owned());
        assert_eq!(s.espace_par_defaut(), "urn:test:racine");
        assert_eq!(s.resoudre_prefixe("p"), Some("urn:test:p1"));

        // Masquage dans une portée imbriquée
        s.ouvrir();
        s.lier_prefixe("p".to_owned(), "urn:test:p2".to_owned());
        s.fixer_par_defaut("urn:test:imbrique".to_owned());
        assert_eq!(s.espace_par_defaut(), "urn:test:imbrique");
        assert_eq!(s.resoudre_prefixe("p"), Some("urn:test:p2"));

        // Dépilement : restauration de la portée parent
        s.fermer();
        assert_eq!(s.espace_par_defaut(), "urn:test:racine");
        assert_eq!(s.resoudre_prefixe("p"), Some("urn:test:p1"));

        s.fermer();
        assert_eq!(s.espace_par_defaut(), "");
        assert_eq!(s.resoudre_prefixe("p"), None);
    }

    // exigence: RFC7950-9.1-MUST-2
    #[test]
    fn test_echappement_texte_et_attribut() {
        let brut = "a & b < c > d \" e ' f \r\n";
        let texte_ech = echapper_texte(brut);
        assert_eq!(texte_ech, "a &amp; b &lt; c &gt; d \" e ' f &#13;\n");

        let attr_ech = echapper_attribut(brut);
        assert_eq!(attr_ech, "a &amp; b &lt; c > d &quot; e ' f &#13;\n");
    }

    // exigence: RFC7950-7.8.6-MUST-1
    #[test]
    fn test_liste_de_premier_niveau_plusieurs_entrees() {
        let yang = r#"module t-racines { yang-version 1.1; namespace "urn:t-racines"; prefix tr;
            list vpn { key name; leaf name { type string; } leaf desc { type string; } }
            leaf-list tag { type string; } }"#;
        let ctx = nos_yang::contexte::ConstructeurContexte::nouveau()
            .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
            .unwrap()
            .compiler()
            .unwrap();
        let ctx = Arc::new(ctx);
        let deux = r#"<vpn xmlns="urn:t-racines"><name>a</name><desc>x</desc></vpn><vpn xmlns="urn:t-racines"><name>b</name></vpn><tag xmlns="urn:t-racines">p</tag><tag xmlns="urn:t-racines">q</tag>"#;
        let arbre = decoder_xml(&ctx, deux.as_bytes(), &OptionsDecodage::default()).unwrap();
        // 2 entrées (clé + desc pour a, clé pour b) et 2 valeurs de liste de feuilles
        assert_eq!(arbre.taille(), 7);

        let meme_cle = r#"<vpn xmlns="urn:t-racines"><name>a</name></vpn><vpn xmlns="urn:t-racines"><name>a</name></vpn>"#;
        assert!(matches!(
            decoder_xml(&ctx, meme_cle.as_bytes(), &OptionsDecodage::default()),
            Err(ErreurDonnees::ElementDuplique { .. })
        ));
        let meme_valeur = r#"<tag xmlns="urn:t-racines">p</tag><tag xmlns="urn:t-racines">p</tag>"#;
        assert!(matches!(
            decoder_xml(&ctx, meme_valeur.as_bytes(), &OptionsDecodage::default()),
            Err(ErreurDonnees::ElementDuplique { .. })
        ));
    }

    // exigence: RFC7950-9.10.3-MUST-1
    #[test]
    fn test_allocation_prefixes_reserves() {
        let m1_txt = r#"module m1 { yang-version 1.1; namespace "urn:m1"; prefix nc; }"#;
        let m2_txt = r#"module m2 { yang-version 1.1; namespace "urn:m2"; prefix yang; }"#;
        let ctx = nos_yang::contexte::ConstructeurContexte::nouveau()
            .ajouter_module_texte(m1_txt, nos_yang::contexte::FormatSource::Yang)
            .unwrap()
            .ajouter_module_texte(m2_txt, nos_yang::contexte::FormatSource::Yang)
            .unwrap()
            .compiler()
            .unwrap();

        let (decls, map) = allouer_prefixes(&["m1", "m2"], &ctx);
        assert_eq!(map.get("m1"), Some(&"nc2".to_owned()));
        assert_eq!(map.get("m2"), Some(&"yang2".to_owned()));
        assert_eq!(decls.len(), 2);
        assert_eq!(decls[0].0, "nc2");
        assert_eq!(decls[1].0, "yang2");
    }

    // exigence: RFC7950-7.8.6-MUST-1
    #[test]
    fn test_analyse_yang_key() {
        let yang = r#"module test-key {
            yang-version 1.1;
            namespace "urn:test:key";
            prefix tk;
            list table {
                key "nom id";
                leaf nom { type string; }
                leaf id { type uint32; }
            }
        }"#;
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );
        let list_schema = ctx.noeud("/test-key:table").unwrap();
        let ch = CheminDonnees::racine();
        let mut espaces = SuiviEspaces::default();
        espaces.ouvrir();
        espaces.lier_prefixe("tk".to_owned(), "urn:test:key".to_owned());

        // Clés valides avec apostrophes et guillemets
        let k1 =
            analyser_yang_key("[nom='alpha'][id='12']", list_schema, &espaces, &ch, &ctx).unwrap();
        assert_eq!(
            k1,
            Predicat::Cles(vec![
                ("nom".to_owned(), "alpha".to_owned()),
                ("id".to_owned(), "12".to_owned())
            ])
        );

        let k2 = analyser_yang_key(r#"[nom="l'un"][id="42"]"#, list_schema, &espaces, &ch, &ctx)
            .unwrap();
        match k2 {
            Predicat::Cles(cles) => assert_eq!(cles[0].1, "l'un"),
            _ => panic!("attendu Cles"),
        }

        let k3 =
            analyser_yang_key("[tk:nom='x'][tk:id='1']", list_schema, &espaces, &ch, &ctx).unwrap();
        match k3 {
            Predicat::Cles(cles) => assert_eq!(cles[0].0, "nom"),
            _ => panic!("attendu Cles"),
        }

        // Clé invalide : séparateur manquant
        assert!(analyser_yang_key("[nom]", list_schema, &espaces, &ch, &ctx).is_err());
        // Clé invalide : pas de délimiteur de chaîne
        assert!(analyser_yang_key("[nom=alpha]", list_schema, &espaces, &ch, &ctx).is_err());
        // Clé invalide : guillemet non fermé
        assert!(analyser_yang_key("[nom='alpha]", list_schema, &espaces, &ch, &ctx).is_err());
        // Clé invalide : crochet non fermé
        assert!(analyser_yang_key("[nom='alpha'", list_schema, &espaces, &ch, &ctx).is_err());
        // Clé invalide : mauvais préfixe
        assert!(
            analyser_yang_key(
                "[inconnu:nom='a'][id='1']",
                list_schema,
                &espaces,
                &ch,
                &ctx
            )
            .is_err()
        );
        // Clé invalide : nombre de clés incorrect
        assert!(analyser_yang_key("[nom='a']", list_schema, &espaces, &ch, &ctx).is_err());
    }

    // exigence: RFC7950-9.13.2-MUST-1
    #[test]
    fn test_formater_chemin_xml_predicats() {
        let mut prefixes = BTreeMap::new();
        prefixes.insert("m".to_owned(), "p".to_owned());

        let ch = CheminDonnees::racine().joindre(Etape::nouvelle(
            Some("m"),
            "items",
            Predicat::Valeur("val1".to_owned()),
        ));
        let xml_path =
            formater_valeur_avec_prefixes(&Valeur::InstanceIdentifier(ch), &prefixes).unwrap();
        assert_eq!(xml_path, "/p:items[.='val1']");

        let cles = vec![("k".to_owned(), "val'quote".to_owned())];
        let ch2 = CheminDonnees::racine().joindre(Etape::nouvelle(
            Some("m"),
            "table",
            Predicat::Cles(cles),
        ));
        let xml_path2 =
            formater_valeur_avec_prefixes(&Valeur::InstanceIdentifier(ch2), &prefixes).unwrap();
        assert_eq!(xml_path2, r#"/p:table[p:k="val'quote"]"#);

        let cles3 = vec![("k".to_owned(), "val'quote\"double".to_owned())];
        let ch3 = CheminDonnees::racine().joindre(Etape::nouvelle(
            Some("m"),
            "table",
            Predicat::Cles(cles3),
        ));
        assert!(
            formater_valeur_avec_prefixes(&Valeur::InstanceIdentifier(ch3), &prefixes).is_err()
        );
    }

    // exigence: RFC7950-9.13.2-MUST-2
    #[test]
    fn test_traduire_instance_identifier_lexical_cas_limites() {
        let yang = r#"module test-iid {
            yang-version 1.1;
            namespace "urn:test:iid";
            prefix ti;
            leaf cible { type string; }
        }"#;
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );
        let s_leaf = ctx.noeud("/test-iid:cible").unwrap();
        let ch = CheminDonnees::racine();
        let mut espaces = SuiviEspaces::default();
        espaces.ouvrir();
        espaces.lier_prefixe("ti".to_owned(), "urn:test:iid".to_owned());
        espaces.fixer_par_defaut("urn:test:iid".to_owned());

        // Doit commencer par /
        assert!(traduire_instance_identifier_lexical("sans-slash", &espaces, &ch, &ctx).is_err());
        // Prédicat non fermé
        assert!(
            traduire_instance_identifier_lexical("/ti:cible[k='v'", &espaces, &ch, &ctx).is_err()
        );
        // Préfixe non déclaré
        assert!(
            traduire_instance_identifier_lexical("/inconnu:cible", &espaces, &ch, &ctx).is_err()
        );
        // Prédicat avec préfixe non déclaré
        assert!(
            traduire_instance_identifier_lexical("/ti:cible[inc:k='v']", &espaces, &ch, &ctx)
                .is_err()
        );
        // Résolution valide sans préfixe d'étape (utilise namespace par défaut)
        let trad =
            traduire_instance_identifier_lexical("/cible[k='v']", &espaces, &ch, &ctx).unwrap();
        assert_eq!(trad, "/test-iid:cible[k='v']");
        // Prédicat de positionnel / leaf-list
        let trad_pos =
            traduire_instance_identifier_lexical("/ti:cible[.='v']", &espaces, &ch, &ctx).unwrap();
        assert_eq!(trad_pos, "/test-iid:cible[.='v']");
        // Traduction dans resoudre_valeur_texte
        let res = resoudre_valeur_texte(s_leaf, "simple", &espaces, &ch, &ctx).unwrap();
        assert_eq!(res, "simple");
    }

    // exigence: RFC6241-7.2-MUST-1, RFC7950-7.8.6-MUST-1
    #[test]
    fn test_encoder_edition_xml_variantes() {
        let yang = r#"module test-ed {
            yang-version 1.1;
            namespace "urn:test:ed";
            prefix ted;
            leaf-list tags {
                type string;
                ordered-by user;
            }
        }"#;
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        let ed_vide = Edition {
            schema: ctx.clone(),
            racines: Vec::new(),
        };
        let opts_vide = OptionsEncodage::default();
        assert_eq!(encoder_edition_xml(&ed_vide, &opts_vide).unwrap(), "");

        let opts_cfg = OptionsEncodage {
            enveloppe: Some(Enveloppe::Config),
            ..Default::default()
        };
        assert_eq!(
            encoder_edition_xml(&ed_vide, &opts_cfg).unwrap(),
            format!("<config xmlns=\"{NS_NETCONF_BASE}\"/>")
        );

        let opts_data = OptionsEncodage {
            enveloppe: Some(Enveloppe::Data),
            ..Default::default()
        };
        assert_eq!(
            encoder_edition_xml(&ed_vide, &opts_data).unwrap(),
            format!("<data xmlns=\"{NS_NETCONF_BASE}\"/>")
        );

        // Édition avec insertion leaf-list et enveloppe
        let ch_tag = CheminDonnees::racine().joindre(Etape::nouvelle(
            Some("test-ed"),
            "tags",
            Predicat::Valeur("first_item".to_owned()),
        ));

        let ed_non_vide = Edition {
            schema: ctx.clone(),
            racines: vec![NoeudEdition {
                chemin: ch_tag,
                valeur: Some(Valeur::Chaine("first_item".to_owned())),
                operation: Some(GenreOperation::Creation),
                insertion: Some(Insertion {
                    position: Position::Premier,
                }),
                enfants: Vec::new(),
            }],
        };

        let xml_cfg = encoder_edition_xml(
            &ed_non_vide,
            &OptionsEncodage {
                enveloppe: Some(Enveloppe::Config),
                indentation: Some(2),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(xml_cfg.contains("yang:insert=\"first\""));
        assert!(xml_cfg.contains("nc:operation=\"create\""));
        assert!(xml_cfg.contains("</config>"));

        let xml_data = encoder_edition_xml(
            &ed_non_vide,
            &OptionsEncodage {
                enveloppe: Some(Enveloppe::Data),
                indentation: Some(2),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(xml_data.contains("</data>"));

        // Position Dernier, Avant et Apres avec Predicat::Valeur
        let ch_tag2 = CheminDonnees::racine().joindre(Etape::nouvelle(
            Some("test-ed"),
            "tags",
            Predicat::Valeur("second".to_owned()),
        ));

        let ed_positions = Edition {
            schema: ctx.clone(),
            racines: vec![
                NoeudEdition {
                    chemin: ch_tag2.clone(),
                    valeur: Some(Valeur::Chaine("second".to_owned())),
                    operation: None,
                    insertion: Some(Insertion {
                        position: Position::Dernier,
                    }),
                    enfants: Vec::new(),
                },
                NoeudEdition {
                    chemin: ch_tag2.clone(),
                    valeur: Some(Valeur::Chaine("avant".to_owned())),
                    operation: None,
                    insertion: Some(Insertion {
                        position: Position::Avant(Predicat::Valeur("ref_val".to_owned())),
                    }),
                    enfants: Vec::new(),
                },
                NoeudEdition {
                    chemin: ch_tag2,
                    valeur: Some(Valeur::Chaine("apres".to_owned())),
                    operation: None,
                    insertion: Some(Insertion {
                        position: Position::Apres(Predicat::Valeur("ref_val".to_owned())),
                    }),
                    enfants: Vec::new(),
                },
            ],
        };
        let xml_pos = encoder_edition_xml(&ed_positions, &OptionsEncodage::default()).unwrap();
        assert!(xml_pos.contains("yang:insert=\"last\""));
        assert!(xml_pos.contains("yang:insert=\"before\" yang:value=\"ref_val\""));
        assert!(xml_pos.contains("yang:insert=\"after\" yang:value=\"ref_val\""));
    }

    // exigence: RFC6241-3-MUST-1
    #[test]
    fn test_xml_malforme_et_entites() {
        let yang = r#"module test-err {
            yang-version 1.1;
            namespace "urn:test:err";
            prefix te;
            leaf mot { type string; }
        }"#;
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        // Encodage non supporté dans la déclaration
        let bad_enc =
            b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><mot xmlns=\"urn:test:err\">x</mot>";
        let err1 = decoder_xml(&ctx, bad_enc, &OptionsDecodage::default());
        assert!(matches!(err1, Err(ErreurDonnees::XmlMalForme { .. })));

        // Entité non échappée / invalide
        let bad_entity = b"<mot xmlns=\"urn:test:err\">&inconnue;</mot>";
        let err2 = decoder_xml(&ctx, bad_entity, &OptionsDecodage::default());
        assert!(matches!(err2, Err(ErreurDonnees::XmlMalForme { .. })));
    }

    // exigence: RFC7950-7.8.6-MUST-1
    #[test]
    fn test_relecture_formater_yang_key_echappement_esperluette() {
        let cles = vec![("cle".to_owned(), "o'k & co".to_owned())];
        let chemin = CheminDonnees::racine();
        let prefixes = BTreeMap::new();
        let res = formater_yang_key(&cles, &chemin, None, &prefixes).unwrap();
        assert_eq!(res, "[cle=&quot;o'k &amp; co&quot;]");
    }

    // exigence: RFC7950-9.13.2-MUST-2
    #[test]
    fn test_relecture_instance_identifier_fin_inattendue_et_crochet_dans_guillemets() {
        let yang = r#"module test-iid2 {
            yang-version 1.1;
            namespace "urn:test:iid2";
            prefix ti2;
            list element {
                key nom;
                leaf nom { type string; }
            }
        }"#;
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );
        let mut espaces = SuiviEspaces::default();
        espaces.ouvrir();
        espaces.lier_prefixe("ti2".to_owned(), "urn:test:iid2".to_owned());
        let ch = CheminDonnees::racine();

        // Caractères inattendus après le chemin : doit être refusé
        let err_junk = traduire_instance_identifier_lexical(
            "/ti2:element[nom='alpha'] junk",
            &espaces,
            &ch,
            &ctx,
        );
        assert!(matches!(
            err_junk,
            Err(ErreurDonnees::ValeurInvalide { .. })
        ));

        // Crochet fermant ']' à l'intérieur de la valeur entre guillemets
        let ok_crochet =
            traduire_instance_identifier_lexical("/ti2:element[nom='a]b']", &espaces, &ch, &ctx)
                .unwrap();
        assert_eq!(ok_crochet, "/test-iid2:element[nom='a]b']");
    }

    // exigence: RFC7950-9.10.3-MUST-1, RFC7950-7.8.6-MUST-1, RFC7950-7.7.9-MUST-1
    #[test]
    fn test_relecture_aller_retour_yang_key_et_value_identityref() {
        let yang = r#"module test-mod-id {
            yang-version 1.1;
            namespace "urn:test:mod:id";
            prefix tmid;

            identity base-proto;
            identity tcp {
                base base-proto;
            }

            list regle {
                key proto;
                ordered-by user;
                leaf proto {
                    type identityref {
                        base base-proto;
                    }
                }
                leaf desc { type string; }
            }

            leaf-list protos {
                type identityref {
                    base base-proto;
                }
                ordered-by user;
            }
        }"#;
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        let ch_regle = CheminDonnees::racine().joindre(Etape::nouvelle(
            Some("test-mod-id"),
            "regle",
            Predicat::Cles(vec![("proto".to_owned(), "test-mod-id:tcp".to_owned())]),
        ));
        let ch_proto = ch_regle.joindre(Etape::simple(Some("test-mod-id"), "proto"));
        let ch_desc = ch_regle.joindre(Etape::simple(Some("test-mod-id"), "desc"));

        let ch_ll = CheminDonnees::racine().joindre(Etape::nouvelle(
            Some("test-mod-id"),
            "protos",
            Predicat::Valeur("test-mod-id:tcp".to_owned()),
        ));

        let s_proto = ctx.noeud("/test-mod-id:regle/proto").unwrap();
        let val_tcp_cle = Valeur::depuis_lexical(s_proto, "test-mod-id:tcp").unwrap();

        let s_protos = ctx.noeud("/test-mod-id:protos").unwrap();
        let val_tcp_ll = Valeur::depuis_lexical(s_protos, "test-mod-id:tcp").unwrap();

        let edition = Edition {
            schema: ctx.clone(),
            racines: vec![
                NoeudEdition {
                    chemin: ch_regle.clone(),
                    valeur: None,
                    operation: Some(GenreOperation::Fusion),
                    insertion: Some(Insertion {
                        position: Position::Avant(Predicat::Cles(vec![(
                            "proto".to_owned(),
                            "test-mod-id:tcp".to_owned(),
                        )])),
                    }),
                    enfants: vec![
                        NoeudEdition {
                            chemin: ch_proto,
                            valeur: Some(val_tcp_cle),
                            operation: None,
                            insertion: None,
                            enfants: Vec::new(),
                        },
                        NoeudEdition {
                            chemin: ch_desc,
                            valeur: Some(Valeur::Chaine("desc-tcp".to_owned())),
                            operation: None,
                            insertion: None,
                            enfants: Vec::new(),
                        },
                    ],
                },
                NoeudEdition {
                    chemin: ch_ll,
                    valeur: Some(val_tcp_ll),
                    operation: Some(GenreOperation::Fusion),
                    insertion: Some(Insertion {
                        position: Position::Apres(Predicat::Valeur("test-mod-id:tcp".to_owned())),
                    }),
                    enfants: Vec::new(),
                },
            ],
        };

        let xml = encoder_edition_xml(&edition, &OptionsEncodage::default()).unwrap();
        // L'élément doit déclarer le préfixe XML pour le module de l'identité
        assert!(xml.contains("xmlns:tmid=\"urn:test:mod:id\""));
        assert!(xml.contains("yang:key=\"[proto='tmid:tcp']\""));
        assert!(xml.contains("yang:value=\"tmid:tcp\""));

        // Aller-retour décodage
        let (ed_relue, _) =
            decoder_edition_xml_detaille(&ctx, xml.as_bytes(), &OptionsDecodage::default())
                .unwrap();
        assert_eq!(ed_relue.racines, edition.racines);
    }

    // exigence: RFC7950-7.7.9-MUST-1, RFC7950-9.10.3-MUST-1
    #[test]
    fn test_relecture_decodage_yang_value_identityref_et_invalide() {
        let yang = r#"module test-mod-id2 {
            yang-version 1.1;
            namespace "urn:test:mod:id2";
            prefix tmid2;

            identity base-proto;
            identity udp {
                base base-proto;
            }

            leaf-list protos {
                type identityref {
                    base base-proto;
                }
                ordered-by user;
            }
        }"#;
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        // Décodage avec préfixe résolu en module:nom
        let xml_ok = format!(
            r#"<protos xmlns="urn:test:mod:id2" xmlns:tmid2="urn:test:mod:id2" xmlns:yang="{NS_YANG_1}" yang:insert="before" yang:value="tmid2:udp">tmid2:udp</protos>"#
        );
        let (ed, _) =
            decoder_edition_xml_detaille(&ctx, xml_ok.as_bytes(), &OptionsDecodage::default())
                .unwrap();
        assert_eq!(
            ed.racines[0].insertion,
            Some(Insertion {
                position: Position::Avant(Predicat::Valeur("test-mod-id2:udp".to_owned())),
            })
        );

        // Valeur invalide pour yang:value : doit rendre AttributInvalide
        let xml_err = format!(
            r#"<protos xmlns="urn:test:mod:id2" xmlns:yang="{NS_YANG_1}" yang:insert="before" yang:value="non-existant">udp</protos>"#
        );
        let res =
            decoder_edition_xml_detaille(&ctx, xml_err.as_bytes(), &OptionsDecodage::default());
        assert!(
            matches!(res, Err(ErreurDonnees::AttributInvalide { attribut, .. }) if attribut == "value")
        );
    }

    // exigence: RFC7950-9.13.2-MUST-1, RFC7950-9.13.2-MUST-2, RFC7950-7.8.6-MUST-1, RFC7950-7.7.9-MUST-1
    #[test]
    fn test_relecture_aller_retour_yang_key_et_value_instance_identifier() {
        let yang_cible = r#"module test-target {
            yang-version 1.1;
            namespace "urn:test:target";
            prefix tgt;

            container cible {
                leaf nom {
                    type string;
                }
            }
        }"#;

        let yang_iid = r#"module test-mod-iid {
            yang-version 1.1;
            namespace "urn:test:mod:iid";
            prefix tmiid;

            import test-target {
                prefix tgt;
            }

            list regle {
                key cible-ref;
                ordered-by user;
                leaf cible-ref {
                    type instance-identifier;
                }
                leaf desc {
                    type string;
                }
            }

            leaf-list refs {
                type instance-identifier;
                ordered-by user;
            }
        }"#;

        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang_cible, nos_yang::contexte::FormatSource::Yang)
                .unwrap()
                .ajouter_module_texte(yang_iid, nos_yang::contexte::FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        let cible_path = "/test-target:cible/test-target:nom";
        let s_cible_ref = ctx.noeud("/test-mod-iid:regle/cible-ref").unwrap();
        let val_iid_cle = Valeur::depuis_lexical(s_cible_ref, cible_path).unwrap();

        let s_refs = ctx.noeud("/test-mod-iid:refs").unwrap();
        let val_iid_ll = Valeur::depuis_lexical(s_refs, cible_path).unwrap();

        let cible_canonique = val_iid_cle.canonique();

        let ch_regle = CheminDonnees::racine().joindre(Etape::nouvelle(
            Some("test-mod-iid"),
            "regle",
            Predicat::Cles(vec![("cible-ref".to_owned(), cible_canonique.clone())]),
        ));
        let ch_cle = ch_regle.joindre(Etape::simple(Some("test-mod-iid"), "cible-ref"));
        let ch_desc = ch_regle.joindre(Etape::simple(Some("test-mod-iid"), "desc"));

        let ch_ll = CheminDonnees::racine().joindre(Etape::nouvelle(
            Some("test-mod-iid"),
            "refs",
            Predicat::Valeur(cible_canonique.clone()),
        ));

        let edition = Edition {
            schema: ctx.clone(),
            racines: vec![
                NoeudEdition {
                    chemin: ch_regle,
                    valeur: None,
                    operation: Some(GenreOperation::Fusion),
                    insertion: Some(Insertion {
                        position: Position::Avant(Predicat::Cles(vec![(
                            "cible-ref".to_owned(),
                            cible_canonique.clone(),
                        )])),
                    }),
                    enfants: vec![
                        NoeudEdition {
                            chemin: ch_cle,
                            valeur: Some(val_iid_cle),
                            operation: None,
                            insertion: None,
                            enfants: Vec::new(),
                        },
                        NoeudEdition {
                            chemin: ch_desc,
                            valeur: Some(Valeur::Chaine("desc-iid".to_owned())),
                            operation: None,
                            insertion: None,
                            enfants: Vec::new(),
                        },
                    ],
                },
                NoeudEdition {
                    chemin: ch_ll,
                    valeur: Some(val_iid_ll),
                    operation: Some(GenreOperation::Fusion),
                    insertion: Some(Insertion {
                        position: Position::Apres(Predicat::Valeur(cible_canonique)),
                    }),
                    enfants: Vec::new(),
                },
            ],
        };

        let xml = encoder_edition_xml(&edition, &OptionsEncodage::default()).unwrap();

        // Vérification des xmlns déclarés et des attributs yang:key et yang:value
        assert!(xml.contains("xmlns:tgt=\"urn:test:target\""));
        assert!(xml.contains("xmlns:yang=\"urn:ietf:params:xml:ns:yang:1\""));
        assert!(xml.contains("xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\""));
        assert!(xml.contains("yang:key=\"[cible-ref='/tgt:cible/tgt:nom']\""));
        assert!(xml.contains("yang:value=\"/tgt:cible/tgt:nom\""));

        // Aller-retour décodage et égalité stricte de l'édition
        let (ed_relue, _) =
            decoder_edition_xml_detaille(&ctx, xml.as_bytes(), &OptionsDecodage::default())
                .unwrap();
        assert_eq!(ed_relue.racines, edition.racines);
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_relecture_enfant_dans_feuille_rejete_en_mode_ignorer() {
        let yang = r#"module test-leaf-child {
            yang-version 1.1;
            namespace "urn:test:leaf:child";
            prefix tlc;
            container cont {
                leaf mtu { type uint16; }
            }
        }"#;
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        let xml = r#"<cont xmlns="urn:test:leaf:child"><mtu>15<x/>00</mtu></cont>"#;
        let opts = OptionsDecodage {
            inconnus: Inconnus::Ignorer,
            ..Default::default()
        };
        let res = decoder_xml(&ctx, xml.as_bytes(), &opts);
        assert!(matches!(res, Err(ErreurDonnees::GenreIncompatible { .. })));
    }

    // exigence: RFC7950-9.1-MUST-2
    #[test]
    fn test_relecture_tri_deterministe_xmlns() {
        let yang = r#"module test-sort-ns {
            yang-version 1.1;
            namespace "urn:test:sort:ns";
            prefix abc;

            identity my-base;
            identity my-id {
                base my-base;
            }

            leaf item {
                type identityref {
                    base my-base;
                }
            }
        }"#;
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        let s_item = ctx.noeud("/test-sort-ns:item").unwrap();
        let val_item = Valeur::depuis_lexical(s_item, "test-sort-ns:my-id").unwrap();

        let ch = CheminDonnees::racine().joindre(Etape::simple(Some("test-sort-ns"), "item"));
        let ed = Edition {
            schema: ctx.clone(),
            racines: vec![NoeudEdition {
                chemin: ch,
                valeur: Some(val_item),
                operation: Some(GenreOperation::Fusion),
                insertion: None,
                enfants: Vec::new(),
            }],
        };

        let xml = encoder_edition_xml(&ed, &OptionsEncodage::default()).unwrap();
        // xmlns:abc vient avant xmlns:nc dans l'ordre alphabétique
        let pos_abc = xml.find("xmlns:abc=").unwrap();
        let pos_nc = xml.find("xmlns:nc=").unwrap();
        assert!(pos_abc < pos_nc);
    }

    // exigence: RFC6243-3.4-MUST-1, RFC7950-9.1-MUST-2
    #[test]
    fn test_relecture_tri_deterministe_xmlns_encoder_xml_defauts() {
        let yang = r#"module test-sort-defauts {
            yang-version 1.1;
            namespace "urn:test:sort:defauts";
            prefix abc;

            identity base-statut;
            identity actif {
                base base-statut;
            }

            leaf statut {
                type identityref {
                    base base-statut;
                }
                default actif;
            }
        }"#;
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        let ch =
            CheminDonnees::racine().joindre(Etape::simple(Some("test-sort-defauts"), "statut"));
        let mut arbre = ArbreDonnees::nouveau(ctx.clone());
        let s_statut = ctx.noeud("/test-sort-defauts:statut").unwrap();
        let val = Valeur::depuis_lexical(s_statut, "test-sort-defauts:actif").unwrap();
        arbre.definir_defaut(&ch, val).unwrap();

        let opts = OptionsEncodage {
            marquer_defauts: true,
            ..Default::default()
        };
        let xml = encoder_xml(&arbre, &opts);
        // xmlns:abc vient avant xmlns:wd dans l'ordre alphabétique
        let pos_abc = xml.find("xmlns:abc=").unwrap();
        let pos_wd = xml.find("xmlns:wd=").unwrap();
        assert!(pos_abc < pos_wd);
        assert!(xml.contains("wd:default=\"true\""));
    }

    // exigence: RFC7950-9.13.2-MUST-1
    #[test]
    fn test_relecture_formater_valeur_avec_prefixes_predicat_valeur_guillemets() {
        let prefixes = BTreeMap::new();

        // Valeur sans guillemet : entourée d'apostrophes
        let ch1 = CheminDonnees::racine().joindre(Etape::nouvelle(
            Some("m"),
            "items",
            Predicat::Valeur("simple".to_owned()),
        ));
        let xml1 =
            formater_valeur_avec_prefixes(&Valeur::InstanceIdentifier(ch1), &prefixes).unwrap();
        assert_eq!(xml1, "/m:items[.='simple']");

        // Valeur avec apostrophe : entourée de guillemets doubles
        let ch2 = CheminDonnees::racine().joindre(Etape::nouvelle(
            Some("m"),
            "items",
            Predicat::Valeur("val'quote".to_owned()),
        ));
        let xml2 =
            formater_valeur_avec_prefixes(&Valeur::InstanceIdentifier(ch2), &prefixes).unwrap();
        assert_eq!(xml2, "/m:items[.=\"val'quote\"]");

        // Valeur avec les deux : doit échouer
        let ch3 = CheminDonnees::racine().joindre(Etape::nouvelle(
            Some("m"),
            "items",
            Predicat::Valeur("val'quote\"both".to_owned()),
        ));
        assert!(
            formater_valeur_avec_prefixes(&Valeur::InstanceIdentifier(ch3), &prefixes).is_err()
        );
    }

    // exigence: RFC6241-3-MUST-1
    #[test]
    fn test_relecture_texte_hors_element_ou_dans_enveloppe_rejete() {
        let yang = r#"module test-root-text {
            yang-version 1.1;
            namespace "urn:test:root:text";
            prefix trt;
            leaf val { type string; }
        }"#;
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        let opts = OptionsDecodage::default();
        // Texte avant l'élément racine
        let res1 = decoder_xml(
            &ctx,
            b"junk <val xmlns=\"urn:test:root:text\">ok</val>",
            &opts,
        );
        assert!(matches!(res1, Err(ErreurDonnees::XmlMalForme { .. })));

        // Texte après l'élément racine
        let res2 = decoder_xml(
            &ctx,
            b"<val xmlns=\"urn:test:root:text\">ok</val> junk",
            &opts,
        );
        assert!(matches!(res2, Err(ErreurDonnees::XmlMalForme { .. })));

        // Texte direct dans l'enveloppe
        let res3 = decoder_xml(
            &ctx,
            b"<config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">junk<val xmlns=\"urn:test:root:text\">ok</val></config>",
            &opts,
        );
        assert!(matches!(res3, Err(ErreurDonnees::XmlMalForme { .. })));
    }

    // exigence: RFC6241-3-MUST-1
    #[test]
    fn test_relecture_attribut_duplique_deux_prefixes_meme_namespace() {
        let yang = r#"module test-dup-attr {
            yang-version 1.1;
            namespace "urn:test:dup:attr";
            prefix tda;
            leaf actif { type boolean; }
        }"#;
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );

        let xml = br#"<actif xmlns="urn:test:dup:attr"
            xmlns:p1="urn:ietf:params:xml:ns:netconf:base:1.0"
            xmlns:p2="urn:ietf:params:xml:ns:netconf:base:1.0"
            p1:operation="merge"
            p2:operation="replace">true</actif>"#;

        let res = decoder_edition_xml(&ctx, xml, &OptionsDecodage::default());
        assert!(matches!(res, Err(ErreurDonnees::XmlMalForme { .. })));
    }
}
