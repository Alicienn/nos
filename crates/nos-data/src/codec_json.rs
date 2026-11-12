//! Codec JSON (RFC 7951) des arbres de données YANG, avec `serde_json` (contrat de WP401).
//!
//! Même forme d'API que [`crate::codec_xml`] : [`decoder_json`] et [`decoder_json_detaille`] lisent,
//! [`encoder_json`], [`encoder_json_cible`] et [`encoder_json_vers`] écrivent. Les entrées et sorties
//! d'opérations (`rpc`, `action`), que [`ArbreDonnees`] ne sait pas représenter, passent par
//! [`ArbreOperation`], [`decoder_operation_json`] et [`encoder_operation_json`]. Les corps sont à
//! écrire par WP410.
//!
//! # Entrée
//!
//! - Octets UTF-8 (RFC 7951 §5) ; un BOM est refusé. Texte non UTF-8, JSON invalide, valeur de
//!   premier niveau qui n'est pas un objet : `JsonMalForme`. Texte plus long que `taille_max` :
//!   `TailleExcessive`, contrôlé avant toute lecture. Imbrication supérieure à `profondeur_max` :
//!   `ProfondeurExcessive`. Aucune entrée ne fait paniquer le lecteur.
//! - Un membre en double dans un même objet (I-JSON, RFC 7493 §2.3) : `MembreJsonEnDouble`.
//! - Nom de membre (RFC 7951 §4) : `module:nom` (nom du **module**, pas son préfixe) ou `nom`. Au
//!   premier niveau, le préfixe est obligatoire (sans préfixe : `EspaceDeNomsInconnu` avec `espace`
//!   vide ; module inconnu : `EspaceDeNomsInconnu` avec le préfixe). Sous un parent, le nom simple
//!   désigne le module du parent ; le nom qualifié du même module est accepté (jamais écrit). Membre
//!   inconnu sous un parent connu : `CheminInconnu`.
//! - Formes des valeurs (RFC 7951 §6) : voir la proposition de contrat, section 3. `int64`, `uint64`
//!   et `decimal64` se lisent en chaîne seulement (un nombre JSON : `ValeurInvalide`) ; `empty` est
//!   `[null]` ; `identityref` et `instance-identifier` portent des noms de modules.
//! - Feuille-liste et liste : tableau JSON ; l'ordre du tableau est l'ordre de l'arbre pour une
//!   entrée `ordered-by user`. Un tableau là où le nœud n'est pas une liste, ou un objet là où le
//!   nœud est une feuille : `GenreIncompatible`. Clés manquantes : `ClesManquantes`. Même entrée deux
//!   fois : `ElementDuplique`. Plusieurs cas d'un choix : `CasMultiples`. `anydata` et `anyxml` :
//!   `GenreIncompatible`. Nœud `config false` avec `portee: Config` : `NoeudNonConfig`.
//! - Métadonnées (RFC 7951 §5.7) : seul `ietf-netconf-with-defaults:default` est compris, et
//!   seulement avec `metadonnee_defaut: true`. Toute autre métadonnée est rejetée
//!   (`AttributInconnu`) avec `Inconnus::Rejeter`, ou ajoutée à la liste des éléments ignorés avec
//!   `Inconnus::Ignorer`.
//!
//! # Sortie canonique (octet pour octet)
//!
//! - Membres de premier niveau et membres qui changent de module : `module:nom` ; les autres : `nom`.
//! - Ordre des membres : celui de l'arbre ([`ArbreDonnees::racines`] et ses enfants), déterministe ;
//!   une entrée `ordered-by user` garde l'ordre de l'arbre.
//! - Compact : aucune espace ni `\n`, `,` et `:` collés. Indenté (`indentation: Some(n)`) : un membre
//!   par ligne, `n` espaces par niveau, `\n` entre les lignes, pas de `\n` final.
//! - Échappement des chaînes : `"` `\` et les caractères de contrôle (`\n`, `\r`, `\t`, `\b`, `\f`
//!   en forme courte, les autres en `\u00XX`) ; rien d'autre n'est échappé (UTF-8 écrit tel quel).
//! - Arbre vide : `{}`.
//! - Nœuds marqués par `definir_defaut` : avec `ModeDefauts::RapporterToutMarque`, le membre
//!   `"@nom": {"ietf-netconf-with-defaults:default": true}` est écrit juste avant le membre `nom`
//!   (pour un élément de tableau, dans le tableau `"@nom"` parallèle, `null` pour les non marqués).
//!
//! Exemples chiffrés : proposition de contrat, section 3.

use std::io::Write;
use std::sync::Arc;

use nos_yang::contexte::{ContexteYang, IdNoeudSchema};

use crate::arbre::ArbreDonnees;
use crate::chemin::CheminDonnees;
use crate::codec_xml::{ElementIgnore, Inconnus};
use crate::defauts::ModeDefauts;
use crate::erreurs::ErreurDonnees;
use crate::valeur::Valeur;
use crate::validation::Portee;

/// Options de décodage JSON.
///
/// ```
/// use nos_data::codec_json::OptionsDecodageJson;
/// use nos_data::codec_xml::Inconnus;
/// use nos_data::validation::Portee;
///
/// let o = OptionsDecodageJson::default();
/// assert_eq!(
///     (o.portee, o.inconnus, o.metadonnee_defaut, o.profondeur_max, o.taille_max),
///     (Portee::Config, Inconnus::Rejeter, false, 256, 16 * 1024 * 1024),
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OptionsDecodageJson {
    /// `Config` : un nœud `config false` est refusé (`NoeudNonConfig`). `Tout` : permis.
    pub portee: Portee,
    /// Traitement des membres et métadonnées inconnus. **Recommandation : `Rejeter`** pour toute
    /// synchronisation ; `Ignorer` est réservé à l'exploration, avec [`decoder_json_detaille`].
    pub inconnus: Inconnus,
    /// Lire la métadonnée `ietf-netconf-with-defaults:default` : `true` marque le nœud par
    /// `definir_defaut` (sa valeur doit être un défaut effectif du nœud, sinon `ValeurInvalide`).
    /// Si `false`, cette métadonnée est traitée comme une métadonnée inconnue.
    pub metadonnee_defaut: bool,
    /// Imbrication maximale des objets et tableaux JSON ; au-delà : `ProfondeurExcessive`.
    pub profondeur_max: usize,
    /// Taille maximale du texte en octets ; au-delà : `TailleExcessive`.
    pub taille_max: usize,
}

impl Default for OptionsDecodageJson {
    /// `Config`, `Rejeter`, `metadonnee_defaut: false`, `profondeur_max: 256`, `taille_max: 16 Mio`.
    ///
    /// ```
    /// use nos_data::codec_json::OptionsDecodageJson;
    ///
    /// assert_eq!(OptionsDecodageJson::default().profondeur_max, 256);
    /// ```
    fn default() -> OptionsDecodageJson {
        OptionsDecodageJson {
            portee: Portee::Config,
            inconnus: Inconnus::Rejeter,
            metadonnee_defaut: false,
            profondeur_max: 256,
            taille_max: 16 * 1024 * 1024,
        }
    }
}

/// Options d'encodage JSON.
///
/// ```
/// use nos_data::codec_json::OptionsEncodageJson;
/// use nos_data::defauts::ModeDefauts;
/// use nos_data::validation::Portee;
///
/// let o = OptionsEncodageJson::default();
/// assert_eq!((o.indentation, o.mode_defauts, o.portee), (None, ModeDefauts::Explicite, Portee::Config));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OptionsEncodageJson {
    /// `None` : compact. `Some(n)` : indenté de `n` espaces par niveau.
    pub indentation: Option<u8>,
    /// Mode `with-defaults` de l'écriture (RFC 6243). `Explicite` par défaut, le mode de base du
    /// serveur. `RapporterToutMarque` écrit la métadonnée `default` sur chaque nœud marqué.
    pub mode_defauts: ModeDefauts,
    /// `Config` : les nœuds `config false` ne sont pas écrits. `Tout` : tout est écrit.
    pub portee: Portee,
}

impl Default for OptionsEncodageJson {
    /// Compact, `ModeDefauts::Explicite`, `Portee::Config`.
    ///
    /// ```
    /// use nos_data::codec_json::OptionsEncodageJson;
    ///
    /// assert_eq!(OptionsEncodageJson::default().indentation, None);
    /// ```
    fn default() -> OptionsEncodageJson {
        OptionsEncodageJson {
            indentation: None,
            mode_defauts: ModeDefauts::Explicite,
            portee: Portee::Config,
        }
    }
}

/// Ce que le texte JSON à décoder représente.
///
/// ```
/// use nos_data::chemin::CheminDonnees;
/// use nos_data::codec_json::ContexteDecodageJson;
///
/// let c = ContexteDecodageJson::Ressource(CheminDonnees::racine());
/// assert_ne!(c, ContexteDecodageJson::Donnees);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContexteDecodageJson {
    /// Document complet d'un datastore : plusieurs membres de premier niveau permis.
    Donnees,
    /// Corps d'une requête RESTCONF : exactement un membre de premier niveau, qui doit être le nœud
    /// désigné par le chemin (sinon `CheminInconnu`).
    Ressource(CheminDonnees),
    /// Entrée de l'opération (`rpc` ou `action`) désignée par le chemin : un seul membre
    /// `module:input`. Pour [`decoder_operation_json`] seulement.
    EntreeOperation(CheminDonnees),
    /// Sortie de l'opération désignée par le chemin : un seul membre `module:output`. Pour
    /// [`decoder_operation_json`] seulement.
    SortieOperation(CheminDonnees),
}

/// Côté d'une opération : ses paramètres (`input`) ou son résultat (`output`).
///
/// ```
/// use nos_data::codec_json::SensOperation;
///
/// assert_ne!(SensOperation::Entree, SensOperation::Sortie);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensOperation {
    /// `input`.
    Entree,
    /// `output`.
    Sortie,
}

/// Un nœud d'une entrée ou sortie d'opération, adressé par son identifiant de schéma.
///
/// ```no_run
/// use nos_data::codec_json::NoeudOperation;
/// use nos_data::valeur::Valeur;
/// # fn exemple(id: nos_yang::contexte::IdNoeudSchema) {
/// let n = NoeudOperation::Feuille { noeud: id, valeur: Valeur::Uint16(9) };
/// assert!(matches!(n, NoeudOperation::Feuille { .. }));
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoeudOperation {
    /// Feuille et sa valeur.
    Feuille {
        /// Nœud de schéma de la feuille.
        noeud: IdNoeudSchema,
        /// La valeur.
        valeur: Valeur,
    },
    /// Une valeur d'une liste de feuilles (l'ordre du vecteur parent fait foi).
    FeuilleListe {
        /// Nœud de schéma de la liste de feuilles.
        noeud: IdNoeudSchema,
        /// La valeur.
        valeur: Valeur,
    },
    /// Conteneur et ses enfants.
    Conteneur {
        /// Nœud de schéma du conteneur.
        noeud: IdNoeudSchema,
        /// Enfants, dans l'ordre du document.
        enfants: Vec<NoeudOperation>,
    },
    /// Une entrée de liste : ses clés (dans l'ordre de la clause `key`) et ses autres enfants.
    Liste {
        /// Nœud de schéma de la liste.
        noeud: IdNoeudSchema,
        /// Nom de chaque clé et sa valeur.
        cles: Vec<(String, Valeur)>,
        /// Enfants autres que les clés.
        enfants: Vec<NoeudOperation>,
    },
}

/// Entrée ou sortie d'une opération (`rpc` ou `action`), lue ou écrite en JSON. Ne touche pas à
/// [`ArbreDonnees`] (contrat de nos-data inchangé).
///
/// ```no_run
/// use nos_data::codec_json::SensOperation;
/// # fn exemple(a: &nos_data::codec_json::ArbreOperation) {
/// assert_eq!(a.sens, SensOperation::Entree);
/// assert!(a.noeuds.len() < 100);
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ArbreOperation {
    /// Le contexte de schéma.
    pub schema: Arc<ContexteYang>,
    /// Chemin de l'opération (`rpc` : chemin de premier niveau ; `action` : chemin du nœud qui la
    /// porte, avec les clés, suivi de son nom).
    pub operation: CheminDonnees,
    /// Entrée ou sortie.
    pub sens: SensOperation,
    /// Nœuds de premier niveau de l'entrée ou de la sortie, dans l'ordre du document.
    pub noeuds: Vec<NoeudOperation>,
}

/// Décode un document JSON de données (RFC 7951) en arbre, avec le schéma. Règles : documentation du
/// module. Les contextes `EntreeOperation` et `SortieOperation` sont refusés par
/// `GenreIncompatible` (utiliser [`decoder_operation_json`]).
///
/// Erreurs : `JsonMalForme`, `TailleExcessive`, `ProfondeurExcessive`, `MembreJsonEnDouble`,
/// `EspaceDeNomsInconnu`, `CheminInconnu`, `ClesManquantes`, `ValeurInvalide`, `GenreIncompatible`,
/// `ElementDuplique`, `CasMultiples`, `NoeudNonConfig`, `AttributInconnu`.
///
/// ```no_run
/// use nos_data::codec_json::{decoder_json, ContexteDecodageJson, OptionsDecodageJson};
/// # fn exemple(ctx: &std::sync::Arc<nos_yang::contexte::ContexteYang>) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let json = br#"{"ex-reseau:reseau":{"description":"coeur"}}"#;
/// let arbre = decoder_json(ctx, json, &ContexteDecodageJson::Donnees, &OptionsDecodageJson::default())?;
/// assert_eq!(arbre.taille(), 2);
/// # Ok(()) }
/// ```
pub fn decoder_json(
    schema: &Arc<ContexteYang>,
    octets: &[u8],
    contexte: &ContexteDecodageJson,
    options: &OptionsDecodageJson,
) -> Result<ArbreDonnees, ErreurDonnees> {
    let _ = (schema, octets, contexte, options);
    unimplemented!("WP410")
}

/// Comme [`decoder_json`], et rend en plus la liste des membres et métadonnées ignorés (toujours
/// vide avec `Inconnus::Rejeter`), dans l'ordre du document. Pour un membre ignoré,
/// [`ElementIgnore::espace`] est le **nom du module** (vide s'il n'y en avait pas) ;
/// `est_attribut` vaut `true` pour une métadonnée (`@nom`).
///
/// ```no_run
/// use nos_data::codec_json::{decoder_json_detaille, ContexteDecodageJson, OptionsDecodageJson};
/// use nos_data::codec_xml::Inconnus;
/// # fn exemple(ctx: &std::sync::Arc<nos_yang::contexte::ContexteYang>, json: &[u8]) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let opt = OptionsDecodageJson { inconnus: Inconnus::Ignorer, ..OptionsDecodageJson::default() };
/// let (arbre, ignores) = decoder_json_detaille(ctx, json, &ContexteDecodageJson::Donnees, &opt)?;
/// println!("{} nœuds, {} ignorés", arbre.taille(), ignores.len());
/// # Ok(()) }
/// ```
pub fn decoder_json_detaille(
    schema: &Arc<ContexteYang>,
    octets: &[u8],
    contexte: &ContexteDecodageJson,
    options: &OptionsDecodageJson,
) -> Result<(ArbreDonnees, Vec<ElementIgnore>), ErreurDonnees> {
    let _ = (schema, octets, contexte, options);
    unimplemented!("WP410")
}

/// Encode l'arbre complet en JSON canonique (règles de sortie dans la documentation du module).
/// Ne peut pas échouer (précondition : l'arbre respecte I1). Déterministe. Arbre vide : `{}`.
///
/// ```no_run
/// use nos_data::codec_json::{encoder_json, OptionsEncodageJson};
/// # fn exemple(a: &nos_data::arbre::ArbreDonnees) {
/// let compact = encoder_json(a, &OptionsEncodageJson::default());
/// let indente = encoder_json(a, &OptionsEncodageJson { indentation: Some(2), ..OptionsEncodageJson::default() });
/// assert!(indente.len() >= compact.len());
/// # }
/// ```
pub fn encoder_json(arbre: &ArbreDonnees, options: &OptionsEncodageJson) -> String {
    let _ = (arbre, options);
    unimplemented!("WP410")
}

/// Encode un seul nœud de l'arbre, pour une réponse RESTCONF `GET` : un objet avec un seul membre de
/// premier niveau, le nœud désigné (qualifié par son module), avec ses descendants. Une entrée de
/// liste ou de liste de feuilles est écrite comme tableau d'un élément. Chemin absent de l'arbre :
/// `CheminInconnu`.
///
/// ```no_run
/// use nos_data::chemin::CheminDonnees;
/// use nos_data::codec_json::{encoder_json_cible, OptionsEncodageJson};
/// # fn exemple(a: &nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let chemin = CheminDonnees::analyser("/ex-reseau:reseau")?;
/// let json = encoder_json_cible(a, &chemin, &OptionsEncodageJson::default())?;
/// assert!(json.starts_with("{\"ex-reseau:reseau\":"));
/// # Ok(()) }
/// ```
pub fn encoder_json_cible(
    arbre: &ArbreDonnees,
    chemin: &CheminDonnees,
    options: &OptionsEncodageJson,
) -> Result<String, ErreurDonnees> {
    let _ = (arbre, chemin, options);
    unimplemented!("WP410")
}

/// Comme [`encoder_json`], vers un flux (grosses réponses) : écrit exactement le même texte. Les
/// erreurs sont celles du flux.
///
/// ```no_run
/// use nos_data::codec_json::{encoder_json_vers, OptionsEncodageJson};
/// # fn exemple(a: &nos_data::arbre::ArbreDonnees) -> std::io::Result<()> {
/// let mut sortie: Vec<u8> = Vec::new();
/// encoder_json_vers(a, &OptionsEncodageJson::default(), &mut sortie)?;
/// assert!(!sortie.is_empty());
/// # Ok(()) }
/// ```
pub fn encoder_json_vers<W: Write>(
    arbre: &ArbreDonnees,
    options: &OptionsEncodageJson,
    sortie: &mut W,
) -> std::io::Result<()> {
    let _ = (arbre, options, sortie);
    unimplemented!("WP410")
}

/// Décode l'entrée ou la sortie d'une opération. `contexte` doit être `EntreeOperation(chemin)` ou
/// `SortieOperation(chemin)` (sinon `GenreIncompatible`) ; le document est un objet avec le seul
/// membre `module:input` (ou `module:output`) de l'opération désignée. Chemin qui ne désigne pas un
/// `rpc` ou une `action` : `CheminInconnu`. Les règles de nom, de valeur, de clé et de limite sont
/// celles de [`decoder_json`] ; `portee` ne joue pas (une opération n'a pas de `config`).
///
/// ```no_run
/// use nos_data::chemin::CheminDonnees;
/// use nos_data::codec_json::{decoder_operation_json, ContexteDecodageJson, OptionsDecodageJson};
/// # fn exemple(ctx: &std::sync::Arc<nos_yang::contexte::ContexteYang>) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let op = CheminDonnees::analyser("/ex-reseau:redemarrer")?;
/// let json = br#"{"ex-reseau:input":{"delai":5}}"#;
/// let contexte = ContexteDecodageJson::EntreeOperation(op);
/// let arbre = decoder_operation_json(ctx, json, &contexte, &OptionsDecodageJson::default())?;
/// assert_eq!(arbre.noeuds.len(), 1);
/// # Ok(()) }
/// ```
pub fn decoder_operation_json(
    schema: &Arc<ContexteYang>,
    octets: &[u8],
    contexte: &ContexteDecodageJson,
    options: &OptionsDecodageJson,
) -> Result<ArbreOperation, ErreurDonnees> {
    let _ = (schema, octets, contexte, options);
    unimplemented!("WP410")
}

/// Encode l'entrée ou la sortie d'une opération : `{"module:input": {...}}` (ou `output`), mêmes
/// règles de sortie que [`encoder_json`]. Erreur : `CheminInconnu` si un identifiant de nœud ne
/// correspond à aucun nœud du schéma de l'arbre.
///
/// ```no_run
/// use nos_data::codec_json::{encoder_operation_json, OptionsEncodageJson};
/// # fn exemple(a: &nos_data::codec_json::ArbreOperation) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let json = encoder_operation_json(a, &OptionsEncodageJson::default())?;
/// assert!(json.starts_with('{'));
/// # Ok(()) }
/// ```
pub fn encoder_operation_json(
    arbre: &ArbreOperation,
    options: &OptionsEncodageJson,
) -> Result<String, ErreurDonnees> {
    let _ = (arbre, options);
    unimplemented!("WP410")
}
