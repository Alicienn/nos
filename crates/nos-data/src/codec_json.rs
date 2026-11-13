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
//! - Octets UTF-8 (RFC 7951 §5) ; un BOM UTF-8 est toléré (comme le XML). Texte non UTF-8, JSON
//!   invalide, valeur de premier niveau qui n'est pas un objet, texte vide : `JsonMalForme` (ligne
//!   et colonne). Texte plus long que `taille_max` : `TailleExcessive`, contrôlé avant toute
//!   lecture. Aucune entrée ne fait paniquer le lecteur.
//! - **Profondeur** : chaque objet et chaque tableau JSON ouvre un niveau (la valeur de premier
//!   niveau est au niveau 1) ; au-delà de `profondeur_max` : `ProfondeurExcessive`. `serde_json`
//!   limite sa récursion à 128 niveaux et sa `Value` perd l'ordre des membres et écrase les
//!   doublons : WP410 lit donc **en flux** (un `Visitor` / `Deserializer` ou un analyseur maison,
//!   sans `unbounded_depth` ni `Cargo.toml` modifié), pour compter la profondeur, détecter les
//!   doublons et garder l'ordre du document.
//! - Un membre en double dans un même objet (I-JSON, RFC 7951 §7, qui renvoie à RFC 7493 §2.3) :
//!   `MembreJsonEnDouble`. Le même nœud écrit sous deux orthographes (`mtu` et `ex-reseau:mtu`)
//!   n'est pas le même nom de membre : `ElementDuplique`.
//! - Nom de membre (RFC 7951 §4) : `module:nom` (nom du **module**, pas son préfixe) ou `nom`. Au
//!   premier niveau, le préfixe est obligatoire (sans préfixe : `EspaceDeNomsInconnu` avec `espace`
//!   vide ; module inconnu : `EspaceDeNomsInconnu` avec le préfixe). Sous un parent, le nom simple
//!   désigne le module du parent ; le nom qualifié du même module est accepté (jamais écrit). Membre
//!   inconnu sous un parent connu : `CheminInconnu`.
//! - Formes des valeurs (RFC 7951 §6) : voir la proposition de contrat, section 3. `int64`, `uint64`
//!   et `decimal64` se lisent en chaîne seulement (un nombre JSON : `ValeurInvalide`) ; un nombre
//!   non entier (`1.5`) ou hors du type pour un type entier : `ValeurInvalide` ; `decimal64` : la
//!   chaîne `"3.50"` est acceptée en lecture (zéros de fin permis), l'écriture est canonique
//!   (`"3.5"`) ; `empty` est `[null]` ; `identityref` et `instance-identifier` portent des noms de
//!   modules ; l'`instance-identifier` est lu sous ses deux formes (qualifié à chaque pas, ou
//!   seulement au premier pas et aux changements de module).
//! - **`Ressource` et `Enfant`** (RFC 8040 §4.5, §4.4.1) : l'arbre rendu est l'arbre **complet
//!   depuis la racine** : les ancêtres sont créés (conteneurs) et les clés des listes ancêtres sont
//!   tirées du chemin ; le nœud décodé est greffé dessous. `Ressource(chemin)` : exactement un
//!   membre de premier niveau, le nœud désigné par le chemin (autre nœud : `CheminInconnu`).
//!   `Enfant(chemin)` (corps d'un `POST`, le chemin est celui du **parent**) : exactement un
//!   membre, enfant direct du parent (sinon `CheminInconnu`) ; une liste ou une liste de feuilles
//!   s'écrit en tableau d'**une seule** entrée (zéro ou plusieurs : `GenreIncompatible`). Clés du
//!   corps différentes de celles du chemin, ou valeur de liste de feuilles différente de celle du
//!   chemin : `ValeurInvalide`.
//! - Feuille-liste et liste : tableau JSON ; l'ordre du tableau est l'ordre de l'arbre pour une
//!   entrée `ordered-by user`. Un tableau là où le nœud n'est pas une liste, ou un objet là où le
//!   nœud est une feuille : `GenreIncompatible`. Clés manquantes : `ClesManquantes`. Même entrée deux
//!   fois : `ElementDuplique`. Plusieurs cas d'un choix : `CasMultiples`. `anydata` et `anyxml` :
//!   `GenreIncompatible`. Nœud `config false` avec `portee: Config` : `NoeudNonConfig`.
//! - Métadonnées (RFC 7951 §5.7, RFC 7952 §5.2.1) : seul `ietf-netconf-with-defaults:default` est
//!   compris, et seulement avec `metadonnee_defaut: true` ; sa valeur est un booléen JSON (sinon
//!   `ValeurInvalide`). Pour une liste ou une liste de feuilles, `"@nom"` est un tableau de même
//!   longueur que `"nom"`, dont chaque élément est `null` ou un objet de métadonnées (autre
//!   longueur ou autre forme : `GenreIncompatible`). `"@nom"` sans `"nom"` : `CheminInconnu`. Toute
//!   autre métadonnée est rejetée (`AttributInconnu`) avec `Inconnus::Rejeter`, ou ajoutée à la
//!   liste des éléments ignorés avec `Inconnus::Ignorer`.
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
//! - Arbre vide : `{}`. Avec `enveloppe: Some(EnveloppeJson::Data)` : tout le document est le seul
//!   membre `"ietf-restconf:data"` (RFC 8040 annexe B.3.3). `decoder_json` avec `Donnees` accepte
//!   les deux formes (document nu, ou seul membre `ietf-restconf:data` qui le contient).
//!   `encoder_json_cible` n'écrit jamais l'enveloppe.
//! - `identityref` : toujours qualifié (`module:identité`), même quand l'identité est du module de
//!   la feuille ; le décodeur accepte aussi le nom simple dans ce cas.
//! - `instance-identifier` : le premier pas et tout pas qui change de module portent `module:` ;
//!   les autres pas sont simples ; la même règle vaut pour les noms des prédicats (qualifiés si leur
//!   module n'est pas celui de la liste, RFC 7951 §6.11).
//! - Nœuds marqués par `definir_defaut` : avec `ModeDefauts::RapporterToutMarque`, le membre
//!   `"@nom": {"ietf-netconf-with-defaults:default": true}` est écrit juste avant le membre `nom`
//!   (pour une liste de feuilles ou une liste, un tableau `"@nom"` parallèle, `null` pour les
//!   éléments non marqués, écrit seulement si au moins un élément est marqué).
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
    /// Imbrication maximale des objets et tableaux JSON (chacun compte pour un niveau) ; au-delà :
    /// `ProfondeurExcessive`. Le défaut 256 suppose la lecture en flux de WP410 (la limite de
    /// récursion de `serde_json` est 128) ; point ouvert à valider.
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
/// assert_eq!(
///     (o.indentation, o.mode_defauts, o.portee, o.enveloppe),
///     (None, ModeDefauts::Explicite, Portee::Config, None),
/// );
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
    /// Enveloppe RESTCONF autour du document de [`encoder_json`], ou `None`. Sans effet sur
    /// [`encoder_json_cible`].
    pub enveloppe: Option<EnveloppeJson>,
}

/// Enveloppe RESTCONF écrite autour du document (comme `Enveloppe` du codec XML).
///
/// ```
/// use nos_data::codec_json::EnveloppeJson;
///
/// assert_eq!(EnveloppeJson::Data, EnveloppeJson::Data);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnveloppeJson {
    /// `{"ietf-restconf:data": {...}}` (RFC 8040 annexe B.3.3, réponse à un `GET` du datastore).
    Data,
}

impl Default for OptionsEncodageJson {
    /// Compact, `ModeDefauts::Explicite`, `Portee::Config`, sans enveloppe.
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
            enveloppe: None,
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
    /// Document complet d'un datastore : plusieurs membres de premier niveau permis ; l'enveloppe
    /// `ietf-restconf:data` est acceptée.
    Donnees,
    /// Corps d'une requête RESTCONF `PUT` ou `PATCH` (RFC 8040 §4.5) : exactement un membre de
    /// premier niveau, qui doit être le nœud désigné par le chemin (sinon `CheminInconnu`). L'arbre
    /// rendu est complet depuis la racine (ancêtres et clés tirés du chemin). Clés ou valeur
    /// différentes de celles du chemin : `ValeurInvalide`.
    Ressource(CheminDonnees),
    /// Corps d'une requête RESTCONF `POST` de création (RFC 8040 §4.4.1) : le chemin est celui du
    /// **parent** ; exactement un membre, enfant direct du parent ; liste et liste de feuilles en
    /// tableau d'une seule entrée (sinon `GenreIncompatible`). L'arbre rendu est complet depuis la
    /// racine, comme pour `Ressource`.
    Enfant(CheminDonnees),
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
        /// Nœud de schéma de chaque clé et sa valeur, dans l'ordre de la clause `key`.
        cles: Vec<(IdNoeudSchema, Valeur)>,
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

impl PartialEq for ArbreOperation {
    /// Égalité des opérations : même chemin, même sens, mêmes nœuds, et même schéma (le même
    /// `Arc`, ou deux schémas de même empreinte).
    ///
    /// ```no_run
    /// # fn exemple(a: &nos_data::codec_json::ArbreOperation, b: &nos_data::codec_json::ArbreOperation) {
    /// assert!(a == &a.clone() && a != b);
    /// # }
    /// ```
    fn eq(&self, other: &ArbreOperation) -> bool {
        (Arc::ptr_eq(&self.schema, &other.schema)
            || self.schema.empreinte() == other.schema.empreinte())
            && self.operation == other.operation
            && self.sens == other.sens
            && self.noeuds == other.noeuds
    }
}

/// Décode un document JSON de données (RFC 7951) en arbre, avec le schéma. Règles : documentation du
/// module (dont l'arbre rendu pour `Ressource` et `Enfant`). Les contextes `EntreeOperation` et
/// `SortieOperation` sont refusés par `GenreIncompatible` (utiliser [`decoder_operation_json`]).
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
/// `CheminInconnu`. Nœud `config false` avec `portee: Config` : `NoeudNonConfig` (il n'est pas
/// écrit). `enveloppe` est sans effet.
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
/// celles de [`decoder_json`] ; `portee` ne joue pas (une opération n'a pas de `config`). Un corps
/// vide (zéro octet) n'est pas du JSON : `JsonMalForme` ; c'est à la porte de ne pas appeler le
/// décodeur quand l'opération n'a pas de corps.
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
