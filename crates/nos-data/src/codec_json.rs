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
//!   niveau est au niveau 1) ; au-delà de `min(profondeur_max, 128)` : `ProfondeurExcessive`.
//!   `serde_json` limite sa récursion à 128 niveaux et sa `Value` perd l'ordre des membres et écrase
//!   les doublons : le scanner préalable, récursif et borné à 128, détecte la profondeur et les
//!   doublons. L'ordre des membres d'objet n'est pas conservé ; il affecte l'ordre des éléments
//!   ignorés et des enfants d'opération. Les tableaux conservent l'ordre `ordered-by user`.
//!   `encoder_json_vers` construit d'abord la chaîne complète : ce n'est pas un vrai flux.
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

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::sync::Arc;

use nos_yang::contexte::{ContexteYang, IdNoeudSchema};
use nos_yang::schema::{GenreNoeud, GenreType, NoeudSchema};

use crate::arbre::{ArbreDonnees, VueNoeud};
use crate::chemin::{CheminDonnees, Etape, Predicat};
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
///     (Portee::Config, Inconnus::Rejeter, false, 128, 16 * 1024 * 1024),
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
    /// `Config`, `Rejeter`, `metadonnee_defaut: false`, `profondeur_max: 128`, `taille_max: 16 Mio`.
    ///
    /// ```
    /// use nos_data::codec_json::OptionsDecodageJson;
    ///
    /// assert_eq!(OptionsDecodageJson::default().profondeur_max, 128);
    /// ```
    fn default() -> OptionsDecodageJson {
        OptionsDecodageJson {
            portee: Portee::Config,
            inconnus: Inconnus::Rejeter,
            metadonnee_defaut: false,
            profondeur_max: 128,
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
    decoder_json_detaille(schema, octets, contexte, options).map(|(a, _)| a)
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
    let texte = preparer_json(octets, options)?;
    let limite = limite_profondeur(options);
    let (niveau, doublon) = scanner_json(texte.as_bytes(), limite);
    if niveau > limite {
        return Err(ErreurDonnees::ProfondeurExcessive { limite });
    }
    if let Some((nom, parents)) = doublon {
        return Err(ErreurDonnees::MembreJsonEnDouble {
            chemin: chemin_parents(&parents),
            nom,
        });
    }
    let mut racine: serde_json::Value = serde_json::from_str(texte).map_err(|e| {
        if e.to_string().contains("number out of range") {
            ErreurDonnees::ValeurInvalide {
                chemin: CheminDonnees::racine(),
                valeur: String::new(),
                raison: "nombre JSON hors plage".to_owned(),
                etiquette_app: None,
            }
        } else {
            json_error_position(e.line(), e.column(), e.to_string())
        }
    })?;
    let Some(obj) = racine.as_object() else {
        return Err(json_err(
            texte.as_bytes(),
            0,
            "la valeur JSON de premier niveau doit être un objet".to_owned(),
        ));
    };
    if matches!(contexte, ContexteDecodageJson::Donnees)
        && obj.contains_key("ietf-restconf:data")
        && obj.len() != 1
    {
        return Err(genre(
            &CheminDonnees::racine(),
            "l'enveloppe ietf-restconf:data doit être le seul membre de premier niveau",
        ));
    }
    let enveloppee = matches!(contexte, ContexteDecodageJson::Donnees)
        && obj.len() == 1
        && obj
            .get("ietf-restconf:data")
            .is_some_and(serde_json::Value::is_object);
    let mut document = if enveloppee {
        racine
            .as_object_mut()
            .and_then(|m| m.remove("ietf-restconf:data"))
            .unwrap_or(serde_json::Value::Null)
    } else {
        racine
    };
    if let ContexteDecodageJson::Ressource(_) | ContexteDecodageJson::Enfant(_) = contexte {
        document = envelopper_contexte(schema, document, contexte)?;
    } else if matches!(
        contexte,
        ContexteDecodageJson::EntreeOperation(_) | ContexteDecodageJson::SortieOperation(_)
    ) {
        return Err(genre(
            &CheminDonnees::racine(),
            "ce contexte exige decoder_operation_json",
        ));
    }
    let Some(donnees) = document.as_object() else {
        return Err(genre(&CheminDonnees::racine(), "objet JSON attendu"));
    };
    let mut arbre = ArbreDonnees::nouveau(schema.clone());
    let mut ignores = Vec::new();
    let mut vus = HashSet::new();
    let racines = schema.racines();
    for (cle, valeur) in donnees {
        if cle.starts_with('@') {
            return Err(ErreurDonnees::AttributInconnu {
                chemin: CheminDonnees::racine(),
                attribut: cle.clone(),
            });
        }
        let Some((module, nom)) = cle.split_once(':') else {
            return Err(ErreurDonnees::EspaceDeNomsInconnu {
                espace: String::new(),
            });
        };
        let Some(info) = schema.module(module) else {
            if options.inconnus == Inconnus::Ignorer {
                ignores.push(ElementIgnore {
                    parent: CheminDonnees::racine(),
                    espace: module.to_owned(),
                    nom: nom.to_owned(),
                    est_attribut: false,
                });
                continue;
            }
            return Err(ErreurDonnees::EspaceDeNomsInconnu {
                espace: module.to_owned(),
            });
        };
        let _ = info;
        let Some(noeud) = racines
            .iter()
            .find(|n| n.module() == module && n.nom() == nom)
            .copied()
        else {
            if options.inconnus == Inconnus::Ignorer {
                ignores.push(ElementIgnore {
                    parent: CheminDonnees::racine(),
                    espace: module.to_owned(),
                    nom: nom.to_owned(),
                    est_attribut: false,
                });
                continue;
            }
            return Err(ErreurDonnees::CheminInconnu {
                chemin: CheminDonnees::racine().joindre(Etape::simple(Some(module), nom)),
            });
        };
        decode_noeud(
            &mut arbre,
            noeud,
            valeur,
            &CheminDonnees::racine(),
            options,
            &mut ignores,
            &mut vus,
        )?;
    }
    Ok((arbre, ignores))
}

fn envelopper_contexte(
    ctx: &Arc<ContexteYang>,
    doc: serde_json::Value,
    contexte: &ContexteDecodageJson,
) -> Result<serde_json::Value, ErreurDonnees> {
    let (path, resource) = match contexte {
        ContexteDecodageJson::Ressource(p) => (p, true),
        ContexteDecodageJson::Enfant(p) => (p, false),
        _ => return Ok(doc),
    };
    let Some(current) = doc.as_object().cloned() else {
        return Err(genre(&CheminDonnees::racine(), "objet JSON attendu"));
    };
    if current.len() != 1 {
        return Err(genre(
            &CheminDonnees::racine(),
            "un seul membre est attendu dans ce contexte",
        ));
    }
    let (received, value) = match current.into_iter().next() {
        Some(x) => x,
        None => return Err(genre(&CheminDonnees::racine(), "un membre est attendu")),
    };
    let (modu, local) =
        received
            .split_once(':')
            .ok_or_else(|| ErreurDonnees::EspaceDeNomsInconnu {
                espace: String::new(),
            })?;
    let steps = path.etapes();
    if resource && steps.is_empty() {
        return Err(genre(path, "le chemin racine ne désigne aucun nœud"));
    }
    let target_index = if resource {
        steps.len() - 1
    } else {
        steps.len()
    };
    let parent_schema = if target_index == 0 {
        None
    } else {
        Some(
            ctx.noeud(&schema_path(steps, target_index - 1))
                .map_err(|_| ErreurDonnees::CheminInconnu {
                    chemin: path.clone(),
                })?,
        )
    };
    let target = if resource {
        ctx.noeud(&schema_path(steps, steps.len() - 1)).ok()
    } else if target_index == 0 {
        ctx.racines()
            .into_iter()
            .find(|n| n.module() == modu && n.nom() == local)
    } else {
        parent_schema.and_then(|p| p.enfant(Some(modu), local))
    };
    let Some(target) = target else {
        return Err(ErreurDonnees::CheminInconnu {
            chemin: path.clone(),
        });
    };
    if target.module() != modu || target.nom() != local {
        return Err(ErreurDonnees::CheminInconnu {
            chemin: path.clone(),
        });
    }
    let singleton = Some(target);
    if matches!(
        singleton.map(|n| n.genre()),
        Some(GenreNoeud::Liste | GenreNoeud::ListeFeuilles)
    ) {
        let Some(items) = value.as_array() else {
            return Err(genre(path, "tableau requis pour une liste"));
        };
        if items.len() != 1 {
            return Err(genre(path, "une seule entrée est requise dans ce contexte"));
        }
        if resource && let Predicat::Cles(expected) = &steps[steps.len() - 1].predicat {
            let item = items
                .first()
                .and_then(serde_json::Value::as_object)
                .ok_or_else(|| genre(path, "entrée de liste objet attendue"))?;
            for (k, v) in expected {
                let schema_key = ctx
                    .noeud(&schema_path(steps, steps.len() - 1))
                    .ok()
                    .and_then(|list| list.cles().into_iter().find(|key| key.nom() == k));
                let canonical = schema_key
                    .and_then(|key| {
                        item.get(k)
                            .or_else(|| item.get(&format!("{}:{k}", key.module())))
                            .and_then(|value| scalar(key, value, path).ok())
                    })
                    .map(|value| value.canonique());
                if canonical.as_deref() != Some(v.as_str()) {
                    return Err(ErreurDonnees::ValeurInvalide {
                        chemin: path.clone(),
                        valeur: item
                            .get(k)
                            .map_or_else(|| "<absent>".to_owned(), ToString::to_string),
                        raison: format!("la clé {k} diffère du chemin de ressource"),
                        etiquette_app: None,
                    });
                }
            }
        }
        if resource
            && let Predicat::Valeur(expected) = &steps[steps.len() - 1].predicat
            && items
                .first()
                .and_then(|value| {
                    let typed = ctx.noeud(&schema_path(steps, steps.len() - 1)).ok()?;
                    scalar(typed, value, path).ok().map(|v| v.canonique())
                })
                .as_deref()
                != Some(expected.as_str())
        {
            return Err(ErreurDonnees::ValeurInvalide {
                chemin: path.clone(),
                valeur: value.to_string(),
                raison: "la valeur diffère du chemin de ressource".to_owned(),
                etiquette_app: None,
            });
        }
    }
    let mut wrapped = serde_json::Value::Object([(received, value)].into_iter().collect());
    let wrap_count = if resource {
        steps.len().saturating_sub(1)
    } else {
        steps.len()
    };
    for idx in (0..wrap_count).rev() {
        let step = &steps[idx];
        let name = if idx == 0 || steps[idx - 1].module.as_deref() != step.module.as_deref() {
            format!("{}:{}", step.module.as_deref().unwrap_or(""), step.nom)
        } else {
            step.nom.clone()
        };
        let mut value = wrapped;
        if let Predicat::Cles(keys) = &step.predicat {
            let mut ent = value.as_object().cloned().unwrap_or_default();
            let list =
                ctx.noeud(&schema_path(steps, idx))
                    .map_err(|_| ErreurDonnees::CheminInconnu {
                        chemin: path.clone(),
                    })?;
            for (k, v) in keys {
                let key = list
                    .cles()
                    .into_iter()
                    .find(|key| key.nom() == k)
                    .ok_or_else(|| ErreurDonnees::CheminInconnu {
                        chemin: path.clone(),
                    })?;
                let typed = Valeur::depuis_lexical(key, v)?;
                let json = scalar_json(&typed);
                let json = serde_json::from_str(&json)
                    .map_err(|e| json_error_position(e.line(), e.column(), e.to_string()))?;
                ent.insert(k.clone(), json);
            }
            value = serde_json::Value::Array(vec![serde_json::Value::Object(ent)]);
        }
        wrapped = serde_json::Value::Object([(name, value)].into_iter().collect());
    }
    Ok(wrapped)
}
fn schema_path(steps: &[Etape], end: usize) -> String {
    let mut p = String::new();
    for (i, s) in steps.iter().take(end + 1).enumerate() {
        p.push('/');
        if i == 0 || steps[i - 1].module != s.module {
            p.push_str(s.module.as_deref().unwrap_or(""));
            p.push(':')
        }
        p.push_str(&s.nom);
    }
    p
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
    let complet;
    let reduit;
    let arbre = match options.mode_defauts {
        ModeDefauts::RapporterTout | ModeDefauts::RapporterToutMarque => {
            complet = crate::defauts::forme_complete(arbre);
            &complet
        }
        ModeDefauts::Reduire => {
            reduit = crate::defauts::forme_reduite(arbre);
            &reduit
        }
        ModeDefauts::Explicite => arbre,
    };
    let mut s = String::new();
    let mut membres = Vec::new();
    let roots = arbre.racines();
    let mut i = 0;
    while i < roots.len() {
        let n = &roots[i];
        let mut j = i + 1;
        while j < roots.len() && roots[j].module() == n.module() && roots[j].nom() == n.nom() {
            j += 1;
        }
        let selected: Vec<_> = roots[i..j].iter().filter(|x| inclure(x, options)).collect();
        if !selected.is_empty() {
            if options.mode_defauts == ModeDefauts::RapporterToutMarque {
                if n.schema().genre() == GenreNoeud::ListeFeuilles
                    && selected.iter().any(|x| x.est_defaut())
                {
                    let tags: Vec<_> = selected
                        .iter()
                        .map(|x| {
                            if x.est_defaut() {
                                meta_default()
                            } else {
                                "null".to_owned()
                            }
                        })
                        .collect();
                    membres.push((
                        format!("@{}:{}", n.module(), n.nom()),
                        render_raw_array(&tags, options.indentation, 1),
                    ));
                } else if n.schema().genre() == GenreNoeud::Feuille && n.est_defaut() {
                    membres.push((format!("@{}:{}", n.module(), n.nom()), meta_default()));
                }
            }
            let value = match n.schema().genre() {
                GenreNoeud::Liste => render_array_refs(
                    &selected,
                    options,
                    if options.enveloppe.is_some() { 3 } else { 2 },
                ),
                GenreNoeud::ListeFeuilles => render_array_values_refs(
                    &selected,
                    options.indentation,
                    if options.enveloppe.is_some() { 3 } else { 2 },
                ),
                _ => render_noeud(n, options, if options.enveloppe.is_some() { 2 } else { 1 }),
            };
            membres.push((format!("{}:{}", n.module(), n.nom()), value));
        }
        i = j;
    }
    render_obj(
        &membres,
        &mut s,
        options.indentation,
        if options.enveloppe.is_some() { 1 } else { 0 },
    );
    if options.enveloppe.is_some() {
        let mut out = String::new();
        render_obj(
            &[("ietf-restconf:data".to_owned(), s)],
            &mut out,
            options.indentation,
            0,
        );
        out
    } else {
        s
    }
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
    let Some(n) = arbre.obtenir(chemin) else {
        return Err(ErreurDonnees::CheminInconnu {
            chemin: chemin.clone(),
        });
    };
    if options.portee == Portee::Config && !n.schema().est_config() {
        return Err(ErreurDonnees::NoeudNonConfig {
            chemin: chemin.clone(),
        });
    }
    let mut value = render_noeud(&n, options, 1);
    if matches!(
        n.schema().genre(),
        GenreNoeud::Liste | GenreNoeud::ListeFeuilles
    ) {
        value = format!("[{value}]");
    }
    let mut out = String::new();
    render_obj(
        &[(format!("{}:{}", n.module(), n.nom()), value)],
        &mut out,
        options.indentation,
        0,
    );
    Ok(out)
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
    sortie.write_all(encoder_json(arbre, options).as_bytes())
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
    let (operation, sens) = match contexte {
        ContexteDecodageJson::EntreeOperation(p) => (p, SensOperation::Entree),
        ContexteDecodageJson::SortieOperation(p) => (p, SensOperation::Sortie),
        _ => {
            return Err(genre(
                &CheminDonnees::racine(),
                "contexte d'opération attendu",
            ));
        }
    };
    let text = preparer_json(octets, options)?;
    let limite = limite_profondeur(options);
    let (d, dupe) = scanner_json(text.as_bytes(), limite);
    if d > limite {
        return Err(ErreurDonnees::ProfondeurExcessive { limite });
    }
    if let Some((nom, parents)) = dupe {
        return Err(ErreurDonnees::MembreJsonEnDouble {
            chemin: chemin_parents(&parents),
            nom,
        });
    }
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| json_error_position(e.line(), e.column(), e.to_string()))?;
    let obj = value
        .as_object()
        .ok_or_else(|| genre(&CheminDonnees::racine(), "objet JSON attendu"))?;
    if obj.len() != 1 {
        return Err(genre(
            &CheminDonnees::racine(),
            "un seul membre d'opération est requis",
        ));
    }
    let oper = schema
        .noeud(&schema_path(
            operation.etapes(),
            operation.profondeur().saturating_sub(1),
        ))
        .map_err(|_| ErreurDonnees::CheminInconnu {
            chemin: operation.clone(),
        })?;
    if !matches!(oper.genre(), GenreNoeud::Rpc | GenreNoeud::Action) {
        return Err(ErreurDonnees::CheminInconnu {
            chemin: operation.clone(),
        });
    }
    let name = if sens == SensOperation::Entree {
        "input"
    } else {
        "output"
    };
    let Some((k, body)) = obj.iter().next() else {
        return Err(genre(operation, "membre d'opération absent"));
    };
    if k != &format!("{}:{name}", oper.module()) {
        return Err(ErreurDonnees::CheminInconnu {
            chemin: operation.joindre(Etape::simple(Some(oper.module()), name)),
        });
    }
    let schema_body = oper
        .enfant(None, name)
        .ok_or_else(|| ErreurDonnees::CheminInconnu {
            chemin: operation.joindre(Etape::simple(Some(oper.module()), name)),
        })?;
    let body_obj = body
        .as_object()
        .ok_or_else(|| genre(operation, "objet input/output attendu"))?;
    let mut noeuds = Vec::new();
    let mut consommes = HashSet::new();
    for child in schema_body.enfants_donnees() {
        let qualified = format!("{}:{}", child.module(), child.nom());
        if let Some((key, value)) = body_obj
            .iter()
            .find(|(k, _)| *k == child.nom() || **k == qualified)
        {
            consommes.insert(key.clone());
            noeuds.extend(decode_operation_nodes(child, value, operation)?);
        }
    }
    if let Some(key) = body_obj.keys().find(|k| !consommes.contains(*k)) {
        let (m, n) = key
            .split_once(':')
            .map_or((None, key.as_str()), |(m, n)| (Some(m), n));
        return Err(ErreurDonnees::CheminInconnu {
            chemin: operation.joindre(Etape::simple(m.or(Some(schema_body.module())), n)),
        });
    }
    Ok(ArbreOperation {
        schema: schema.clone(),
        operation: operation.clone(),
        sens,
        noeuds,
    })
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
    let op = arbre
        .schema
        .noeud(&schema_path(
            arbre.operation.etapes(),
            arbre.operation.profondeur().saturating_sub(1),
        ))
        .map_err(|_| ErreurDonnees::CheminInconnu {
            chemin: arbre.operation.clone(),
        })?;
    let label = if arbre.sens == SensOperation::Entree {
        "input"
    } else {
        "output"
    };
    let fields = operation_nodes_json(&arbre.schema, &arbre.noeuds, options, op.module())?;
    let mut inner = String::new();
    render_obj(&fields, &mut inner, options.indentation, 1);
    let mut outer = String::new();
    render_obj(
        &[(format!("{}:{label}", op.module()), inner)],
        &mut outer,
        options.indentation,
        0,
    );
    Ok(outer)
}

fn decode_operation_nodes(
    n: NoeudSchema<'_>,
    v: &serde_json::Value,
    path: &CheminDonnees,
) -> Result<Vec<NoeudOperation>, ErreurDonnees> {
    let ch = path.joindre(Etape::simple(Some(n.module()), n.nom()));
    match n.genre() {
        GenreNoeud::Feuille => Ok(vec![NoeudOperation::Feuille {
            noeud: n.id(),
            valeur: scalar(n, v, &ch)?,
        }]),
        GenreNoeud::ListeFeuilles => {
            let arr = v.as_array().ok_or_else(|| genre(&ch, "tableau attendu"))?;
            let mut nodes = Vec::new();
            for x in arr {
                let val = scalar(n, x, &ch)?;
                nodes.push(NoeudOperation::FeuilleListe {
                    noeud: n.id(),
                    valeur: val,
                });
            }
            Ok(nodes)
        }
        GenreNoeud::Liste => {
            let arr = v.as_array().ok_or_else(|| genre(&ch, "tableau attendu"))?;
            let mut out = Vec::new();
            for item in arr {
                let obj = item
                    .as_object()
                    .ok_or_else(|| genre(&ch, "entrée de liste objet attendue"))?;
                let mut keys = Vec::new();
                for key in n.cles() {
                    let x = obj
                        .get(key.nom())
                        .or_else(|| obj.get(&format!("{}:{}", key.module(), key.nom())))
                        .ok_or_else(|| ErreurDonnees::ClesManquantes {
                            chemin: ch.clone(),
                            cles: vec![key.nom().to_owned()],
                        })?;
                    keys.push((key.id(), scalar(key, x, &ch)?));
                }
                let mut children = Vec::new();
                for (k, x) in obj {
                    if n.cles().iter().any(|key| {
                        k == key.nom() || k == &format!("{}:{}", key.module(), key.nom())
                    }) {
                        continue;
                    }
                    let (m, name) = k
                        .split_once(':')
                        .map_or((None, k.as_str()), |(m, n)| (Some(m), n));
                    let child = n
                        .enfant(m, name)
                        .ok_or_else(|| ErreurDonnees::CheminInconnu {
                            chemin: ch.joindre(Etape::simple(m.or(Some(n.module())), name)),
                        })?;
                    children.extend(decode_operation_nodes(child, x, &ch)?);
                }
                out.push(NoeudOperation::Liste {
                    noeud: n.id(),
                    cles: keys,
                    enfants: children,
                });
            }
            Ok(out)
        }
        GenreNoeud::Conteneur { .. } | GenreNoeud::Entree | GenreNoeud::Sortie => {
            let obj = v.as_object().ok_or_else(|| genre(&ch, "objet attendu"))?;
            let mut enfants = Vec::new();
            for (k, x) in obj {
                let (m, name) = k
                    .split_once(':')
                    .map_or((None, k.as_str()), |(m, n)| (Some(m), n));
                let c = n
                    .enfant(m, name)
                    .ok_or_else(|| ErreurDonnees::CheminInconnu {
                        chemin: ch.joindre(Etape::simple(m, name)),
                    })?;
                enfants.extend(decode_operation_nodes(c, x, &ch)?)
            }
            Ok(vec![NoeudOperation::Conteneur {
                noeud: n.id(),
                enfants,
            }])
        }
        _ => Err(genre(&ch, "genre d'opération non pris en charge")),
    }
}
fn operation_node_json(
    ctx: &Arc<ContexteYang>,
    n: &NoeudOperation,
    o: &OptionsEncodageJson,
    parent_module: &str,
) -> Result<(String, String), ErreurDonnees> {
    let id = match n {
        NoeudOperation::Feuille { noeud, .. }
        | NoeudOperation::FeuilleListe { noeud, .. }
        | NoeudOperation::Conteneur { noeud, .. }
        | NoeudOperation::Liste { noeud, .. } => *noeud,
    };
    let s = ctx
        .noeud_par_id(id)
        .ok_or_else(|| ErreurDonnees::CheminInconnu {
            chemin: CheminDonnees::racine(),
        })?;
    let name = if s.module() == parent_module {
        s.nom().to_owned()
    } else {
        format!("{}:{}", s.module(), s.nom())
    };
    let val = match n {
        NoeudOperation::Feuille { valeur, .. } | NoeudOperation::FeuilleListe { valeur, .. } => {
            scalar_json(valeur)
        }
        NoeudOperation::Conteneur { enfants, .. } => {
            let mut fields = Vec::new();
            for c in enfants {
                fields.push(operation_node_json(ctx, c, o, s.module())?)
            }
            let mut out = String::new();
            render_obj(&fields, &mut out, o.indentation, 2);
            out
        }
        NoeudOperation::Liste { cles, enfants, .. } => {
            let mut fields = Vec::new();
            for (id, val) in cles {
                let key = ctx
                    .noeud_par_id(*id)
                    .ok_or_else(|| ErreurDonnees::CheminInconnu {
                        chemin: CheminDonnees::racine(),
                    })?;
                fields.push((key.nom().to_owned(), scalar_json(val)));
            }
            for child in enfants {
                fields.push(operation_node_json(ctx, child, o, s.module())?);
            }
            let mut out = String::new();
            render_obj(&fields, &mut out, o.indentation, 3);
            out
        }
    };
    Ok((name, val))
}
fn operation_nodes_json(
    ctx: &Arc<ContexteYang>,
    nodes: &[NoeudOperation],
    o: &OptionsEncodageJson,
    parent_module: &str,
) -> Result<Vec<(String, String)>, ErreurDonnees> {
    let mut fields = Vec::new();
    let mut i = 0;
    while i < nodes.len() {
        let id = operation_node_id(&nodes[i]);
        let mut j = i + 1;
        while j < nodes.len() && operation_node_id(&nodes[j]) == id {
            j += 1
        }
        let (name, value) = operation_node_json(ctx, &nodes[i], o, parent_module)?;
        let schema = ctx
            .noeud_par_id(id)
            .ok_or_else(|| ErreurDonnees::CheminInconnu {
                chemin: CheminDonnees::racine(),
            })?;
        let rendered = match nodes[i] {
            NoeudOperation::Liste { .. } => {
                let vals = nodes[i..j]
                    .iter()
                    .map(|x| operation_node_json(ctx, x, o, parent_module).map(|(_, v)| v))
                    .collect::<Result<Vec<_>, _>>()?;
                format!("[{}]", vals.join(","))
            }
            NoeudOperation::FeuilleListe { .. } => {
                let vals = nodes[i..j]
                    .iter()
                    .map(|x| operation_node_json(ctx, x, o, parent_module).map(|(_, v)| v))
                    .collect::<Result<Vec<_>, _>>()?;
                format!("[{}]", vals.join(","))
            }
            _ => value,
        };
        let _ = schema;
        fields.push((name, rendered));
        i = j;
    }
    Ok(fields)
}
fn operation_node_id(n: &NoeudOperation) -> IdNoeudSchema {
    match n {
        NoeudOperation::Feuille { noeud, .. }
        | NoeudOperation::FeuilleListe { noeud, .. }
        | NoeudOperation::Conteneur { noeud, .. }
        | NoeudOperation::Liste { noeud, .. } => *noeud,
    }
}

fn json_error_position(ligne: usize, colonne: usize, raison: String) -> ErreurDonnees {
    ErreurDonnees::JsonMalForme {
        ligne: ligne as u32,
        colonne: colonne as u32,
        raison,
    }
}

fn preparer_json<'a>(
    octets: &'a [u8],
    options: &OptionsDecodageJson,
) -> Result<&'a str, ErreurDonnees> {
    if octets.len() > options.taille_max {
        return Err(ErreurDonnees::TailleExcessive {
            limite: options.taille_max,
        });
    }
    let text = std::str::from_utf8(octets)
        .map_err(|e| json_err(octets, e.valid_up_to(), e.to_string()))?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(text))
}

fn limite_profondeur(options: &OptionsDecodageJson) -> usize {
    options.profondeur_max.min(128)
}

fn json_err(b: &[u8], pos: usize, raison: String) -> ErreurDonnees {
    let p = pos.min(b.len());
    let t = String::from_utf8_lossy(&b[..p]);
    let ligne = t.bytes().filter(|x| *x == b'\n').count() as u32 + 1;
    let colonne = t
        .rsplit('\n')
        .next()
        .map_or(1, |s| s.chars().count() as u32 + 1);
    ErreurDonnees::JsonMalForme {
        ligne,
        colonne,
        raison,
    }
}

// Le petit scanner conserve les doublons avant que serde_json ne construise ses Map.
fn scanner_json(b: &[u8], limite: usize) -> (usize, Option<(String, Vec<String>)>) {
    let mut i = 0;
    let mut max = 0;
    let mut dup = None;
    let mut parents = Vec::new();
    scan_val(b, &mut i, 0, &mut max, &mut dup, limite, &mut parents);
    (max, dup)
}
fn chemin_parents(parents: &[String]) -> CheminDonnees {
    let mut chemin = CheminDonnees::racine();
    for key in parents {
        if key == "ietf-restconf:data" {
            continue;
        }
        let (module, nom) = key
            .split_once(':')
            .map_or((None, key.as_str()), |(m, n)| (Some(m), n));
        let herite = chemin.derniere_etape().and_then(|e| e.module.as_deref());
        chemin = chemin.joindre(Etape::simple(module.or(herite), nom));
    }
    chemin
}
fn scan_ws(b: &[u8], i: &mut usize) {
    while b.get(*i).is_some_and(u8::is_ascii_whitespace) {
        *i += 1;
    }
}
fn scan_str(b: &[u8], i: &mut usize) -> Option<String> {
    let start = *i;
    if b.get(*i) != Some(&b'"') {
        return None;
    }
    *i += 1;
    while let Some(c) = b.get(*i) {
        *i += 1;
        if *c == b'\\' {
            *i = (*i + 1).min(b.len());
        } else if *c == b'"' {
            return serde_json::from_slice(&b[start..*i]).ok();
        }
    }
    None
}
fn scan_val(
    b: &[u8],
    i: &mut usize,
    d: usize,
    m: &mut usize,
    dup: &mut Option<(String, Vec<String>)>,
    limite: usize,
    parents: &mut Vec<String>,
) {
    if *m > limite {
        return;
    }
    scan_ws(b, i);
    match b.get(*i).copied() {
        Some(b'{') => {
            *i += 1;
            let dep = d + 1;
            *m = (*m).max(dep);
            if dep > limite {
                return;
            }
            let mut keys = HashSet::new();
            scan_ws(b, i);
            while b.get(*i) == Some(&b'"') {
                let key = scan_str(b, i);
                if let Some(k) = key.as_ref()
                    && !keys.insert(k.clone())
                    && dup.is_none()
                {
                    *dup = Some((k.clone(), parents.clone()))
                }
                scan_ws(b, i);
                if b.get(*i) == Some(&b':') {
                    *i += 1
                }
                let pushed = key.is_some();
                if let Some(k) = key {
                    parents.push(k);
                }
                scan_val(b, i, dep, m, dup, limite, parents);
                if pushed {
                    parents.pop();
                }
                if *m > limite {
                    return;
                }
                scan_ws(b, i);
                if b.get(*i) == Some(&b',') {
                    *i += 1;
                    scan_ws(b, i)
                } else {
                    break;
                }
            }
            if b.get(*i) == Some(&b'}') {
                *i += 1
            }
        }
        Some(b'[') => {
            *i += 1;
            let dep = d + 1;
            *m = (*m).max(dep);
            if dep > limite {
                return;
            }
            scan_ws(b, i);
            while *i < b.len() && b[*i] != b']' {
                scan_val(b, i, dep, m, dup, limite, parents);
                if *m > limite {
                    return;
                }
                scan_ws(b, i);
                if b.get(*i) == Some(&b',') {
                    *i += 1
                } else {
                    break;
                }
            }
            if b.get(*i) == Some(&b']') {
                *i += 1
            }
        }
        Some(b'"') => {
            let _ = scan_str(b, i);
        }
        Some(_) => {
            while *i < b.len()
                && !matches!(b[*i], b',' | b']' | b'}')
                && !b[*i].is_ascii_whitespace()
            {
                *i += 1
            }
        }
        None => {}
    }
}

fn decode_noeud(
    a: &mut ArbreDonnees,
    n: NoeudSchema<'_>,
    v: &serde_json::Value,
    parent: &CheminDonnees,
    o: &OptionsDecodageJson,
    ign: &mut Vec<ElementIgnore>,
    vus: &mut HashSet<CheminDonnees>,
) -> Result<(), ErreurDonnees> {
    let ch = parent.joindre(Etape::simple(Some(n.module()), n.nom()));
    if o.portee == Portee::Config && !n.est_config() {
        return Err(ErreurDonnees::NoeudNonConfig { chemin: ch });
    }
    match n.genre() {
        GenreNoeud::Conteneur { .. } => {
            let Some(obj) = v.as_object() else {
                return Err(genre(&ch, "objet attendu"));
            };
            if obj.is_empty() && matches!(n.genre(), GenreNoeud::Conteneur { presence: true }) {
                a.creer(&ch)?;
            }
            let mut marques: HashMap<String, serde_json::Value> = HashMap::new();
            for (k, x) in obj {
                if k.starts_with('@') {
                    if k.starts_with("@@") {
                        return Err(ErreurDonnees::AttributInconnu {
                            chemin: ch.clone(),
                            attribut: k.clone(),
                        });
                    }
                    let attribut = k.strip_prefix('@').unwrap_or(k);
                    let (module_attribut, nom) = attribut
                        .split_once(':')
                        .map_or((None, attribut), |(module, nom)| (Some(module), nom));
                    if nom.is_empty() {
                        return Err(ErreurDonnees::AttributInconnu {
                            chemin: ch.clone(),
                            attribut: k.clone(),
                        });
                    }
                    if !o.metadonnee_defaut {
                        if o.inconnus == Inconnus::Rejeter {
                            return Err(ErreurDonnees::AttributInconnu {
                                chemin: ch.joindre(Etape::simple(Some(n.module()), nom)),
                                attribut: k.clone(),
                            });
                        }
                        ign.push(ElementIgnore {
                            parent: ch.clone(),
                            espace: n.module().to_owned(),
                            nom: nom.to_owned(),
                            est_attribut: true,
                        });
                        continue;
                    }
                    let Some(sibling) = n.enfant(module_attribut, nom) else {
                        return Err(ErreurDonnees::CheminInconnu {
                            chemin: ch.joindre(Etape::simple(Some(n.module()), nom)),
                        });
                    };
                    let chemin_sibling =
                        ch.joindre(Etape::simple(Some(sibling.module()), sibling.nom()));
                    match sibling.genre() {
                        GenreNoeud::Feuille => {
                            if !x.is_object() {
                                return Err(genre(&ch, "objet de métadonnées attendu"));
                            }
                            verifier_meta_extra(x, &chemin_sibling, o, ign)?;
                            if let Some(flag) = x
                                .as_object()
                                .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                            {
                                let flag = metadata_flag_value(flag, &chemin_sibling)?;
                                marques.insert(
                                    format!("{}:{}", sibling.module(), sibling.nom()),
                                    serde_json::Value::Bool(flag),
                                );
                            }
                        }
                        GenreNoeud::ListeFeuilles => {
                            let Some(items) = x.as_array() else {
                                return Err(genre(&ch, "tableau de métadonnées attendu"));
                            };
                            for item in items {
                                if !item.is_null() {
                                    if !item.is_object() {
                                        return Err(genre(
                                            &ch,
                                            "élément de métadonnées ni null ni objet",
                                        ));
                                    }
                                    verifier_meta_extra(item, &chemin_sibling, o, ign)?;
                                    if let Some(flag) = item
                                        .as_object()
                                        .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                                    {
                                        let _ = metadata_flag_value(flag, &chemin_sibling)?;
                                    }
                                }
                            }
                            marques.insert(
                                format!("{}:{}", sibling.module(), sibling.nom()),
                                x.clone(),
                            );
                        }
                        _ => return Err(genre(&ch, "métadonnée sur ce genre non prise en charge")),
                    }
                    continue;
                }
                let (m, name) = k
                    .split_once(':')
                    .map_or((None, k.as_str()), |(m, n)| (Some(m), n));
                let Some(child) = n.enfant(m, name) else {
                    if let Some(module) = m
                        && module != n.module()
                        && a.schema().module(module).is_none()
                    {
                        return Err(ErreurDonnees::EspaceDeNomsInconnu {
                            espace: module.to_owned(),
                        });
                    }
                    if o.inconnus == Inconnus::Ignorer {
                        ign.push(ElementIgnore {
                            parent: ch.clone(),
                            espace: m.unwrap_or(n.module()).to_owned(),
                            nom: name.to_owned(),
                            est_attribut: false,
                        });
                        continue;
                    }
                    return Err(ErreurDonnees::CheminInconnu {
                        chemin: ch.joindre(Etape::simple(m.or(Some(n.module())), name)),
                    });
                };
                let normalized = ch.joindre(Etape::simple(Some(child.module()), child.nom()));
                if !vus.insert(normalized.clone()) {
                    return Err(ErreurDonnees::ElementDuplique { chemin: normalized });
                }
                decode_noeud(a, child, x, &ch, o, ign, vus)?;
                if let Some(mark) = marques.get(&format!("{}:{}", child.module(), child.nom())) {
                    if child.genre() == GenreNoeud::Feuille && mark.as_bool() == Some(true) {
                        let p = ch.joindre(Etape::simple(Some(child.module()), child.nom()));
                        if let Some(value) = a.obtenir(&p).and_then(|v| v.valeur()).cloned() {
                            verifier_valeur_defaut(child, &value, &p)?;
                            a.supprimer(&p)?;
                            a.definir_defaut(&p, value)?;
                        }
                    } else if child.genre() == GenreNoeud::ListeFeuilles {
                        let values = x.as_array().ok_or_else(|| genre(&ch, "tableau attendu"))?;
                        let tags = mark.as_array().ok_or_else(|| {
                            genre(&ch, "tableau parallèle de métadonnées attendu")
                        })?;
                        if values.len() != tags.len() {
                            return Err(genre(
                                &ch,
                                "longueurs des tableaux de métadonnées et de valeurs différentes",
                            ));
                        }
                        for (value, tag) in values.iter().zip(tags) {
                            if tag.as_object().is_some() && metadata_flag(tag, &ch, name)? {
                                let val = scalar(child, value, &ch)?;
                                let p = ch.joindre(Etape::nouvelle(
                                    Some(child.module()),
                                    child.nom(),
                                    Predicat::Valeur(val.canonique()),
                                ));
                                verifier_valeur_defaut(child, &val, &p)?;
                                a.supprimer(&p)?;
                                a.definir_defaut(&p, val)?;
                            }
                        }
                    }
                }
            }
            for name in marques.keys() {
                let (_, local) = name.split_once(':').unwrap_or((n.module(), name.as_str()));
                if !obj.contains_key(local) && !obj.contains_key(name) {
                    return Err(ErreurDonnees::CheminInconnu {
                        chemin: ch.joindre(Etape::simple(Some(n.module()), local)),
                    });
                }
            }
        }
        GenreNoeud::Liste => {
            let Some(arr) = v.as_array() else {
                return Err(genre(&ch, "tableau attendu pour une liste"));
            };
            for item in arr {
                let Some(obj) = item.as_object() else {
                    return Err(genre(&ch, "entrée de liste objet attendue"));
                };
                let mut keyvals = Vec::new();
                for k in n.cles() {
                    let simple = obj.get(k.nom());
                    let qualified = obj.get(&format!("{}:{}", k.module(), k.nom()));
                    if simple.is_some() && qualified.is_some() {
                        return Err(ErreurDonnees::ElementDuplique {
                            chemin: ch.joindre(Etape::simple(Some(n.module()), n.nom())),
                        });
                    }
                    let Some(x) = simple.or(qualified) else {
                        return Err(ErreurDonnees::ClesManquantes {
                            chemin: ch.clone(),
                            cles: vec![k.nom().to_owned()],
                        });
                    };
                    let val = scalar(k, x, &ch)?;
                    keyvals.push((k.nom().to_owned(), val));
                }
                let pred = Predicat::Cles(
                    keyvals
                        .iter()
                        .map(|(k, v)| (k.clone(), v.canonique()))
                        .collect(),
                );
                let entry = parent.joindre(Etape::nouvelle(Some(n.module()), n.nom(), pred));
                if !vus.insert(entry.clone()) {
                    return Err(ErreurDonnees::ElementDuplique { chemin: entry });
                }
                for (k, val) in &keyvals {
                    a.definir_feuille(
                        &entry.joindre(Etape::simple(Some(n.module()), k)),
                        val.clone(),
                    )?;
                }
                let mut entry_marks = HashSet::new();
                for (k, meta) in obj.iter().filter(|(k, _)| k.starts_with('@')) {
                    if k.starts_with("@@") {
                        return Err(ErreurDonnees::AttributInconnu {
                            chemin: entry.clone(),
                            attribut: k.clone(),
                        });
                    }
                    let attribut = k.strip_prefix('@').unwrap_or(k);
                    let (module_attribut, name) = attribut
                        .split_once(':')
                        .map_or((None, attribut), |(module, name)| (Some(module), name));
                    if !o.metadonnee_defaut {
                        if o.inconnus == Inconnus::Rejeter {
                            return Err(ErreurDonnees::AttributInconnu {
                                chemin: entry.clone(),
                                attribut: k.clone(),
                            });
                        }
                        ign.push(ElementIgnore {
                            parent: entry.clone(),
                            espace: n.module().to_owned(),
                            nom: name.to_owned(),
                            est_attribut: true,
                        });
                        continue;
                    }
                    let child = n.enfant(module_attribut, name).ok_or_else(|| {
                        ErreurDonnees::CheminInconnu {
                            chemin: entry.joindre(Etape::simple(Some(n.module()), name)),
                        }
                    })?;
                    if child.genre() != GenreNoeud::Feuille || !meta.is_object() {
                        return Err(genre(&entry, "métadonnée de feuille invalide"));
                    }
                    verifier_meta_extra(
                        meta,
                        &entry.joindre(Etape::simple(Some(child.module()), child.nom())),
                        o,
                        ign,
                    )?;
                    if let Some(flag) = meta
                        .as_object()
                        .and_then(|m| m.get("ietf-netconf-with-defaults:default"))
                        && metadata_flag_value(flag, &entry)?
                    {
                        entry_marks.insert(format!("{}:{}", child.module(), child.nom()));
                    }
                }
                for (k, x) in obj {
                    if k.starts_with('@') {
                        continue;
                    }
                    if n.cles()
                        .iter()
                        .any(|z| k == z.nom() || k == &format!("{}:{}", z.module(), z.nom()))
                    {
                        continue;
                    }
                    let (m, name) = k
                        .split_once(':')
                        .map_or((None, k.as_str()), |(m, n)| (Some(m), n));
                    let Some(child) = n.enfant(m, name) else {
                        if o.inconnus == Inconnus::Ignorer {
                            ign.push(ElementIgnore {
                                parent: entry.clone(),
                                espace: m.unwrap_or(n.module()).to_owned(),
                                nom: name.to_owned(),
                                est_attribut: false,
                            });
                            continue;
                        }
                        return Err(ErreurDonnees::CheminInconnu {
                            chemin: entry.joindre(Etape::simple(m, name)),
                        });
                    };
                    decode_noeud(a, child, x, &entry, o, ign, vus)?;
                    if entry_marks.contains(&format!("{}:{}", child.module(), child.nom()))
                        && child.genre() == GenreNoeud::Feuille
                    {
                        let p = entry.joindre(Etape::simple(Some(child.module()), child.nom()));
                        if let Some(value) = a.obtenir(&p).and_then(|v| v.valeur()).cloned() {
                            verifier_valeur_defaut(child, &value, &p)?;
                            a.supprimer(&p)?;
                            a.definir_defaut(&p, value)?;
                        }
                    }
                }
            }
        }
        GenreNoeud::ListeFeuilles => {
            let Some(arr) = v.as_array() else {
                return Err(genre(&ch, "tableau attendu"));
            };
            for x in arr {
                let val = scalar(n, x, &ch)?;
                let it = parent.joindre(Etape::nouvelle(
                    Some(n.module()),
                    n.nom(),
                    Predicat::Valeur(val.canonique()),
                ));
                if !vus.insert(it.clone()) {
                    return Err(ErreurDonnees::ElementDuplique { chemin: it });
                }
                a.definir_feuille(&it, val)?;
            }
        }
        GenreNoeud::Feuille => {
            if v.is_object() {
                return Err(genre(&ch, "une valeur JSON scalaire est attendue"));
            }
            let val = scalar(n, v, &ch)?;
            a.definir_feuille(&ch, val)?
        }
        _ => return Err(genre(&ch, "genre YANG non pris en charge")),
    }
    Ok(())
}
fn genre(c: &CheminDonnees, r: &str) -> ErreurDonnees {
    ErreurDonnees::GenreIncompatible {
        chemin: c.clone(),
        raison: r.to_owned(),
    }
}
fn metadata_flag(
    v: &serde_json::Value,
    path: &CheminDonnees,
    attribute: &str,
) -> Result<bool, ErreurDonnees> {
    let Some(meta) = v.as_object() else {
        return Err(genre(path, "objet de métadonnées attendu"));
    };
    let Some(flag) = meta.get("ietf-netconf-with-defaults:default") else {
        return Err(ErreurDonnees::AttributInconnu {
            chemin: path.clone(),
            attribut: attribute.to_owned(),
        });
    };
    metadata_flag_value(flag, path)
}
fn metadata_flag_value(
    flag: &serde_json::Value,
    path: &CheminDonnees,
) -> Result<bool, ErreurDonnees> {
    flag.as_bool().ok_or_else(|| ErreurDonnees::ValeurInvalide {
        chemin: path.clone(),
        valeur: flag.to_string(),
        raison: "default doit être un booléen JSON".to_owned(),
        etiquette_app: None,
    })
}
fn verifier_valeur_defaut(
    n: NoeudSchema<'_>,
    value: &Valeur,
    path: &CheminDonnees,
) -> Result<(), ErreurDonnees> {
    let valide = n
        .defauts()
        .iter()
        .any(|d| Valeur::depuis_lexical(n, d).is_ok_and(|v| v == *value));
    if valide {
        Ok(())
    } else {
        Err(ErreurDonnees::ValeurInvalide {
            chemin: path.clone(),
            valeur: value.canonique(),
            raison: "la valeur marquée n'est pas un défaut effectif".to_owned(),
            etiquette_app: None,
        })
    }
}
fn verifier_meta_extra(
    v: &serde_json::Value,
    path: &CheminDonnees,
    o: &OptionsDecodageJson,
    ign: &mut Vec<ElementIgnore>,
) -> Result<(), ErreurDonnees> {
    if let Some(m) = v.as_object() {
        for key in m
            .keys()
            .filter(|k| k.as_str() != "ietf-netconf-with-defaults:default")
        {
            if o.inconnus == Inconnus::Rejeter {
                return Err(ErreurDonnees::AttributInconnu {
                    chemin: path.clone(),
                    attribut: key.clone(),
                });
            }
            let (espace, nom) = key
                .split_once(':')
                .map_or(("", key.as_str()), |(a, b)| (a, b));
            ign.push(ElementIgnore {
                parent: path.clone(),
                espace: espace.to_owned(),
                nom: nom.to_owned(),
                est_attribut: true,
            });
        }
    }
    Ok(())
}
fn scalar(
    n: NoeudSchema<'_>,
    v: &serde_json::Value,
    c: &CheminDonnees,
) -> Result<Valeur, ErreurDonnees> {
    let type_feuille = n.type_feuille();
    if type_feuille
        .as_ref()
        .is_some_and(|t| t.genre() == GenreType::Union)
    {
        let members = type_feuille
            .as_ref()
            .map(|t| t.membres_union())
            .unwrap_or_default();
        if let serde_json::Value::String(text) = v
            && members.iter().any(|t| t.genre() == GenreType::Chaine)
        {
            // RFC 7951 §6.10: preserve JSON string type when a string member accepts it.
            return Ok(Valeur::Chaine(text.clone()));
        }
        if let serde_json::Value::Number(number) = v {
            let text = number.to_string();
            for member in members {
                let parsed = match member.genre() {
                    GenreType::Int8 => text.parse::<i8>().ok().map(Valeur::Int8),
                    GenreType::Int16 => text.parse::<i16>().ok().map(Valeur::Int16),
                    GenreType::Int32 => text.parse::<i32>().ok().map(Valeur::Int32),
                    GenreType::Uint8 => text.parse::<u8>().ok().map(Valeur::Uint8),
                    GenreType::Uint16 => text.parse::<u16>().ok().map(Valeur::Uint16),
                    GenreType::Uint32 => text.parse::<u32>().ok().map(Valeur::Uint32),
                    _ => None,
                };
                if let Some(value) = parsed {
                    return Ok(value);
                }
            }
        }
    }
    let cible_leafref = type_feuille
        .as_ref()
        .filter(|t| t.genre() == GenreType::Leafref)
        .and_then(|t| t.cible_leafref());
    let ty = cible_leafref
        .as_ref()
        .and_then(|t| t.type_feuille())
        .map(|t| t.genre())
        .or_else(|| type_feuille.map(|t| t.genre()));
    let txt = match (ty, v) {
        (
            Some(GenreType::Int64 | GenreType::Uint64 | GenreType::Decimal64 { .. }),
            serde_json::Value::String(s),
        ) => s.clone(),
        (
            Some(
                GenreType::Chaine
                | GenreType::Enumeration
                | GenreType::Bits
                | GenreType::Binaire
                | GenreType::Identityref
                | GenreType::InstanceIdentifier,
            ),
            serde_json::Value::String(s),
        ) => s.clone(),
        (Some(GenreType::Leafref), serde_json::Value::String(s)) => s.clone(),
        (Some(GenreType::Leafref), serde_json::Value::Number(x)) if x.is_i64() || x.is_u64() => {
            x.to_string()
        }
        (Some(GenreType::Booleen), serde_json::Value::Bool(b)) => b.to_string(),
        (
            Some(
                GenreType::Int8
                | GenreType::Int16
                | GenreType::Int32
                | GenreType::Uint8
                | GenreType::Uint16
                | GenreType::Uint32,
            ),
            serde_json::Value::Number(x),
        ) if x.is_i64() || x.is_u64() => x.to_string(),
        (Some(GenreType::Vide), serde_json::Value::Array(a)) if a.len() == 1 && a[0].is_null() => {
            String::new()
        }
        (Some(GenreType::Union), serde_json::Value::String(s)) => s.clone(),
        (Some(GenreType::Union), serde_json::Value::Bool(b)) => b.to_string(),
        (Some(GenreType::Union), serde_json::Value::Number(x)) if x.is_i64() || x.is_u64() => {
            x.to_string()
        }
        _ => {
            return Err(ErreurDonnees::ValeurInvalide {
                chemin: c.clone(),
                valeur: v.to_string(),
                raison: "forme JSON incompatible avec le type YANG".to_owned(),
                etiquette_app: None,
            });
        }
    };
    let parsed = Valeur::depuis_lexical(n, &txt).map_err(|e| match e {
        ErreurDonnees::ValeurInvalide {
            valeur,
            raison,
            etiquette_app,
            ..
        } => ErreurDonnees::ValeurInvalide {
            chemin: c.clone(),
            valeur,
            raison,
            etiquette_app,
        },
        x => x,
    })?;
    if ty == Some(GenreType::Union) {
        let matches_json = match v {
            serde_json::Value::String(_) => matches!(
                &parsed,
                Valeur::Chaine(_)
                    | Valeur::Enumeration(_)
                    | Valeur::Bits(_)
                    | Valeur::Binaire(_)
                    | Valeur::Identityref(_)
                    | Valeur::InstanceIdentifier(_)
                    | Valeur::Int64(_)
                    | Valeur::Uint64(_)
                    | Valeur::Decimal64 { .. }
            ),
            serde_json::Value::Number(_) => matches!(
                &parsed,
                Valeur::Int8(_)
                    | Valeur::Int16(_)
                    | Valeur::Int32(_)
                    | Valeur::Int64(_)
                    | Valeur::Uint8(_)
                    | Valeur::Uint16(_)
                    | Valeur::Uint32(_)
                    | Valeur::Uint64(_)
                    | Valeur::Decimal64 { .. }
            ),
            _ => false,
        };
        if !matches_json {
            return Err(ErreurDonnees::ValeurInvalide {
                chemin: c.clone(),
                valeur: txt,
                raison: "aucun membre de l'union n'accepte ce type JSON".to_owned(),
                etiquette_app: None,
            });
        }
    }
    Ok(parsed)
}
fn inclure(v: &VueNoeud<'_>, o: &OptionsEncodageJson) -> bool {
    if o.portee == Portee::Config && !v.schema().est_config() {
        return false;
    }
    match o.mode_defauts {
        ModeDefauts::Explicite | ModeDefauts::Reduire => !v.est_defaut(),
        _ => true,
    }
}
fn render_noeud(v: &VueNoeud<'_>, o: &OptionsEncodageJson, depth: usize) -> String {
    match v.schema().genre() {
        GenreNoeud::Conteneur { .. } | GenreNoeud::Liste => {
            let mut m = Vec::new();
            let children = v.enfants();
            let mut i = 0;
            while i < children.len() {
                let c = &children[i];
                let mut j = i + 1;
                while j < children.len()
                    && children[j].module() == c.module()
                    && children[j].nom() == c.nom()
                {
                    j += 1
                }
                let selected: Vec<_> = children[i..j].iter().filter(|x| inclure(x, o)).collect();
                if !selected.is_empty() {
                    let nom = if c.module() != v.module() {
                        format!("{}:{}", c.module(), c.nom())
                    } else {
                        c.nom().to_owned()
                    };
                    let value = match c.schema().genre() {
                        GenreNoeud::Liste => render_array_refs(&selected, o, depth + 2),
                        GenreNoeud::ListeFeuilles => {
                            render_array_values_refs(&selected, o.indentation, depth + 2)
                        }
                        _ => render_noeud(c, o, depth + 1),
                    };
                    if o.mode_defauts == ModeDefauts::RapporterToutMarque {
                        if c.schema().genre() == GenreNoeud::ListeFeuilles
                            && selected.iter().any(|x| x.est_defaut())
                        {
                            let tags: Vec<String> = selected
                                .iter()
                                .map(|x| {
                                    if x.est_defaut() {
                                        meta_default()
                                    } else {
                                        "null".to_owned()
                                    }
                                })
                                .collect();
                            let meta_name = if c.module() != v.module() {
                                format!("@{}:{}", c.module(), c.nom())
                            } else {
                                format!("@{}", c.nom())
                            };
                            m.push((meta_name, render_raw_array(&tags, o.indentation, depth + 1)));
                        } else if c.schema().genre() == GenreNoeud::Feuille && c.est_defaut() {
                            let meta_name = if c.module() != v.module() {
                                format!("@{}:{}", c.module(), c.nom())
                            } else {
                                format!("@{}", c.nom())
                            };
                            m.push((meta_name, meta_default()));
                        }
                    }
                    m.push((nom, value));
                }
                i = j;
            }
            let mut s = String::new();
            render_obj(&m, &mut s, o.indentation, depth);
            s
        }
        GenreNoeud::ListeFeuilles => v.valeur().map_or("null".to_owned(), scalar_json),
        _ => v.valeur().map_or("null".to_owned(), scalar_json),
    }
}
fn render_array_refs(nodes: &[&VueNoeud<'_>], o: &OptionsEncodageJson, depth: usize) -> String {
    let mut s = String::from("[");
    for (i, n) in nodes.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        if let Some(w) = o.indentation {
            s.push('\n');
            s.push_str(&" ".repeat(w as usize * depth));
        }
        s.push_str(&render_noeud(n, o, depth));
    }
    if !nodes.is_empty()
        && let Some(w) = o.indentation
    {
        s.push('\n');
        s.push_str(&" ".repeat(w as usize * depth.saturating_sub(1)));
    }
    s.push(']');
    s
}
fn render_array_values_refs(nodes: &[&VueNoeud<'_>], indent: Option<u8>, depth: usize) -> String {
    let mut s = String::from("[");
    for (i, n) in nodes.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        if let Some(w) = indent {
            s.push('\n');
            s.push_str(&" ".repeat(w as usize * depth));
        }
        s.push_str(&n.valeur().map_or("null".to_owned(), scalar_json));
    }
    if !nodes.is_empty()
        && let Some(w) = indent
    {
        s.push('\n');
        s.push_str(&" ".repeat(w as usize * depth.saturating_sub(1)));
    }
    s.push(']');
    s
}
fn scalar_json(v: &Valeur) -> String {
    match v {
        Valeur::Chaine(s) | Valeur::Enumeration(s) => json_string(s),
        Valeur::InstanceIdentifier(c) => json_string(&c.to_string()),
        Valeur::Identityref(i) => json_string(&i.to_string()),
        Valeur::Binaire(b) => json_string(&base64_encode(b)),
        Valeur::Bits(b) => json_string(&b.join(" ")),
        Valeur::Decimal64 { .. } | Valeur::Uint64(_) | Valeur::Int64(_) => {
            json_string(&v.canonique())
        }
        Valeur::Booleen(b) => b.to_string(),
        Valeur::Vide => "[null]".to_owned(),
        x => x.canonique(),
    }
}
fn json_string(s: &str) -> String {
    let mut o = String::new();
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '\u{08}' => o.push_str("\\b"),
            '\u{0c}' => o.push_str("\\f"),
            c if c < ' ' => o.push_str(&format!("\\u{:04X}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}
fn meta_default() -> String {
    "{\"ietf-netconf-with-defaults:default\":true}".to_owned()
}
fn render_raw_array(values: &[String], indent: Option<u8>, depth: usize) -> String {
    let mut s = String::from("[");
    for (i, v) in values.iter().enumerate() {
        if i > 0 {
            s.push(',')
        }
        if let Some(w) = indent {
            s.push('\n');
            s.push_str(&" ".repeat(w as usize * depth));
        }
        s.push_str(v);
    }
    if !values.is_empty()
        && let Some(w) = indent
    {
        s.push('\n');
        s.push_str(&" ".repeat(w as usize * depth.saturating_sub(1)));
    }
    s.push(']');
    s
}
fn base64_encode(b: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = ((c[0] as u32) << 16)
            | ((c.get(1).copied().unwrap_or(0) as u32) << 8)
            | c.get(2).copied().unwrap_or(0) as u32;
        for j in 0..4 {
            if j > c.len() {
                s.push('=')
            } else {
                s.push(T[((n >> (18 - 6 * j)) & 63) as usize] as char)
            }
        }
    }
    s
}
fn render_obj(m: &[(String, String)], out: &mut String, indent: Option<u8>, depth: usize) {
    out.push('{');
    for (i, (k, v)) in m.iter().enumerate() {
        if i > 0 {
            out.push(',')
        }
        if let Some(n) = indent {
            out.push('\n');
            out.push_str(&" ".repeat(n as usize * (depth + 1)));
        }
        out.push_str(&json_string(k));
        if indent.is_some() {
            out.push_str(": ")
        } else {
            out.push(':')
        }
        out.push_str(v)
    }
    if !m.is_empty()
        && let Some(n) = indent
    {
        out.push('\n');
        out.push_str(&" ".repeat(n as usize * depth));
    }
    out.push('}')
}

#[cfg(test)]
mod tests {
    use super::{
        OptionsDecodageJson, json_error_position, json_string, limite_profondeur, scanner_json,
    };
    use crate::erreurs::ErreurDonnees;

    #[test]
    fn limite_recursive_et_positions_sont_exactes() {
        // exigence: RFC 7951 §5 — profondeur bornée par serde_json (128).
        let opt = OptionsDecodageJson {
            profondeur_max: usize::MAX,
            ..OptionsDecodageJson::default()
        };
        assert_eq!(limite_profondeur(&opt), 128);
        let deep = format!("{}{}", "[".repeat(129), "]".repeat(129));
        assert_eq!(
            scanner_json(deep.as_bytes(), limite_profondeur(&opt)).0,
            129
        );
        // exigence: les positions serde_json sont rapportées sans conversion en offset.
        assert!(matches!(
            json_error_position(5, 8, "syntaxe".to_owned()),
            ErreurDonnees::JsonMalForme {
                ligne: 5,
                colonne: 8,
                ..
            }
        ));
    }

    #[test]
    fn scanner_json_garde_doublons_et_limite() {
        let (depth, duplicate) = scanner_json(br#"{"m:r":{"x":1,"x":2}}"#, 16);
        assert_eq!(depth, 2);
        assert_eq!(duplicate, Some(("x".to_owned(), vec!["m:r".to_owned()])));
        let deep = format!("{}{}", "[".repeat(20), "]".repeat(20));
        assert_eq!(scanner_json(deep.as_bytes(), 4).0, 5);
    }

    #[test]
    fn json_string_echappe_les_controles() {
        assert_eq!(json_string("a\n\"é"), r#""a\n\"é""#);
    }
}
