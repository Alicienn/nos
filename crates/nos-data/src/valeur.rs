//! Valeurs typées des feuilles YANG (contrat de WP102).
//!
//! Une [`Valeur`] est toujours **conservée en forme canonique** (RFC 7950 §9.1) : l'égalité dérivée
//! est donc l'égalité sémantique. Une `Valeur` n'entre dans un arbre que si elle est conforme au type
//! de la feuille (invariant I1) ; toute vérification passe par `NoeudSchema::canoniser` de M1.
//!
//! # Aller-retour (I14)
//!
//! Pour toute valeur `v` issue de `Valeur::depuis_lexical(n, ..)` ou telle que `v.conforme_a(n)` réussit :
//! `Valeur::depuis_lexical(n, &v.canonique()) == Ok(v)`. Cela vaut pour tous les types, dont :
//! `union` (le même membre est retenu : `conforme_a` refuse une valeur dont la variante n'est pas
//! celle que M1 retient pour sa forme canonique), `decimal64` (même `mantisse` et même `chiffres`),
//! `identityref` (`module:nom`), `instance-identifier` (chemin normalisé) et `bits` (ordre des
//! positions). `canonique` est donc injective sur les valeurs conformes à un même nœud.
//!
//! # Choix de la variante
//!
//! `Valeur::depuis_lexical` choisit la variante d'après `ValeurCanonique::genre` (le type
//! **effectif** : cible d'un `leafref`, membre retenu d'une `union`) :
//!
//! | `GenreType` | Variante |
//! |---|---|
//! | `Int8` à `Int64`, `Uint8` à `Uint64` | `Int8` à `Int64`, `Uint8` à `Uint64` |
//! | `Decimal64 { chiffres }` | `Decimal64 { mantisse, chiffres }` (mantisse = valeur × 10^chiffres) |
//! | `Chaine` | `Chaine` |
//! | `Booleen` | `Booleen` |
//! | `Enumeration` | `Enumeration(nom)` |
//! | `Bits` | `Bits(noms triés par position)` |
//! | `Binaire` | `Binaire(octets décodés)` |
//! | `Identityref` | `Identityref(Identite)` |
//! | `Vide` | `Vide` |
//! | `InstanceIdentifier` | `InstanceIdentifier(chemin normalisé)` |
//! | `Leafref`, `Union` | jamais (remplacés par le type effectif) |

use nos_yang::contexte::Identite;
use nos_yang::schema::{GenreType, NoeudSchema};

use crate::chemin::CheminDonnees;
use crate::erreurs::ErreurDonnees;

/// Valeur d'une feuille ou d'une entrée de liste de feuilles, en forme canonique.
///
/// `Eq`, `Hash`, `Ord` dérivés : ordre naturel à l'intérieur d'une variante (numérique pour les
/// entiers et les décimaux de même `chiffres`, lexicographique par octets UTF-8 pour les chaînes et
/// les noms, lexicographique pour `Bits` et `Binaire`, `false` < `true`) ; entre variantes, ordre de
/// déclaration. Cet ordre sert à trier les entrées des listes « système » (invariant I5).
///
/// ```
/// use nos_data::valeur::Valeur;
///
/// assert!(Valeur::Uint16(9) < Valeur::Uint16(10));
/// assert!(Valeur::Chaine("10".to_owned()) < Valeur::Chaine("9".to_owned()));
/// assert!(Valeur::Int8(100) < Valeur::Uint8(1)); // variantes : ordre de déclaration
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Valeur {
    /// `int8`.
    Int8(i8),
    /// `int16`.
    Int16(i16),
    /// `int32`.
    Int32(i32),
    /// `int64`.
    Int64(i64),
    /// `uint8`.
    Uint8(u8),
    /// `uint16`.
    Uint16(u16),
    /// `uint32`.
    Uint32(u32),
    /// `uint64`.
    Uint64(u64),
    /// `decimal64` : la valeur est `mantisse / 10^chiffres`, avec `chiffres` égal au
    /// `fraction-digits` du type de la feuille.
    Decimal64 {
        /// Valeur multipliée par `10^chiffres`.
        mantisse: i64,
        /// `fraction-digits` (1 à 18).
        chiffres: u8,
    },
    /// `string`.
    Chaine(String),
    /// `boolean`.
    Booleen(bool),
    /// `enumeration` : le nom de la valeur.
    Enumeration(String),
    /// `bits` : les noms des bits positionnés, triés par position croissante, sans doublon.
    Bits(Vec<String>),
    /// `binary` : les octets décodés.
    Binaire(Vec<u8>),
    /// `identityref` : l'identité (module qui la définit et nom).
    Identityref(Identite),
    /// `empty`.
    Vide,
    /// `instance-identifier` : chemin normalisé (noms de modules comme préfixes).
    InstanceIdentifier(CheminDonnees),
}

impl Valeur {
    /// Lit `texte` (forme lexicale **interne** de M1 : `module:nom` pour une `identityref`, noms de
    /// modules dans les `instance-identifier`) avec le type de la feuille `noeud`.
    ///
    /// Passe par `NoeudSchema::canoniser` : aucune règle de type n'est réimplémentée ici. Pour
    /// `InstanceIdentifier`, le texte canonisé est ensuite analysé et normalisé par
    /// `CheminDonnees::resoudre`.
    ///
    /// Erreurs : `ValeurInvalide { chemin: chemin de schéma du nœud sans prédicat, valeur: texte,
    /// raison, etiquette_app: None }` quand M1 refuse la valeur (ou que le nœud n'est ni `Feuille`
    /// ni `ListeFeuilles`) ; `Schema(..)` pour toute autre erreur de M1. Aucune panique, y compris
    /// pour un texte contenant NUL.
    ///
    /// ```no_run
    /// use nos_data::valeur::Valeur;
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let ctx = nos_yang::contexte::ConstructeurContexte::nouveau().compiler()?;
    /// let mtu = ctx.noeud("/ex-reseau:reseau/interface/mtu")?;
    /// assert_eq!(Valeur::depuis_lexical(mtu, "+1500")?, Valeur::Uint16(1500));
    /// assert!(Valeur::depuis_lexical(mtu, "9217").is_err());
    /// # Ok(()) }
    /// ```
    pub fn depuis_lexical(_noeud: NoeudSchema<'_>, _texte: &str) -> Result<Valeur, ErreurDonnees> {
        unimplemented!()
    }

    /// Forme canonique texte (la même que `ValeurCanonique::texte` de M1) :
    /// entiers en décimal sans `+` ni zéro de tête ; `Decimal64` avec au moins un chiffre avant et
    /// après la virgule et sans zéro final superflu (`mantisse` 700, `chiffres` 2 donne `7.0` ;
    /// 150 donne `1.5`) ; `Chaine` et `Enumeration` inchangées ; `Booleen` `true` / `false` ;
    /// `Bits` noms séparés par un espace ; `Binaire` base64 standard avec remplissage, sans espace ;
    /// `Identityref` `module:nom` ; `Vide` chaîne vide ; `InstanceIdentifier` la forme texte de
    /// `CheminDonnees` (`Display`).
    ///
    /// ```no_run
    /// use nos_data::valeur::Valeur;
    ///
    /// assert_eq!(Valeur::Decimal64 { mantisse: 700, chiffres: 2 }.canonique(), "7.0");
    /// assert_eq!(Valeur::Bits(vec!["a".to_owned(), "b".to_owned()]).canonique(), "a b");
    /// ```
    pub fn canonique(&self) -> String {
        unimplemented!()
    }

    /// Genre de type que cette valeur représente (`Decimal64` garde ses `chiffres`).
    ///
    /// ```no_run
    /// use nos_data::valeur::Valeur;
    /// use nos_yang::schema::GenreType;
    ///
    /// assert_eq!(Valeur::Uint16(1).genre(), GenreType::Uint16);
    /// ```
    pub fn genre(&self) -> GenreType {
        unimplemented!()
    }

    /// Vérifie que la valeur est valide pour la feuille `noeud` **et** sous sa forme canonique :
    /// `noeud.canoniser(&self.canonique())` doit réussir, rendre le même texte et la même variante.
    ///
    /// Erreurs : `ValeurInvalide` (type, plage, longueur, motif... ; variante qui ne correspond
    /// pas au type effectif de la valeur canonisée ; `InstanceIdentifier` dont une valeur de clé mêle
    /// `'` et `"`, refus propre à `nos-data` car non représentable en XML).
    ///
    /// ```no_run
    /// use nos_data::valeur::Valeur;
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let ctx = nos_yang::contexte::ConstructeurContexte::nouveau().compiler()?;
    /// let mtu = ctx.noeud("/ex-reseau:reseau/interface/mtu")?;
    /// assert!(Valeur::Uint16(1500).conforme_a(mtu).is_ok());
    /// assert!(Valeur::Chaine("x".to_owned()).conforme_a(mtu).is_err());
    /// # Ok(()) }
    /// ```
    pub fn conforme_a(&self, _noeud: NoeudSchema<'_>) -> Result<(), ErreurDonnees> {
        unimplemented!()
    }
}
