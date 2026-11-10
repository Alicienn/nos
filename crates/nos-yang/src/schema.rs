//! Arbre de schéma YANG exposé sans type libyang (contrat de WP101).
//!
//! Un [`NoeudSchema`] est une **poignée empruntée** (`Copy`) à un
//! [`ContexteYang`](crate::contexte::ContexteYang) ; son identité stockable est
//! [`IdNoeudSchema`]. Les corps sont `unimplemented!()` (WP110).
//!
//! # Ordre des enfants (déterministe)
//!
//! `enfants()` et `enfants_donnees()` rendent, dans cet ordre :
//! 1. les nœuds définis par le **module principal** du parent : ordre du texte, `uses` développés
//!    sur place (le module d'un nœud venu d'un `grouping` est celui qui fait le `uses`, pas celui
//!    qui définit le `grouping`) ;
//! 2. puis ceux définis par ses **sous-modules**, dans l'ordre des `include` du module, chacun dans
//!    l'ordre de son texte ;
//! 3. puis ceux ajoutés par un `augment` **du même module** (module principal puis sous-modules,
//!    dans l'ordre du texte) ;
//! 4. puis ceux ajoutés par un `augment` d'**un autre module**, groupés par nom de module
//!    (ordre croissant), et dans l'ordre précédent à l'intérieur d'un module.
//!
//! Dans chaque groupe, les `Action` puis les `Notification` imbriquées viennent **après** les
//! nœuds de données. Cet ordre ne dépend jamais de l'ordre de chargement des modules ni du
//! processus (WP110 le garantit, au besoin en retriant les enfants de libyang). C'est aussi
//! l'ordre qui définit le rang des [`IdNoeudSchema`].
//!
//! # Nœuds « de données »
//!
//! Tous les genres sont des nœuds de données **sauf** [`GenreNoeud::Choix`] et
//! [`GenreNoeud::Cas`], qui sont transparents dans les chemins, dans `parent_donnees`,
//! `enfants_donnees` et `enfant`. Les cas abrégés (`choice` dont un cas est un simple nœud) sont
//! représentés par un nœud `Cas` implicite portant le nom du nœud qu'il contient (RFC 7950 §7.9.2).
//!
//! # Chemins
//!
//! `chemin_schema()` suit le format de [`ContexteYang::noeud`](crate::contexte::ContexteYang::noeud).
//! L'aller-retour `ctx.noeud(&n.chemin_schema())` rend un nœud de même `id()` pour **tout nœud
//! sauf `Choix` et `Cas`** ; pour ces deux genres, `chemin_schema()` rend le chemin de leur plus
//! proche ancêtre de données (voir la méthode).

use std::marker::PhantomData;

use crate::contexte::{IdNoeudSchema, Identite};
use crate::erreurs::ErreurYang;

/// Genre d'un nœud de schéma.
///
/// ```
/// use nos_yang::schema::GenreNoeud;
/// assert!(GenreNoeud::Feuille.est_noeud_de_donnees());
/// assert!(!GenreNoeud::Choix.est_noeud_de_donnees());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GenreNoeud {
    /// `container`. `presence` vaut `true` si l'énoncé `presence` existe.
    Conteneur {
        /// Conteneur avec présence (RFC 7950 §7.5.1).
        presence: bool,
    },
    /// `leaf`.
    Feuille,
    /// `leaf-list`.
    ListeFeuilles,
    /// `list`.
    Liste,
    /// `choice`.
    Choix,
    /// `case` (explicite ou abrégé).
    Cas,
    /// `anydata`.
    Anydata,
    /// `anyxml`.
    Anyxml,
    /// `rpc`.
    Rpc,
    /// `action`.
    Action,
    /// `notification`.
    Notification,
    /// `input` d'un `rpc` ou d'une `action` (nom `input`).
    Entree,
    /// `output` d'un `rpc` ou d'une `action` (nom `output`).
    Sortie,
}

impl GenreNoeud {
    /// `false` pour `Choix` et `Cas`, `true` pour tous les autres genres.
    ///
    /// ```
    /// use nos_yang::schema::GenreNoeud;
    /// assert!(GenreNoeud::Rpc.est_noeud_de_donnees());
    /// assert!(!GenreNoeud::Cas.est_noeud_de_donnees());
    /// ```
    pub fn est_noeud_de_donnees(&self) -> bool {
        !matches!(self, GenreNoeud::Choix | GenreNoeud::Cas)
    }
}

/// Type de base **effectif** d'une feuille (après résolution des `typedef`).
///
/// ```
/// use nos_yang::schema::GenreType;
/// assert_eq!(GenreType::Decimal64 { chiffres: 2 }, GenreType::Decimal64 { chiffres: 2 });
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GenreType {
    /// `int8`.
    Int8,
    /// `int16`.
    Int16,
    /// `int32`.
    Int32,
    /// `int64`.
    Int64,
    /// `uint8`.
    Uint8,
    /// `uint16`.
    Uint16,
    /// `uint32`.
    Uint32,
    /// `uint64`.
    Uint64,
    /// `decimal64` avec son `fraction-digits`.
    Decimal64 {
        /// Nombre de chiffres après la virgule (1 à 18).
        chiffres: u8,
    },
    /// `string`.
    Chaine,
    /// `boolean`.
    Booleen,
    /// `enumeration`.
    Enumeration,
    /// `bits`.
    Bits,
    /// `binary`.
    Binaire,
    /// `leafref`.
    Leafref,
    /// `identityref`.
    Identityref,
    /// `empty`.
    Vide,
    /// `union`.
    Union,
    /// `instance-identifier`.
    InstanceIdentifier,
}

/// Borne d'une plage ou d'une longueur.
///
/// - Types entiers, longueurs de `string` et de `binary` : toujours `Entier`. Les mots-clés `min`
///   et `max` sont remplacés par les bornes réelles du type (`int8` : -128 et 127 ; longueur
///   `max` : 18446744073709551615).
/// - `decimal64` : toujours `Decimal`, avec `chiffres` égal au `fraction-digits` du type ; la
///   valeur est `mantisse / 10^chiffres` (`0..10000` à 2 chiffres : mantisses 0 et 1000000).
///
/// ```
/// use nos_yang::schema::Borne;
/// assert_eq!(Borne::Entier(68), Borne::Entier(68));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Borne {
    /// Entier signé 128 bits (couvre `uint64`).
    Entier(i128),
    /// Décimal à virgule fixe.
    Decimal {
        /// Valeur multipliée par `10^chiffres`.
        mantisse: i64,
        /// Nombre de chiffres après la virgule.
        chiffres: u8,
    },
}

/// Intervalle fermé `min..max` (bornes comprises).
///
/// ```
/// use nos_yang::schema::{Borne, Plage};
/// assert_eq!(Plage::entiers(68, 9216), Plage { min: Borne::Entier(68), max: Borne::Entier(9216) });
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Plage {
    /// Borne basse.
    pub min: Borne,
    /// Borne haute.
    pub max: Borne,
}

impl Plage {
    /// Plage d'entiers.
    ///
    /// ```
    /// use nos_yang::schema::Plage;
    /// let p = Plage::entiers(1, 64);
    /// assert_ne!(p, Plage::entiers(1, 65));
    /// ```
    pub fn entiers(min: i128, max: i128) -> Plage {
        Plage {
            min: Borne::Entier(min),
            max: Borne::Entier(max),
        }
    }
}

/// Un énoncé `pattern`.
///
/// ```
/// use nos_yang::schema::Motif;
/// let m = Motif { expression: "[a-z]+".to_owned(), inverse: false };
/// assert!(!m.inverse);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Motif {
    /// Expression régulière XSD, **telle qu'écrite** dans le modèle. Elle est implicitement
    /// ancrée au début et à la fin (RFC 7950 §9.4.5).
    pub expression: String,
    /// `true` pour `modifier invert-match`.
    pub inverse: bool,
}

/// Valeur vérifiée et mise en forme canonique (RFC 7950 §9.1).
///
/// ```
/// use nos_yang::schema::{GenreType, ValeurCanonique};
/// let v = ValeurCanonique { texte: "1500".to_owned(), genre: GenreType::Uint16, membre_union: None };
/// assert_eq!(v.texte, "1500");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValeurCanonique {
    /// Forme canonique.
    pub texte: String,
    /// Genre du type **effectif** de la valeur : le membre retenu pour une `union` (récursivement),
    /// le type de la cible pour un `leafref`. Ce n'est donc jamais `Union` ni `Leafref`.
    pub genre: GenreType,
    /// Rang (à partir de 0) du membre de l'`union` de premier niveau qui a accepté la valeur ;
    /// `None` si le type de la feuille n'est pas une `union`.
    pub membre_union: Option<usize>,
}

/// Poignée sur un nœud du schéma compilé. `Copy`, `Send + Sync`.
///
/// Deux poignées sont `==` si et seulement si elles ont le même [`IdNoeudSchema`].
///
/// ```no_run
/// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
/// # let ctx = nos_yang::contexte::ConstructeurContexte::nouveau().compiler()?;
/// let n = ctx.noeud("/ex-reseau:reseau/interface")?;
/// let copie = n;
/// assert_eq!(n, copie);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NoeudSchema<'c> {
    _contexte: PhantomData<&'c ()>,
}

impl<'c> NoeudSchema<'c> {
    /// Identité stockable du nœud.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { let _id = n.id(); }
    /// ```
    pub fn id(&self) -> IdNoeudSchema {
        unimplemented!()
    }

    /// Nom local du nœud (`input` / `output` pour `Entree` / `Sortie`).
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { assert_eq!(n.nom(), "mtu"); }
    /// ```
    pub fn nom(&self) -> &'c str {
        unimplemented!()
    }

    /// Nom du module qui **définit** le nœud : celui de l'`augment` le cas échéant ; un sous-module
    /// compte pour son module ; pour un nœud issu d'un `grouping`, le module qui fait le `uses`.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { assert_eq!(n.module(), "ex-reseau"); }
    /// ```
    pub fn module(&self) -> &'c str {
        unimplemented!()
    }

    /// Espace de noms XML du module de [`NoeudSchema::module`].
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { let _ns = n.espace_de_noms(); }
    /// ```
    pub fn espace_de_noms(&self) -> &'c str {
        unimplemented!()
    }

    /// Genre du nœud.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) {
    /// use nos_yang::schema::GenreNoeud;
    /// assert_eq!(n.genre(), GenreNoeud::Feuille);
    /// # }
    /// ```
    pub fn genre(&self) -> GenreNoeud {
        unimplemented!()
    }

    /// `true` pour une donnée de configuration (`config true`, valeur par défaut héritée du
    /// parent). `false` sous `config false`, et toujours `false` pour `Rpc`, `Action`,
    /// `Notification`, `Entree` et `Sortie`. `Choix` et `Cas` héritent du parent.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { assert!(n.est_config()); }
    /// ```
    pub fn est_config(&self) -> bool {
        unimplemented!()
    }

    /// `true` si le nœud est une clé de sa liste (énoncé `key`).
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { assert!(n.est_cle()); }
    /// ```
    pub fn est_cle(&self) -> bool {
        unimplemented!()
    }

    /// Parent direct dans le schéma, **sans sauter** les `Choix` et `Cas`. `None` pour un nœud de
    /// premier niveau d'un module (donnée, `rpc` ou `notification`). Temps constant.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { let _p = n.parent(); }
    /// ```
    pub fn parent(&self) -> Option<NoeudSchema<'c>> {
        unimplemented!()
    }

    /// Plus proche ancêtre qui n'est ni `Choix` ni `Cas`.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { let _p = n.parent_donnees(); }
    /// ```
    pub fn parent_donnees(&self) -> Option<NoeudSchema<'c>> {
        unimplemented!()
    }

    /// Enfants directs dans l'ordre décrit en tête du module, `Choix` et `Cas` compris. Un `rpc`
    /// ou une `action` a pour enfants `input` puis `output` quand ils existent ; une feuille n'en
    /// a pas.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) {
    /// let noms: Vec<&str> = n.enfants().iter().map(|e| e.nom()).collect();
    /// # let _ = noms; }
    /// ```
    pub fn enfants(&self) -> Vec<NoeudSchema<'c>> {
        unimplemented!()
    }

    /// Enfants de données : comme [`NoeudSchema::enfants`] mais en traversant les `Choix` et `Cas`
    /// (ils n'apparaissent pas ; leurs enfants oui, dans l'ordre du schéma).
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { let _e = n.enfants_donnees(); }
    /// ```
    pub fn enfants_donnees(&self) -> Vec<NoeudSchema<'c>> {
        unimplemented!()
    }

    /// Enfant de données de nom `nom` (temps constant en moyenne : index par nom). `module: None` signifie « le même module que ce nœud » (règle
    /// des chemins sans préfixe) ; `Some(m)` exige le module `m`. Les `Choix` et `Cas` ne sont
    /// jamais rendus (les parcourir par [`NoeudSchema::enfants`]).
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) {
    /// let _local = n.enfant(None, "mtu");
    /// let _augmente = n.enfant(Some("ex-augment"), "cout");
    /// # }
    /// ```
    pub fn enfant(&self, _module: Option<&str>, _nom: &str) -> Option<NoeudSchema<'c>> {
        unimplemented!()
    }

    /// Chemin de schéma texte (format de `ContexteYang::noeud`). Pour un `Choix` ou un `Cas`, le
    /// chemin de leur plus proche ancêtre de données ; s'ils sont de premier niveau, le chemin
    /// `/module:` suivi du nom du nœud lui-même.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) {
    /// assert_eq!(n.chemin_schema(), "/ex-reseau:reseau/interface/mtu");
    /// # }
    /// ```
    pub fn chemin_schema(&self) -> String {
        unimplemented!()
    }

    /// Clés d'une `Liste`, **dans l'ordre de l'énoncé `key`** (pas dans l'ordre de définition des
    /// feuilles). Vide pour tout autre genre et pour une liste sans clé (`config false`).
    ///
    /// ```no_run
    /// # fn exemple(voisin: nos_yang::schema::NoeudSchema<'_>) {
    /// let noms: Vec<&str> = voisin.cles().iter().map(|c| c.nom()).collect();
    /// assert_eq!(noms, ["adresse", "vrf"]);
    /// # }
    /// ```
    pub fn cles(&self) -> Vec<NoeudSchema<'c>> {
        unimplemented!()
    }

    /// `true` pour une `Liste` ou une `ListeFeuilles` `ordered-by user` ; `false` sinon.
    ///
    /// ```no_run
    /// # fn exemple(regle: nos_yang::schema::NoeudSchema<'_>) { assert!(regle.ordonne_par_utilisateur()); }
    /// ```
    pub fn ordonne_par_utilisateur(&self) -> bool {
        unimplemented!()
    }

    /// `true` si le nœud porte **explicitement** `mandatory true` (`Feuille`, `Choix`, `Anydata`,
    /// `Anyxml`). Une clé de liste n'est pas `obligatoire()` pour autant (elle l'est par nature : utiliser
    /// `est_cle`). Ne calcule pas l'obligation transitive d'un conteneur (c'est le travail de la
    /// validation, M2, à partir de ceci et de `min_elements`).
    ///
    /// ```no_run
    /// # fn exemple(seuil: nos_yang::schema::NoeudSchema<'_>) { assert!(seuil.obligatoire()); }
    /// ```
    pub fn obligatoire(&self) -> bool {
        unimplemented!()
    }

    /// `min-elements` d'une `Liste` ou d'une `ListeFeuilles` ; 0 si absent et pour tous les autres
    /// genres.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { assert_eq!(n.min_elements(), 0); }
    /// ```
    pub fn min_elements(&self) -> u32 {
        unimplemented!()
    }

    /// `max-elements` d'une `Liste` ou d'une `ListeFeuilles` ; `None` si `unbounded`, absent, ou
    /// pour tout autre genre.
    ///
    /// ```no_run
    /// # fn exemple(groupes: nos_yang::schema::NoeudSchema<'_>) { assert_eq!(groupes.max_elements(), Some(8)); }
    /// ```
    pub fn max_elements(&self) -> Option<u32> {
        unimplemented!()
    }

    /// Valeurs par défaut **effectives**, en forme canonique, dans l'ordre des énoncés `default`.
    ///
    /// - `Feuille` / `ListeFeuilles` avec des énoncés `default` : ces valeurs (après déviation).
    /// - Sans énoncé `default`, **et** feuille non obligatoire (`obligatoire() == false`) : la
    ///   valeur par défaut du `typedef` du type, s'il en a une (RFC 7950 §7.6.1, §7.7.2).
    /// - Sinon, et pour tout autre genre (dont `Choix` : voir `cas_par_defaut`) : liste vide.
    ///
    /// ```no_run
    /// # fn exemple(mtu: nos_yang::schema::NoeudSchema<'_>) { assert_eq!(mtu.defauts(), ["1500"]); }
    /// ```
    pub fn defauts(&self) -> Vec<String> {
        unimplemented!()
    }

    /// Pour un `Choix` : son cas par défaut (`default`), s'il existe. `None` sinon.
    ///
    /// ```no_run
    /// # fn exemple(mode: nos_yang::schema::NoeudSchema<'_>) { assert_eq!(mode.cas_par_defaut().map(|c| c.nom()), Some("acces")); }
    /// ```
    pub fn cas_par_defaut(&self) -> Option<NoeudSchema<'c>> {
        unimplemented!()
    }

    /// Le `(choix, cas)` qui contiennent **directement** ce nœud, le plus interne. Pour un `Cas` :
    /// `(son choix, lui-même)`. `None` si le parent du nœud n'est pas un `Cas`.
    ///
    /// ```no_run
    /// # fn exemple(vlan: nos_yang::schema::NoeudSchema<'_>) {
    /// if let Some((choix, cas)) = vlan.choix_parent() { assert_eq!((choix.nom(), cas.nom()), ("mode", "acces")); }
    /// # }
    /// ```
    pub fn choix_parent(&self) -> Option<(NoeudSchema<'c>, NoeudSchema<'c>)> {
        unimplemented!()
    }

    /// `true` si le nœud lui-même porte une condition `when`, y compris celle d'un `uses` ou d'un
    /// `augment` qui s'applique à lui. Le `when` d'un ancêtre ne compte pas. Le texte de la
    /// condition n'est pas exposé (XPath : M2, J2).
    ///
    /// ```no_run
    /// # fn exemple(role: nos_yang::schema::NoeudSchema<'_>) { assert!(role.a_condition_when()); }
    /// ```
    pub fn a_condition_when(&self) -> bool {
        unimplemented!()
    }

    /// Type d'une `Feuille` ou d'une `ListeFeuilles` ; `None` pour tout autre genre. Temps
    /// constant (poignée, aucune copie des restrictions).
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { let _t = n.type_feuille(); }
    /// ```
    pub fn type_feuille(&self) -> Option<TypeFeuille<'c>> {
        unimplemented!()
    }

    /// Vérifie `texte` contre le type de la feuille et le rend en forme canonique. Aucune
    /// normalisation d'espaces : le texte est pris tel quel.
    ///
    /// Forme lexicale **interne** (RFC 7951 pour les types dépendant du contexte XML) :
    ///
    /// | Type | Accepté | Forme canonique |
    /// |---|---|---|
    /// | entiers | `[+-]?[0-9]+` (décimal seulement : `0x10` est refusé), dans le type et les plages | décimal, sans `+` ni zéro de tête, `-0` devient `0` |
    /// | `decimal64` | `[+-]?[0-9]+(\.[0-9]+)?` ; au plus `fraction-digits` décimales **significatives** (zéros finaux en trop tolérés : `1.500` à 2 chiffres donne `1.5`, mais `1.234` à 2 chiffres est refusé) ; valeur dans les plages et dans les bornes de `i64` mis à l'échelle | voir la règle ci-dessous |
    /// | `string` | longueur **en caractères** (pas en octets) dans les `length`, tous les `pattern` respectés (`invert-match` compris), uniquement des caractères autorisés par XML 1.0 (donc pas de NUL) | inchangée |
    /// | `boolean` | `true` ou `false` exactement | inchangée |
    /// | `enumeration` | un nom exact (casse comprise) | le nom |
    /// | `bits` | noms séparés par des espaces ASCII (vide accepté), sans doublon, tous connus | noms triés par position croissante, séparés par un espace |
    /// | `binary` | base64 standard (RFC 4648 §4) avec remplissage, espaces ASCII ignorés, bits de remplissage **à zéro** (sinon refusé), longueur décodée dans les `length` | base64 sans espace |
    /// | `empty` | chaîne vide seulement | chaîne vide |
    /// | `identityref` | `module:identite` dérivée strictement de **toutes** les bases (la base elle-même est refusée) ; sans préfixe, tolérée si l'identité est celle du module du nœud | `module:identite` |
    /// | `leafref` | valide pour le type réel de la cible ; l'existence de la cible n'est **pas** vérifiée (J2) | celle du type réel |
    /// | `union` | premier membre, dans l'ordre, qui accepte (un `leafref` vers une feuille `union` : le type effectif de la cible, `membre_union` rendu `None`) | celle de ce membre |
    /// | `instance-identifier` | syntaxe RFC 7950 §9.13 avec des **noms de modules** comme préfixes, dont chaque pas désigne un nœud du schéma (l'existence de l'instance n'est pas vérifiée) | inchangée (M2 normalise via `CheminDonnees`) |
    ///
    /// **Forme canonique `decimal64`** (RFC 7950 §9.3.2) : partie entière sans zéro de tête (un seul
    /// `0` si elle est nulle), sans `+`, signe `-` seulement si la valeur est non nulle, partie
    /// décimale sans zéro final mais d'**au moins un** chiffre. Exemples : `007.50` donne `7.5` ;
    /// `+1.5` donne `1.5` ; `00.5` donne `0.5` ; `-0.0` donne `0.0` ; `-0` donne `0.0` ; `7` donne
    /// `7.0` ; `1.50` donne `1.5` ; `-12.340` donne `-12.34`. Le nombre de décimales est borné par
    /// `fraction-digits` du type : à 2 chiffres, `1.234` est refusé, `1.20` et `1.200` sont
    /// acceptés. Refus aussi de `.5`, `1.`, `1e3`, `NaN`, d'un espace, d'une chaîne vide.
    ///
    /// **Limites** : un texte de plus de 1 Mio (1 048 576 octets) est refusé (`ValeurInvalide`,
    /// avant tout appel à libyang) ; l'évaluation d'un `pattern` est bornée en temps et en
    /// mémoire (limite de correspondance de PCRE2) : dépassement, `ValeurInvalide` avec une raison
    /// qui cite le motif et la limite.
    ///
    /// Erreurs : `ValeurInvalide { chemin: chemin_schema(), valeur: texte, raison }`, `raison`
    /// nommant la règle violée (plage avec ses bornes, longueur, motif, nom inconnu...). Un nœud qui
    /// n'est ni `Feuille` ni `ListeFeuilles` rend aussi `ValeurInvalide`. Aucune panique, y compris
    /// pour un texte contenant NUL ou très long.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// # let ctx = nos_yang::contexte::ConstructeurContexte::nouveau().compiler()?;
    /// let mtu = ctx.noeud("/ex-reseau:reseau/interface/mtu")?;
    /// let v = mtu.canoniser("+1500")?;
    /// assert_eq!(v.texte, "1500");
    /// assert!(mtu.canoniser("9217").is_err());
    /// # Ok(()) }
    /// ```
    pub fn canoniser(&self, _texte: &str) -> Result<ValeurCanonique, ErreurYang> {
        unimplemented!()
    }
}

/// Type d'une feuille : restrictions **effectives** après résolution des `typedef`.
///
/// `Send + Sync`. `==` compare l'**identité** du type compilé dans un même contexte (même type
/// de la même feuille ou du même membre), pas l'égalité structurelle de deux types écrits
/// séparément qui seraient identiques.
///
/// ```no_run
/// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) {
/// if let Some(t) = n.type_feuille() { println!("{:?}", t.genre()); }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeFeuille<'c> {
    _contexte: PhantomData<&'c ()>,
}

impl<'c> TypeFeuille<'c> {
    /// Type de base déclaré : `Leafref` et `Union` restent tels quels (la valeur, elle, rend le
    /// type effectif).
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) { let _g = t.genre(); }
    /// ```
    pub fn genre(&self) -> GenreType {
        unimplemented!()
    }

    /// Nom du `typedef` le plus proche utilisé, sous la forme `module:nom` (`ex-types:debit`) ;
    /// `None` pour un type intégré écrit directement.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) { assert_eq!(t.nom_typedef().as_deref(), Some("ex-types:debit")); }
    /// ```
    pub fn nom_typedef(&self) -> Option<String> {
        unimplemented!()
    }

    /// Plages (`range`) effectives des entiers et du `decimal64`, disjointes, en ordre croissant,
    /// non fusionnées. **Vide** si aucune restriction `range` n'existe dans la chaîne de types (les
    /// bornes naturelles du type restent appliquées par `canoniser`).
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) {
    /// use nos_yang::schema::Plage;
    /// assert_eq!(t.plages(), [Plage::entiers(68, 9216)]);
    /// # }
    /// ```
    pub fn plages(&self) -> Vec<Plage> {
        unimplemented!()
    }

    /// Longueurs (`length`) effectives de `string` et `binary` (en caractères / en octets décodés),
    /// mêmes règles que [`TypeFeuille::plages`].
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) {
    /// use nos_yang::schema::Plage;
    /// assert_eq!(t.longueurs(), [Plage::entiers(1, 64)]);
    /// # }
    /// ```
    pub fn longueurs(&self) -> Vec<Plage> {
        unimplemented!()
    }

    /// Motifs de la chaîne, tous à respecter : ceux du `typedef` le plus ancien d'abord, puis ceux
    /// des types dérivés, chacun dans l'ordre du modèle.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) { assert_eq!(t.motifs().len(), 1); }
    /// ```
    pub fn motifs(&self) -> Vec<Motif> {
        unimplemented!()
    }

    /// Membres de l'énumération effective `(nom, valeur)`, dans l'ordre de déclaration. Une valeur
    /// non écrite vaut 0 pour le premier membre, puis le plus grand déjà attribué plus 1.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) {
    /// assert_eq!(t.enumerations(), [("active".to_owned(), 1), ("inactive".to_owned(), 2)]);
    /// # }
    /// ```
    pub fn enumerations(&self) -> Vec<(String, i32)> {
        unimplemented!()
    }

    /// Bits effectifs `(nom, position)`, triés par **position croissante**. Une position non
    /// écrite vaut 0 pour le premier bit, puis la plus grande déjà attribuée plus 1.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) {
    /// assert_eq!(t.bits(), [("a".to_owned(), 0), ("b".to_owned(), 1), ("c".to_owned(), 5)]);
    /// # }
    /// ```
    pub fn bits(&self) -> Vec<(String, u32)> {
        unimplemented!()
    }

    /// Membres directs d'une `union`, dans l'ordre de déclaration (les unions imbriquées ne sont
    /// pas aplaties). Vide pour un autre genre.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) {
    /// let genres: Vec<_> = t.membres_union().iter().map(|m| m.genre()).collect();
    /// # let _ = genres; }
    /// ```
    pub fn membres_union(&self) -> Vec<TypeFeuille<'c>> {
        unimplemented!()
    }

    /// Texte de l'énoncé `path` d'un `leafref`, tel qu'écrit dans le modèle ; `None` sinon.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) { assert_eq!(t.chemin_leafref().as_deref(), Some("../../interface/nom")); }
    /// ```
    pub fn chemin_leafref(&self) -> Option<String> {
        unimplemented!()
    }

    /// Nœud désigné par le `path` d'un `leafref` (la cible directe) ; `None` sinon.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) { let _cible = t.cible_leafref(); }
    /// ```
    pub fn cible_leafref(&self) -> Option<NoeudSchema<'c>> {
        unimplemented!()
    }

    /// Bases d'une `identityref`, dans l'ordre du modèle ; vide pour un autre genre.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) {
    /// use nos_yang::contexte::Identite;
    /// assert_eq!(t.bases_identityref(), [Identite::nouvelle("ex-types", "type-interface")]);
    /// # }
    /// ```
    pub fn bases_identityref(&self) -> Vec<Identite> {
        unimplemented!()
    }

    /// Valeur de `require-instance` pour un `leafref` ou un `instance-identifier` (vrai par
    /// défaut) ; `false` pour les autres genres.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) { let _r = t.exige_instance(); }
    /// ```
    pub fn exige_instance(&self) -> bool {
        unimplemented!()
    }
}
