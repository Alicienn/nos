//! Arbre de schéma YANG exposé sans type libyang (contrat de WP101).
//!
//! Un [`NoeudSchema`] est une **poignée empruntée** (`Copy`) à un
//! [`crate::contexte::ContexteYang`] ; son identité stockable est
//! [`IdNoeudSchema`]. Le schéma est copié une fois pour toutes à la compilation du contexte dans
//! une arène de données Rust (aucun pointeur libyang n'en sort).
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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::hash::{Hash, Hasher};

use crate::contexte::{ContexteYang, IdNoeudSchema, Identite};
use crate::erreurs::ErreurYang;
use crate::extensions::{DefinitionExtension, UsageExtension};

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
#[derive(Clone, Copy)]
pub struct NoeudSchema<'c> {
    ctx: &'c ContexteYang,
    idx: u32,
}

impl PartialEq for NoeudSchema<'_> {
    fn eq(&self, autre: &Self) -> bool {
        self.idx == autre.idx
    }
}

impl Eq for NoeudSchema<'_> {}

impl Hash for NoeudSchema<'_> {
    fn hash<H: Hasher>(&self, etat: &mut H) {
        self.idx.hash(etat);
    }
}

impl fmt::Debug for NoeudSchema<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoeudSchema")
            .field("id", &self.idx)
            .field("chemin", &self.d().chemin)
            .finish()
    }
}

impl<'c> NoeudSchema<'c> {
    /// Identité stockable du nœud.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { let _id = n.id(); }
    /// ```
    pub fn id(&self) -> IdNoeudSchema {
        IdNoeudSchema::nouveau(self.idx)
    }

    /// Nom local du nœud (`input` / `output` pour `Entree` / `Sortie`).
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { assert_eq!(n.nom(), "mtu"); }
    /// ```
    pub fn nom(&self) -> &'c str {
        &self.d().nom
    }

    /// Nom du module qui **définit** le nœud : celui de l'`augment` le cas échéant ; un sous-module
    /// compte pour son module ; pour un nœud issu d'un `grouping`, le module qui fait le `uses`.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { assert_eq!(n.module(), "ex-reseau"); }
    /// ```
    pub fn module(&self) -> &'c str {
        &self.d().module
    }

    /// Espace de noms XML du module de [`NoeudSchema::module`].
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { let _ns = n.espace_de_noms(); }
    /// ```
    pub fn espace_de_noms(&self) -> &'c str {
        &self.d().ns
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
        self.d().genre
    }

    /// `true` pour une donnée de configuration (`config true`, valeur par défaut héritée du
    /// parent). `false` sous `config false`, et toujours `false` pour `Rpc`, `Action`,
    /// `Notification`, `Entree` et `Sortie`. `Choix` et `Cas` héritent du parent.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { assert!(n.est_config()); }
    /// ```
    pub fn est_config(&self) -> bool {
        self.d().config
    }

    /// `true` si le nœud est une clé de sa liste (énoncé `key`).
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { assert!(n.est_cle()); }
    /// ```
    pub fn est_cle(&self) -> bool {
        self.d().cle
    }

    /// Parent direct dans le schéma, **sans sauter** les `Choix` et `Cas`. `None` pour un nœud de
    /// premier niveau d'un module (donnée, `rpc` ou `notification`). Temps constant.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { let _p = n.parent(); }
    /// ```
    pub fn parent(&self) -> Option<NoeudSchema<'c>> {
        self.d().parent.map(|p| self.voisin(p))
    }

    /// Plus proche ancêtre qui n'est ni `Choix` ni `Cas`.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { let _p = n.parent_donnees(); }
    /// ```
    pub fn parent_donnees(&self) -> Option<NoeudSchema<'c>> {
        self.schema()
            .parent_donnees(self.idx)
            .map(|p| self.voisin(p))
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
        self.d().enfants.iter().map(|&e| self.voisin(e)).collect()
    }

    /// Enfants de données : comme [`NoeudSchema::enfants`] mais en traversant les `Choix` et `Cas`
    /// (ils n'apparaissent pas ; leurs enfants oui, dans l'ordre du schéma).
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { let _e = n.enfants_donnees(); }
    /// ```
    pub fn enfants_donnees(&self) -> Vec<NoeudSchema<'c>> {
        self.schema()
            .enfants_donnees(self.idx)
            .into_iter()
            .map(|e| self.voisin(e))
            .collect()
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
    pub fn enfant(&self, module: Option<&str>, nom: &str) -> Option<NoeudSchema<'c>> {
        let module = module.unwrap_or(self.d().module.as_str());
        self.schema()
            .trouver_enfant(Some(self.idx), module, nom)
            .map(|e| self.voisin(e))
    }

    /// Texte de la clause `description` du nœud, tel qu'écrit dans le module (`None` s'il n'en
    /// a pas).
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) {
    /// let aide = n.description().unwrap_or("");
    /// # let _ = aide;
    /// # }
    /// ```
    pub fn description(&self) -> Option<&'c str> {
        self.d().description.as_deref()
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
        self.d().chemin.clone()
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
        self.d().cles.iter().map(|&c| self.voisin(c)).collect()
    }

    /// `true` pour une `Liste` ou une `ListeFeuilles` `ordered-by user` ; `false` sinon.
    ///
    /// ```no_run
    /// # fn exemple(regle: nos_yang::schema::NoeudSchema<'_>) { assert!(regle.ordonne_par_utilisateur()); }
    /// ```
    pub fn ordonne_par_utilisateur(&self) -> bool {
        self.d().ordonne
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
        self.d().obligatoire
    }

    /// `min-elements` d'une `Liste` ou d'une `ListeFeuilles` ; 0 si absent et pour tous les autres
    /// genres.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { assert_eq!(n.min_elements(), 0); }
    /// ```
    pub fn min_elements(&self) -> u32 {
        self.d().min
    }

    /// `max-elements` d'une `Liste` ou d'une `ListeFeuilles` ; `None` si `unbounded`, absent, ou
    /// pour tout autre genre.
    ///
    /// ```no_run
    /// # fn exemple(groupes: nos_yang::schema::NoeudSchema<'_>) { assert_eq!(groupes.max_elements(), Some(8)); }
    /// ```
    pub fn max_elements(&self) -> Option<u32> {
        self.d().max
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
        self.d().defauts.clone()
    }

    /// Pour un `Choix` : son cas par défaut (`default`), s'il existe. `None` sinon.
    ///
    /// ```no_run
    /// # fn exemple(mode: nos_yang::schema::NoeudSchema<'_>) { assert_eq!(mode.cas_par_defaut().map(|c| c.nom()), Some("acces")); }
    /// ```
    pub fn cas_par_defaut(&self) -> Option<NoeudSchema<'c>> {
        self.d().cas_defaut.map(|c| self.voisin(c))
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
        self.schema()
            .choix_parent(self.idx)
            .map(|(choix, cas)| (self.voisin(choix), self.voisin(cas)))
    }

    /// `true` si le nœud lui-même porte une condition `when`, y compris celle d'un `uses`, d'un
    /// `augment`, d'un `choice` ou d'un `case` qui s'applique à lui : un nœud sous un `case` ou un
    /// `choice` qui a un `when` rend donc `true`. Le `when` d'un autre ancêtre ne compte pas. Vrai
    /// si et seulement si [`conditions_when`](NoeudSchema::conditions_when) n'est pas vide ; le
    /// texte des conditions y est exposé.
    ///
    /// ```no_run
    /// # fn exemple(role: nos_yang::schema::NoeudSchema<'_>) { assert!(role.a_condition_when()); }
    /// ```
    pub fn a_condition_when(&self) -> bool {
        !self.d().whens.is_empty()
    }

    /// Type d'une `Feuille` ou d'une `ListeFeuilles` ; `None` pour tout autre genre. Temps
    /// constant (poignée, aucune copie des restrictions).
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) { let _t = n.type_feuille(); }
    /// ```
    pub fn type_feuille(&self) -> Option<TypeFeuille<'c>> {
        self.d().type_.map(|t| TypeFeuille {
            ctx: self.ctx,
            idx: t,
            noeud: Some(self.idx),
        })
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
    pub fn canoniser(&self, texte: &str) -> Result<ValeurCanonique, ErreurYang> {
        self.canoniser_interne(texte)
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
#[derive(Clone)]
pub struct TypeFeuille<'c> {
    ctx: &'c ContexteYang,
    idx: u32,
    /// Nœud d'où le type a été obtenu (pour la cible d'un `leafref` de premier niveau).
    noeud: Option<u32>,
}

impl PartialEq for TypeFeuille<'_> {
    fn eq(&self, autre: &Self) -> bool {
        std::ptr::eq(self.ctx, autre.ctx) && self.idx == autre.idx
    }
}

impl Eq for TypeFeuille<'_> {}

impl fmt::Debug for TypeFeuille<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypeFeuille")
            .field("type", &self.idx)
            .field("genre", &self.d().genre)
            .finish()
    }
}

impl<'c> TypeFeuille<'c> {
    /// Type de base déclaré : `Leafref` et `Union` restent tels quels (la valeur, elle, rend le
    /// type effectif).
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) { let _g = t.genre(); }
    /// ```
    pub fn genre(&self) -> GenreType {
        self.d().genre
    }

    /// Nom du `typedef` le plus proche utilisé, sous la forme `module:nom` (`ex-types:debit`) ;
    /// `None` pour un type intégré écrit directement.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) { assert_eq!(t.nom_typedef().as_deref(), Some("ex-types:debit")); }
    /// ```
    pub fn nom_typedef(&self) -> Option<String> {
        self.d().typedef.clone()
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
        self.d().plages.clone()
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
        self.d().longueurs.clone()
    }

    /// Motifs de la chaîne, tous à respecter : ceux du `typedef` le plus ancien d'abord, puis ceux
    /// des types dérivés, chacun dans l'ordre du modèle.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) { assert_eq!(t.motifs().len(), 1); }
    /// ```
    pub fn motifs(&self) -> Vec<Motif> {
        self.d().motifs.clone()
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
        self.d().enums.clone()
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
        self.d().bits.clone()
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
        self.d()
            .membres
            .iter()
            .map(|&m| TypeFeuille {
                ctx: self.ctx,
                idx: m,
                noeud: None,
            })
            .collect()
    }

    /// Texte de l'énoncé `path` d'un `leafref`, tel qu'écrit dans le modèle ; `None` sinon.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) { assert_eq!(t.chemin_leafref().as_deref(), Some("../../interface/nom")); }
    /// ```
    pub fn chemin_leafref(&self) -> Option<String> {
        self.d().chemin_leafref.clone()
    }

    /// Nœud désigné par le `path` d'un `leafref` (la cible directe) ; `None` sinon.
    ///
    /// **Limite** : seule la cible d'un `leafref` de premier niveau d'une feuille est rendue ; la
    /// cible d'un `leafref` **membre d'une union** (obtenu par `membres_union`) vaut `None`.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) { let _cible = t.cible_leafref(); }
    /// ```
    pub fn cible_leafref(&self) -> Option<NoeudSchema<'c>> {
        let noeud = self.noeud?;
        let cible = self
            .ctx
            .schema()
            .noeuds
            .get(noeud as usize)?
            .cible_leafref?;
        Some(NoeudSchema::nouveau(self.ctx, cible))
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
        self.d().bases.clone()
    }

    /// Valeur de `require-instance` pour un `leafref` ou un `instance-identifier` (vrai par
    /// défaut) ; `false` pour les autres genres.
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) { let _r = t.exige_instance(); }
    /// ```
    pub fn exige_instance(&self) -> bool {
        self.d().exige_instance
    }
}

// ---------------------------------------------------------------------------------------------
// Expressions du modèle : `must`, `when`, `unique`, motifs (WP224T : squelette, WP224 : corps).
// ---------------------------------------------------------------------------------------------

/// Une expression XPath d'un modèle, avec ce qu'il faut pour l'évaluer.
///
/// Le texte est rendu **tel qu'écrit** dans le modèle. La table des préfixes est celle du module
/// où l'expression est écrite, pas celle du module du nœud qui la porte : un `grouping` utilisé
/// depuis un autre module garde les préfixes de son module d'origine (RFC 7950 §6.4.2).
///
/// ```no_run
/// # fn exemple(c: nos_yang::schema::ContrainteXPath) {
/// assert_eq!(c.texte, "mtu >= 576");
/// assert_eq!(c.module_definition, "ex-ex");
/// assert!(c.prefixes.contains(&("ex".to_owned(), "ex-ex".to_owned())));
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContrainteXPath {
    /// Texte de l'expression, tel qu'écrit dans le modèle.
    pub texte: String,
    /// Table des préfixes du module où l'expression est écrite : (préfixe, nom de module),
    /// `import` et propre préfixe compris.
    pub prefixes: Vec<(String, String)>,
    /// Module qui écrit l'expression (le module courant de la table des préfixes).
    pub module_definition: String,
    /// `error-message` du `must` ; `None` pour un `when` ou un `must` sans message.
    pub message_erreur: Option<String>,
    /// `error-app-tag` du `must` ; `None` pour un `when` ou un `must` sans étiquette.
    pub etiquette_application: Option<String>,
}

/// Un `when` applicable à un nœud, avec la règle de contexte de RFC 7950 §7.21.5.
///
/// ```no_run
/// # fn exemple(w: nos_yang::schema::ConditionWhen) {
/// assert!(w.contexte_parent);
/// assert_eq!(w.contrainte.texte, "mtu > 5");
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionWhen {
    /// Le texte, les préfixes et le module de l'expression (`message_erreur` et
    /// `etiquette_application` valent `None`).
    pub contrainte: ContrainteXPath,
    /// Vrai si le `when` est un enfant d'un `uses`, d'un `augment`, d'un `choice` ou d'un `case` :
    /// le contexte est alors le plus proche ancêtre qui est un nœud de données (la racine à
    /// défaut). Faux pour un `when` écrit sur le nœud lui-même : le contexte est le nœud.
    pub contexte_parent: bool,
    /// Chemins de schéma des nœuds de données de premier niveau que l'énoncé (`uses`, `augment`,
    /// `choice`, `case`) ajoute, dans l'ordre de déclaration : leurs instances sont retirées de
    /// l'arbre accessible pendant l'évaluation. Vide quand `contexte_parent` est faux. Un nœud
    /// que `nos-yang` n'extrait pas (genre inconnu) n'y figure pas.
    pub noeuds_ajoutes: Vec<String>,
}

impl<'c> NoeudSchema<'c> {
    /// Les `must` du nœud, dans l'ordre de déclaration (ceux ajoutés par une déviation `add`
    /// compris, ceux retirés par `delete` exclus). Vide si le nœud n'en a pas.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) {
    /// let m = n.contraintes_must();
    /// assert_eq!(m[0].message_erreur.as_deref(), Some("mtu trop petit"));
    /// # }
    /// ```
    pub fn contraintes_must(&self) -> Vec<ContrainteXPath> {
        self.d().musts.clone()
    }

    /// Les `when` du nœud, de son `uses`, de son `augment`, de son `choice` et de son `case`
    /// (jamais ceux d'un ancêtre ordinaire), dans l'ordre de déclaration.
    /// [`a_condition_when`](NoeudSchema::a_condition_when) est vrai si et seulement si la liste
    /// n'est pas vide.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) {
    /// assert_eq!(n.conditions_when().is_empty(), !n.a_condition_when());
    /// # }
    /// ```
    pub fn conditions_when(&self) -> Vec<ConditionWhen> {
        let schema = self.schema();
        self.d()
            .whens
            .iter()
            .map(|w| ConditionWhen {
                contrainte: w.contrainte.clone(),
                contexte_parent: w.contexte_parent,
                noeuds_ajoutes: w
                    .ajoutes
                    .iter()
                    .map(|&i| schema.noeuds[i as usize].chemin.clone())
                    .collect(),
            })
            .collect()
    }

    /// Pour une `List` : un élément par clause `unique` (déviations appliquées), dans l'ordre de
    /// déclaration ; chaque clause est la liste des chemins des feuilles relatifs à la liste, sous
    /// **une seule forme** : noms des nœuds de données séparés par `/` (`"a/b"` reste un seul
    /// chemin), sans préfixe de module et sans nom de `choice` ni de `case`. Vide pour un autre
    /// genre ou une liste sans `unique`.
    ///
    /// ```no_run
    /// # fn exemple(l: nos_yang::schema::NoeudSchema<'_>) {
    /// assert_eq!(l.clauses_unique(), vec![vec!["serial".to_owned(), "site".to_owned()]]);
    /// # }
    /// ```
    pub fn clauses_unique(&self) -> Vec<Vec<String>> {
        self.d().uniques.clone()
    }
}

impl<'c> TypeFeuille<'c> {
    /// Module où le `path` d'un `leafref` est écrit et sa table de préfixes (préfixe, nom de
    /// module) ; `None` si le type n'est pas un `leafref`. Le texte du `path` est rendu par
    /// [`chemin_leafref`](TypeFeuille::chemin_leafref).
    ///
    /// ```no_run
    /// # fn exemple(t: nos_yang::schema::TypeFeuille<'_>) {
    /// let (module, prefixes) = t.contexte_leafref().unwrap_or_default();
    /// assert_eq!(module, "ex-ex");
    /// assert!(prefixes.contains(&("x".to_owned(), "ex-lib".to_owned())));
    /// # }
    /// ```
    pub fn contexte_leafref(&self) -> Option<(String, Vec<(String, String)>)> {
        self.d().contexte_leafref.clone()
    }
}

impl ContexteYang {
    /// `texte` correspond-il **en entier** à l'expression régulière XSD `expression` (ancrée aux
    /// deux bouts, RFC 7950 §9.4.5) ? `inverse` vaut `invert-match` de YANG : le résultat est
    /// alors inversé. Sert à `re-match()`. Une expression invalide rend une [`ErreurYang`], sans
    /// panique.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), nos_yang::erreurs::ErreurYang> {
    /// # let ctx = nos_yang::contexte::ConstructeurContexte::nouveau().compiler()?;
    /// assert!(ctx.motif_correspond("eth[0-9]", false, "eth0")?);
    /// assert!(!ctx.motif_correspond("eth[0-9]", false, "xeth0")?);
    /// # Ok(()) }
    /// ```
    pub fn motif_correspond(
        &self,
        expression: &str,
        inverse: bool,
        texte: &str,
    ) -> Result<bool, ErreurYang> {
        let correspond = self.liaison().motif_correspond(expression, texte)?;
        Ok(correspond != inverse)
    }
}

// ---------------------------------------------------------------------------------------------
// Arène de données du schéma (copie faite une fois pour toutes par `liaison.rs`).
// ---------------------------------------------------------------------------------------------

/// Valeur « pas de parent » dans l'index des enfants (nœuds de premier niveau).
const SANS_PARENT: u32 = u32::MAX;

/// Longueur maximale d'un chemin de schéma texte.
const LONGUEUR_MAX_CHEMIN: usize = 4096;

/// Taille maximale d'un texte à canoniser (1 Mio).
const TAILLE_MAX_VALEUR: usize = 1024 * 1024;

/// Un `when` copié hors de libyang (réservé à l'implémentation de la crate).
#[derive(Debug, Clone)]
pub(crate) struct DonneesWhen {
    /// Texte, préfixes et module de l'expression.
    pub contrainte: ContrainteXPath,
    /// Le contexte est le plus proche nœud de données ancêtre, pas le nœud lui-même.
    pub contexte_parent: bool,
    /// Rangs des nœuds de données de premier niveau ajoutés par l'énoncé (vide si le `when` est
    /// écrit sur le nœud).
    pub ajoutes: Vec<u32>,
}

/// Données d'un nœud de schéma (réservé à l'implémentation de la crate).
#[derive(Debug, Clone)]
pub(crate) struct DonneesNoeud {
    /// Nom local.
    pub nom: String,
    /// Nom du module qui définit le nœud.
    pub module: String,
    /// Espace de noms XML de ce module.
    pub ns: String,
    /// Genre.
    pub genre: GenreNoeud,
    /// `config true`.
    pub config: bool,
    /// Clé de liste.
    pub cle: bool,
    /// Parent direct (rang).
    pub parent: Option<u32>,
    /// Enfants directs, dans l'ordre canonique.
    pub enfants: Vec<u32>,
    /// Clés d'une liste, dans l'ordre de `key`.
    pub cles: Vec<u32>,
    /// `ordered-by user`.
    pub ordonne: bool,
    /// `mandatory true` explicite.
    pub obligatoire: bool,
    /// `min-elements`.
    pub min: u32,
    /// `max-elements`.
    pub max: Option<u32>,
    /// Valeurs par défaut canoniques.
    pub defauts: Vec<String>,
    /// Cas par défaut d'un choix.
    pub cas_defaut: Option<u32>,
    /// Les `must` du nœud (déviations comprises), dans l'ordre de déclaration.
    pub musts: Vec<ContrainteXPath>,
    /// Les `when` qui s'appliquent au nœud (le sien, ceux d'un `uses`, d'un `augment`, d'un
    /// `choice` ou d'un `case` englobant).
    pub whens: Vec<DonneesWhen>,
    /// Les clauses `unique` d'une liste.
    pub uniques: Vec<Vec<String>>,
    /// Type (feuilles et listes de feuilles).
    pub type_: Option<u32>,
    /// Cible du `leafref` de premier niveau.
    pub cible_leafref: Option<u32>,
    /// Chemin de schéma texte (calculé par [`Schema::finaliser`]).
    pub chemin: String,
    /// Texte de la clause `description` du nœud, s'il en a une.
    pub description: Option<String>,
}

/// Données d'un type (réservé à l'implémentation de la crate).
#[derive(Debug, Clone)]
pub(crate) struct DonneesType {
    /// Genre déclaré.
    pub genre: GenreType,
    /// `module:typedef` le plus proche.
    pub typedef: Option<String>,
    /// Plages effectives.
    pub plages: Vec<Plage>,
    /// Longueurs effectives.
    pub longueurs: Vec<Plage>,
    /// Motifs, du plus ancien au plus récent.
    pub motifs: Vec<Motif>,
    /// Jeton opaque des motifs compilés par libyang (0 : aucun).
    pub jeton_motifs: usize,
    /// Membres d'énumération.
    pub enums: Vec<(String, i32)>,
    /// Bits, triés par position.
    pub bits: Vec<(String, u32)>,
    /// Membres directs d'une union.
    pub membres: Vec<u32>,
    /// Texte du `path` d'un `leafref`.
    pub chemin_leafref: Option<String>,
    /// Module d'écriture et table de préfixes du `path` d'un `leafref`.
    pub contexte_leafref: Option<(String, Vec<(String, String)>)>,
    /// Type réel d'un `leafref`.
    pub reel: Option<u32>,
    /// Bases d'une `identityref`.
    pub bases: Vec<Identite>,
    /// `require-instance`.
    pub exige_instance: bool,
}

/// Le schéma complet d'un contexte compilé, immuable.
#[derive(Debug)]
pub(crate) struct Schema {
    /// Nœuds, indexés par rang.
    pub noeuds: Vec<DonneesNoeud>,
    /// Types.
    pub types: Vec<DonneesType>,
    /// Données de premier niveau (ni `rpc` ni `notification`, choix traversés).
    pub racines: Vec<u32>,
    /// `rpc` de premier niveau, dans l'ordre des racines.
    pub rpcs: Vec<u32>,
    /// `(parent, "module\0nom")` vers l'enfant de données.
    index: HashMap<(u32, String), u32>,
    /// Identités : pour chacune, ses identités directement dérivées.
    identites: BTreeMap<Identite, Vec<Identite>>,
    /// `(module qui définit, nom local)` de l'extension vers les rangs des nœuds qui la portent,
    /// dans l'ordre croissant (construit une fois, par [`Schema::finaliser`]).
    index_ext: BTreeMap<(String, String), Vec<u32>>,
    /// Instances d'extension, triées par rang de nœud : seuls les nœuds qui en portent y figurent
    /// (un nœud sans extension ne coûte rien).
    extensions: Vec<(u32, Box<[UsageExtension]>)>,
    /// `(module, révision)` vers les `extension` que le module déclare.
    definitions: BTreeMap<(String, Option<String>), Vec<DefinitionExtension>>,
}

fn cle_index(module: &str, nom: &str) -> String {
    format!("{module}\u{0}{nom}")
}

impl Schema {
    /// Termine la construction : chemins, racines, index des enfants.
    ///
    /// `tops` liste les nœuds de premier niveau dans l'ordre canonique (données, `rpc`, puis
    /// `notification`, module par module). Les parents précèdent les enfants dans `noeuds`.
    pub(crate) fn finaliser(
        mut noeuds: Vec<DonneesNoeud>,
        types: Vec<DonneesType>,
        tops: &[u32],
        identites: BTreeMap<Identite, Vec<Identite>>,
    ) -> Schema {
        for i in 0..noeuds.len() {
            let chemin = {
                let n = &noeuds[i];
                let ancetre = Schema::ancetre_donnees(&noeuds, n.parent);
                if matches!(n.genre, GenreNoeud::Choix | GenreNoeud::Cas) {
                    match ancetre {
                        Some(a) => noeuds[a as usize].chemin.clone(),
                        None => format!("/{}:{}", n.module, n.nom),
                    }
                } else {
                    match ancetre {
                        Some(a) => {
                            let p = &noeuds[a as usize];
                            if p.module == n.module {
                                format!("{}/{}", p.chemin, n.nom)
                            } else {
                                format!("{}/{}:{}", p.chemin, n.module, n.nom)
                            }
                        }
                        None => format!("/{}:{}", n.module, n.nom),
                    }
                }
            };
            noeuds[i].chemin = chemin;
        }
        let mut schema = Schema {
            noeuds,
            types,
            racines: Vec::new(),
            rpcs: Vec::new(),
            index: HashMap::new(),
            identites,
            index_ext: BTreeMap::new(),
            extensions: Vec::new(),
            definitions: BTreeMap::new(),
        };
        let mut plats = Vec::new();
        schema.aplatir(tops, &mut plats);
        for &t in &plats {
            let n = &schema.noeuds[t as usize];
            let cle = (SANS_PARENT, cle_index(&n.module, &n.nom));
            schema.index.insert(cle, t);
        }
        schema.rpcs = plats
            .iter()
            .copied()
            .filter(|&t| matches!(schema.noeuds[t as usize].genre, GenreNoeud::Rpc))
            .collect();
        schema.racines = plats
            .into_iter()
            .filter(|&t| {
                !matches!(
                    schema.noeuds[t as usize].genre,
                    GenreNoeud::Rpc | GenreNoeud::Notification
                )
            })
            .collect();
        for i in 0..schema.noeuds.len() {
            let enfants = schema.enfants_donnees(i as u32);
            for e in enfants {
                let n = &schema.noeuds[e as usize];
                let cle = (i as u32, cle_index(&n.module, &n.nom));
                schema.index.insert(cle, e);
            }
        }
        schema
    }

    /// Pose les instances d'extension des nœuds (couples `(rang, instances)` triés par rang, sans
    /// liste vide) et construit l'index `(module, nom) -> rangs`.
    pub(crate) fn poser_extensions(&mut self, extensions: Vec<(u32, Box<[UsageExtension]>)>) {
        self.index_ext.clear();
        for (rang, liste) in &extensions {
            for u in liste.iter() {
                let rangs = self
                    .index_ext
                    .entry((u.module().to_owned(), u.nom().to_owned()))
                    .or_default();
                // Un nœud n'apparaît qu'une fois, même s'il porte l'extension deux fois.
                if rangs.last() != Some(rang) {
                    rangs.push(*rang);
                }
            }
        }
        self.extensions = extensions;
    }

    /// Pose les `extension` déclarées par chaque module (copiées pendant `compiler()`).
    pub(crate) fn poser_definitions(
        &mut self,
        definitions: BTreeMap<(String, Option<String>), Vec<DefinitionExtension>>,
    ) {
        self.definitions = definitions;
    }

    /// Rangs (croissants) des nœuds qui portent l'extension `nom` du module `module`.
    pub(crate) fn noeuds_avec_extension(&self, module: &str, nom: &str) -> &[u32] {
        self.index_ext
            .get(&(module.to_owned(), nom.to_owned()))
            .map_or(&[], Vec::as_slice)
    }

    /// Les `extension` déclarées par le module `(nom, révision)`.
    pub(crate) fn definitions(
        &self,
        module: &str,
        revision: Option<&str>,
    ) -> &[DefinitionExtension] {
        self.definitions
            .get(&(module.to_owned(), revision.map(str::to_owned)))
            .map_or(&[], Vec::as_slice)
    }

    fn ancetre_donnees(noeuds: &[DonneesNoeud], mut parent: Option<u32>) -> Option<u32> {
        while let Some(p) = parent {
            let n = &noeuds[p as usize];
            if n.genre.est_noeud_de_donnees() {
                return Some(p);
            }
            parent = n.parent;
        }
        None
    }

    /// Plus proche ancêtre qui n'est ni `Choix` ni `Cas`.
    pub(crate) fn parent_donnees(&self, i: u32) -> Option<u32> {
        Schema::ancetre_donnees(&self.noeuds, self.noeuds[i as usize].parent)
    }

    /// Ajoute à `sortie` les nœuds de données de `liste`, en traversant `Choix` et `Cas`.
    fn aplatir(&self, liste: &[u32], sortie: &mut Vec<u32>) {
        for &e in liste {
            let n = &self.noeuds[e as usize];
            if n.genre.est_noeud_de_donnees() {
                sortie.push(e);
            } else {
                self.aplatir(&n.enfants, sortie);
            }
        }
    }

    /// Enfants de données de `i`.
    pub(crate) fn enfants_donnees(&self, i: u32) -> Vec<u32> {
        let mut sortie = Vec::new();
        self.aplatir(&self.noeuds[i as usize].enfants, &mut sortie);
        sortie
    }

    /// Enfant de données `module:nom` de `parent` (`None` : premier niveau).
    pub(crate) fn trouver_enfant(
        &self,
        parent: Option<u32>,
        module: &str,
        nom: &str,
    ) -> Option<u32> {
        self.index
            .get(&(parent.unwrap_or(SANS_PARENT), cle_index(module, nom)))
            .copied()
    }

    /// `(choix, cas)` qui contiennent directement le nœud.
    pub(crate) fn choix_parent(&self, i: u32) -> Option<(u32, u32)> {
        let n = &self.noeuds[i as usize];
        let parent = n.parent?;
        if n.genre == GenreNoeud::Cas {
            return Some((parent, i));
        }
        let p = &self.noeuds[parent as usize];
        if p.genre == GenreNoeud::Cas {
            return Some((p.parent?, parent));
        }
        None
    }

    /// Résout un chemin de schéma texte.
    pub(crate) fn resoudre(&self, chemin: &str) -> Result<u32, ErreurYang> {
        let pas = analyser_chemin(chemin).map_err(|raison| ErreurYang::CheminSchemaInvalide {
            chemin: chemin.to_owned(),
            raison,
        })?;
        let introuvable = || ErreurYang::NoeudIntrouvable {
            chemin: chemin.to_owned(),
        };
        let mut courant: Option<u32> = None;
        for (module, nom) in pas {
            let module = match (module, courant) {
                (Some(m), _) => m,
                (None, Some(c)) => self.noeuds[c as usize].module.as_str(),
                (None, None) => return Err(introuvable()),
            };
            courant = Some(
                self.trouver_enfant(courant, module, nom)
                    .ok_or_else(introuvable)?,
            );
        }
        courant.ok_or_else(introuvable)
    }

    /// L'identité existe.
    pub(crate) fn identite_existe(&self, id: &Identite) -> bool {
        self.identites.contains_key(id)
    }

    /// Fermeture transitive triée des identités dérivées de `base` (sans `base`).
    pub(crate) fn derivees(&self, base: &Identite) -> Vec<Identite> {
        let mut vues: BTreeSet<Identite> = BTreeSet::new();
        let mut pile: Vec<&Identite> = vec![base];
        while let Some(courante) = pile.pop() {
            if let Some(directes) = self.identites.get(courante) {
                for d in directes {
                    if vues.insert(d.clone()) {
                        pile.push(d);
                    }
                }
            }
        }
        vues.remove(base);
        vues.into_iter().collect()
    }

    /// `x` est strictement dérivée de `base`.
    pub(crate) fn est_derivee(&self, base: &Identite, x: &Identite) -> bool {
        self.derivees(base).contains(x)
    }
}

impl<'c> NoeudSchema<'c> {
    pub(crate) fn nouveau(ctx: &'c ContexteYang, idx: u32) -> NoeudSchema<'c> {
        NoeudSchema { ctx, idx }
    }

    fn schema(&self) -> &'c Schema {
        self.ctx.schema()
    }

    fn d(&self) -> &'c DonneesNoeud {
        &self.schema().noeuds[self.idx as usize]
    }

    /// Les instances d'extension du nœud (copiées pendant `compiler()`).
    pub(crate) fn extensions_donnees(&self) -> &'c [UsageExtension] {
        let schema = self.schema();
        match schema
            .extensions
            .binary_search_by_key(&self.idx, |(r, _)| *r)
        {
            Ok(i) => &schema.extensions[i].1,
            Err(_) => &[],
        }
    }

    fn voisin(&self, idx: u32) -> NoeudSchema<'c> {
        NoeudSchema { ctx: self.ctx, idx }
    }

    fn canoniser_interne(&self, texte: &str) -> Result<ValeurCanonique, ErreurYang> {
        let invalide = |raison: String| ErreurYang::ValeurInvalide {
            chemin: self.d().chemin.clone(),
            valeur: texte.to_owned(),
            raison,
        };
        let Some(t) = self.d().type_ else {
            return Err(invalide(
                "le nœud n'est ni une feuille ni une liste de feuilles".to_owned(),
            ));
        };
        verifier_texte(texte).map_err(invalide)?;
        let r = valider_type(self.ctx, t, self.idx, texte).map_err(invalide)?;
        let membre_union = if self.schema().types[t as usize].genre == GenreType::Union {
            r.rang
        } else {
            None
        };
        Ok(ValeurCanonique {
            texte: r.texte,
            genre: r.genre,
            membre_union,
        })
    }
}

impl<'c> TypeFeuille<'c> {
    fn d(&self) -> &'c DonneesType {
        &self.ctx.schema().types[self.idx as usize]
    }
}

// ---------------------------------------------------------------------------------------------
// Analyse des chemins de schéma
// ---------------------------------------------------------------------------------------------

/// Identifiant YANG : `[A-Za-z_][A-Za-z0-9_.-]*`.
pub(crate) fn est_identifiant(s: &str) -> bool {
    let mut it = s.chars();
    match it.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    it.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Un pas de chemin : module éventuel et nom.
type Pas<'a> = (Option<&'a str>, &'a str);

/// Découpe un chemin de schéma texte en pas `(module, nom)`.
fn analyser_chemin(chemin: &str) -> Result<Vec<Pas<'_>>, String> {
    if chemin.len() > LONGUEUR_MAX_CHEMIN {
        return Err(format!(
            "le chemin dépasse la longueur maximale de {LONGUEUR_MAX_CHEMIN} octets"
        ));
    }
    if chemin.is_empty() {
        return Err("le chemin est vide".to_owned());
    }
    let Some(reste) = chemin.strip_prefix('/') else {
        return Err("le chemin doit commencer par « / » (chemin relatif refusé)".to_owned());
    };
    if reste.is_empty() {
        return Err("le chemin « / » ne désigne aucun nœud".to_owned());
    }
    let mut pas = Vec::new();
    for (rang, segment) in reste.split('/').enumerate() {
        if segment.is_empty() {
            return Err("pas vide dans le chemin (« // » ou « / » final)".to_owned());
        }
        let (module, nom) = match segment.split_once(':') {
            Some((m, n)) => (Some(m), n),
            None => (None, segment),
        };
        if rang == 0 && module.is_none() {
            return Err(format!(
                "le premier pas « {segment} » doit porter le nom du module"
            ));
        }
        if let Some(m) = module
            && !est_identifiant(m)
        {
            return Err(format!("nom de module mal formé dans le pas « {segment} »"));
        }
        if !est_identifiant(nom) {
            return Err(format!(
                "identifiant mal formé dans le pas « {segment} » (espace, prédicat, joker ou point refusés)"
            ));
        }
        pas.push((module, nom));
    }
    Ok(pas)
}

// ---------------------------------------------------------------------------------------------
// Vérification et mise en forme canonique des valeurs
// ---------------------------------------------------------------------------------------------

/// Caractère autorisé par XML 1.0.
pub(crate) fn caractere_xml_valide(c: char) -> bool {
    matches!(
        c,
        '\u{9}' | '\u{A}' | '\u{D}' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}'
    )
}

/// Contrôles communs à tous les types : taille et caractères.
fn verifier_texte(texte: &str) -> Result<(), String> {
    if texte.len() > TAILLE_MAX_VALEUR {
        return Err(format!(
            "la valeur dépasse la taille maximale de {TAILLE_MAX_VALEUR} octets"
        ));
    }
    if let Some(c) = texte.chars().find(|&c| !caractere_xml_valide(c)) {
        return Err(format!(
            "caractère interdit en XML 1.0 (U+{:04X}) dans la valeur",
            u32::from(c)
        ));
    }
    Ok(())
}

/// Résultat interne d'une vérification.
struct Resultat {
    texte: String,
    genre: GenreType,
    rang: Option<usize>,
}

impl Resultat {
    fn simple(texte: String, genre: GenreType) -> Resultat {
        Resultat {
            texte,
            genre,
            rang: None,
        }
    }
}

fn valider_type(ctx: &ContexteYang, t: u32, noeud: u32, texte: &str) -> Result<Resultat, String> {
    let schema = ctx.schema();
    let dt = &schema.types[t as usize];
    match dt.genre {
        GenreType::Int8
        | GenreType::Int16
        | GenreType::Int32
        | GenreType::Int64
        | GenreType::Uint8
        | GenreType::Uint16
        | GenreType::Uint32
        | GenreType::Uint64 => {
            valider_entier(dt.genre, texte, &dt.plages).map(|s| Resultat::simple(s, dt.genre))
        }
        GenreType::Decimal64 { chiffres } => {
            valider_decimal(chiffres, texte, &dt.plages).map(|s| Resultat::simple(s, dt.genre))
        }
        GenreType::Chaine => {
            let longueur = texte.chars().count();
            if !dans_plages(longueur as i128, &dt.longueurs) {
                return Err(format!(
                    "longueur {longueur} caractères hors des longueurs permises {}",
                    decrire_plages(&dt.longueurs)
                ));
            }
            if dt.jeton_motifs != 0 {
                ctx.liaison()
                    .verifier_motifs(dt.jeton_motifs, &dt.motifs, texte)?;
            }
            Ok(Resultat::simple(texte.to_owned(), dt.genre))
        }
        GenreType::Booleen => match texte {
            "true" | "false" => Ok(Resultat::simple(texte.to_owned(), dt.genre)),
            _ => Err("un booléen vaut exactement « true » ou « false »".to_owned()),
        },
        GenreType::Enumeration => {
            if dt.enums.iter().any(|(nom, _)| nom == texte) {
                Ok(Resultat::simple(texte.to_owned(), dt.genre))
            } else {
                Err("nom d'énumération inconnu".to_owned())
            }
        }
        GenreType::Bits => valider_bits(texte, &dt.bits).map(|s| Resultat::simple(s, dt.genre)),
        GenreType::Binaire => {
            valider_binaire(texte, &dt.longueurs).map(|s| Resultat::simple(s, dt.genre))
        }
        GenreType::Vide => {
            if texte.is_empty() {
                Ok(Resultat::simple(String::new(), dt.genre))
            } else {
                Err("une valeur de type empty est la chaîne vide".to_owned())
            }
        }
        GenreType::Identityref => {
            valider_identite(schema, dt, noeud, texte).map(|s| Resultat::simple(s, dt.genre))
        }
        GenreType::InstanceIdentifier => {
            valider_instance(schema, texte)?;
            Ok(Resultat::simple(texte.to_owned(), dt.genre))
        }
        GenreType::Leafref => match dt.reel {
            Some(r) => valider_type(ctx, r, noeud, texte),
            None => Err("type réel du leafref inconnu".to_owned()),
        },
        GenreType::Union => {
            let mut raisons = Vec::new();
            for (rang, &m) in dt.membres.iter().enumerate() {
                match valider_type(ctx, m, noeud, texte) {
                    Ok(mut r) => {
                        r.rang = Some(rang);
                        return Ok(r);
                    }
                    Err(e) => raisons.push(format!("membre {rang} : {e}")),
                }
            }
            Err(format!(
                "aucun membre de l'union n'accepte la valeur ({})",
                raisons.join(" ; ")
            ))
        }
    }
}

fn decrire_borne(b: &Borne) -> String {
    match *b {
        Borne::Entier(v) => v.to_string(),
        Borne::Decimal { mantisse, chiffres } => {
            format!("{mantisse}e-{chiffres}")
        }
    }
}

fn decrire_plages(plages: &[Plage]) -> String {
    let parties: Vec<String> = plages
        .iter()
        .map(|p| format!("{}..{}", decrire_borne(&p.min), decrire_borne(&p.max)))
        .collect();
    format!("[{}]", parties.join(" | "))
}

/// La valeur est dans l'une des plages (vide : aucune restriction). Bornes `Entier` et
/// `Decimal` (mantisse) comparées telles quelles.
fn dans_plages(v: i128, plages: &[Plage]) -> bool {
    if plages.is_empty() {
        return true;
    }
    let valeur = |b: &Borne| match *b {
        Borne::Entier(x) => x,
        Borne::Decimal { mantisse, .. } => i128::from(mantisse),
    };
    plages
        .iter()
        .any(|p| valeur(&p.min) <= v && v <= valeur(&p.max))
}

/// Sépare un signe optionnel du reste.
fn separer_signe(texte: &str) -> (bool, &str) {
    match texte.as_bytes().first() {
        Some(b'-') => (true, &texte[1..]),
        Some(b'+') => (false, &texte[1..]),
        _ => (false, texte),
    }
}

fn que_des_chiffres(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Bornes naturelles d'un type entier.
fn bornes_entier(genre: GenreType) -> (i128, i128) {
    match genre {
        GenreType::Int8 => (i128::from(i8::MIN), i128::from(i8::MAX)),
        GenreType::Int16 => (i128::from(i16::MIN), i128::from(i16::MAX)),
        GenreType::Int32 => (i128::from(i32::MIN), i128::from(i32::MAX)),
        GenreType::Int64 => (i128::from(i64::MIN), i128::from(i64::MAX)),
        GenreType::Uint8 => (0, i128::from(u8::MAX)),
        GenreType::Uint16 => (0, i128::from(u16::MAX)),
        GenreType::Uint32 => (0, i128::from(u32::MAX)),
        _ => (0, i128::from(u64::MAX)),
    }
}

/// Entier : `[+-]?[0-9]+`, décimal seulement, dans le type et dans les plages.
fn valider_entier(genre: GenreType, texte: &str, plages: &[Plage]) -> Result<String, String> {
    let (negatif, chiffres) = separer_signe(texte);
    if !que_des_chiffres(chiffres) {
        return Err("un entier s'écrit [+-]?[0-9]+ (décimal, sans espace)".to_owned());
    }
    let significatifs = chiffres.trim_start_matches('0');
    if significatifs.len() > 39 {
        return Err("entier hors des bornes du type".to_owned());
    }
    let absolu: i128 = if significatifs.is_empty() {
        0
    } else {
        significatifs
            .parse()
            .map_err(|_| "entier hors des bornes du type".to_owned())?
    };
    let v = if negatif { -absolu } else { absolu };
    let (min, max) = bornes_entier(genre);
    if v < min || v > max {
        return Err(format!("entier hors des bornes du type [{min}..{max}]"));
    }
    if !dans_plages(v, plages) {
        return Err(format!(
            "entier hors des plages permises {}",
            decrire_plages(plages)
        ));
    }
    Ok(v.to_string())
}

/// `decimal64` : `[+-]?[0-9]+(\.[0-9]+)?`, au plus `chiffres` décimales significatives.
fn valider_decimal(chiffres: u8, texte: &str, plages: &[Plage]) -> Result<String, String> {
    if chiffres == 0 || chiffres > 18 {
        return Err("fraction-digits hors de 1..18".to_owned());
    }
    let n = usize::from(chiffres);
    let (negatif, reste) = separer_signe(texte);
    let (entier, fraction) = match reste.split_once('.') {
        Some((e, f)) => (e, f),
        None => (reste, ""),
    };
    let forme_ok = que_des_chiffres(entier) && (!reste.contains('.') || que_des_chiffres(fraction));
    if !forme_ok {
        return Err("un decimal64 s'écrit [+-]?[0-9]+(\\.[0-9]+)?".to_owned());
    }
    let fraction = fraction.trim_end_matches('0');
    if fraction.len() > n {
        return Err(format!("plus de {n} décimales significatives"));
    }
    let entier = entier.trim_start_matches('0');
    if entier.len() + n > 38 {
        return Err("decimal64 hors des bornes".to_owned());
    }
    let assemble = format!("{entier}{fraction}{}", "0".repeat(n - fraction.len()));
    let absolu: i128 = if assemble.is_empty() {
        0
    } else {
        assemble
            .parse()
            .map_err(|_| "decimal64 hors des bornes".to_owned())?
    };
    let v = if negatif { -absolu } else { absolu };
    if v < i128::from(i64::MIN) || v > i128::from(i64::MAX) {
        return Err("decimal64 hors des bornes de i64 mis à l'échelle".to_owned());
    }
    if !dans_plages(v, plages) {
        return Err(format!(
            "decimal64 hors des plages permises {}",
            decrire_plages(plages)
        ));
    }
    let echelle = 10i128.pow(u32::from(chiffres));
    let partie_entiere = v.abs() / echelle;
    let decimales = format!("{:0width$}", v.abs() % echelle, width = n);
    let decimales = decimales.trim_end_matches('0');
    let decimales = if decimales.is_empty() { "0" } else { decimales };
    let signe = if v < 0 { "-" } else { "" };
    Ok(format!("{signe}{partie_entiere}.{decimales}"))
}

fn est_espace_ascii(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

/// `bits` : noms connus séparés par des espaces, sans doublon, triés par position.
fn valider_bits(texte: &str, bits: &[(String, u32)]) -> Result<String, String> {
    let mut choisis: Vec<&(String, u32)> = Vec::new();
    for mot in texte.split(est_espace_ascii).filter(|m| !m.is_empty()) {
        let Some(b) = bits.iter().find(|(nom, _)| nom == mot) else {
            return Err(format!("bit inconnu « {mot} »"));
        };
        if choisis.iter().any(|(nom, _)| nom == mot) {
            return Err(format!("bit « {mot} » répété"));
        }
        choisis.push(b);
    }
    choisis.sort_by_key(|(_, position)| *position);
    let noms: Vec<&str> = choisis.iter().map(|(nom, _)| nom.as_str()).collect();
    Ok(noms.join(" "))
}

fn valeur_base64(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// `binary` : base64 standard avec remplissage, bits de remplissage nuls, longueur décodée.
fn valider_binaire(texte: &str, longueurs: &[Plage]) -> Result<String, String> {
    let s: String = texte.chars().filter(|&c| !est_espace_ascii(c)).collect();
    let octets = s.as_bytes();
    if !octets.len().is_multiple_of(4) {
        return Err("base64 invalide : la longueur n'est pas un multiple de 4".to_owned());
    }
    let remplissage = octets.iter().rev().take_while(|&&b| b == b'=').count();
    if remplissage > 2 {
        return Err("base64 invalide : trop de caractères de remplissage".to_owned());
    }
    let donnees = &octets[..octets.len() - remplissage];
    let mut valeurs = Vec::with_capacity(donnees.len());
    for &b in donnees {
        match valeur_base64(b) {
            Some(v) => valeurs.push(v),
            None => return Err("base64 invalide : caractère hors de l'alphabet".to_owned()),
        }
    }
    let bits_nuls = match remplissage {
        1 => valeurs.last().map(|v| v & 0b11),
        2 => valeurs.last().map(|v| v & 0b1111),
        _ => Some(0),
    };
    if bits_nuls != Some(0) {
        return Err("base64 invalide : bits de remplissage non nuls".to_owned());
    }
    let decodee = octets.len() / 4 * 3 - remplissage;
    if !dans_plages(decodee as i128, longueurs) {
        return Err(format!(
            "longueur décodée {decodee} octets hors des longueurs permises {}",
            decrire_plages(longueurs)
        ));
    }
    Ok(s)
}

/// `identityref` : `module:identité` dérivée strictement de toutes les bases.
fn valider_identite(
    schema: &Schema,
    dt: &DonneesType,
    noeud: u32,
    texte: &str,
) -> Result<String, String> {
    let (module, nom) = match texte.split_once(':') {
        Some((m, n)) => (m, n),
        None => (schema.noeuds[noeud as usize].module.as_str(), texte),
    };
    let id = Identite::nouvelle(module, nom);
    if !schema.identite_existe(&id) {
        return Err(format!("identité inconnue « {module}:{nom} »"));
    }
    for base in &dt.bases {
        if !schema.est_derivee(base, &id) {
            return Err(format!(
                "l'identité {id} n'est pas dérivée strictement de la base {base}"
            ));
        }
    }
    Ok(id.to_string())
}

/// Lit `[module:]nom` au début de `s` ; rend le pas et le reste.
fn lire_pas_instance(s: &str) -> Option<(Pas<'_>, &str)> {
    let fin = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | ':')))
        .unwrap_or(s.len());
    let (mot, reste) = s.split_at(fin);
    let (module, nom) = match mot.split_once(':') {
        Some((m, n)) => (Some(m), n),
        None => (None, mot),
    };
    if module.is_some_and(|m| !est_identifiant(m)) || !est_identifiant(nom) {
        return None;
    }
    Some(((module, nom), reste))
}

/// Saute un prédicat `[...]` au début de `s` (qui commence par `[`) ; rend le reste.
fn sauter_predicat(s: &str) -> Result<&str, String> {
    let interieur = s.strip_prefix('[').unwrap_or(s);
    let mut guillemet: Option<char> = None;
    let mut fin = None;
    for (i, c) in interieur.char_indices() {
        match guillemet {
            Some(g) if c == g => guillemet = None,
            Some(_) => {}
            None if c == '\'' || c == '"' => guillemet = Some(c),
            None if c == ']' => {
                fin = Some(i);
                break;
            }
            None => {}
        }
    }
    let Some(fin) = fin else {
        return Err("prédicat non fermé dans l'instance-identifier".to_owned());
    };
    let contenu = interieur[..fin].trim();
    let valide = if que_des_chiffres(contenu) {
        true
    } else {
        let (gauche, droite) = contenu
            .split_once('=')
            .map_or(("", ""), |(g, d)| (g.trim(), d.trim()));
        let cle_ok = gauche == "." || lire_pas_instance(gauche).is_some_and(|(_, r)| r.is_empty());
        let valeur_ok = droite.len() >= 2
            && ((droite.starts_with('\'') && droite.ends_with('\''))
                || (droite.starts_with('"') && droite.ends_with('"')));
        cle_ok && valeur_ok
    };
    if !valide {
        return Err(format!("prédicat invalide « [{contenu}] »"));
    }
    Ok(&interieur[fin + 1..])
}

/// `instance-identifier` : syntaxe RFC 7950 §9.13, chaque pas désigne un nœud du schéma.
fn valider_instance(schema: &Schema, texte: &str) -> Result<(), String> {
    if !texte.starts_with('/') {
        return Err("un instance-identifier commence par « / »".to_owned());
    }
    let mut reste = texte;
    let mut courant: Option<u32> = None;
    while let Some(apres) = reste.strip_prefix('/') {
        let Some(((module, nom), suite)) = lire_pas_instance(apres) else {
            return Err("pas mal formé dans l'instance-identifier".to_owned());
        };
        let module = match (module, courant) {
            (Some(m), _) => m,
            (None, Some(c)) => schema.noeuds[c as usize].module.as_str(),
            (None, None) => {
                return Err("le premier pas doit porter le nom du module".to_owned());
            }
        };
        let Some(n) = schema.trouver_enfant(courant, module, nom) else {
            return Err(format!("nœud de schéma inconnu « {module}:{nom} »"));
        };
        courant = Some(n);
        reste = suite;
        while reste.starts_with('[') {
            reste = sauter_predicat(reste)?;
        }
    }
    if reste.is_empty() && courant.is_some() {
        Ok(())
    } else {
        Err("caractères inattendus dans l'instance-identifier".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(min: i128, max: i128) -> Plage {
        Plage::entiers(min, max)
    }

    #[test]
    fn chemin_valide_decoupe_les_pas() {
        let pas = analyser_chemin("/m:a/b/n:c").unwrap();
        assert_eq!(pas, [(Some("m"), "a"), (None, "b"), (Some("n"), "c")]);
    }

    #[test]
    fn chemin_invalide_refuse_chaque_cas() {
        for mauvais in [
            "", "/", "a/b", "/a", "//", "/m:a/", "/m:a//b", "/m:a[1]", "/m:a/*", "/m:a/..",
            "/m:a/.", "/m:a/ b", "/m:1a", "/1:a", "/m:a:b",
        ] {
            assert!(analyser_chemin(mauvais).is_err(), "{mauvais:?}");
        }
    }

    #[test]
    fn chemin_trop_long() {
        let limite = format!("/m:{}", "a".repeat(LONGUEUR_MAX_CHEMIN - 3));
        assert_eq!(limite.len(), LONGUEUR_MAX_CHEMIN);
        assert!(analyser_chemin(&limite).is_ok());
        let trop = format!("{limite}a");
        assert!(analyser_chemin(&trop).is_err());
    }

    #[test]
    fn identifiant() {
        assert!(est_identifiant("a"));
        assert!(est_identifiant("_a-b.c9"));
        assert!(!est_identifiant(""));
        assert!(!est_identifiant("9a"));
        assert!(!est_identifiant("a b"));
        assert!(!est_identifiant("-a"));
    }

    #[test]
    fn caracteres_xml() {
        assert!(caractere_xml_valide('a'));
        assert!(caractere_xml_valide('\t'));
        assert!(caractere_xml_valide('é'));
        assert!(caractere_xml_valide('\u{10000}'));
        assert!(!caractere_xml_valide('\0'));
        assert!(!caractere_xml_valide('\u{1}'));
        assert!(!caractere_xml_valide('\u{FFFE}'));
        assert!(verifier_texte("ok").is_ok());
        assert!(verifier_texte("a\0b").is_err());
        assert!(verifier_texte(&"a".repeat(TAILLE_MAX_VALEUR)).is_ok());
        assert!(verifier_texte(&"a".repeat(TAILLE_MAX_VALEUR + 1)).is_err());
    }

    #[test]
    fn entiers() {
        let g = GenreType::Uint16;
        assert_eq!(valider_entier(g, "+1500", &[]).unwrap(), "1500");
        assert_eq!(valider_entier(g, "0068", &[p(68, 9216)]).unwrap(), "68");
        assert!(valider_entier(g, "67", &[p(68, 9216)]).is_err());
        assert!(valider_entier(g, "9217", &[p(68, 9216)]).is_err());
        assert!(valider_entier(g, "65536", &[]).is_err());
        assert!(valider_entier(g, "-1", &[]).is_err());
        assert_eq!(valider_entier(GenreType::Int8, "-0", &[]).unwrap(), "0");
        assert_eq!(
            valider_entier(GenreType::Int8, "-128", &[]).unwrap(),
            "-128"
        );
        assert!(valider_entier(GenreType::Int8, "-129", &[]).is_err());
        assert_eq!(valider_entier(GenreType::Int8, "127", &[]).unwrap(), "127");
        assert!(valider_entier(GenreType::Int8, "128", &[]).is_err());
        assert_eq!(
            valider_entier(GenreType::Uint64, "18446744073709551615", &[]).unwrap(),
            "18446744073709551615"
        );
        assert!(valider_entier(GenreType::Uint64, "18446744073709551616", &[]).is_err());
        assert_eq!(
            valider_entier(GenreType::Int64, "-9223372036854775808", &[]).unwrap(),
            "-9223372036854775808"
        );
        assert!(valider_entier(GenreType::Int64, &"9".repeat(60), &[]).is_err());
        for mauvais in ["", "+", "-", "0x10", " 1", "1 ", "1_0", "1.5", "abc"] {
            assert!(valider_entier(g, mauvais, &[]).is_err(), "{mauvais:?}");
        }
        let plages = [p(1, 5), p(10, 20)];
        assert!(valider_entier(g, "7", &plages).is_err());
        assert!(valider_entier(g, "10", &plages).is_ok());
        assert!(valider_entier(g, "5", &plages).is_ok());
    }

    #[test]
    fn decimaux() {
        let plage = Plage {
            min: Borne::Decimal {
                mantisse: 0,
                chiffres: 2,
            },
            max: Borne::Decimal {
                mantisse: 1_000_000,
                chiffres: 2,
            },
        };
        let d = |t: &str| valider_decimal(2, t, &[plage]);
        assert_eq!(d("1.50").unwrap(), "1.5");
        assert_eq!(d("7").unwrap(), "7.0");
        assert_eq!(d("0").unwrap(), "0.0");
        assert_eq!(d("-0.0").unwrap(), "0.0");
        assert_eq!(d("-0").unwrap(), "0.0");
        assert_eq!(d("+7.25").unwrap(), "7.25");
        assert_eq!(d("10000").unwrap(), "10000.0");
        assert_eq!(d("007.100").unwrap(), "7.1");
        assert_eq!(d("00.5").unwrap(), "0.5");
        assert_eq!(d("12.340").unwrap(), "12.34");
        assert_eq!(d("1.200").unwrap(), "1.2");
        assert_eq!(d("0.05").unwrap(), "0.05");
        for mauvais in [
            "1.234", "10000.01", "-1", ".5", "5.", "1,5", "", "abc", "1e3", "NaN", " 1.5",
            "1.2345", "+", "-.5",
        ] {
            assert!(d(mauvais).is_err(), "{mauvais:?}");
        }
        assert_eq!(valider_decimal(3, "-12.340", &[]).unwrap(), "-12.34");
        assert_eq!(
            valider_decimal(18, "1.000000000000000001", &[]).unwrap(),
            "1.000000000000000001"
        );
        assert!(valider_decimal(18, "99999999999.0", &[]).is_err());
        assert!(valider_decimal(0, "1", &[]).is_err());
        assert!(valider_decimal(19, "1", &[]).is_err());
    }

    #[test]
    fn bits() {
        let b = vec![
            ("zeta".to_owned(), 0),
            ("alpha".to_owned(), 3),
            ("mu".to_owned(), 2),
        ];
        assert_eq!(valider_bits("alpha zeta mu", &b).unwrap(), "zeta mu alpha");
        assert_eq!(valider_bits("mu alpha", &b).unwrap(), "mu alpha");
        assert_eq!(valider_bits("", &b).unwrap(), "");
        assert_eq!(valider_bits(" zeta\tmu\n", &b).unwrap(), "zeta mu");
        assert!(valider_bits("zeta zeta", &b).is_err());
        assert!(valider_bits("inconnu", &b).is_err());
        assert!(valider_bits("zeta inconnu", &b).is_err());
    }

    #[test]
    fn binaire() {
        assert_eq!(valider_binaire("AAEC", &[]).unwrap(), "AAEC");
        assert_eq!(valider_binaire("AA EC", &[]).unwrap(), "AAEC");
        assert_eq!(valider_binaire("AAE=", &[]).unwrap(), "AAE=");
        assert_eq!(valider_binaire("AA==", &[]).unwrap(), "AA==");
        assert_eq!(valider_binaire("", &[]).unwrap(), "");
        assert!(valider_binaire("AAF=", &[]).is_err());
        assert!(valider_binaire("AB==", &[]).is_err());
        assert!(valider_binaire("***", &[]).is_err());
        assert!(valider_binaire("AAE", &[]).is_err());
        assert!(valider_binaire("A===", &[]).is_err());
        assert!(valider_binaire("AA=A", &[]).is_err());
        assert!(valider_binaire("AAEC", &[p(1, 2)]).is_err());
        assert!(valider_binaire("AAEC", &[p(3, 3)]).is_ok());
        assert!(valider_binaire("AAE=", &[p(2, 2)]).is_ok());
        assert!(valider_binaire("AA==", &[p(1, 1)]).is_ok());
    }

    #[test]
    fn predicats_instance() {
        assert_eq!(sauter_predicat("[nom='a']/x").unwrap(), "/x");
        assert_eq!(sauter_predicat("[ m:nom = \"a]b\" ]").unwrap(), "");
        assert_eq!(sauter_predicat("[.='v']").unwrap(), "");
        assert_eq!(sauter_predicat("[12]").unwrap(), "");
        assert!(sauter_predicat("[nom='a'").is_err());
        assert!(sauter_predicat("[nom=a]").is_err());
        assert!(sauter_predicat("[=\"a\"]").is_err());
        assert!(sauter_predicat("[]").is_err());
        assert!(sauter_predicat("[nom ou 'a']").is_err());
    }

    #[test]
    fn pas_instance() {
        assert_eq!(
            lire_pas_instance("m:a/b").unwrap(),
            ((Some("m"), "a"), "/b")
        );
        assert_eq!(lire_pas_instance("a[x]").unwrap(), ((None, "a"), "[x]"));
        assert!(lire_pas_instance("1a").is_none());
        assert!(lire_pas_instance("").is_none());
        assert!(lire_pas_instance("m:").is_none());
    }

    fn noeud(nom: &str, module: &str, genre: GenreNoeud, parent: Option<u32>) -> DonneesNoeud {
        DonneesNoeud {
            nom: nom.to_owned(),
            module: module.to_owned(),
            ns: format!("urn:{module}"),
            genre,
            config: true,
            cle: false,
            parent,
            enfants: Vec::new(),
            cles: Vec::new(),
            ordonne: false,
            obligatoire: false,
            min: 0,
            max: None,
            defauts: Vec::new(),
            cas_defaut: None,
            musts: Vec::new(),
            whens: Vec::new(),
            uniques: Vec::new(),
            type_: None,
            cible_leafref: None,
            chemin: String::new(),
            description: None,
        }
    }

    /// Schéma jouet : `/m:c/{choix/{cas/f}, n:h}` et un `rpc` de premier niveau.
    fn jouet() -> Schema {
        let mut n = vec![
            noeud("c", "m", GenreNoeud::Conteneur { presence: false }, None),
            noeud("choix", "m", GenreNoeud::Choix, Some(0)),
            noeud("cas", "m", GenreNoeud::Cas, Some(1)),
            noeud("f", "m", GenreNoeud::Feuille, Some(2)),
            noeud("h", "n", GenreNoeud::Feuille, Some(0)),
            noeud("r", "m", GenreNoeud::Rpc, None),
            noeud("input", "m", GenreNoeud::Entree, Some(5)),
            noeud("x", "m", GenreNoeud::Feuille, Some(6)),
        ];
        n[0].enfants = vec![1, 4];
        n[1].enfants = vec![2];
        n[2].enfants = vec![3];
        n[5].enfants = vec![6];
        n[6].enfants = vec![7];
        let mut ident = BTreeMap::new();
        let a = Identite::nouvelle("m", "a");
        let b = Identite::nouvelle("m", "b");
        let c = Identite::nouvelle("m", "c");
        ident.insert(a.clone(), vec![b.clone()]);
        ident.insert(b.clone(), vec![c.clone()]);
        ident.insert(c, Vec::new());
        Schema::finaliser(n, Vec::new(), &[0, 5], ident)
    }

    #[test]
    fn chemins_et_index_du_schema_jouet() {
        let s = jouet();
        let chemins: Vec<&str> = s.noeuds.iter().map(|n| n.chemin.as_str()).collect();
        assert_eq!(
            chemins,
            [
                "/m:c",
                "/m:c",
                "/m:c",
                "/m:c/f",
                "/m:c/n:h",
                "/m:r",
                "/m:r/input",
                "/m:r/input/x"
            ]
        );
        assert_eq!(s.racines, [0]);
        assert_eq!(s.resoudre("/m:c/f").unwrap(), 3);
        assert_eq!(s.resoudre("/m:c/m:f").unwrap(), 3);
        assert_eq!(s.resoudre("/m:c/n:h").unwrap(), 4);
        assert_eq!(s.resoudre("/m:r/input/x").unwrap(), 7);
        assert!(matches!(
            s.resoudre("/m:c/h"),
            Err(ErreurYang::NoeudIntrouvable { .. })
        ));
        assert!(matches!(
            s.resoudre("/m:c/choix"),
            Err(ErreurYang::NoeudIntrouvable { .. })
        ));
        assert!(matches!(
            s.resoudre("/z:c"),
            Err(ErreurYang::NoeudIntrouvable { .. })
        ));
        assert!(matches!(
            s.resoudre("c"),
            Err(ErreurYang::CheminSchemaInvalide { .. })
        ));
        assert_eq!(s.enfants_donnees(0), [3, 4]);
        assert_eq!(s.parent_donnees(3), Some(0));
        assert_eq!(s.parent_donnees(2), Some(0));
        assert_eq!(s.parent_donnees(0), None);
        assert_eq!(s.choix_parent(3), Some((1, 2)));
        assert_eq!(s.choix_parent(2), Some((1, 2)));
        assert_eq!(s.choix_parent(4), None);
        assert_eq!(s.choix_parent(0), None);
        assert_eq!(s.trouver_enfant(Some(0), "m", "f"), Some(3));
        assert_eq!(s.trouver_enfant(None, "m", "r"), Some(5));
        assert_eq!(s.trouver_enfant(Some(0), "m", "choix"), None);
    }

    #[test]
    fn choix_de_premier_niveau_a_un_chemin_propre() {
        let mut n = vec![
            noeud("ch", "m", GenreNoeud::Choix, None),
            noeud("cas", "m", GenreNoeud::Cas, Some(0)),
            noeud("f", "m", GenreNoeud::Feuille, Some(1)),
        ];
        n[0].enfants = vec![1];
        n[1].enfants = vec![2];
        let s = Schema::finaliser(n, Vec::new(), &[0], BTreeMap::new());
        assert_eq!(s.noeuds[0].chemin, "/m:ch");
        assert_eq!(s.noeuds[1].chemin, "/m:cas");
        assert_eq!(s.noeuds[2].chemin, "/m:f");
        assert_eq!(s.racines, [2]);
        assert_eq!(s.resoudre("/m:f").unwrap(), 2);
    }

    #[test]
    fn identites_derivees() {
        let s = jouet();
        let a = Identite::nouvelle("m", "a");
        let b = Identite::nouvelle("m", "b");
        let c = Identite::nouvelle("m", "c");
        assert_eq!(s.derivees(&a), [b.clone(), c.clone()]);
        assert_eq!(s.derivees(&b), std::slice::from_ref(&c));
        assert!(s.derivees(&c).is_empty());
        assert!(s.derivees(&Identite::nouvelle("m", "z")).is_empty());
        assert!(s.est_derivee(&a, &c));
        assert!(!s.est_derivee(&a, &a));
        assert!(!s.est_derivee(&c, &a));
        assert!(s.identite_existe(&a));
        assert!(!s.identite_existe(&Identite::nouvelle("m", "z")));
    }

    #[test]
    fn instance_identifier_sur_le_schema_jouet() {
        let s = jouet();
        assert!(valider_instance(&s, "/m:c/f").is_ok());
        assert!(valider_instance(&s, "/m:c[x='1']/f").is_ok());
        assert!(valider_instance(&s, "/m:c/n:h").is_ok());
        assert!(valider_instance(&s, "/m:c/f[1]").is_ok());
        assert!(valider_instance(&s, "/m:c/h").is_err());
        assert!(valider_instance(&s, "/c/f").is_err());
        assert!(valider_instance(&s, "m:c").is_err());
        assert!(valider_instance(&s, "/").is_err());
        assert!(valider_instance(&s, "/m:c/").is_err());
        assert!(valider_instance(&s, "/m:c/inconnu").is_err());
        assert!(valider_instance(&s, "/m:c[").is_err());
        assert!(valider_instance(&s, "/m:c f").is_err());
    }
}
