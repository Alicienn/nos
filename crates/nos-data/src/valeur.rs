//! Valeurs typées des feuilles YANG (contrat de WP102).
//!
//! Une [`Valeur`] est toujours **conservée en forme canonique** (RFC 7950 §9.1). `Eq`, `Hash` et
//! `Ord` utilisent cette forme texte : deux membres d'union qui représentent le même texte ne
//! créent donc pas de différence sémantique. L'ordre est lexicographique sur la forme canonique
//! (y compris pour les nombres) et sert au tri des listes « système ». Une `Valeur` n'entre dans un arbre que si elle est conforme au type
//! de la feuille (invariant I1) ; toute vérification passe par `NoeudSchema::canoniser` de M1.
//!
//! # Aller-retour (I14)
//!
//! Pour une union chevauchante, la variante peut changer à la relecture XML : `Chaine("42")` et
//! `Uint8(42)` ont la même identité de comparaison, de hachage et d'ordre, bien que la variante
//! issue de JSON soit conservée et détermine la forme JSON réémise. L'analyse XML choisit toujours
//! le premier membre accepté selon RFC 7950 §9.12 (et le JSON suit RFC 7951 §6.10).
//! `decimal64` (même `mantisse` et même `chiffres`),
//! `identityref` (`module:nom`), `instance-identifier` (voir la limite ci-dessous) et `bits` (ordre
//! des positions). La forme canonique n'est pas nécessairement injective pour les branches d'une
//! union.
//!
//! # Limite : `instance-identifier`
//!
//! `NoeudSchema` ne donne pas accès au `ContexteYang`. `Valeur::depuis_lexical` ne peut donc
//! normaliser un `instance-identifier` (clés dans l'ordre de `key`, valeurs canoniques, toutes les
//! clés présentes) que si le chemin part du **même nœud de premier niveau** que la feuille ; sinon
//! il garde les clés telles que M1 les a vérifiées (modules renseignés à chaque pas, rien de plus).
//! La normalisation complète se fait à l'écriture dans un arbre, qui a le contexte :
//! `ArbreDonnees::definir_texte` normalise, `definir_feuille` et `definir_defaut` refusent
//! (`ValeurInvalide`) une valeur qui n'est pas déjà normalisée. Hors de l'arbre, deux
//! `instance-identifier` équivalents vers un autre nœud de premier niveau peuvent donc être
//! différents pour `==`.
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
use nos_yang::erreurs::ErreurYang;
use nos_yang::schema::{GenreType, NoeudSchema, ValeurCanonique};

use crate::chemin::{CheminDonnees, Etape, resoudre_etapes};
use crate::erreurs::ErreurDonnees;

/// Valeur d'une feuille ou d'une entrée de liste de feuilles, en forme canonique.
///
/// `Eq`, `Hash` et `Ord` comparent la forme canonique texte. Deux branches d'une union
/// chevauchantes, par exemple `Chaine("42")` et `Uint8(42)`, ont ainsi la même identité. L'ordre
/// est lexicographique par octets UTF-8, y compris pour les nombres, et sert au tri des listes
/// « système ».
///
/// ```
/// use nos_data::valeur::Valeur;
///
/// assert!(Valeur::Uint16(9) < Valeur::Uint16(10));
/// assert!(Valeur::Chaine("10".to_owned()) < Valeur::Chaine("9".to_owned()));
/// assert!(Valeur::Int8(100) < Valeur::Uint8(1)); // variantes : ordre de déclaration
/// ```
#[derive(Debug, Clone)]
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
    /// `instance-identifier` : chemin (noms de modules comme préfixes), normalisé par l'arbre à
    /// l'écriture.
    InstanceIdentifier(CheminDonnees),
}

impl PartialEq for Valeur {
    fn eq(&self, autre: &Self) -> bool {
        self.canonique() == autre.canonique()
    }
}

impl Eq for Valeur {}

impl std::hash::Hash for Valeur {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(&self.canonique(), state);
    }
}

impl PartialOrd for Valeur {
    fn partial_cmp(&self, autre: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(autre))
    }
}

impl Ord for Valeur {
    fn cmp(&self, autre: &Self) -> std::cmp::Ordering {
        self.canonique().cmp(&autre.canonique())
    }
}

impl Valeur {
    /// Lit `texte` (forme lexicale **interne** de M1 : `module:nom` pour une `identityref`, noms de
    /// modules dans les `instance-identifier`) avec le type de la feuille `noeud`.
    ///
    /// Passe par `NoeudSchema::canoniser` : aucune règle de type n'est réimplémentée ici. Pour
    /// `InstanceIdentifier`, le texte canonisé est ensuite analysé, puis normalisé **seulement si**
    /// le chemin part du même nœud de premier niveau que la feuille (voir la limite dans la
    /// documentation du module : sinon, clés et valeurs gardées telles que M1 les a vérifiées, et
    /// c'est l'arbre qui normalise à l'écriture).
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
    pub fn depuis_lexical(noeud: NoeudSchema<'_>, texte: &str) -> Result<Valeur, ErreurDonnees> {
        let canonique = noeud
            .canoniser(texte)
            .map_err(|e| convertir_erreur(noeud, texte, e))?;
        Valeur::depuis_canonique(noeud, &canonique)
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
        match self {
            Valeur::Int8(v) => v.to_string(),
            Valeur::Int16(v) => v.to_string(),
            Valeur::Int32(v) => v.to_string(),
            Valeur::Int64(v) => v.to_string(),
            Valeur::Uint8(v) => v.to_string(),
            Valeur::Uint16(v) => v.to_string(),
            Valeur::Uint32(v) => v.to_string(),
            Valeur::Uint64(v) => v.to_string(),
            Valeur::Decimal64 { mantisse, chiffres } => formater_decimal(*mantisse, *chiffres),
            Valeur::Chaine(s) | Valeur::Enumeration(s) => s.clone(),
            Valeur::Booleen(b) => b.to_string(),
            Valeur::Bits(noms) => noms.join(" "),
            Valeur::Binaire(octets) => encoder_base64(octets),
            Valeur::Identityref(identite) => identite.to_string(),
            Valeur::Vide => String::new(),
            Valeur::InstanceIdentifier(chemin) => chemin.to_string(),
        }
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
        match self {
            Valeur::Int8(_) => GenreType::Int8,
            Valeur::Int16(_) => GenreType::Int16,
            Valeur::Int32(_) => GenreType::Int32,
            Valeur::Int64(_) => GenreType::Int64,
            Valeur::Uint8(_) => GenreType::Uint8,
            Valeur::Uint16(_) => GenreType::Uint16,
            Valeur::Uint32(_) => GenreType::Uint32,
            Valeur::Uint64(_) => GenreType::Uint64,
            Valeur::Decimal64 { chiffres, .. } => GenreType::Decimal64 {
                chiffres: *chiffres,
            },
            Valeur::Chaine(_) => GenreType::Chaine,
            Valeur::Booleen(_) => GenreType::Booleen,
            Valeur::Enumeration(_) => GenreType::Enumeration,
            Valeur::Bits(_) => GenreType::Bits,
            Valeur::Binaire(_) => GenreType::Binaire,
            Valeur::Identityref(_) => GenreType::Identityref,
            Valeur::Vide => GenreType::Vide,
            Valeur::InstanceIdentifier(_) => GenreType::InstanceIdentifier,
        }
    }

    /// Vérifie que la valeur est valide pour la feuille `noeud` **et** sous sa forme canonique :
    /// `noeud.canoniser(&self.canonique())` doit réussir, rendre le même texte et la même variante,
    /// sauf pour une `Chaine` d'union préalablement choisie depuis JSON : RFC 7951 choisit la
    /// branche selon la forme JSON, tandis que `depuis_lexical` conserve l'ordre de RFC 7950 §9.12.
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
    pub fn conforme_a(&self, noeud: NoeudSchema<'_>) -> Result<(), ErreurDonnees> {
        let texte = self.canonique();
        if matches!(self, Valeur::Chaine(_))
            && noeud
                .type_feuille()
                .is_some_and(|type_feuille| type_feuille.genre() == GenreType::Union)
            && union_accepte_chaine(noeud, &texte)
        {
            return Ok(());
        }
        let canonique = noeud
            .canoniser(&texte)
            .map_err(|e| convertir_erreur(noeud, &texte, e))?;
        if canonique.texte != texte {
            return Err(invalide(
                noeud,
                &texte,
                format!(
                    "la valeur n'est pas sous sa forme canonique (« {} »)",
                    canonique.texte
                ),
            ));
        }
        let relue = Valeur::depuis_canonique(noeud, &canonique)?;
        if !meme_representation(&relue, self) {
            return Err(invalide(
                noeud,
                &texte,
                format!(
                    "la variante {:?} n'est pas celle du type effectif de la feuille ({:?})",
                    self.genre(),
                    relue.genre()
                ),
            ));
        }
        Ok(())
    }

    /// Construit la valeur à partir du résultat de `NoeudSchema::canoniser` : la variante suit
    /// `ValeurCanonique::genre`, le contenu est lu dans `ValeurCanonique::texte`.
    pub(crate) fn depuis_canonique(
        noeud: NoeudSchema<'_>,
        canonique: &ValeurCanonique,
    ) -> Result<Valeur, ErreurDonnees> {
        let t = canonique.texte.as_str();
        let inattendue = || invalide(noeud, t, "forme canonique inattendue");
        match canonique.genre {
            GenreType::Int8 => t.parse().map(Valeur::Int8).map_err(|_| inattendue()),
            GenreType::Int16 => t.parse().map(Valeur::Int16).map_err(|_| inattendue()),
            GenreType::Int32 => t.parse().map(Valeur::Int32).map_err(|_| inattendue()),
            GenreType::Int64 => t.parse().map(Valeur::Int64).map_err(|_| inattendue()),
            GenreType::Uint8 => t.parse().map(Valeur::Uint8).map_err(|_| inattendue()),
            GenreType::Uint16 => t.parse().map(Valeur::Uint16).map_err(|_| inattendue()),
            GenreType::Uint32 => t.parse().map(Valeur::Uint32).map_err(|_| inattendue()),
            GenreType::Uint64 => t.parse().map(Valeur::Uint64).map_err(|_| inattendue()),
            GenreType::Decimal64 { chiffres } => lire_decimal(t, chiffres)
                .map(|mantisse| Valeur::Decimal64 { mantisse, chiffres })
                .ok_or_else(inattendue),
            GenreType::Chaine => Ok(Valeur::Chaine(t.to_owned())),
            GenreType::Booleen => match t {
                "true" => Ok(Valeur::Booleen(true)),
                "false" => Ok(Valeur::Booleen(false)),
                _ => Err(inattendue()),
            },
            GenreType::Enumeration => Ok(Valeur::Enumeration(t.to_owned())),
            GenreType::Bits => Ok(Valeur::Bits(
                t.split(' ')
                    .filter(|nom| !nom.is_empty())
                    .map(str::to_owned)
                    .collect(),
            )),
            GenreType::Binaire => decoder_base64(t)
                .map(Valeur::Binaire)
                .ok_or_else(inattendue),
            GenreType::Identityref => t
                .split_once(':')
                .map(|(module, nom)| Valeur::Identityref(Identite::nouvelle(module, nom)))
                .ok_or_else(inattendue),
            GenreType::Vide if t.is_empty() => Ok(Valeur::Vide),
            GenreType::InstanceIdentifier => lire_instance(noeud, t),
            GenreType::Vide | GenreType::Leafref | GenreType::Union => Err(inattendue()),
        }
    }
}

/// Compare la variante et ses données exactes, pour les contrôles de validation qui ne doivent pas
/// confondre deux branches d'une union ayant le même texte canonique.
fn meme_representation(gauche: &Valeur, droite: &Valeur) -> bool {
    use Valeur::*;
    match (gauche, droite) {
        (Int8(a), Int8(b)) => a == b,
        (Int16(a), Int16(b)) => a == b,
        (Int32(a), Int32(b)) => a == b,
        (Int64(a), Int64(b)) => a == b,
        (Uint8(a), Uint8(b)) => a == b,
        (Uint16(a), Uint16(b)) => a == b,
        (Uint32(a), Uint32(b)) => a == b,
        (Uint64(a), Uint64(b)) => a == b,
        (
            Decimal64 {
                mantisse: am,
                chiffres: ac,
            },
            Decimal64 {
                mantisse: bm,
                chiffres: bc,
            },
        ) => am == bm && ac == bc,
        (Chaine(a), Chaine(b)) | (Enumeration(a), Enumeration(b)) => a == b,
        (Booleen(a), Booleen(b)) => a == b,
        (Bits(a), Bits(b)) => a == b,
        (Binaire(a), Binaire(b)) => a == b,
        (Identityref(a), Identityref(b)) => a == b,
        (Vide, Vide) => true,
        (InstanceIdentifier(a), InstanceIdentifier(b)) => a == b,
        _ => false,
    }
}

/// Détermine si une branche `string` de l'union accepte la valeur JSON sous forme de chaîne.
/// L'analyse lexicale XML continue d'utiliser `depuis_lexical`, qui suit l'ordre YANG des branches.
fn union_accepte_chaine(noeud: NoeudSchema<'_>, texte: &str) -> bool {
    fn branche_accepte(
        genre: GenreType,
        type_feuille: &nos_yang::schema::TypeFeuille<'_>,
        noeud: NoeudSchema<'_>,
        texte: &str,
    ) -> bool {
        match genre {
            GenreType::Chaine => {
                let Ok(longueur) = i128::try_from(texte.chars().count()) else {
                    return false;
                };
                let longueur_acceptee = type_feuille.longueurs().is_empty()
                    || type_feuille
                        .longueurs()
                        .iter()
                        .any(|p| match (p.min, p.max) {
                            (
                                nos_yang::schema::Borne::Entier(min),
                                nos_yang::schema::Borne::Entier(max),
                            ) => min <= longueur && longueur <= max,
                            _ => false,
                        });
                if !longueur_acceptee {
                    return false;
                }
                // Les motifs sont validés par libyang pendant la canonicalisation normale. Si un
                // autre membre a déjà gagné cette canonicalisation, nous ne pouvons pas conclure
                // qu'un motif de cette branche est satisfait à partir des seules métadonnées.
                type_feuille.motifs().is_empty()
                    || noeud
                        .canoniser(texte)
                        .is_ok_and(|v| v.genre == GenreType::Chaine)
            }
            GenreType::Union => type_feuille
                .membres_union()
                .iter()
                .any(|membre| branche_accepte(membre.genre(), membre, noeud, texte)),
            _ => false,
        }
    }

    let Some(type_feuille) = noeud.type_feuille() else {
        return false;
    };
    if type_feuille.genre() != GenreType::Union {
        return false;
    }
    type_feuille
        .membres_union()
        .iter()
        .any(|membre| branche_accepte(membre.genre(), membre, noeud, texte))
}

/// Chemin de schéma d'un nœud, sous forme de `CheminDonnees` sans prédicat (le `chemin` des erreurs
/// `ValeurInvalide` de `depuis_lexical`).
pub(crate) fn chemin_noeud(noeud: NoeudSchema<'_>) -> CheminDonnees {
    let mut etapes = Vec::new();
    let mut courant = if noeud.genre().est_noeud_de_donnees() {
        Some(noeud)
    } else {
        noeud.parent_donnees()
    };
    while let Some(n) = courant {
        etapes.push(Etape::simple(Some(n.module()), n.nom()));
        courant = n.parent_donnees();
    }
    etapes.reverse();
    CheminDonnees::depuis_etapes(etapes)
}

/// Erreur `ValeurInvalide` d'une feuille du schéma (sans `etiquette_app`, voir le contrat).
pub(crate) fn invalide(
    noeud: NoeudSchema<'_>,
    texte: &str,
    raison: impl Into<String>,
) -> ErreurDonnees {
    ErreurDonnees::ValeurInvalide {
        chemin: chemin_noeud(noeud),
        valeur: texte.to_owned(),
        raison: raison.into(),
        etiquette_app: None,
    }
}

/// Convertit une erreur de M1 : `ValeurInvalide` devient celle de `nos-data`, le reste est enveloppé.
fn convertir_erreur(noeud: NoeudSchema<'_>, texte: &str, erreur: ErreurYang) -> ErreurDonnees {
    match erreur {
        ErreurYang::ValeurInvalide { raison, .. } => invalide(noeud, texte, raison),
        autre => ErreurDonnees::Schema(autre),
    }
}

/// Lit une mantisse dans la forme canonique `[-]entier.décimales` d'un `decimal64`.
fn lire_decimal(texte: &str, chiffres: u8) -> Option<i64> {
    let (negatif, reste) = match texte.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, texte),
    };
    let (entier, fraction) = reste.split_once('.')?;
    let chiffres = usize::from(chiffres);
    let sont_chiffres = |s: &str| s.bytes().all(|c| c.is_ascii_digit());
    if entier.is_empty()
        || fraction.is_empty()
        || fraction.len() > chiffres
        || !sont_chiffres(entier)
        || !sont_chiffres(fraction)
    {
        return None;
    }
    let mut tout = String::with_capacity(entier.len() + chiffres);
    tout.push_str(entier);
    tout.push_str(fraction);
    tout.extend(std::iter::repeat_n('0', chiffres - fraction.len()));
    let absolue: i128 = tout.parse().ok()?;
    i64::try_from(if negatif { -absolue } else { absolue }).ok()
}

/// Forme canonique d'un `decimal64` : au moins un chiffre de chaque côté de la virgule, pas de zéro
/// final superflu.
fn formater_decimal(mantisse: i64, chiffres: u8) -> String {
    let signe = if mantisse < 0 { "-" } else { "" };
    let mut absolue = mantisse.unsigned_abs().to_string();
    let c = usize::from(chiffres);
    if absolue.len() <= c {
        absolue.insert_str(0, &"0".repeat(c + 1 - absolue.len()));
    }
    let (entier, fraction) = absolue.split_at(absolue.len() - c);
    let fraction = fraction.trim_end_matches('0');
    let fraction = if fraction.is_empty() { "0" } else { fraction };
    format!("{signe}{entier}.{fraction}")
}

const ALPHABET_BASE64: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 standard (RFC 4648 §4) avec remplissage.
fn encoder_base64(octets: &[u8]) -> String {
    let mut sortie = String::with_capacity(octets.len().div_ceil(3) * 4);
    for bloc in octets.chunks(3) {
        let mut v: u32 = 0;
        for (i, octet) in bloc.iter().enumerate() {
            v |= u32::from(*octet) << (16 - 8 * i);
        }
        for k in 0..4 {
            if k <= bloc.len() {
                let rang = usize::try_from((v >> (18 - 6 * k)) & 0x3f).unwrap_or(0);
                sortie.push(char::from(
                    ALPHABET_BASE64.get(rang).copied().unwrap_or(b'='),
                ));
            } else {
                sortie.push('=');
            }
        }
    }
    sortie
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

/// Décode du base64 standard avec remplissage (la forme canonique de M1 : sans espace).
fn decoder_base64(texte: &str) -> Option<Vec<u8>> {
    let octets = texte.as_bytes();
    if !octets.len().is_multiple_of(4) {
        return None;
    }
    let nombre_blocs = octets.len() / 4;
    let mut sortie = Vec::with_capacity(nombre_blocs * 3);
    for (i, bloc) in octets.chunks(4).enumerate() {
        let remplissage = bloc.iter().rev().take_while(|&&c| c == b'=').count();
        if remplissage > 2 || (remplissage > 0 && i + 1 != nombre_blocs) {
            return None;
        }
        let utiles = 4 - remplissage;
        let mut v: u32 = 0;
        for (k, &c) in bloc.iter().take(utiles).enumerate() {
            v |= u32::from(valeur_base64(c)?) << (18 - 6 * k);
        }
        for j in 0..utiles - 1 {
            sortie.push(u8::try_from((v >> (16 - 8 * j)) & 0xff).ok()?);
        }
    }
    Some(sortie)
}

/// Nœud de premier niveau qui contient `noeud` (le nœud lui-même s'il est de premier niveau).
fn sommet(noeud: NoeudSchema<'_>) -> NoeudSchema<'_> {
    let mut courant = noeud;
    while let Some(parent) = courant.parent_donnees() {
        courant = parent;
    }
    courant
}

/// Lit un `instance-identifier` canonisé par M1 : analyse puis normalisation (voir
/// `normaliser_instance`).
///
/// Une valeur de clé qui mêle apostrophe et guillemet n'arrive jamais ici : le littéral XPath 1.0 n'a
/// pas d'échappement, M1 la refuse (`ValeurInvalide`), et `conforme_a` la refuse donc aussi.
fn lire_instance(noeud: NoeudSchema<'_>, texte: &str) -> Result<Valeur, ErreurDonnees> {
    let refus = |raison: String| invalide(noeud, texte, raison);
    let chemin = CheminDonnees::analyser(texte).map_err(|e| refus(e.to_string()))?;
    let normalise = normaliser_instance(noeud, chemin).map_err(|e| refus(e.to_string()))?;
    Ok(Valeur::InstanceIdentifier(normalise))
}

/// Normalise le chemin d'un `instance-identifier` (modules à chaque pas, clés dans l'ordre de `key`,
/// valeurs canoniques) **quand il part du même nœud de premier niveau que la feuille**.
///
/// Limite : `NoeudSchema` ne donne pas accès au `ContexteYang`, donc les autres nœuds de premier
/// niveau sont hors d'atteinte. Un chemin qui en désigne un autre est gardé tel que M1 l'a vérifié
/// (nœuds existants), avec le module de chaque pas renseigné : ni l'ordre des clés ni la forme
/// canonique des valeurs ne sont contrôlés (voir la question du rapport de WP112).
fn normaliser_instance(
    noeud: NoeudSchema<'_>,
    chemin: CheminDonnees,
) -> Result<CheminDonnees, ErreurDonnees> {
    let haut = sommet(noeud);
    let concerne = chemin
        .etapes()
        .first()
        .is_some_and(|e| e.module.as_deref() == Some(haut.module()) && e.nom == haut.nom());
    if !concerne {
        return Ok(chemin);
    }
    let racine =
        |module: &str, nom: &str| (module == haut.module() && nom == haut.nom()).then_some(haut);
    let pas = resoudre_etapes(chemin.etapes(), &racine)?;
    Ok(CheminDonnees::depuis_etapes(
        pas.into_iter().map(|p| p.etape).collect(),
    ))
}

/// Schéma partagé par les tests unitaires des trois fichiers (module inventé).
#[cfg(test)]
pub(crate) mod essais {
    use std::sync::{Arc, OnceLock};

    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

    pub(crate) const MODULE: &str = r#"
module t-unite {
  yang-version 1.1; namespace "urn:nos:test:unite"; prefix tu;
  identity base-id; identity enfant-id { base base-id; }
  container racine {
    leaf nom-hote { type string; }
    leaf actif { type boolean; default true; }
    list interface {
      key nom;
      leaf nom { type string; }
      leaf mtu { type uint16 { range "68..9216"; } default 1500; }
      leaf description { type string; }
      leaf poids { type decimal64 { fraction-digits 2; } }
    leaf union-nombre { type union { type uint8; type string; } }
    leaf union-sans-chaine { type union { type uint8; type boolean; } }
      leaf-list groupes { type string; ordered-by user; }
      leaf-list etiquettes { type string; default "e1"; default "e2"; }
      container surveillance { presence "x"; leaf seuil { type uint8; } }
      container compteurs { config false; leaf entrees { type uint64; } }
      choice mode { default acces;
        case acces { leaf vlan { type uint16; default 1; } }
        case tronc { leaf-list vlans { type uint16; } leaf ids { type uint8; } } }
    }
    list voisin { key "adresse vrf"; leaf vrf { type string; } leaf adresse { type uint32; } leaf poids { type uint8; } }
    list regle { key seq; ordered-by user; leaf seq { type uint32; } leaf action { type enumeration { enum accepter; enum refuser; } } }
    list stats { config false; leaf n { type uint8; } }
    anydata donnees;
    leaf ref { type instance-identifier; }
    leaf-list libres { type uint16; }
  }
  container autre {
    leaf cible { type instance-identifier; }
    leaf-list chaines { type string; ordered-by user; }
    list ordonnee { key id; ordered-by user; leaf id { type uint32; } leaf v { type string; } }
    leaf vide { type empty; }
    list paire { key "a b"; leaf a { type uint8; } leaf b { type uint8; } }
    leaf texte { type string; }
  }
  rpc action-x { input { leaf a { type string; } } }
  choice haut { case c1 { leaf h1 { type string; } } case c2 { leaf h2 { type string; } } }
}
"#;

    pub(crate) fn contexte() -> Arc<ContexteYang> {
        static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
        Arc::clone(C.get_or_init(|| {
            let b = ConstructeurContexte::nouveau()
                .ajouter_module_texte(MODULE, FormatSource::Yang)
                .expect("module de test");
            Arc::new(b.compiler().expect("schéma de test"))
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::essais::contexte;
    use super::*;
    use crate::chemin::Predicat;

    fn noeud(chemin: &str) -> NoeudSchema<'static> {
        // Le contexte de test vit pour toute la durée du processus.
        static C: std::sync::OnceLock<&'static nos_yang::contexte::ContexteYang> =
            std::sync::OnceLock::new();
        let ctx = C.get_or_init(|| {
            let partage: &'static std::sync::Arc<nos_yang::contexte::ContexteYang> =
                Box::leak(Box::new(contexte()));
            partage
        });
        ctx.noeud(chemin).expect("nœud de test")
    }

    fn mauvais_texte(genre: GenreType, texte: &str) -> bool {
        let n = noeud("/t-unite:racine/interface/mtu");
        let canon = ValeurCanonique {
            texte: texte.to_owned(),
            genre,
            membre_union: None,
        };
        matches!(
            Valeur::depuis_canonique(n, &canon),
            Err(ErreurDonnees::ValeurInvalide { .. })
        )
    }

    // exigence: RFC7950-9.5.1-MUST-1
    #[test]
    fn base64_vecteurs_rfc4648() {
        let vecteurs: [(&[u8], &str); 7] = [
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (octets, texte) in vecteurs {
            assert_eq!(encoder_base64(octets), texte);
            assert_eq!(decoder_base64(texte), Some(octets.to_vec()));
        }
        let tous: Vec<u8> = (0..=255).collect();
        assert_eq!(decoder_base64(&encoder_base64(&tous)), Some(tous));
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let octets = decoder_base64(alphabet).expect("alphabet complet");
        assert_eq!(encoder_base64(&octets), alphabet);
    }

    // exigence: RFC7950-9.5.1-MUST-1
    #[test]
    fn base64_refus() {
        for texte in [
            "A", "AA", "AAA", "AA=A", "=AAA", "A===", "====", "AA==AAAA", "AA*A", "AAA ", "AA-_",
        ] {
            assert_eq!(decoder_base64(texte), None, "{texte:?}");
        }
        assert_eq!(decoder_base64("AA=="), Some(vec![0]));
        assert_eq!(decoder_base64("AAA="), Some(vec![0, 0]));
    }

    // exigence: RFC7950-9.3.2-MUST-1
    #[test]
    fn decimal_forme_canonique() {
        let cas: [(i64, u8, &str); 11] = [
            (0, 2, "0.0"),
            (5, 2, "0.05"),
            (-5, 2, "-0.05"),
            (700, 2, "7.0"),
            (150, 2, "1.5"),
            (-1234, 2, "-12.34"),
            (10, 1, "1.0"),
            (1, 18, "0.000000000000000001"),
            (1_000_000_000_000_000_000, 18, "1.0"),
            (i64::MIN, 18, "-9.223372036854775808"),
            (i64::MAX, 1, "922337203685477580.7"),
        ];
        for (mantisse, chiffres, attendu) in cas {
            let v = Valeur::Decimal64 { mantisse, chiffres };
            assert_eq!(v.canonique(), attendu);
            assert_eq!(lire_decimal(attendu, chiffres), Some(mantisse), "{attendu}");
        }
        // Zéros finaux acceptés à la lecture, refus des formes non canoniques.
        assert_eq!(lire_decimal("1.50", 3), Some(1500));
        assert_eq!(lire_decimal("1.5", 2), Some(150));
        for texte in [
            "1.", ".5", "1.234", "a.1", "1.a", "-", "1", "", "--1.0", "+1.0",
        ] {
            assert_eq!(lire_decimal(texte, 2), None, "{texte:?}");
        }
        assert_eq!(lire_decimal("92233720368547758.08", 2), None);
        assert_eq!(lire_decimal("-92233720368547758.08", 2), Some(i64::MIN));
        assert_eq!(lire_decimal("-0.05", 2), Some(-5));
    }

    // exigence: RFC7950-9.1-MUST-2
    #[test]
    fn canonique_et_genre_de_chaque_variante() {
        let chemin = CheminDonnees::depuis_etapes(vec![
            Etape::simple(Some("t-unite"), "racine"),
            Etape::nouvelle(
                Some("t-unite"),
                "interface",
                Predicat::Cles(vec![("nom".to_owned(), "a".to_owned())]),
            ),
        ]);
        let cas: Vec<(Valeur, &str, GenreType)> = vec![
            (Valeur::Int8(-8), "-8", GenreType::Int8),
            (Valeur::Int16(-16), "-16", GenreType::Int16),
            (Valeur::Int32(-32), "-32", GenreType::Int32),
            (
                Valeur::Int64(i64::MIN),
                "-9223372036854775808",
                GenreType::Int64,
            ),
            (Valeur::Uint8(8), "8", GenreType::Uint8),
            (Valeur::Uint16(16), "16", GenreType::Uint16),
            (Valeur::Uint32(32), "32", GenreType::Uint32),
            (
                Valeur::Uint64(u64::MAX),
                "18446744073709551615",
                GenreType::Uint64,
            ),
            (
                Valeur::Decimal64 {
                    mantisse: 25,
                    chiffres: 1,
                },
                "2.5",
                GenreType::Decimal64 { chiffres: 1 },
            ),
            (Valeur::Chaine("x y".to_owned()), "x y", GenreType::Chaine),
            (Valeur::Booleen(true), "true", GenreType::Booleen),
            (Valeur::Booleen(false), "false", GenreType::Booleen),
            (
                Valeur::Enumeration("e".to_owned()),
                "e",
                GenreType::Enumeration,
            ),
            (
                Valeur::Bits(vec!["a".to_owned(), "b".to_owned()]),
                "a b",
                GenreType::Bits,
            ),
            (Valeur::Binaire(vec![255, 0]), "/wA=", GenreType::Binaire),
            (
                Valeur::Identityref(Identite::nouvelle("m", "i")),
                "m:i",
                GenreType::Identityref,
            ),
            (Valeur::Vide, "", GenreType::Vide),
            (
                Valeur::InstanceIdentifier(chemin),
                "/t-unite:racine/interface[nom='a']",
                GenreType::InstanceIdentifier,
            ),
        ];
        for (valeur, texte, genre) in cas {
            assert_eq!(valeur.canonique(), texte, "{valeur:?}");
            assert_eq!(valeur.genre(), genre, "{valeur:?}");
        }
    }

    // exigence: RFC7950-9.1-MUST-1
    #[test]
    fn depuis_canonique_refuse_les_formes_inattendues() {
        assert!(mauvais_texte(GenreType::Int8, "x"));
        assert!(mauvais_texte(GenreType::Int8, "128"));
        assert!(mauvais_texte(GenreType::Uint64, "-1"));
        assert!(mauvais_texte(GenreType::Decimal64 { chiffres: 2 }, "1"));
        assert!(mauvais_texte(GenreType::Booleen, "oui"));
        assert!(mauvais_texte(GenreType::Binaire, "***"));
        assert!(mauvais_texte(GenreType::Identityref, "sansmodule"));
        assert!(mauvais_texte(GenreType::Vide, "x"));
        assert!(mauvais_texte(GenreType::Leafref, "x"));
        assert!(mauvais_texte(GenreType::Union, "x"));
        assert!(mauvais_texte(
            GenreType::InstanceIdentifier,
            "pas un chemin"
        ));
        let n = noeud("/t-unite:racine/interface/mtu");
        let ok = |genre, texte: &str| {
            Valeur::depuis_canonique(
                n,
                &ValeurCanonique {
                    texte: texte.to_owned(),
                    genre,
                    membre_union: None,
                },
            )
        };
        assert_eq!(ok(GenreType::Int16, "-5"), Ok(Valeur::Int16(-5)));
        assert_eq!(ok(GenreType::Vide, ""), Ok(Valeur::Vide));
        assert_eq!(ok(GenreType::Booleen, "false"), Ok(Valeur::Booleen(false)));
        assert_eq!(
            ok(GenreType::Identityref, "m:i"),
            Ok(Valeur::Identityref(Identite::nouvelle("m", "i")))
        );
        assert_eq!(ok(GenreType::Bits, ""), Ok(Valeur::Bits(Vec::new())));
        assert_eq!(
            ok(GenreType::Bits, "a b"),
            Ok(Valeur::Bits(vec!["a".to_owned(), "b".to_owned()]))
        );
    }

    // exigence: RFC7950-9.13-MUST-1
    #[test]
    fn noeud_qui_n_est_pas_une_feuille() {
        let conteneur = noeud("/t-unite:racine");
        match Valeur::depuis_lexical(conteneur, "x") {
            Err(ErreurDonnees::ValeurInvalide { chemin, valeur, .. }) => {
                assert_eq!(chemin.to_string(), "/t-unite:racine");
                assert_eq!(valeur, "x");
            }
            autre => panic!("ValeurInvalide attendue, obtenu {autre:?}"),
        }
        assert!(Valeur::Uint8(1).conforme_a(conteneur).is_err());
        // Chemin d'un nœud d'un autre module de premier niveau et d'un nœud sous un choix.
        assert_eq!(
            chemin_noeud(noeud("/t-unite:racine/interface/mtu")).to_string(),
            "/t-unite:racine/interface/mtu"
        );
        assert_eq!(
            chemin_noeud(noeud("/t-unite:h1")).to_string(),
            "/t-unite:h1"
        );
    }

    // exigence: RFC7950-9.13-MUST-1
    #[test]
    fn instance_identifier_normalise_et_refuse() {
        let cible = noeud("/t-unite:racine/ref");
        let lire = |t: &str| Valeur::depuis_lexical(cible, t);
        // Clés remises dans l'ordre de `key`, valeurs canoniques.
        let v = lire("/t-unite:racine/voisin[vrf='r'][adresse='+7']").expect("valide");
        assert_eq!(
            v.canonique(),
            "/t-unite:racine/voisin[adresse='7'][vrf='r']"
        );
        assert_eq!(v.conforme_a(cible), Ok(()));
        // Clé manquante, nom de clé inconnu, clé répétée : refusés.
        for t in [
            "/t-unite:racine/voisin[adresse='7']",
            "/t-unite:racine/voisin[adresse='7'][vrf='r'][x='1']",
            "/t-unite:racine/voisin[adresse='7'][adresse='8'][vrf='r']",
            "/t-unite:racine/voisin[adresse='x'][vrf='r']",
        ] {
            assert!(
                matches!(lire(t), Err(ErreurDonnees::ValeurInvalide { .. })),
                "{t}"
            );
        }
        // Une valeur de clé qui mêle apostrophe et guillemet n'est pas représentable.
        let mixte = "/t-unite:racine/interface[nom=\"a'b\\\"c\"]";
        assert!(matches!(
            lire(mixte),
            Err(ErreurDonnees::ValeurInvalide { .. })
        ));
        let melange = Valeur::InstanceIdentifier(CheminDonnees::depuis_etapes(vec![
            Etape::simple(Some("t-unite"), "racine"),
            Etape::nouvelle(
                Some("t-unite"),
                "interface",
                Predicat::Cles(vec![("nom".to_owned(), "a'b\"c".to_owned())]),
            ),
        ]));
        assert!(matches!(
            melange.conforme_a(cible),
            Err(ErreurDonnees::ValeurInvalide { .. })
        ));
        // Une valeur avec une seule sorte de guillemet reste valide et fait l'aller-retour.
        let simple = lire("/t-unite:racine/interface[nom=\"a'b\"]").expect("valide");
        assert_eq!(simple.canonique(), "/t-unite:racine/interface[nom=\"a'b\"]");
        assert_eq!(
            Valeur::depuis_lexical(cible, &simple.canonique()),
            Ok(simple)
        );
        // Mélange dans une liste de feuilles.
        assert!(lire("/t-unite:racine/interface[nom='a']/groupes[.=\"x'y\\\"z\"]").is_err());
        // Chemin qui part d'un autre nœud de premier niveau : gardé tel que M1 l'a vérifié, avec les
        // modules renseignés.
        let autre = lire("/t-unite:autre/ordonnee[id='3']/v").expect("valide");
        assert_eq!(autre.canonique(), "/t-unite:autre/ordonnee[id='3']/v");
        let depuis_autre = noeud("/t-unite:autre/cible");
        let v =
            Valeur::depuis_lexical(depuis_autre, "/t-unite:racine/regle[seq='1']").expect("valide");
        assert_eq!(v.canonique(), "/t-unite:racine/regle[seq='1']");
        // conforme_a refuse un chemin non normalisé.
        let non_normalise = Valeur::InstanceIdentifier(CheminDonnees::depuis_etapes(vec![
            Etape::simple(Some("t-unite"), "racine"),
            Etape::nouvelle(
                Some("t-unite"),
                "voisin",
                Predicat::Cles(vec![
                    ("vrf".to_owned(), "r".to_owned()),
                    ("adresse".to_owned(), "7".to_owned()),
                ]),
            ),
        ]));
        assert!(non_normalise.conforme_a(cible).is_err());
    }

    // exigence: RFC7950-9.1-MUST-1
    #[test]
    fn conforme_a_refuse_forme_non_canonique() {
        let desc = noeud("/t-unite:racine/interface/poids");
        assert!(matches!(
            Valeur::Decimal64 {
                mantisse: 150,
                chiffres: 3
            }
            .conforme_a(desc),
            Err(ErreurDonnees::ValeurInvalide { .. })
        ));
        let mtu = noeud("/t-unite:racine/interface/mtu");
        match Valeur::Uint16(9217).conforme_a(mtu) {
            Err(ErreurDonnees::ValeurInvalide {
                chemin,
                valeur,
                etiquette_app,
                ..
            }) => {
                assert_eq!(chemin.to_string(), "/t-unite:racine/interface/mtu");
                assert_eq!(valeur, "9217");
                assert_eq!(etiquette_app, None);
            }
            autre => panic!("ValeurInvalide attendue, obtenu {autre:?}"),
        }
        match Valeur::Uint32(1500).conforme_a(mtu) {
            Err(ErreurDonnees::ValeurInvalide { raison, .. }) => {
                assert!(
                    raison.contains("Uint32") && raison.contains("Uint16"),
                    "{raison}"
                );
            }
            autre => panic!("ValeurInvalide attendue, obtenu {autre:?}"),
        }
    }

    // exigence: RFC7951-6.10-MUST-1
    #[test]
    fn union_json_preserve_la_branche_string_sans_changer_l_ordre_xml() {
        let union = noeud("/t-unite:racine/interface/union-nombre");
        let chaine = Valeur::Chaine("42".to_owned());
        assert_eq!(chaine.conforme_a(union), Ok(()));
        assert_eq!(chaine, Valeur::Chaine("42".to_owned()));
        assert_eq!(Valeur::Uint8(42).conforme_a(union), Ok(()));
        assert_eq!(Valeur::depuis_lexical(union, "42"), Ok(Valeur::Uint8(42)));
        let texte = Valeur::Chaine("abc".to_owned());
        assert_eq!(texte.conforme_a(union), Ok(()));
        assert_eq!(texte, Valeur::Chaine("abc".to_owned()));

        let sans_chaine = noeud("/t-unite:racine/interface/union-sans-chaine");
        assert!(
            Valeur::Chaine("42".to_owned())
                .conforme_a(sans_chaine)
                .is_err()
        );
    }

    #[test]
    fn branches_union_de_meme_texte_ont_meme_egalite_ordre_et_hachage() {
        use std::hash::{Hash, Hasher};

        let chaine = Valeur::Chaine("42".to_owned());
        let nombre = Valeur::Uint8(42);
        let mut hash_chaine = std::collections::hash_map::DefaultHasher::new();
        let mut hash_nombre = std::collections::hash_map::DefaultHasher::new();
        chaine.hash(&mut hash_chaine);
        nombre.hash(&mut hash_nombre);

        assert_eq!(chaine, nombre);
        assert_eq!(chaine.cmp(&nombre), std::cmp::Ordering::Equal);
        assert_eq!(hash_chaine.finish(), hash_nombre.finish());
    }
}
