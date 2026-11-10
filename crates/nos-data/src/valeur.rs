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
use nos_yang::erreurs::ErreurYang;
use nos_yang::schema::{GenreType, NoeudSchema, ValeurCanonique};

use crate::chemin::{CheminDonnees, Etape, Predicat, resoudre_etapes};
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
    pub fn conforme_a(&self, noeud: NoeudSchema<'_>) -> Result<(), ErreurDonnees> {
        let texte = self.canonique();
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
        if relue != *self {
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

/// Lit un `instance-identifier` canonisé par M1 : analyse, normalisation (voir `normaliser_instance`)
/// et refus des valeurs de clé qui mêlent apostrophe et guillemet.
fn lire_instance(noeud: NoeudSchema<'_>, texte: &str) -> Result<Valeur, ErreurDonnees> {
    let refus = |raison: String| invalide(noeud, texte, raison);
    let chemin = CheminDonnees::analyser(texte).map_err(|e| refus(e.to_string()))?;
    let normalise = normaliser_instance(noeud, chemin).map_err(|e| refus(e.to_string()))?;
    let melange = normalise.etapes().iter().any(|e| match &e.predicat {
        Predicat::Aucun => false,
        Predicat::Valeur(v) => mele_les_guillemets(v),
        Predicat::Cles(cles) => cles.iter().any(|(_, v)| mele_les_guillemets(v)),
    });
    if melange {
        return Err(refus(
            "une valeur de clé mêle apostrophe et guillemet (non représentable en XML)".to_owned(),
        ));
    }
    Ok(Valeur::InstanceIdentifier(normalise))
}

fn mele_les_guillemets(v: &str) -> bool {
    v.contains('\'') && v.contains('"')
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
