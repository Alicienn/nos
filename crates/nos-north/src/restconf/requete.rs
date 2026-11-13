//! Paramètres de requête RESTCONF (contrat de WP402, J4) : `content`, `depth`, `fields`, `exclude`,
//! `with-defaults`, `insert`, `point` (RFC 8040 §4.8 ; `exclude` est l'extension de NSO,
//! `NSO-NB-RCPARAM-06`). Le paramètre `params` de NSO est reporté à J6.
//!
//! Lecteur **pur** (aucun cœur, aucun réseau) : [`analyser`] est appelée par `donnees` et se fuzze
//! seule. Corps : WP413.
//!
//! ```no_run
//! use nos_north::restconf::requete::{analyser, GenreCible, MethodeHttp};
//!
//! # fn exemple() -> Result<(), nos_north::erreurs::ErreurNord> {
//! let p = analyser("depth=2&content=config", MethodeHttp::Get, GenreCible::Donnees)?;
//! assert!(p.profondeur.is_some());
//! # Ok(()) }
//! ```

use nos_data::chemin::CheminDonnees;
use nos_data::defauts::ModeDefauts;

use crate::erreurs::{ErreurNord, EtiquetteErreur, TypeErreur};

const TAILLE_REQUETE_MAX: usize = 8 * 1024;
const PROFONDEUR_CHAMPS_MAX: usize = 64;
const NOMBRE_SELECTEURS_MAX: usize = 1024;

/// Méthode HTTP d'une requête RESTCONF.
///
/// ```
/// use nos_north::restconf::requete::MethodeHttp;
///
/// assert_eq!(MethodeHttp::depuis_texte("PATCH"), Some(MethodeHttp::Patch));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MethodeHttp {
    /// `GET`.
    Get,
    /// `HEAD`.
    Head,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `PATCH` (fusion de données en texte simple, RFC 8040 §4.6.1).
    Patch,
    /// `DELETE`.
    Delete,
    /// `OPTIONS`.
    Options,
}

impl MethodeHttp {
    /// Lit le nom d'une méthode (majuscules exactes). `None` pour toute autre. Fonction écrite.
    ///
    /// ```
    /// use nos_north::restconf::requete::MethodeHttp;
    ///
    /// assert_eq!(MethodeHttp::depuis_texte("GET"), Some(MethodeHttp::Get));
    /// assert_eq!(MethodeHttp::depuis_texte("get"), None);
    /// ```
    pub fn depuis_texte(texte: &str) -> Option<MethodeHttp> {
        match texte {
            "GET" => Some(MethodeHttp::Get),
            "HEAD" => Some(MethodeHttp::Head),
            "POST" => Some(MethodeHttp::Post),
            "PUT" => Some(MethodeHttp::Put),
            "PATCH" => Some(MethodeHttp::Patch),
            "DELETE" => Some(MethodeHttp::Delete),
            "OPTIONS" => Some(MethodeHttp::Options),
            _ => None,
        }
    }
}

/// Genre de la ressource visée : les paramètres permis en dépendent.
///
/// ```
/// use nos_north::restconf::requete::GenreCible;
///
/// assert_ne!(GenreCible::Donnees, GenreCible::Operation);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenreCible {
    /// Le datastore ou un nœud de données (`/restconf/data/...`).
    Donnees,
    /// Une RPC ou une action (`POST`).
    Operation,
    /// La découverte et le monitoring (aucun paramètre sauf `depth`, `fields`).
    Decouverte,
}

/// Valeur de `content`.
///
/// ```
/// use nos_north::restconf::requete::Contenu;
///
/// assert_eq!(Contenu::default(), Contenu::Tout);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Contenu {
    /// `config` : données de configuration seulement.
    Config,
    /// `nonconfig` : données d'état seulement.
    NonConfig,
    /// `all` : les deux (défaut).
    #[default]
    Tout,
}

/// Position d'une insertion (`insert`, `point`) dans une liste ou une liste de feuilles ordonnée par
/// l'utilisateur (RFC 8040 §4.8.5).
///
/// ```
/// use nos_north::restconf::requete::PositionInsertion;
///
/// assert_eq!(PositionInsertion::Premier, PositionInsertion::Premier);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PositionInsertion {
    /// `first`.
    Premier,
    /// `last` (défaut).
    Dernier,
    /// `before`, avec `point`.
    Avant(CheminDonnees),
    /// `after`, avec `point`.
    Apres(CheminDonnees),
}

/// Un sélecteur de `fields` ou `exclude` : un chemin de noms séparés par `/`, suivi de sous-sélecteurs
/// entre parenthèses séparés par `;` (`a/b(c;d/e)`).
///
/// ```
/// use nos_north::restconf::requete::ElementChamps;
///
/// let e = ElementChamps { chemin: vec!["interface".to_owned()], sous: Vec::new() };
/// assert_eq!(e.chemin.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementChamps {
    /// Noms (avec préfixe de module éventuel) du chemin.
    pub chemin: Vec<String>,
    /// Sous-sélecteurs.
    pub sous: Vec<ElementChamps>,
}

/// Les paramètres reconnus d'une requête, dans une forme décodée.
///
/// ```
/// use nos_north::restconf::requete::ParametresRequete;
///
/// let p = ParametresRequete::default();
/// assert!(p.champs.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParametresRequete {
    /// `content`.
    pub contenu: Contenu,
    /// `depth` : `None` pour `unbounded` ou absent ; sinon 1 à 65 535.
    pub profondeur: Option<u16>,
    /// `fields` : ne garder que ces nœuds.
    pub champs: Option<Vec<ElementChamps>>,
    /// `exclude` (NSO) : retirer ces nœuds. Même syntaxe que `fields`.
    pub exclure: Option<Vec<ElementChamps>>,
    /// `with-defaults` : `None` si absent (le mode de base `explicit` s'applique).
    pub avec_defauts: Option<ModeDefauts>,
    /// `insert` (et `point`).
    pub insertion: Option<PositionInsertion>,
}

/// Décode la partie requête d'un URI (après `?`, sans le `?`), selon la méthode et le genre de
/// ressource.
///
/// Règles : un paramètre inconnu, répété, ou non permis pour cette méthode / ce genre, une valeur
/// hors domaine, un `point` sans `insert` ou un `insert` `before` / `after` sans `point` donnent
/// `Protocole` (`invalid-value`, `400`, `RFC8040-4.8`). `exclude` et `fields` ensemble sont refusés.
/// `filter` et `start-time` (flux d'événements) sont **refusés** en `400` avant J7. Les ressources de
/// découverte (`GenreCible::Decouverte`) n'acceptent que `depth` et `fields`.
/// Les valeurs sont décodées en pourcentage (UTF-8). Aucune entrée ne fait paniquer le lecteur.
///
/// # Erreurs
///
/// [`ErreurNord::Protocole`] comme ci-dessus.
///
/// ```no_run
/// use nos_north::restconf::requete::{analyser, GenreCible, MethodeHttp};
///
/// # fn exemple() -> Result<(), nos_north::erreurs::ErreurNord> {
/// let p = analyser("fields=name;mtu", MethodeHttp::Get, GenreCible::Donnees)?;
/// assert!(p.champs.is_some());
/// # Ok(()) }
/// ```
pub fn analyser(
    requete: &str,
    methode: MethodeHttp,
    genre: GenreCible,
) -> Result<ParametresRequete, ErreurNord> {
    if requete.len() > TAILLE_REQUETE_MAX {
        return Err(erreur("la chaîne de requête dépasse 8 Kio"));
    }
    let mut resultat = ParametresRequete::default();
    let mut vus = std::collections::HashSet::new();
    let mut insertion: Option<PositionInsertion> = None;
    let mut point: Option<String> = None;
    if requete.is_empty() {
        return Ok(resultat);
    }
    for paire in requete.split('&') {
        let Some((nom_encode, valeur_encode)) = paire.split_once('=') else {
            return Err(erreur("paramètre sans signe égal"));
        };
        if nom_encode.is_empty() || paire.is_empty() {
            return Err(erreur("nom de paramètre vide"));
        }
        let nom = decoder_pct(nom_encode)?;
        let valeur = decoder_pct(valeur_encode)?;
        if !vus.insert(nom.clone()) {
            return Err(erreur("paramètre répété"));
        }
        match nom.as_str() {
            "content" if autorise_lecture(methode, genre) && genre == GenreCible::Donnees => {
                resultat.contenu = match valeur.as_str() {
                    "config" => Contenu::Config,
                    "nonconfig" => Contenu::NonConfig,
                    "all" => Contenu::Tout,
                    _ => return Err(erreur("valeur de content inconnue")),
                };
            }
            "depth" if autorise_lecture(methode, genre) => {
                resultat.profondeur =
                    match valeur.as_str() {
                        "unbounded" => None,
                        _ => {
                            Some(valeur.parse::<u16>().ok().filter(|n| *n != 0).ok_or_else(
                                || erreur("depth doit être compris entre 1 et 65535"),
                            )?)
                        }
                    };
            }
            "fields" if autorise_lecture(methode, genre) => {
                resultat.champs = Some(AnalyserChamps::nouveau(&valeur, false)?.analyser()?);
            }
            "exclude" if autorise_lecture(methode, genre) && genre == GenreCible::Donnees => {
                resultat.exclure = Some(AnalyserChamps::nouveau(&valeur, true)?.analyser()?);
            }
            "with-defaults" if autorise_lecture(methode, genre) && genre == GenreCible::Donnees => {
                resultat.avec_defauts = Some(
                    ModeDefauts::depuis_parametre(&valeur)
                        .ok_or_else(|| erreur("valeur de with-defaults inconnue"))?,
                );
            }
            "insert" if autorise_ecriture(methode, genre) => {
                insertion = Some(match valeur.as_str() {
                    "first" => PositionInsertion::Premier,
                    "last" => PositionInsertion::Dernier,
                    "before" | "after" => {
                        // Le point est remplacé par son chemin résolu après l'analyse des paires.
                        if valeur == "before" {
                            PositionInsertion::Avant(CheminDonnees::racine())
                        } else {
                            PositionInsertion::Apres(CheminDonnees::racine())
                        }
                    }
                    _ => return Err(erreur("insert doit valoir first, last, before ou after")),
                });
            }
            "point" if autorise_ecriture(methode, genre) => point = Some(valeur),
            _ => return Err(erreur("paramètre inconnu ou interdit pour cette ressource")),
        }
    }
    if resultat.champs.is_some() && resultat.exclure.is_some() {
        return Err(erreur("fields et exclude ne peuvent pas être combinés"));
    }
    match (insertion.take(), point) {
        (Some(PositionInsertion::Avant(_)), Some(point)) => {
            insertion = Some(PositionInsertion::Avant(analyser_point(&point)?))
        }
        (Some(PositionInsertion::Apres(_)), Some(point)) => {
            insertion = Some(PositionInsertion::Apres(analyser_point(&point)?))
        }
        (Some(PositionInsertion::Avant(_) | PositionInsertion::Apres(_)), None) => {
            return Err(erreur("insert before ou after exige point"));
        }
        (Some(PositionInsertion::Premier | PositionInsertion::Dernier), Some(_))
        | (None, Some(_)) => return Err(erreur("point exige insert before ou after")),
        (position, None) => insertion = position,
    }
    resultat.insertion = insertion;
    Ok(resultat)
}

fn erreur(message: &str) -> ErreurNord {
    ErreurNord::Protocole {
        type_erreur: TypeErreur::Protocol,
        etiquette: EtiquetteErreur::InvalidValue,
        chemin: None,
        message: message.to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

fn autorise_lecture(methode: MethodeHttp, genre: GenreCible) -> bool {
    matches!(methode, MethodeHttp::Get | MethodeHttp::Head)
        && matches!(genre, GenreCible::Donnees | GenreCible::Decouverte)
}

fn autorise_ecriture(methode: MethodeHttp, genre: GenreCible) -> bool {
    matches!(methode, MethodeHttp::Post | MethodeHttp::Put) && genre == GenreCible::Donnees
}

fn decoder_pct(texte: &str) -> Result<String, ErreurNord> {
    let octets = texte.as_bytes();
    let mut decoded = Vec::with_capacity(octets.len());
    let mut i = 0;
    while i < octets.len() {
        if octets[i] == b'%' {
            let Some(hex) = octets.get(i + 1..i + 3) else {
                return Err(erreur("séquence %xx incomplète"));
            };
            let Some(haut) = chiffre_hex(hex[0]) else {
                return Err(erreur("séquence %xx invalide"));
            };
            let Some(bas) = chiffre_hex(hex[1]) else {
                return Err(erreur("séquence %xx invalide"));
            };
            decoded.push((haut << 4) | bas);
            i += 3;
        } else {
            decoded.push(octets[i]);
            i += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| erreur("valeur codée qui n'est pas en UTF-8"))
}

fn chiffre_hex(octet: u8) -> Option<u8> {
    match octet {
        b'0'..=b'9' => Some(octet - b'0'),
        b'a'..=b'f' => Some(octet - b'a' + 10),
        b'A'..=b'F' => Some(octet - b'A' + 10),
        _ => None,
    }
}

fn analyser_point(point: &str) -> Result<CheminDonnees, ErreurNord> {
    let chemin = point
        .strip_prefix("/restconf/data")
        .ok_or_else(|| erreur("point doit désigner une ressource /restconf/data"))?;
    if chemin.is_empty() {
        return Err(erreur("point ne désigne pas une entrée"));
    }
    let converti = chemin
        .split('/')
        .map(|segment| {
            segment.split_once('=').map_or_else(
                || segment.to_owned(),
                |(nom, valeur)| format!("{nom}[.={}]", citer_valeur_point(valeur)),
            )
        })
        .collect::<Vec<_>>()
        .join("/");
    CheminDonnees::analyser(&converti).map_err(|_| erreur("syntaxe du point invalide"))
}

fn citer_valeur_point(valeur: &str) -> String {
    if valeur.contains('\'') {
        let echappe = valeur.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{echappe}\"")
    } else {
        format!("'{valeur}'")
    }
}

struct AnalyserChamps<'a> {
    octets: &'a [u8],
    position: usize,
    compte: usize,
    joker: bool,
}

impl<'a> AnalyserChamps<'a> {
    fn nouveau(texte: &'a str, joker: bool) -> Result<Self, ErreurNord> {
        if texte.is_empty() {
            return Err(erreur("sélecteur fields/exclude vide"));
        }
        Ok(Self {
            octets: texte.as_bytes(),
            position: 0,
            compte: 0,
            joker,
        })
    }

    fn analyser(mut self) -> Result<Vec<ElementChamps>, ErreurNord> {
        let resultat = self.liste(0, false)?;
        if self.position != self.octets.len() {
            return Err(erreur("caractère inattendu dans fields/exclude"));
        }
        Ok(resultat)
    }

    fn liste(
        &mut self,
        profondeur: usize,
        imbriquee: bool,
    ) -> Result<Vec<ElementChamps>, ErreurNord> {
        if profondeur > PROFONDEUR_CHAMPS_MAX {
            return Err(erreur("imbrication fields/exclude trop profonde"));
        }
        let mut elements = Vec::new();
        loop {
            self.compte += 1;
            if self.compte > NOMBRE_SELECTEURS_MAX {
                return Err(erreur("trop de sélecteurs fields/exclude"));
            }
            let chemin = self.chemin_nom()?;
            let mut sous = Vec::new();
            if self.octets.get(self.position) == Some(&b'(') {
                self.position += 1;
                sous = self.liste(profondeur + 1, true)?;
                if self.octets.get(self.position) != Some(&b')') {
                    return Err(erreur("parenthèses fields/exclude non équilibrées"));
                }
                self.position += 1;
            }
            elements.push(ElementChamps { chemin, sous });
            match self.octets.get(self.position) {
                Some(b';') => {
                    self.position += 1;
                    if self.position >= self.octets.len() || self.octets[self.position] == b')' {
                        return Err(erreur("sélecteur vide dans fields/exclude"));
                    }
                }
                Some(b')') if imbriquee => break,
                None if !imbriquee => break,
                _ => return Err(erreur("séparateur fields/exclude invalide")),
            }
        }
        Ok(elements)
    }

    fn chemin_nom(&mut self) -> Result<Vec<String>, ErreurNord> {
        let mut chemin = Vec::new();
        loop {
            let debut = self.position;
            while self.octets.get(self.position).is_some_and(|c| {
                c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b':')
            }) {
                self.position += 1;
            }
            let nom = &self.octets[debut..self.position];
            if nom.is_empty() && self.joker && self.octets.get(self.position) == Some(&b'*') {
                self.position += 1;
                chemin.push("*".to_owned());
            } else {
                let nom = std::str::from_utf8(nom).map_err(|_| erreur("nom de nœud invalide"))?;
                if !nom_valide(nom) {
                    return Err(erreur("nom de nœud absent ou invalide dans fields/exclude"));
                }
                chemin.push(nom.to_owned());
            }
            if self.octets.get(self.position) != Some(&b'/') {
                break;
            }
            self.position += 1;
        }
        Ok(chemin)
    }
}

fn nom_valide(nom: &str) -> bool {
    let mut pieces = nom.split(':');
    let premier = pieces.next().unwrap_or_default();
    let second = pieces.next();
    if pieces.next().is_some() || second.is_some_and(str::is_empty) || premier.is_empty() {
        return false;
    }
    [Some(premier), second].into_iter().flatten().all(|piece| {
        let mut chars = piece.bytes();
        chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyse_selection_imbriquee_et_decodee() {
        let resultat = analyser(
            "fields=a%2Fb(c;d/e)&depth=%32",
            MethodeHttp::Get,
            GenreCible::Donnees,
        );
        assert!(resultat.is_ok());
        let params = resultat.unwrap_or_default();
        assert_eq!(params.profondeur, Some(2));
        assert_eq!(
            params.champs.as_ref().map(|v| v[0].chemin.clone()),
            Some(vec!["a".to_owned(), "b".to_owned()])
        );
    }

    #[test]
    fn rejette_doublon_et_imbrication_hors_limite() {
        assert!(analyser("depth=1&depth=2", MethodeHttp::Get, GenreCible::Donnees).is_err());
        let texte = format!("fields={}a{}", "a(".repeat(70), ")".repeat(70));
        assert!(analyser(&texte, MethodeHttp::Get, GenreCible::Donnees).is_err());
    }

    #[test]
    fn insertion_simple_et_ordonnee() {
        let premier = analyser("insert=first", MethodeHttp::Post, GenreCible::Donnees);
        assert!(matches!(
            premier,
            Ok(ParametresRequete {
                insertion: Some(PositionInsertion::Premier),
                ..
            })
        ));
        let dernier = analyser("insert=last", MethodeHttp::Put, GenreCible::Donnees);
        assert!(matches!(
            dernier,
            Ok(ParametresRequete {
                insertion: Some(PositionInsertion::Dernier),
                ..
            })
        ));
        let point = analyser(
            "insert=after&point=/restconf/data/ex-req:top/item=b",
            MethodeHttp::Post,
            GenreCible::Donnees,
        );
        assert!(matches!(
            point,
            Ok(ParametresRequete {
                insertion: Some(PositionInsertion::Apres(_)),
                ..
            })
        ));
    }

    #[test]
    fn point_accepte_cle_composite_et_apostrophe_encodee() {
        let composite = analyser(
            "insert=after&point=/restconf/data/ex-req:top/item=alpha,beta",
            MethodeHttp::Post,
            GenreCible::Donnees,
        );
        let Ok(ParametresRequete {
            insertion: Some(PositionInsertion::Apres(point)),
            ..
        }) = composite
        else {
            panic!("point composite accepté");
        };
        assert!(matches!(
            point.etapes().last().map(|step| &step.predicat),
            Some(nos_data::chemin::Predicat::Valeur(value)) if value == "alpha,beta"
        ));

        let apostrophe = analyser(
            "insert=before&point=/restconf/data/ex-req:top/item=O%27Reilly",
            MethodeHttp::Post,
            GenreCible::Donnees,
        );
        let Ok(ParametresRequete {
            insertion: Some(PositionInsertion::Avant(point)),
            ..
        }) = apostrophe
        else {
            panic!("point avec apostrophe accepté");
        };
        assert!(matches!(
            point.etapes().last().map(|step| &step.predicat),
            Some(nos_data::chemin::Predicat::Valeur(value)) if value == "O'Reilly"
        ));
    }

    #[test]
    fn requete_de_taille_maximale_reste_bornee() {
        let mut requete = String::from("fields=a");
        while requete.len() + 2 <= TAILLE_REQUETE_MAX {
            requete.push_str(";a");
        }
        let debut = std::time::Instant::now();
        let resultat = analyser(&requete, MethodeHttp::Get, GenreCible::Donnees);
        let duree = debut.elapsed();
        assert!(resultat.is_err());
        eprintln!("analyse fields proche de 8 Kio : {duree:?}");
    }
}
