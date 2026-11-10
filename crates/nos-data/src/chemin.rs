//! Chemins d'instance dans l'arbre de données (contrat de WP102).
//!
//! Un [`CheminDonnees`] désigne une **instance** (un nœud précis de l'arbre) : une suite d'[`Etape`]s
//! depuis la racine, avec les valeurs des clés des listes (RFC 7950 §9.13).
//!
//! # Forme texte
//!
//! `/module:noeud/liste[cle='v']/feuille`
//!
//! - les préfixes sont des **noms de modules** (pas des préfixes XML) ;
//! - le premier pas porte toujours son module ; les suivants ne le portent que si le module change ;
//! - un pas sans préfixe hérite du module du pas précédent ;
//! - une liste avec plusieurs clés : `[k1='a'][k2='b']`, dans l'ordre de `key` ;
//! - une entrée de liste de feuilles : `[.='v']` ;
//! - la valeur est entre apostrophes ; si elle contient une apostrophe, entre guillemets avec `\\`
//!   et `\"` comme seules échappes obligatoires (en entrée, `\n` et `\t` sont aussi acceptés) ;
//! - en entrée, des espaces ASCII sont tolérés autour de `=` et à l'intérieur des crochets ; la
//!   sortie n'en contient jamais ;
//! - la racine s'écrit `/`.
//!
//! # Forme normalisée
//!
//! Tout chemin **produit** par la bibliothèque (`VueNoeud::chemin`, `Changement::chemin`,
//! `parcourir`, résultat de [`CheminDonnees::resoudre`]) est normalisé : chaque pas a
//! `module: Some(..)`, les clés d'une liste sont dans l'ordre de `key`, leurs valeurs sont en forme
//! canonique. `Eq`, `Hash` et `Ord` comparent des chemins tels quels : deux chemins équivalents mais
//! non normalisés sont différents.

use std::fmt;
use std::str::FromStr;

use nos_yang::contexte::ContexteYang;
use nos_yang::schema::{GenreNoeud, NoeudSchema};

use crate::erreurs::ErreurDonnees;
use crate::valeur::Valeur;

/// Prédicat d'un pas de chemin.
///
/// L'ordre `Ord` est celui de la déclaration (`Aucun` < `Cles` < `Valeur`), puis celui du contenu :
/// pour `Cles`, les couples sont comparés dans l'ordre du vecteur (donc dans l'ordre de `key`), chaque
/// couple par nom puis par valeur **textuelle**.
///
/// ```
/// use nos_data::chemin::Predicat;
///
/// let p = Predicat::Cles(vec![("id".to_owned(), "1".to_owned())]);
/// assert!(Predicat::Aucun < p);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Predicat {
    /// Pas sans prédicat (conteneur, feuille).
    Aucun,
    /// Entrée de liste : couples `(nom de la clé, valeur canonique)`, dans l'ordre de `key`.
    Cles(Vec<(String, String)>),
    /// Entrée de liste de feuilles : valeur canonique (`[.='v']`).
    Valeur(String),
}

/// Un pas d'un chemin.
///
/// L'ordre `Ord` compare `module` (`None` avant `Some`), puis `nom`, puis `predicat`.
///
/// ```
/// use nos_data::chemin::{Etape, Predicat};
///
/// let e = Etape::nouvelle(Some("ex-reseau"), "interface", Predicat::Cles(vec![("nom".to_owned(), "eth0".to_owned())]));
/// assert_eq!(e.nom, "interface");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Etape {
    /// Nom du module qui définit le nœud ; `None` seulement dans un chemin non normalisé construit
    /// à la main (`resoudre` le renseigne).
    pub module: Option<String>,
    /// Nom local du nœud.
    pub nom: String,
    /// Prédicat du pas.
    pub predicat: Predicat,
}

impl Etape {
    /// Construit un pas.
    ///
    /// ```
    /// use nos_data::chemin::{Etape, Predicat};
    ///
    /// let e = Etape::nouvelle(Some("m"), "n", Predicat::Aucun);
    /// assert_eq!(e.module.as_deref(), Some("m"));
    /// ```
    pub fn nouvelle(module: Option<&str>, nom: &str, predicat: Predicat) -> Etape {
        Etape {
            module: module.map(str::to_owned),
            nom: nom.to_owned(),
            predicat,
        }
    }

    /// Pas sans prédicat.
    ///
    /// ```
    /// use nos_data::chemin::{Etape, Predicat};
    ///
    /// assert_eq!(Etape::simple(Some("m"), "n").predicat, Predicat::Aucun);
    /// ```
    pub fn simple(module: Option<&str>, nom: &str) -> Etape {
        Etape::nouvelle(module, nom, Predicat::Aucun)
    }
}

/// Chemin d'instance : suite de pas depuis la racine. Le chemin vide est la racine (`/`).
///
/// `Eq + Hash + Ord` : ordre pas à pas (voir [`Etape`]). Cet ordre est **textuel** sur les valeurs
/// de clés (`'10'` < `'9'`) ; il ne sert qu'à trier de façon déterministe (`chemins_touches`,
/// rapports). L'ordre des entrées dans l'arbre, lui, est celui de `Valeur`.
///
/// ```no_run
/// use nos_data::chemin::CheminDonnees;
/// # fn main() -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let c = CheminDonnees::analyser("/ex-reseau:reseau/interface[nom='eth0']/mtu")?;
/// assert_eq!(c.profondeur(), 3);
/// assert_eq!(c.to_string(), "/ex-reseau:reseau/interface[nom='eth0']/mtu");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CheminDonnees {
    etapes: Vec<Etape>,
}

impl CheminDonnees {
    /// Le chemin vide : la racine de l'arbre (ce n'est pas un nœud).
    ///
    /// ```
    /// use nos_data::chemin::CheminDonnees;
    ///
    /// assert_eq!(CheminDonnees::racine().profondeur(), 0);
    /// ```
    pub fn racine() -> CheminDonnees {
        CheminDonnees { etapes: Vec::new() }
    }

    /// Construit un chemin à partir de pas, sans aucune vérification.
    ///
    /// ```
    /// use nos_data::chemin::{CheminDonnees, Etape};
    ///
    /// let c = CheminDonnees::depuis_etapes(vec![Etape::simple(Some("m"), "n")]);
    /// assert_eq!(c.profondeur(), 1);
    /// ```
    pub fn depuis_etapes(etapes: Vec<Etape>) -> CheminDonnees {
        CheminDonnees { etapes }
    }

    /// Analyse la forme texte (voir la documentation du module). Ne connaît pas le schéma : aucune
    /// vérification des noms, des clés ni des valeurs.
    ///
    /// Le résultat a `module: Some(..)` à chaque pas (héritage du pas précédent) ; les prédicats
    /// sont gardés tels qu'écrits (ordre et valeurs non normalisés).
    ///
    /// Erreurs : `CheminSyntaxe` (texte vide, pas de `/` initial, premier pas sans préfixe de module,
    /// nom ou prédicat mal formé, guillemet non fermé, prédicat de position `[1]`, caractère après
    /// le dernier pas...).
    ///
    /// ```no_run
    /// use nos_data::chemin::CheminDonnees;
    /// # fn main() -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// let c = CheminDonnees::analyser("/ex-reseau:reseau/regle[id='1']")?;
    /// assert_eq!(c.etapes()[1].module.as_deref(), Some("ex-reseau"));
    /// assert!(CheminDonnees::analyser("reseau").is_err());
    /// # Ok(()) }
    /// ```
    pub fn analyser(texte: &str) -> Result<CheminDonnees, ErreurDonnees> {
        let mut analyseur = Analyseur {
            texte,
            octets: texte.as_bytes(),
            pos: 0,
        };
        analyseur.chemin().map(CheminDonnees::depuis_etapes)
    }

    /// Vérifie le chemin contre le schéma et rend sa **forme normalisée** avec le nœud de schéma du
    /// dernier pas (`NoeudSchema` de la racine : erreur, la racine n'est pas un nœud).
    ///
    /// Règles : un pas sans module (`None`) prend le module du pas précédent (le premier : erreur
    /// `CheminInconnu`) ; chaque nœud doit exister (`CheminInconnu` avec le chemin jusqu'au pas
    /// fautif) ; `Choix` et `Cas` sont transparents ; les nœuds qui ne sont pas des données
    /// (`anydata`, `anyxml`, `rpc`, `action`, `notification`, `input`, `output`) et les listes sans
    /// clé donnent `GenreIncompatible` ; une `Liste` exige **toutes** ses clés (RFC 7950 §9.13) :
    /// `ClesManquantes` (prédicat absent ou incomplet), `PredicatInvalide` (nom inconnu, clé
    /// répétée, prédicat `Valeur`) ; une `ListeFeuilles` exige `Valeur` (`ClesManquantes` avec
    /// `["."]` si absent, `PredicatInvalide` pour `Cles`) ; conteneur et feuille n'acceptent pas de
    /// prédicat (`PredicatInvalide`). Les clés sont remises dans l'ordre de `key` ; leurs valeurs
    /// sont canonisées par `NoeudSchema::canoniser` (`ValeurInvalide`, `chemin` = chemin déjà
    /// normalisé du pas). Idempotent : `resoudre` d'un chemin normalisé le rend inchangé.
    ///
    /// ```no_run
    /// use nos_data::chemin::CheminDonnees;
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// let c = CheminDonnees::analyser("/ex-reseau:reseau/interface[nom='eth0']/mtu")?;
    /// let (normalise, noeud) = c.resoudre(ctx)?;
    /// assert_eq!(noeud.nom(), "mtu");
    /// assert_eq!(normalise.etapes()[2].module.as_deref(), Some("ex-reseau"));
    /// # Ok(()) }
    /// ```
    pub fn resoudre<'c>(
        &self,
        contexte: &'c ContexteYang,
    ) -> Result<(CheminDonnees, NoeudSchema<'c>), ErreurDonnees> {
        let pas = resoudre_depuis_contexte(&self.etapes, contexte)?;
        match pas.last() {
            Some(dernier) => Ok((
                CheminDonnees::depuis_etapes(pas.iter().map(|p| p.etape.clone()).collect()),
                dernier.noeud,
            )),
            None => Err(ErreurDonnees::GenreIncompatible {
                chemin: CheminDonnees::racine(),
                raison: "la racine n'est pas un nœud".to_owned(),
            }),
        }
    }

    /// Les pas, de la racine vers le nœud.
    ///
    /// ```
    /// use nos_data::chemin::CheminDonnees;
    ///
    /// assert!(CheminDonnees::racine().etapes().is_empty());
    /// ```
    pub fn etapes(&self) -> &[Etape] {
        &self.etapes
    }

    /// Nombre de pas.
    ///
    /// ```
    /// use nos_data::chemin::CheminDonnees;
    ///
    /// assert_eq!(CheminDonnees::racine().profondeur(), 0);
    /// ```
    pub fn profondeur(&self) -> usize {
        self.etapes.len()
    }

    /// `true` pour le chemin vide.
    ///
    /// ```
    /// use nos_data::chemin::CheminDonnees;
    ///
    /// assert!(CheminDonnees::racine().est_racine());
    /// ```
    pub fn est_racine(&self) -> bool {
        self.etapes.is_empty()
    }

    /// Le chemin sans son dernier pas ; `None` pour la racine. Le parent d'un chemin d'un pas est la
    /// racine.
    ///
    /// ```
    /// use nos_data::chemin::{CheminDonnees, Etape};
    ///
    /// let c = CheminDonnees::racine().joindre(Etape::simple(Some("m"), "n"));
    /// assert_eq!(c.parent(), Some(CheminDonnees::racine()));
    /// assert_eq!(CheminDonnees::racine().parent(), None);
    /// ```
    pub fn parent(&self) -> Option<CheminDonnees> {
        let (_, reste) = self.etapes.split_last()?;
        Some(CheminDonnees {
            etapes: reste.to_vec(),
        })
    }

    /// Le chemin prolongé d'un pas (sans vérification).
    ///
    /// ```
    /// use nos_data::chemin::{CheminDonnees, Etape};
    ///
    /// let c = CheminDonnees::racine().joindre(Etape::simple(Some("m"), "n"));
    /// assert_eq!(c.profondeur(), 1);
    /// ```
    pub fn joindre(&self, etape: Etape) -> CheminDonnees {
        let mut etapes = self.etapes.clone();
        etapes.push(etape);
        CheminDonnees { etapes }
    }

    /// Dernier pas ; `None` pour la racine.
    ///
    /// ```
    /// use nos_data::chemin::CheminDonnees;
    ///
    /// assert!(CheminDonnees::racine().derniere_etape().is_none());
    /// ```
    pub fn derniere_etape(&self) -> Option<&Etape> {
        self.etapes.last()
    }

    /// `true` si `self` est un préfixe de `autre` au sens des pas (égal compris : un chemin est
    /// préfixe de lui-même ; la racine est préfixe de tout).
    ///
    /// ```
    /// use nos_data::chemin::{CheminDonnees, Etape};
    ///
    /// let a = CheminDonnees::racine().joindre(Etape::simple(Some("m"), "a"));
    /// let b = a.joindre(Etape::simple(None, "b"));
    /// assert!(a.est_prefixe_de(&b));
    /// assert!(!b.est_prefixe_de(&a));
    /// ```
    pub fn est_prefixe_de(&self, autre: &CheminDonnees) -> bool {
        autre.etapes.starts_with(&self.etapes)
    }
}

impl fmt::Display for CheminDonnees {
    /// Forme texte du module : la racine s'écrit `/`. Le module n'est écrit qu'au premier pas et
    /// quand il change d'un pas à l'autre ; un pas dont `module` est `None` est écrit sans préfixe
    /// (l'aller-retour avec `analyser` n'est garanti que pour les chemins normalisés). Les valeurs
    /// des prédicats sont entre apostrophes, ou entre guillemets (avec `\\` et `\"` échappés) si
    /// elles contiennent une apostrophe.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.etapes.is_empty() {
            return f.write_str("/");
        }
        let mut courant: Option<&str> = None;
        for etape in &self.etapes {
            f.write_str("/")?;
            if let Some(module) = etape.module.as_deref()
                && courant != Some(module)
            {
                write!(f, "{module}:")?;
                courant = Some(module);
            }
            f.write_str(&etape.nom)?;
            ecrire_predicat(f, &etape.predicat)?;
        }
        Ok(())
    }
}

impl FromStr for CheminDonnees {
    type Err = ErreurDonnees;

    /// Identique à [`CheminDonnees::analyser`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        CheminDonnees::analyser(s)
    }
}

/// Écrit une valeur de prédicat : entre apostrophes, ou entre guillemets (`\\` et `\"` échappés) si
/// elle contient une apostrophe.
fn ecrire_litteral(sortie: &mut impl fmt::Write, valeur: &str) -> fmt::Result {
    if valeur.contains('\'') {
        sortie.write_char('"')?;
        for c in valeur.chars() {
            if c == '\\' || c == '"' {
                sortie.write_char('\\')?;
            }
            sortie.write_char(c)?;
        }
        sortie.write_char('"')
    } else {
        sortie.write_char('\'')?;
        sortie.write_str(valeur)?;
        sortie.write_char('\'')
    }
}

/// Écrit les crochets d'un prédicat (rien pour `Aucun`).
fn ecrire_predicat(sortie: &mut impl fmt::Write, predicat: &Predicat) -> fmt::Result {
    match predicat {
        Predicat::Aucun => Ok(()),
        Predicat::Valeur(v) => {
            sortie.write_str("[.=")?;
            ecrire_litteral(sortie, v)?;
            sortie.write_char(']')
        }
        Predicat::Cles(cles) => {
            for (nom, valeur) in cles {
                write!(sortie, "[{nom}=")?;
                ecrire_litteral(sortie, valeur)?;
                sortie.write_char(']')?;
            }
            Ok(())
        }
    }
}

/// Forme texte d'un prédicat (`[k='v'][k2='v2']`, `[.='v']`, ou vide pour `Aucun`), la même que
/// celle des chemins.
pub(crate) fn texte_predicat(predicat: &Predicat) -> String {
    let mut texte = String::new();
    // L'écriture dans une `String` n'échoue jamais.
    let _ = ecrire_predicat(&mut texte, predicat);
    texte
}

fn est_debut_identifiant(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn est_suite_identifiant(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')
}

/// `true` si `texte` est un identifiant YANG (`[A-Za-z_][A-Za-z0-9_.-]*`).
fn est_identifiant(texte: &str) -> bool {
    match texte.as_bytes().split_first() {
        Some((premier, suite)) => {
            est_debut_identifiant(*premier) && suite.iter().all(|c| est_suite_identifiant(*c))
        }
        None => false,
    }
}

/// Analyseur de la forme texte (voir la documentation du module).
struct Analyseur<'t> {
    texte: &'t str,
    octets: &'t [u8],
    pos: usize,
}

impl<'t> Analyseur<'t> {
    fn erreur(&self, position: usize, raison: &str) -> ErreurDonnees {
        ErreurDonnees::CheminSyntaxe {
            texte: self.texte.to_owned(),
            position,
            raison: raison.to_owned(),
        }
    }

    fn courant(&self) -> Option<u8> {
        self.octets.get(self.pos).copied()
    }

    fn tranche(&self, debut: usize, fin: usize) -> &'t str {
        self.texte.get(debut..fin).unwrap_or("")
    }

    fn sauter_espaces(&mut self) {
        while self.courant().is_some_and(|c| c.is_ascii_whitespace()) {
            self.pos += 1;
        }
    }

    fn attendre(&mut self, attendu: u8) -> Result<(), ErreurDonnees> {
        if self.courant() == Some(attendu) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.erreur(self.pos, &format!("« {} » attendu", char::from(attendu))))
        }
    }

    fn identifiant(&mut self) -> Result<&'t str, ErreurDonnees> {
        let debut = self.pos;
        if !self.courant().is_some_and(est_debut_identifiant) {
            return Err(self.erreur(debut, "identifiant attendu"));
        }
        while self.courant().is_some_and(est_suite_identifiant) {
            self.pos += 1;
        }
        Ok(self.tranche(debut, self.pos))
    }

    /// `/` seul (la racine) ou `/pas/pas...`.
    fn chemin(&mut self) -> Result<Vec<Etape>, ErreurDonnees> {
        if self.courant() != Some(b'/') {
            return Err(self.erreur(0, "le chemin doit commencer par « / »"));
        }
        self.pos = 1;
        let mut etapes = Vec::new();
        if self.pos == self.octets.len() {
            return Ok(etapes);
        }
        let mut module_courant: Option<String> = None;
        loop {
            etapes.push(self.pas(&mut module_courant)?);
            match self.courant() {
                None => return Ok(etapes),
                Some(b'/') => self.pos += 1,
                Some(_) => return Err(self.erreur(self.pos, "caractère inattendu après un pas")),
            }
        }
    }

    /// `[module:]nom` suivi de zéro ou plusieurs prédicats.
    fn pas(&mut self, module_courant: &mut Option<String>) -> Result<Etape, ErreurDonnees> {
        let debut = self.pos;
        let premier = self.identifiant()?;
        let (module, nom) = if self.courant() == Some(b':') {
            self.pos += 1;
            (Some(premier), self.identifiant()?)
        } else {
            (None, premier)
        };
        let module = match module {
            Some(m) => {
                *module_courant = Some(m.to_owned());
                m.to_owned()
            }
            None => match module_courant {
                Some(m) => m.clone(),
                None => {
                    return Err(self.erreur(debut, "le premier pas doit porter son module"));
                }
            },
        };
        let predicat = self.predicats()?;
        Ok(Etape {
            module: Some(module),
            nom: nom.to_owned(),
            predicat,
        })
    }

    /// Suite de `[cle='v']` (clés d'une liste) ou un seul `[.='v']` (liste de feuilles).
    fn predicats(&mut self) -> Result<Predicat, ErreurDonnees> {
        let mut cles: Vec<(String, String)> = Vec::new();
        let mut valeur: Option<String> = None;
        while self.courant() == Some(b'[') {
            let debut = self.pos;
            self.pos += 1;
            self.sauter_espaces();
            let nom_cle = if self.courant() == Some(b'.') {
                self.pos += 1;
                None
            } else {
                Some(self.nom_de_cle()?)
            };
            self.sauter_espaces();
            self.attendre(b'=')?;
            self.sauter_espaces();
            let litteral = self.litteral()?;
            self.sauter_espaces();
            self.attendre(b']')?;
            match nom_cle {
                None if valeur.is_none() && cles.is_empty() => valeur = Some(litteral),
                Some(nom) if valeur.is_none() => cles.push((nom.to_owned(), litteral)),
                _ => {
                    return Err(self.erreur(
                        debut,
                        "prédicats incompatibles (« . » ne se combine ni avec une clé ni avec lui-même)",
                    ));
                }
            }
        }
        Ok(match valeur {
            Some(v) => Predicat::Valeur(v),
            None if cles.is_empty() => Predicat::Aucun,
            None => Predicat::Cles(cles),
        })
    }

    /// Nom d'une clé, avec un préfixe de module facultatif (RFC 7950 §9.13), ignoré : les clés sont
    /// désignées par leur nom local.
    fn nom_de_cle(&mut self) -> Result<&'t str, ErreurDonnees> {
        let premier = self.identifiant()?;
        if self.courant() == Some(b':') {
            self.pos += 1;
            self.identifiant()
        } else {
            Ok(premier)
        }
    }

    /// Valeur entre apostrophes (sans échappement) ou entre guillemets (`\\`, `\"`, `\n`, `\t`).
    fn litteral(&mut self) -> Result<String, ErreurDonnees> {
        let debut = self.pos + 1;
        match self.courant() {
            Some(b'\'') => {
                let reste = self.texte.get(debut..).unwrap_or("");
                match reste.find('\'') {
                    Some(longueur) => {
                        self.pos = debut + longueur + 1;
                        Ok(reste.get(..longueur).unwrap_or("").to_owned())
                    }
                    None => Err(self.erreur(self.octets.len(), "apostrophe fermante manquante")),
                }
            }
            Some(b'"') => {
                let mut valeur = String::new();
                let mut caracteres = self.texte.get(debut..).unwrap_or("").char_indices();
                while let Some((i, c)) = caracteres.next() {
                    match c {
                        '"' => {
                            self.pos = debut + i + 1;
                            return Ok(valeur);
                        }
                        '\\' => match caracteres.next() {
                            Some((_, '\\')) => valeur.push('\\'),
                            Some((_, '"')) => valeur.push('"'),
                            Some((_, 'n')) => valeur.push('\n'),
                            Some((_, 't')) => valeur.push('\t'),
                            Some((j, _)) => {
                                return Err(self.erreur(debut + j, "échappement inconnu"));
                            }
                            None => break,
                        },
                        autre => valeur.push(autre),
                    }
                }
                Err(self.erreur(self.octets.len(), "guillemet fermant manquant"))
            }
            _ => Err(self.erreur(
                self.pos,
                "valeur entre apostrophes ou entre guillemets attendue",
            )),
        }
    }
}

/// Un pas résolu contre le schéma : le nœud, le pas normalisé et les valeurs d'identification
/// (valeurs des clés dans l'ordre de `key` pour une entrée de liste, valeur de l'entrée pour une
/// liste de feuilles, vide sinon).
pub(crate) struct PasResolu<'c> {
    pub(crate) noeud: NoeudSchema<'c>,
    pub(crate) etape: Etape,
    pub(crate) cles: Vec<Valeur>,
}

/// Résout les pas contre le schéma du contexte (le premier pas est cherché par `ContexteYang::noeud`).
pub(crate) fn resoudre_depuis_contexte<'c>(
    etapes: &[Etape],
    contexte: &'c ContexteYang,
) -> Result<Vec<PasResolu<'c>>, ErreurDonnees> {
    let racine = |module: &str, nom: &str| contexte.noeud(&format!("/{module}:{nom}")).ok();
    resoudre_etapes(etapes, &racine)
}

/// Résout les pas ; `racine` retrouve un nœud de premier niveau par (module, nom).
pub(crate) fn resoudre_etapes<'c>(
    etapes: &[Etape],
    racine: &dyn Fn(&str, &str) -> Option<NoeudSchema<'c>>,
) -> Result<Vec<PasResolu<'c>>, ErreurDonnees> {
    let mut resolus: Vec<PasResolu<'c>> = Vec::with_capacity(etapes.len());
    for etape in etapes {
        let parent = resolus.last().map(|p| p.noeud);
        let pas = {
            let prefixe = || {
                resolus
                    .iter()
                    .map(|p| p.etape.clone())
                    .collect::<Vec<Etape>>()
            };
            resoudre_pas(parent, etape, racine, &prefixe)?
        };
        resolus.push(pas);
    }
    Ok(resolus)
}

/// Chemin d'erreur : les pas déjà normalisés puis le pas fautif tel qu'écrit (module renseigné).
fn chemin_d_erreur(
    prefixe: &dyn Fn() -> Vec<Etape>,
    module: Option<&str>,
    etape: &Etape,
    predicat: Predicat,
) -> CheminDonnees {
    let mut etapes = prefixe();
    etapes.push(Etape {
        module: module.map(str::to_owned),
        nom: etape.nom.clone(),
        predicat,
    });
    CheminDonnees::depuis_etapes(etapes)
}

/// Résout un pas sous `parent` (`None` : premier niveau). Ordre des contrôles : nœud, genre,
/// prédicat, valeurs (voir `CheminDonnees::resoudre`).
pub(crate) fn resoudre_pas<'c>(
    parent: Option<NoeudSchema<'c>>,
    etape: &Etape,
    racine: &dyn Fn(&str, &str) -> Option<NoeudSchema<'c>>,
    prefixe: &dyn Fn() -> Vec<Etape>,
) -> Result<PasResolu<'c>, ErreurDonnees> {
    let module = etape
        .module
        .as_deref()
        .or_else(|| parent.map(|p| p.module()));
    let inconnu = || ErreurDonnees::CheminInconnu {
        chemin: chemin_d_erreur(prefixe, module, etape, etape.predicat.clone()),
    };
    let module = module.ok_or_else(inconnu)?;
    if !est_identifiant(module) || !est_identifiant(&etape.nom) {
        return Err(inconnu());
    }
    let noeud = match parent {
        Some(p) => p.enfant(Some(module), &etape.nom),
        None => racine(module, &etape.nom),
    }
    .ok_or_else(inconnu)?;
    let ecrit = || chemin_d_erreur(prefixe, Some(module), etape, etape.predicat.clone());
    let predicat_invalide = |raison: String| ErreurDonnees::PredicatInvalide {
        chemin: ecrit(),
        raison,
    };
    let (predicat, cles) = match noeud.genre() {
        GenreNoeud::Conteneur { .. } | GenreNoeud::Feuille => {
            if etape.predicat != Predicat::Aucun {
                return Err(predicat_invalide(format!(
                    "« {} » n'accepte aucun prédicat",
                    etape.nom
                )));
            }
            (Predicat::Aucun, Vec::new())
        }
        GenreNoeud::ListeFeuilles => resoudre_liste_de_feuilles(noeud, etape, &ecrit)?,
        GenreNoeud::Liste => resoudre_liste(noeud, etape, module, prefixe, &ecrit)?,
        GenreNoeud::Choix | GenreNoeud::Cas => return Err(inconnu()),
        GenreNoeud::Anydata
        | GenreNoeud::Anyxml
        | GenreNoeud::Rpc
        | GenreNoeud::Action
        | GenreNoeud::Notification
        | GenreNoeud::Entree
        | GenreNoeud::Sortie => {
            return Err(ErreurDonnees::GenreIncompatible {
                chemin: ecrit(),
                raison: format!("« {} » n'est pas une donnée représentable", etape.nom),
            });
        }
    };
    Ok(PasResolu {
        noeud,
        etape: Etape {
            module: Some(noeud.module().to_owned()),
            nom: etape.nom.clone(),
            predicat,
        },
        cles,
    })
}

/// Remplace le chemin d'une `ValeurInvalide` de `Valeur::depuis_lexical` par `chemin`.
pub(crate) fn avec_chemin(erreur: ErreurDonnees, chemin: CheminDonnees) -> ErreurDonnees {
    match erreur {
        ErreurDonnees::ValeurInvalide {
            valeur,
            raison,
            etiquette_app,
            ..
        } => ErreurDonnees::ValeurInvalide {
            chemin,
            valeur,
            raison,
            etiquette_app,
        },
        autre => autre,
    }
}

fn resoudre_liste_de_feuilles(
    noeud: NoeudSchema<'_>,
    etape: &Etape,
    ecrit: &dyn Fn() -> CheminDonnees,
) -> Result<(Predicat, Vec<Valeur>), ErreurDonnees> {
    match &etape.predicat {
        Predicat::Aucun => Err(ErreurDonnees::ClesManquantes {
            chemin: ecrit(),
            cles: vec![".".to_owned()],
        }),
        Predicat::Cles(_) => Err(ErreurDonnees::PredicatInvalide {
            chemin: ecrit(),
            raison: format!(
                "« {} » est une liste de feuilles : le prédicat est « [.='valeur'] »",
                etape.nom
            ),
        }),
        Predicat::Valeur(texte) => {
            let valeur =
                Valeur::depuis_lexical(noeud, texte).map_err(|e| avec_chemin(e, ecrit()))?;
            Ok((Predicat::Valeur(valeur.canonique()), vec![valeur]))
        }
    }
}

fn resoudre_liste(
    noeud: NoeudSchema<'_>,
    etape: &Etape,
    module: &str,
    prefixe: &dyn Fn() -> Vec<Etape>,
    ecrit: &dyn Fn() -> CheminDonnees,
) -> Result<(Predicat, Vec<Valeur>), ErreurDonnees> {
    let predicat_invalide = |raison: String| ErreurDonnees::PredicatInvalide {
        chemin: ecrit(),
        raison,
    };
    let cles = noeud.cles();
    if cles.is_empty() {
        return Err(ErreurDonnees::GenreIncompatible {
            chemin: ecrit(),
            raison: format!("la liste « {} » n'a pas de clé", etape.nom),
        });
    }
    let couples = match &etape.predicat {
        Predicat::Aucun => {
            return Err(ErreurDonnees::ClesManquantes {
                chemin: ecrit(),
                cles: cles.iter().map(|c| c.nom().to_owned()).collect(),
            });
        }
        Predicat::Valeur(_) => {
            return Err(predicat_invalide(format!(
                "« {} » est une liste : le prédicat donne ses clés",
                etape.nom
            )));
        }
        Predicat::Cles(couples) => couples,
    };
    for (i, (nom, _)) in couples.iter().enumerate() {
        if !cles.iter().any(|c| c.nom() == nom) {
            return Err(predicat_invalide(format!("« {nom} » n'est pas une clé")));
        }
        if couples.iter().take(i).any(|(autre, _)| autre == nom) {
            return Err(predicat_invalide(format!("la clé « {nom} » est répétée")));
        }
    }
    let mut ordonnees: Vec<(NoeudSchema<'_>, &str)> = Vec::with_capacity(cles.len());
    let mut manquantes: Vec<String> = Vec::new();
    for cle in &cles {
        match couples.iter().find(|(nom, _)| nom == cle.nom()) {
            Some((_, texte)) => ordonnees.push((*cle, texte.as_str())),
            None => manquantes.push(cle.nom().to_owned()),
        }
    }
    if !manquantes.is_empty() {
        return Err(ErreurDonnees::ClesManquantes {
            chemin: ecrit(),
            cles: manquantes,
        });
    }
    let mut canoniques: Vec<(String, String)> = Vec::with_capacity(ordonnees.len());
    let mut valeurs: Vec<Valeur> = Vec::with_capacity(ordonnees.len());
    for (i, (cle, texte)) in ordonnees.iter().enumerate() {
        match Valeur::depuis_lexical(*cle, texte) {
            Ok(valeur) => {
                canoniques.push((cle.nom().to_owned(), valeur.canonique()));
                valeurs.push(valeur);
            }
            Err(erreur) => {
                let mut partiel = canoniques.clone();
                partiel.extend(
                    ordonnees
                        .iter()
                        .skip(i)
                        .map(|(c, t)| (c.nom().to_owned(), (*t).to_owned())),
                );
                let chemin = chemin_d_erreur(prefixe, Some(module), etape, Predicat::Cles(partiel));
                return Err(avec_chemin(erreur, chemin));
            }
        }
    }
    Ok((Predicat::Cles(canoniques), valeurs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::valeur::essais::contexte;

    fn ch(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte).expect("chemin valide")
    }

    fn cle(nom: &str, valeur: &str) -> Predicat {
        Predicat::Cles(vec![(nom.to_owned(), valeur.to_owned())])
    }

    fn erreur_syntaxe(texte: &str) -> (usize, String) {
        match CheminDonnees::analyser(texte) {
            Err(ErreurDonnees::CheminSyntaxe {
                texte: t,
                position,
                raison,
            }) => {
                assert_eq!(t, texte);
                (position, raison)
            }
            autre => panic!("{texte:?} devait donner CheminSyntaxe, obtenu {autre:?}"),
        }
    }

    // exigence: RFC7950-9.13.2-MUST-1
    #[test]
    fn affichage_des_valeurs_avec_apostrophes_et_guillemets() {
        let c = |v: &str| {
            CheminDonnees::depuis_etapes(vec![
                Etape::simple(Some("m"), "r"),
                Etape::nouvelle(Some("m"), "l", cle("k", v)),
            ])
        };
        assert_eq!(c("a").to_string(), "/m:r/l[k='a']");
        assert_eq!(c("a\\b").to_string(), "/m:r/l[k='a\\b']");
        assert_eq!(c("a\"b").to_string(), "/m:r/l[k='a\"b']");
        assert_eq!(c("a'b").to_string(), "/m:r/l[k=\"a'b\"]");
        assert_eq!(c("a'b\"c").to_string(), "/m:r/l[k=\"a'b\\\"c\"]");
        assert_eq!(c("a'b\\c").to_string(), "/m:r/l[k=\"a'b\\\\c\"]");
        assert_eq!(c("").to_string(), "/m:r/l[k='']");
        for v in [
            "a",
            "a\\b",
            "a\"b",
            "a'b",
            "a'b\"c",
            "a'b\\c",
            "",
            "'",
            "\"",
            "\\",
            "é€😀",
        ] {
            let t = c(v).to_string();
            assert_eq!(ch(&t), c(v), "{t}");
        }
        let f = CheminDonnees::depuis_etapes(vec![
            Etape::simple(Some("m"), "r"),
            Etape::nouvelle(Some("m"), "f", Predicat::Valeur("x'y".to_owned())),
        ]);
        assert_eq!(f.to_string(), "/m:r/f[.=\"x'y\"]");
    }

    // exigence: RFC7950-9.13.2-MUST-1
    #[test]
    fn affichage_du_module() {
        // Le module n'est écrit qu'au premier pas et quand il change.
        let c = CheminDonnees::depuis_etapes(vec![
            Etape::simple(Some("a"), "x"),
            Etape::simple(Some("a"), "y"),
            Etape::simple(Some("b"), "z"),
            Etape::simple(Some("b"), "t"),
            Etape::simple(Some("a"), "u"),
        ]);
        assert_eq!(c.to_string(), "/a:x/y/b:z/t/a:u");
        // Un pas sans module est écrit sans préfixe et n'efface pas le module courant.
        let c = CheminDonnees::depuis_etapes(vec![
            Etape::simple(None, "x"),
            Etape::simple(Some("a"), "y"),
            Etape::simple(None, "z"),
            Etape::simple(Some("a"), "t"),
        ]);
        assert_eq!(c.to_string(), "/x/a:y/z/t");
        assert_eq!(CheminDonnees::racine().to_string(), "/");
    }

    // exigence: RFC7950-9.13.2-MUST-1
    #[test]
    fn analyse_des_valeurs_entre_guillemets() {
        let c = ch("/m:r/l[k=\"a\\\\b\\\"c\\nd\\te\"]");
        assert_eq!(c.etapes()[1].predicat, cle("k", "a\\b\"c\nd\te"));
        // Entre apostrophes, rien n'est échappé.
        let c = ch("/m:r/l[k='a\\nb\"c']");
        assert_eq!(c.etapes()[1].predicat, cle("k", "a\\nb\"c"));
        // Espaces tolérés autour de « = » et dans les crochets, y compris retours à la ligne.
        let c = ch("/m:r/l[ \t\nk\n=\t'v' ][ j = \"w\" ]");
        assert_eq!(
            c.etapes()[1].predicat,
            Predicat::Cles(vec![
                ("k".to_owned(), "v".to_owned()),
                ("j".to_owned(), "w".to_owned())
            ])
        );
        let c = ch("/m:r/f[ . = 'v' ]");
        assert_eq!(c.etapes()[1].predicat, Predicat::Valeur("v".to_owned()));
        // Préfixe de module sur un nom de clé : ignoré.
        let c = ch("/m:r/l[m:k='v']");
        assert_eq!(c.etapes()[1].predicat, cle("k", "v"));
        // Noms avec tiret, point, souligné et chiffres.
        let c = ch("/m-1:_r.x/l-2[k_3.4='v']");
        assert_eq!(c.etapes()[0].module.as_deref(), Some("m-1"));
        assert_eq!(c.etapes()[0].nom, "_r.x");
        assert_eq!(c.etapes()[1].predicat, cle("k_3.4", "v"));
        // Plusieurs prédicats de clé et une valeur répétée restent tels qu'écrits.
        let c = ch("/m:r/l[k='1'][k='2']");
        assert_eq!(
            c.etapes()[1].predicat.clone(),
            Predicat::Cles(vec![
                ("k".to_owned(), "1".to_owned()),
                ("k".to_owned(), "2".to_owned()),
            ])
        );
        assert_eq!(ch("/").profondeur(), 0);
    }

    // exigence: RFC7950-9.13-MUST-1
    #[test]
    fn positions_des_erreurs_de_syntaxe() {
        assert_eq!(erreur_syntaxe("").0, 0);
        assert_eq!(erreur_syntaxe("m:r").0, 0);
        assert_eq!(erreur_syntaxe("//").0, 1);
        assert_eq!(erreur_syntaxe("/m:r/").0, 5);
        assert_eq!(erreur_syntaxe("/r").0, 1);
        assert_eq!(erreur_syntaxe("/m:r[").0, 5);
        assert_eq!(erreur_syntaxe("/m:r[k").0, 6);
        assert_eq!(erreur_syntaxe("/m:r[k=").0, 7);
        assert_eq!(erreur_syntaxe("/m:r[k='v'").0, 10);
        assert_eq!(erreur_syntaxe("/m:r[k='v").0, 9);
        assert_eq!(erreur_syntaxe("/m:r[k=\"v").0, 9);
        assert_eq!(erreur_syntaxe("/m:r[k=\"v\\").0, 10);
        assert_eq!(erreur_syntaxe("/m:r[k=v]").0, 7);
        assert_eq!(erreur_syntaxe("/m:r[1]").0, 5);
        assert_eq!(erreur_syntaxe("/m:r[k='v']x").0, 11);
        assert_eq!(erreur_syntaxe("/m:r:s").0, 4);
        assert_eq!(erreur_syntaxe("/m:r[k=\"a\\qb\"]").0, 10);
        assert_eq!(erreur_syntaxe("/m:r/ s").0, 5);
        assert_eq!(erreur_syntaxe("/é:r").0, 1);
        assert_eq!(erreur_syntaxe("/m:r[.='a'][.='b']").0, 11);
        assert_eq!(erreur_syntaxe("/m:r[.='a'][k='b']").0, 11);
        assert_eq!(erreur_syntaxe("/m:r[k='b'][.='a']").0, 11);
        for t in [
            "",
            "m:r",
            "//",
            "/m:r/",
            "/r",
            "/m:r[1]",
            "/m:r[k=v]",
            "/m:r:s",
        ] {
            assert!(!erreur_syntaxe(t).1.is_empty());
        }
    }

    // exigence: RFC7950-9.13-MUST-1
    #[test]
    fn ordre_des_predicats_et_des_pas() {
        let deux = |a: &str, b: &str| {
            Predicat::Cles(vec![
                ("k".to_owned(), a.to_owned()),
                ("j".to_owned(), b.to_owned()),
            ])
        };
        assert!(Predicat::Aucun < cle("a", "1"));
        assert!(cle("a", "1") < Predicat::Valeur("0".to_owned()));
        assert!(deux("1", "2") < deux("1", "3"));
        assert!(deux("1", "9") < deux("2", "0"));
        assert!(deux("10", "0") < deux("9", "0"));
        assert!(cle("a", "1") < deux("1", "1"));
        assert!(
            Predicat::Cles(vec![("a".to_owned(), "9".to_owned())])
                < Predicat::Cles(vec![("b".to_owned(), "1".to_owned())])
        );
        // Étapes : module (None avant Some), nom, prédicat.
        assert!(Etape::simple(None, "z") < Etape::simple(Some("a"), "a"));
        assert!(Etape::simple(Some("a"), "b") < Etape::simple(Some("b"), "a"));
        assert!(Etape::simple(Some("a"), "a") < Etape::simple(Some("a"), "b"));
        assert!(Etape::simple(Some("a"), "a") < Etape::nouvelle(Some("a"), "a", cle("k", "1")));
        // Chemins : pas à pas ; un préfixe est plus petit.
        assert!(ch("/m:a") < ch("/m:a/b"));
        assert!(ch("/m:a/b") < ch("/m:a/c"));
        assert!(ch("/m:a[k='10']") < ch("/m:a[k='9']"));
    }

    // exigence: RFC7950-9.13.2-MUST-1
    #[test]
    fn resoudre_erreurs_de_genre_et_de_predicat() {
        let c = contexte();
        // Nœuds qui ne sont pas des données représentables, liste sans clé.
        for t in [
            "/t-unite:racine/donnees",
            "/t-unite:action-x",
            "/t-unite:racine/stats",
        ] {
            match ch(t).resoudre(&c) {
                Err(ErreurDonnees::GenreIncompatible { chemin, raison }) => {
                    assert_eq!(chemin, ch(t));
                    assert!(!raison.is_empty());
                }
                autre => panic!("{t} devait donner GenreIncompatible, obtenu {autre:?}"),
            }
        }
        // Racine : pas un nœud.
        assert!(matches!(
            CheminDonnees::racine().resoudre(&c),
            Err(ErreurDonnees::GenreIncompatible { chemin, .. }) if chemin.est_racine()
        ));
        // Prédicats invalides : feuille, clé inconnue, clé répétée, [.] sur une liste, clés sur une
        // liste de feuilles.
        for t in [
            "/t-unite:racine/nom-hote[x='1']",
            "/t-unite:racine/interface[x='a']",
            "/t-unite:racine/interface[nom='a'][nom='b']",
            "/t-unite:racine/interface[.='a']",
            "/t-unite:racine/libres[k='1']",
        ] {
            assert!(
                matches!(
                    ch(t).resoudre(&c),
                    Err(ErreurDonnees::PredicatInvalide { ref chemin, .. }) if *chemin == ch(t)
                ),
                "{t}"
            );
        }
        // Liste de feuilles sans valeur, liste sans clés.
        assert!(matches!(
            ch("/t-unite:racine/libres").resoudre(&c),
            Err(ErreurDonnees::ClesManquantes { cles, .. }) if cles == vec![".".to_owned()]
        ));
        assert!(matches!(
            ch("/t-unite:racine/interface").resoudre(&c),
            Err(ErreurDonnees::ClesManquantes { cles, .. }) if cles == vec!["nom".to_owned()]
        ));
        // Une clé inconnue l'emporte sur une clé manquante.
        assert!(matches!(
            ch("/t-unite:racine/voisin[adresse='1'][x='2']").resoudre(&c),
            Err(ErreurDonnees::PredicatInvalide { .. })
        ));
        // Valeur de liste de feuilles invalide.
        match ch("/t-unite:racine/libres[.='x']").resoudre(&c) {
            Err(ErreurDonnees::ValeurInvalide { chemin, valeur, .. }) => {
                assert_eq!(valeur, "x");
                assert_eq!(chemin, ch("/t-unite:racine/libres[.='x']"));
            }
            autre => panic!("ValeurInvalide attendue, obtenu {autre:?}"),
        }
        // Valeur invalide pour la seconde clé : le chemin d'erreur garde les clés dans l'ordre de
        // `key`, la première canonique, la seconde telle qu'écrite.
        match ch("/t-unite:racine/voisin[vrf='r'][adresse='+7x']").resoudre(&c) {
            Err(ErreurDonnees::ValeurInvalide { chemin, valeur, .. }) => {
                assert_eq!(valeur, "+7x");
                assert_eq!(
                    chemin.to_string(),
                    "/t-unite:racine/voisin[adresse='+7x'][vrf='r']"
                );
            }
            autre => panic!("ValeurInvalide attendue, obtenu {autre:?}"),
        }
        match ch("/t-unite:racine/voisin[vrf='r'][adresse='x']").resoudre(&c) {
            Err(ErreurDonnees::ValeurInvalide { chemin, .. }) => {
                assert_eq!(
                    chemin.to_string(),
                    "/t-unite:racine/voisin[adresse='x'][vrf='r']"
                );
            }
            autre => panic!("ValeurInvalide attendue, obtenu {autre:?}"),
        }
        match ch("/t-unite:racine/voisin[adresse='+7'][vrf='r']").resoudre(&c) {
            Ok((n, _)) => assert_eq!(
                n.to_string(),
                "/t-unite:racine/voisin[adresse='7'][vrf='r']"
            ),
            autre => panic!("résolution attendue, obtenu {autre:?}"),
        }
    }

    // exigence: RFC7950-9.13.2-MUST-1
    #[test]
    fn resoudre_noeuds_inconnus_et_noms_invalides() {
        let c = contexte();
        // Premier pas sans module : inconnu (le chemin construit à la main n'est pas normalisé).
        let sans_module = CheminDonnees::depuis_etapes(vec![Etape::simple(None, "racine")]);
        assert!(matches!(
            sans_module.resoudre(&c),
            Err(ErreurDonnees::CheminInconnu { .. })
        ));
        // Module hérité du pas précédent.
        let herite = CheminDonnees::depuis_etapes(vec![
            Etape::simple(Some("t-unite"), "racine"),
            Etape::simple(None, "nom-hote"),
        ]);
        let (normalise, noeud) = herite.resoudre(&c).expect("module hérité");
        assert_eq!(noeud.nom(), "nom-hote");
        assert_eq!(normalise, ch("/t-unite:racine/nom-hote"));
        // Noms qui ne sont pas des identifiants : jamais interprétés comme un chemin de schéma.
        for (module, nom) in [
            ("t-unite", "racine/nom-hote"),
            ("t-unite", ""),
            ("t-unite", "1racine"),
            ("t-unite:x", "racine"),
            ("", "racine"),
            ("t-unite", "racine["),
        ] {
            let c1 = CheminDonnees::depuis_etapes(vec![Etape::simple(Some(module), nom)]);
            assert!(
                matches!(c1.resoudre(&c), Err(ErreurDonnees::CheminInconnu { .. })),
                "{module}:{nom}"
            );
        }
        // Module inconnu, nœud inconnu sous un nœud connu.
        assert!(matches!(
            ch("/inconnu:racine").resoudre(&c),
            Err(ErreurDonnees::CheminInconnu { .. })
        ));
        // Choix transparent au premier niveau.
        let (_, h1) = ch("/t-unite:h1").resoudre(&c).expect("h1");
        assert_eq!(h1.nom(), "h1");
        assert_eq!(texte_predicat(&Predicat::Aucun), "");
        assert_eq!(texte_predicat(&cle("k", "v")), "[k='v']");
        assert_eq!(texte_predicat(&Predicat::Valeur("v".to_owned())), "[.='v']");
    }

    // exigence: RFC7950-9.13-MUST-1
    #[test]
    fn identifiants() {
        for ok in ["a", "_", "a1", "a-b", "a.b", "_x-1.y"] {
            assert!(est_identifiant(ok), "{ok}");
        }
        for ko in ["", "1a", "-a", ".a", "a b", "a:b", "é", "a/b"] {
            assert!(!est_identifiant(ko), "{ko}");
        }
    }
}
