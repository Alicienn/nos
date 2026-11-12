//! Utilisateurs locaux du serveur (contrat de WP402, J4) : création, suppression, changement de mot de
//! passe, vérification, clés publiques SSH, liste. Empreintes `argon2id` (`NSO-OPS-AAA-01` à `-03`,
//! `BRIEF-SEC-5` : aucun mot de passe en clair, nulle part).
//!
//! # Règles
//!
//! - Nom : 1 à 64 caractères parmi `[A-Za-z0-9._-]`, sans `-` au début (représentable en XML,
//!   `RFC6242-3-MUST-1`) : [`valider_nom`].
//! - Mot de passe : non vide, au plus 1 024 octets : [`valider_mot_de_passe`]. Jamais écrit dans un
//!   journal, une erreur ou un `Debug`.
//! - Empreinte : `argon2id` avec sel aléatoire par utilisateur, paramètres écrits dans l'empreinte ;
//!   la vérification d'un nom **inconnu** fait le même calcul qu'un mot de passe faux
//!   ([`BaseUtilisateurs::nombre_verifications_argon2`] le prouve).
//! - Fichier : l'empreinte et les clés publiques sont stockées dans un fichier du dossier de données,
//!   droits `0600`, écrit par remplacement atomique. Format décidé par WP425.
//!
//! Corps : WP425.
//!
//! ```
//! use nos_north::utilisateurs::{valider_mot_de_passe, valider_nom};
//!
//! assert!(valider_nom("alice.admin").is_ok());
//! assert!(valider_nom("-alice").is_err());
//! assert!(valider_mot_de_passe("").is_err());
//! ```

use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::erreurs::ErreurNord;
use crate::tls::{Authentificateur, Identite, Porte, RegleNomCertificat};

/// Nombre maximal de caractères d'un nom d'utilisateur.
pub const NOM_MAX: usize = 64;

/// Nombre maximal d'octets d'un mot de passe.
pub const MOT_DE_PASSE_MAX: usize = 1_024;

/// Vérifie un nom d'utilisateur. Fonction écrite.
///
/// # Erreurs
///
/// [`ErreurNord::NomUtilisateurInvalide`] : vide, plus de 64 caractères, caractère hors
/// `[A-Za-z0-9._-]`, ou `-` au début.
///
/// ```
/// use nos_north::utilisateurs::valider_nom;
///
/// assert!(valider_nom("a b").is_err());
/// assert!(valider_nom("a_b-c").is_ok());
/// ```
pub fn valider_nom(nom: &str) -> Result<(), ErreurNord> {
    let refus = |raison: &str| {
        Err(ErreurNord::NomUtilisateurInvalide {
            raison: raison.to_owned(),
        })
    };
    if nom.is_empty() {
        return refus("nom vide");
    }
    if nom.chars().count() > NOM_MAX {
        return refus("nom de plus de 64 caractères");
    }
    if nom.starts_with('-') {
        return refus("nom commençant par un tiret");
    }
    if !nom
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return refus("caractère permis : lettres, chiffres, point, tiret bas, tiret");
    }
    Ok(())
}

/// Vérifie un mot de passe avant de le hacher. Fonction écrite. Le message ne recopie pas le mot de
/// passe.
///
/// # Erreurs
///
/// [`ErreurNord::NomUtilisateurInvalide`] : vide, ou plus de 1 024 octets.
///
/// ```
/// use nos_north::utilisateurs::valider_mot_de_passe;
///
/// assert!(valider_mot_de_passe("x").is_ok());
/// assert!(valider_mot_de_passe(&"x".repeat(1025)).is_err());
/// ```
pub fn valider_mot_de_passe(mot_de_passe: &str) -> Result<(), ErreurNord> {
    if mot_de_passe.is_empty() {
        return Err(ErreurNord::NomUtilisateurInvalide {
            raison: "mot de passe vide".to_owned(),
        });
    }
    if mot_de_passe.len() > MOT_DE_PASSE_MAX {
        return Err(ErreurNord::NomUtilisateurInvalide {
            raison: "mot de passe de plus de 1 024 octets".to_owned(),
        });
    }
    Ok(())
}

/// La base des utilisateurs du serveur.
///
/// Le `Debug` écrit le nombre d'utilisateurs, jamais une empreinte.
///
/// ```no_run
/// use nos_north::utilisateurs::BaseUtilisateurs;
///
/// # fn exemple() -> Result<(), nos_north::erreurs::ErreurNord> {
/// let mut base = BaseUtilisateurs::vide();
/// base.creer("alice", "un mot de passe")?;
/// assert!(base.verifier("alice", "un mot de passe"));
/// # Ok(()) }
/// ```
pub struct BaseUtilisateurs {
    nombre: usize,
}

impl BaseUtilisateurs {
    /// Base vide en mémoire (tests). Fonction écrite.
    ///
    /// ```
    /// use nos_north::utilisateurs::BaseUtilisateurs;
    ///
    /// assert!(BaseUtilisateurs::vide().lister().is_empty());
    /// ```
    pub fn vide() -> BaseUtilisateurs {
        BaseUtilisateurs { nombre: 0 }
    }

    /// Ouvre le fichier d'utilisateurs ; absent : base vide. Corps : WP425.
    ///
    /// # Erreurs
    ///
    /// [`ErreurNord::Io`] : fichier illisible ou corrompu (jamais son contenu dans le message).
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_north::utilisateurs::BaseUtilisateurs;
    ///
    /// # fn exemple() -> Result<(), nos_north::erreurs::ErreurNord> {
    /// let base = BaseUtilisateurs::ouvrir(Path::new("donnees/utilisateurs"))?;
    /// println!("{}", base.lister().len());
    /// # Ok(()) }
    /// ```
    pub fn ouvrir(_chemin: &Path) -> Result<BaseUtilisateurs, ErreurNord> {
        unimplemented!("WP425")
    }

    /// Crée un utilisateur. Corps : WP425.
    ///
    /// # Erreurs
    ///
    /// `NomUtilisateurInvalide` (nom ou mot de passe), `UtilisateurExistant`, `Io` (écriture).
    ///
    /// ```no_run
    /// # fn exemple(b: &mut nos_north::utilisateurs::BaseUtilisateurs) -> Result<(), nos_north::erreurs::ErreurNord> {
    /// b.creer("bob", "secret-de-bob")?;
    /// # Ok(()) }
    /// ```
    pub fn creer(&mut self, _nom: &str, _mot_de_passe: &str) -> Result<(), ErreurNord> {
        let _ = self.nombre;
        unimplemented!("WP425")
    }

    /// Supprime un utilisateur. Corps : WP425.
    ///
    /// # Erreurs
    ///
    /// `UtilisateurInconnu`, `Io`.
    ///
    /// ```no_run
    /// # fn exemple(b: &mut nos_north::utilisateurs::BaseUtilisateurs) -> Result<(), nos_north::erreurs::ErreurNord> {
    /// b.supprimer("bob")?;
    /// # Ok(()) }
    /// ```
    pub fn supprimer(&mut self, _nom: &str) -> Result<(), ErreurNord> {
        unimplemented!("WP425")
    }

    /// Change le mot de passe. Corps : WP425.
    ///
    /// # Erreurs
    ///
    /// `UtilisateurInconnu`, `NomUtilisateurInvalide` (mot de passe), `Io`.
    ///
    /// ```no_run
    /// # fn exemple(b: &mut nos_north::utilisateurs::BaseUtilisateurs) -> Result<(), nos_north::erreurs::ErreurNord> {
    /// b.changer_mot_de_passe("bob", "nouveau-secret")?;
    /// # Ok(()) }
    /// ```
    pub fn changer_mot_de_passe(
        &mut self,
        _nom: &str,
        _mot_de_passe: &str,
    ) -> Result<(), ErreurNord> {
        unimplemented!("WP425")
    }

    /// Vérifie un nom et un mot de passe en temps constant par rapport à l'existence du nom : un nom
    /// inconnu coûte le même calcul `argon2id` (sur une empreinte factice). Rend `true` si les deux
    /// sont bons. Corps : WP425.
    ///
    /// ```no_run
    /// # fn exemple(b: &nos_north::utilisateurs::BaseUtilisateurs) {
    /// assert!(!b.verifier("inconnu", "x"));
    /// # }
    /// ```
    pub fn verifier(&self, _nom: &str, _mot_de_passe: &str) -> bool {
        unimplemented!("WP425")
    }

    /// Ajoute une clé publique SSH (ligne `authorized_keys`) à un utilisateur. Corps : WP425.
    ///
    /// # Erreurs
    ///
    /// `UtilisateurInconnu`, `Usage` (clé mal écrite), `Io`.
    ///
    /// ```no_run
    /// # fn exemple(b: &mut nos_north::utilisateurs::BaseUtilisateurs) -> Result<(), nos_north::erreurs::ErreurNord> {
    /// b.ajouter_cle_publique("bob", "ssh-ed25519 AAAA...")?;
    /// # Ok(()) }
    /// ```
    pub fn ajouter_cle_publique(
        &mut self,
        _nom: &str,
        _cle_openssh: &str,
    ) -> Result<(), ErreurNord> {
        unimplemented!("WP425")
    }

    /// `true` si `cle_openssh` est l'une des clés de l'utilisateur. Corps : WP425.
    ///
    /// ```no_run
    /// # fn exemple(b: &nos_north::utilisateurs::BaseUtilisateurs) {
    /// let _ = b.cle_publique_connue("bob", "ssh-ed25519 AAAA...");
    /// # }
    /// ```
    pub fn cle_publique_connue(&self, _nom: &str, _cle_openssh: &str) -> bool {
        unimplemented!("WP425")
    }

    /// Les noms des utilisateurs, triés. Corps : WP425 (la base vide rend la liste vide).
    ///
    /// ```
    /// use nos_north::utilisateurs::BaseUtilisateurs;
    ///
    /// assert!(BaseUtilisateurs::vide().lister().is_empty());
    /// ```
    pub fn lister(&self) -> Vec<String> {
        if self.nombre == 0 {
            return Vec::new();
        }
        unimplemented!("WP425")
    }

    /// Nombre de calculs `argon2id` faits depuis la création de la base (diagnostic) : un nom inconnu et
    /// un mot de passe faux l'augmentent tous deux de 1. Corps : WP425.
    ///
    /// ```no_run
    /// # fn exemple(b: &nos_north::utilisateurs::BaseUtilisateurs) {
    /// let avant = b.nombre_verifications_argon2();
    /// let _ = b.verifier("inconnu", "x");
    /// assert_eq!(b.nombre_verifications_argon2(), avant + 1);
    /// # }
    /// ```
    pub fn nombre_verifications_argon2(&self) -> u64 {
        unimplemented!("WP425")
    }
}

impl std::fmt::Debug for BaseUtilisateurs {
    /// Sans empreinte ni clé.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BaseUtilisateurs")
            .field("utilisateurs", &self.nombre)
            .finish()
    }
}

/// L'[`Authentificateur`] local : mots de passe et clés publiques de la [`BaseUtilisateurs`], noms
/// tirés des certificats par les règles de la config TLS. Mémorise les vérifications de mot de passe
/// réussies `duree_cache` (clé : SHA-256 salée par une clé aléatoire du processus, jamais le mot de
/// passe) ; tout changement de la base vide le cache. Un changement de mot de passe ou une
/// suppression ne laisse donc jamais un ancien mot de passe valide.
///
/// ```no_run
/// use std::sync::{Arc, Mutex};
/// use std::time::Duration;
/// use nos_north::utilisateurs::{AuthentificateurLocal, BaseUtilisateurs};
///
/// let base = Arc::new(Mutex::new(BaseUtilisateurs::vide()));
/// let _auth = AuthentificateurLocal::nouveau(base, Vec::new(), Duration::from_secs(300));
/// ```
pub struct AuthentificateurLocal {
    base: Arc<Mutex<BaseUtilisateurs>>,
    regles: Vec<RegleNomCertificat>,
    duree_cache: Duration,
}

impl AuthentificateurLocal {
    /// Crée l'authentificateur. Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(b: std::sync::Arc<std::sync::Mutex<nos_north::utilisateurs::BaseUtilisateurs>>) {
    /// let _ = nos_north::utilisateurs::AuthentificateurLocal::nouveau(b, Vec::new(), std::time::Duration::ZERO);
    /// # }
    /// ```
    pub fn nouveau(
        base: Arc<Mutex<BaseUtilisateurs>>,
        regles: Vec<RegleNomCertificat>,
        duree_cache: Duration,
    ) -> AuthentificateurLocal {
        AuthentificateurLocal {
            base,
            regles,
            duree_cache,
        }
    }
}

impl std::fmt::Debug for AuthentificateurLocal {
    /// Sans la base.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthentificateurLocal")
            .field("duree_cache", &self.duree_cache)
            .finish_non_exhaustive()
    }
}

impl Authentificateur for AuthentificateurLocal {
    /// Voir le trait. Corps : WP425.
    fn verifier_mot_de_passe(
        &self,
        _nom: &str,
        _mot_de_passe: &str,
        _adresse: IpAddr,
        _porte: Porte,
    ) -> Result<Identite, ErreurNord> {
        let _ = (&self.base, &self.regles);
        unimplemented!("WP425")
    }

    /// Voir le trait. Corps : WP425.
    fn verifier_cle_publique(
        &self,
        _nom: &str,
        _cle_openssh: &str,
        _adresse: IpAddr,
        _porte: Porte,
    ) -> Result<Identite, ErreurNord> {
        unimplemented!("WP425")
    }

    /// Voir le trait. Corps : WP425.
    fn identite_depuis_certificat(
        &self,
        _der: &[u8],
        _adresse: IpAddr,
        _porte: Porte,
    ) -> Result<Identite, ErreurNord> {
        unimplemented!("WP425")
    }
}
