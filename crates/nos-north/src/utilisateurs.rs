//! Utilisateurs locaux du serveur (contrat de WP402, J4) : création, suppression, changement de mot de
//! passe, vérification, clés publiques SSH, liste. Empreintes `argon2id` (`NSO-OPS-AAA-01` à `-03`,
//! `BRIEF-SEC-5` : aucun mot de passe en clair, nulle part).
//!
//! # Règles
//!
//! - Nom : 1 à 64 caractères parmi `[A-Za-z0-9._-]`, sans `-` au début (représentable en XML,
//!   `RFC6242-3-MUST-1`) : [`valider_nom`].
//! - Mot de passe : non vide, au plus 1 024 octets : [`valider_mot_de_passe`]. Un mot de passe trop
//!   long est refusé **avant tout hachage** (sinon c'est un moyen de ralentir le serveur). Jamais
//!   écrit dans un journal, une erreur ou un `Debug`.
//! - Empreinte : `argon2id` avec sel aléatoire de 16 octets par utilisateur, sortie de 32 octets,
//!   paramètres **fixés** : [`ARGON2_MEMOIRE_KIO`] (19 456 Kio), [`ARGON2_ITERATIONS`] (2),
//!   [`ARGON2_PARALLELISME`] (1), valeurs minimales recommandées par l'OWASP. Ils sont écrits dans
//!   l'empreinte (format PHC), donc les empreintes plus anciennes restent vérifiables.
//! - Un nom **inconnu** coûte le même calcul qu'un mot de passe faux : la vérification se fait contre
//!   une empreinte factice de mêmes paramètres ([`BaseUtilisateurs::verifier_empreinte`] avec `None`).
//!   [`nombre_verifications_argon2`] le prouve.
//! - **Aucun verrou n'est tenu pendant `argon2`** : l'authentificateur copie l'empreinte sous le
//!   verrou de lecture ([`BaseUtilisateurs::empreinte`]), relâche le verrou, puis calcule (dans
//!   `spawn_blocking`, au plus `calculs_argon2_simultanes` à la fois).
//! - Comparaisons de secrets en temps constant : [`egalite_temps_constant`].
//!
//! # Fichier, rechargement, verrou (choix pour WP425)
//!
//! La base vit dans un fichier du dossier de données, droits `0600`, écrit par remplacement atomique
//! (fichier temporaire puis `rename`). **Rechargement** : avant chaque vérification, au plus une fois
//! par seconde, l'authentificateur compare la date de modification et la taille du fichier ; s'ils
//! ont changé (par exemple parce que la commande `nos-server utilisateur ...` d'un autre processus a
//! écrit), il recharge ([`BaseUtilisateurs::recharger_si_modifie`]) et vide le cache. **Verrou de
//! fichier** : toute écriture prend un verrou exclusif (`std::fs::File::lock`) sur un fichier voisin
//! `<chemin>.verrou`, relit le fichier sous le verrou, applique le changement, écrit, relâche : deux
//! processus ne perdent donc pas leurs changements. WP425 suit ces deux règles.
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

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime};

use crate::erreurs::ErreurNord;
use crate::tls::{Authentificateur, Identite, Methode, Porte, RegleNomCertificat};

/// Nombre maximal de caractères d'un nom d'utilisateur.
pub const NOM_MAX: usize = 64;

/// Nombre maximal d'octets d'un mot de passe.
pub const MOT_DE_PASSE_MAX: usize = 1_024;

/// Mémoire d'`argon2id`, en kibioctets (19 Mio).
pub const ARGON2_MEMOIRE_KIO: u32 = 19_456;

/// Nombre de passes d'`argon2id`.
pub const ARGON2_ITERATIONS: u32 = 2;

/// Parallélisme d'`argon2id`.
pub const ARGON2_PARALLELISME: u32 = 1;

/// Nombre maximal d'entrées du cache des mots de passe vérifiés.
pub const CACHE_MAX_ENTREES: usize = 1_024;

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

/// Vérifie un mot de passe **avant** de le hacher. Fonction écrite. Le message ne recopie pas le mot
/// de passe.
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

/// Compare deux suites d'octets en temps constant par rapport à leur contenu : le temps ne dépend que
/// de la longueur la plus grande, jamais de la position de la première différence. Des longueurs
/// différentes donnent `false`. À utiliser pour toute comparaison de secret ou d'empreinte. Fonction
/// écrite.
///
/// ```
/// use nos_north::utilisateurs::egalite_temps_constant;
///
/// assert!(egalite_temps_constant(b"abc", b"abc"));
/// assert!(!egalite_temps_constant(b"abc", b"abd"));
/// assert!(!egalite_temps_constant(b"abc", b"abcd"));
/// ```
pub fn egalite_temps_constant(a: &[u8], b: &[u8]) -> bool {
    let longueur = a.len().max(b.len());
    let mut difference = u8::from(a.len() != b.len());
    for i in 0..longueur {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        difference |= x ^ y;
    }
    difference == 0
}

/// Nombre de calculs `argon2id` faits depuis le démarrage du processus.
pub fn nombre_verifications_argon2() -> u64 {
    COMPTEUR_ARGON2.load(Ordering::Relaxed)
}

static COMPTEUR_ARGON2: AtomicU64 = AtomicU64::new(0);
static EMPREINTE_FICTIVE: OnceLock<Option<String>> = OnceLock::new();
static COMPTEUR_TEMPORAIRES: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
struct Utilisateur {
    empreinte: String,
    cles: Vec<String>,
}

/// La base des utilisateurs du serveur.
///
/// Le `Debug` écrit le nombre d'utilisateurs, jamais une empreinte.
pub struct BaseUtilisateurs {
    utilisateurs: BTreeMap<String, Utilisateur>,
    chemin: Option<PathBuf>,
    modification: Option<SystemTime>,
    taille: Option<u64>,
}

impl BaseUtilisateurs {
    /// Construit une base vide en mémoire.
    pub fn vide() -> BaseUtilisateurs {
        BaseUtilisateurs {
            utilisateurs: BTreeMap::new(),
            chemin: None,
            modification: None,
            taille: None,
        }
    }

    /// Ouvre la base JSON dédiée aux utilisateurs. Un fichier absent représente une base vide.
    pub fn ouvrir(chemin: &Path) -> Result<BaseUtilisateurs, ErreurNord> {
        let mut base = BaseUtilisateurs {
            utilisateurs: BTreeMap::new(),
            chemin: Some(chemin.to_path_buf()),
            modification: None,
            taille: None,
        };
        if chemin.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(chemin)
                    .map(|metadata| metadata.permissions().mode())
                    .unwrap_or(0);
                if mode & 0o022 != 0 {
                    return Err(io_raison(
                        chemin,
                        "base utilisateurs modifiable par le groupe ou les autres",
                    ));
                }
                if mode & 0o044 != 0 {
                    tracing::warn!(chemin = %chemin.display(), "base utilisateurs lisible par le groupe ou les autres");
                }
            }
            base.charger()?;
        }
        Ok(base)
    }

    fn charger(&mut self) -> Result<(), ErreurNord> {
        let chemin = match &self.chemin {
            Some(p) => p,
            None => return Ok(()),
        };
        let meta = fs::metadata(chemin).map_err(|e| io_erreur(chemin, e))?;
        if meta.len() > 4 * 1024 * 1024 {
            return Err(io_raison(chemin, "base utilisateurs supérieure à 4 Mio"));
        }
        let fichier = File::open(chemin).map_err(|e| io_erreur(chemin, e))?;
        let mut octets = Vec::new();
        fichier
            .take(4 * 1024 * 1024 + 1)
            .read_to_end(&mut octets)
            .map_err(|e| io_erreur(chemin, e))?;
        let valeur: serde_json::Value = serde_json::from_slice(&octets)
            .map_err(|_| io_raison(chemin, "base utilisateurs illisible ou corrompue"))?;
        let objet = valeur
            .as_object()
            .ok_or_else(|| io_raison(chemin, "base utilisateurs corrompue"))?;
        if objet.get("version").and_then(serde_json::Value::as_u64) != Some(1) {
            return Err(io_raison(chemin, "version de base utilisateurs inconnue"));
        }
        let lignes = objet
            .get("utilisateurs")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| io_raison(chemin, "liste d'utilisateurs corrompue"))?;
        let mut utilisateurs = BTreeMap::new();
        for ligne in lignes {
            let nom = ligne
                .get("nom")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| io_raison(chemin, "nom utilisateur absent"))?;
            valider_nom(nom)
                .map_err(|_| io_raison(chemin, "nom utilisateur invalide dans la base"))?;
            let empreinte = ligne
                .get("empreinte")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| io_raison(chemin, "empreinte absente dans la base"))?;
            verifier_phc_charge(empreinte)
                .map_err(|_| io_raison(chemin, "empreinte corrompue dans la base"))?;
            let cles_json = ligne
                .get("cles")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| io_raison(chemin, "clés corrompues dans la base"))?;
            if cles_json.len() > 256 {
                return Err(io_raison(chemin, "trop de clés dans la base"));
            }
            let mut cles = Vec::new();
            for cle in cles_json {
                let texte = cle
                    .as_str()
                    .ok_or_else(|| io_raison(chemin, "clé corrompue dans la base"))?;
                parser_cle(texte)
                    .map_err(|_| io_raison(chemin, "clé publique corrompue dans la base"))?;
                cles.push(texte.to_owned());
            }
            if utilisateurs
                .insert(
                    nom.to_owned(),
                    Utilisateur {
                        empreinte: empreinte.to_owned(),
                        cles,
                    },
                )
                .is_some()
            {
                return Err(io_raison(chemin, "nom utilisateur dupliqué dans la base"));
            }
        }
        self.utilisateurs = utilisateurs;
        self.modification = meta.modified().ok();
        self.taille = Some(meta.len());
        Ok(())
    }

    /// Recharge le fichier si sa date ou sa taille a changé depuis la dernière lecture.
    pub fn recharger_si_modifie(&mut self) -> Result<bool, ErreurNord> {
        let Some(chemin) = self.chemin.as_ref() else {
            return Ok(false);
        };
        let meta = match fs::metadata(chemin) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let change = !self.utilisateurs.is_empty();
                self.utilisateurs.clear();
                self.modification = None;
                self.taille = None;
                return Ok(change);
            }
            Err(e) => return Err(io_erreur(chemin, e)),
        };
        let modifie = meta.modified().ok() != self.modification || Some(meta.len()) != self.taille;
        if modifie {
            self.charger()?;
        }
        Ok(modifie)
    }

    fn modifier<F>(&mut self, action: F) -> Result<(), ErreurNord>
    where
        F: FnOnce(&mut BTreeMap<String, Utilisateur>) -> Result<(), ErreurNord>,
    {
        if let Some(chemin) = self.chemin.clone() {
            let mut nom_verrou = chemin.as_os_str().to_os_string();
            nom_verrou.push(".verrou");
            let verrou = PathBuf::from(nom_verrou);
            let fichier_verrou = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&verrou)
                .map_err(|e| io_erreur(&verrou, e))?;
            fichier_verrou.lock().map_err(|e| io_erreur(&verrou, e))?;
            let mut courant = BaseUtilisateurs::ouvrir(&chemin)?;
            action(&mut courant.utilisateurs)?;
            courant.ecrire()?;
            self.utilisateurs = courant.utilisateurs;
            self.modification = courant.modification;
            self.taille = courant.taille;
            Ok(())
        } else {
            action(&mut self.utilisateurs)
        }
    }

    fn ecrire(&mut self) -> Result<(), ErreurNord> {
        let Some(chemin) = self.chemin.as_ref() else {
            return Ok(());
        };
        let lignes: Vec<serde_json::Value> = self
            .utilisateurs
            .iter()
            .map(|(nom, u)| serde_json::json!({"nom":nom,"empreinte":u.empreinte,"cles":u.cles}))
            .collect();
        let octets = serde_json::to_vec(&serde_json::json!({"version":1,"utilisateurs":lignes}))
            .map_err(|_| io_raison(chemin, "encodage de la base utilisateurs impossible"))?;
        let parent = chemin
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        nettoyer_temporaires_perimes(parent);
        let temporaire = parent.join(nom_temporaire()?);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let resultat = (|| {
            let mut f = options
                .open(&temporaire)
                .map_err(|e| io_erreur(&temporaire, e))?;
            f.write_all(&octets)
                .map_err(|e| io_erreur(&temporaire, e))?;
            f.sync_all().map_err(|e| io_erreur(&temporaire, e))?;
            fs::rename(&temporaire, chemin).map_err(|e| io_erreur(chemin, e))?;
            File::open(parent)
                .and_then(|dossier| dossier.sync_all())
                .map_err(|e| io_erreur(parent, e))?;
            let meta = fs::metadata(chemin).map_err(|e| io_erreur(chemin, e))?;
            self.modification = meta.modified().ok();
            self.taille = Some(meta.len());
            Ok(())
        })();
        if resultat.is_err() {
            let _ = fs::remove_file(&temporaire);
        }
        resultat
    }

    /// Crée un utilisateur avec une empreinte `argon2id`.
    pub fn creer(&mut self, nom: &str, mot_de_passe: &str) -> Result<(), ErreurNord> {
        valider_nom(nom)?;
        valider_mot_de_passe(mot_de_passe)?;
        let empreinte = hacher(mot_de_passe)?;
        self.modifier(|us| {
            if us.contains_key(nom) {
                return Err(ErreurNord::UtilisateurExistant {
                    nom: nom.to_owned(),
                });
            }
            us.insert(
                nom.to_owned(),
                Utilisateur {
                    empreinte,
                    cles: Vec::new(),
                },
            );
            Ok(())
        })
    }

    /// Supprime un utilisateur et ses clés publiques.
    pub fn supprimer(&mut self, nom: &str) -> Result<(), ErreurNord> {
        self.modifier(|us| {
            if us.remove(nom).is_some() {
                Ok(())
            } else {
                Err(ErreurNord::UtilisateurInconnu {
                    nom: nom.to_owned(),
                })
            }
        })
    }

    /// Change le mot de passe d'un utilisateur.
    pub fn changer_mot_de_passe(
        &mut self,
        nom: &str,
        mot_de_passe: &str,
    ) -> Result<(), ErreurNord> {
        valider_mot_de_passe(mot_de_passe)?;
        let empreinte = hacher(mot_de_passe)?;
        self.modifier(|us| {
            let u = us
                .get_mut(nom)
                .ok_or_else(|| ErreurNord::UtilisateurInconnu {
                    nom: nom.to_owned(),
                })?;
            u.empreinte = empreinte;
            Ok(())
        })
    }

    /// Copie l'empreinte PHC, ou `None` si le nom est inconnu.
    pub fn empreinte(&self, nom: &str) -> Option<String> {
        self.utilisateurs.get(nom).map(|u| u.empreinte.clone())
    }

    /// Vérifie une empreinte `argon2id`, avec coût factice pour un nom inconnu.
    pub fn verifier_empreinte(empreinte: Option<&str>, mot_de_passe: &str) -> bool {
        let fictive =
            EMPREINTE_FICTIVE.get_or_init(|| hacher("valeur-factice-pour-cout-constant").ok());
        let Some(fictive) = fictive.as_deref() else {
            return false;
        };
        Self::verifier_empreinte_avec_factice(empreinte, mot_de_passe, fictive)
    }

    fn verifier_empreinte_avec_factice(
        empreinte: Option<&str>,
        mot_de_passe: &str,
        fictive: &str,
    ) -> bool {
        if valider_mot_de_passe(mot_de_passe).is_err() {
            return false;
        }
        COMPTEUR_ARGON2.fetch_add(1, Ordering::Relaxed);
        let inconnue = empreinte.is_none();
        let texte = empreinte.unwrap_or(fictive);
        let Ok(phc) = argon2::PasswordHash::new(texte) else {
            return false;
        };
        use argon2::PasswordVerifier;
        let resultat = argon2::Argon2::default()
            .verify_password(mot_de_passe.as_bytes(), &phc)
            .is_ok();
        resultat && !inconnue
    }

    /// Ajoute une clé publique SSH valide au compte.
    pub fn ajouter_cle_publique(&mut self, nom: &str, cle_openssh: &str) -> Result<(), ErreurNord> {
        let canonique = canoniser_cle(cle_openssh).map_err(|_| ErreurNord::Usage {
            message: "clé publique SSH invalide".to_owned(),
        })?;
        self.modifier(|us| {
            let u = us
                .get_mut(nom)
                .ok_or_else(|| ErreurNord::UtilisateurInconnu {
                    nom: nom.to_owned(),
                })?;
            if !u.cles.iter().any(|c| cle_egale(c, &canonique)) {
                u.cles.push(canonique);
            }
            Ok(())
        })
    }

    /// Retire une clé correspondant à son empreinte OpenSSH SHA-256.
    pub fn supprimer_cle_publique(&mut self, nom: &str, empreinte: &str) -> Result<(), ErreurNord> {
        self.modifier(|us| {
            let u = us
                .get_mut(nom)
                .ok_or_else(|| ErreurNord::UtilisateurInconnu {
                    nom: nom.to_owned(),
                })?;
            let avant = u.cles.len();
            u.cles
                .retain(|c| empreinte_cle(c).as_deref() != Some(empreinte));
            if avant == u.cles.len() {
                return Err(ErreurNord::Usage {
                    message: "empreinte de clé publique absente".to_owned(),
                });
            }
            Ok(())
        })
    }

    /// Liste les empreintes SHA-256 des clés publiques triées.
    pub fn cles_publiques(&self, nom: &str) -> Result<Vec<String>, ErreurNord> {
        let u = self
            .utilisateurs
            .get(nom)
            .ok_or_else(|| ErreurNord::UtilisateurInconnu {
                nom: nom.to_owned(),
            })?;
        let mut v: Vec<String> = u.cles.iter().filter_map(|c| empreinte_cle(c)).collect();
        v.sort();
        Ok(v)
    }

    /// Dit si une clé publique présentée est connue du compte.
    pub fn cle_publique_connue(&self, nom: &str, cle_openssh: &str) -> bool {
        let Some(u) = self.utilisateurs.get(nom) else {
            return false;
        };
        u.cles.iter().any(|c| cle_egale(c, cle_openssh))
    }

    /// Liste les noms d'utilisateurs triés.
    pub fn lister(&self) -> Vec<String> {
        self.utilisateurs.keys().cloned().collect()
    }
}

impl std::fmt::Debug for BaseUtilisateurs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BaseUtilisateurs")
            .field("utilisateurs", &self.utilisateurs.len())
            .finish()
    }
}

fn sha256(octets: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(octets).into()
}
fn verifier_phc_charge(texte: &str) -> Result<(), ()> {
    let phc = argon2::PasswordHash::new(texte).map_err(|_| ())?;
    if phc.algorithm.as_str() != "argon2id" {
        return Err(());
    }
    let memoire = phc.params.get_decimal("m").ok_or(())?;
    let iterations = phc.params.get_decimal("t").ok_or(())?;
    let parallelisme = phc.params.get_decimal("p").ok_or(())?;
    if !(8..=65_536).contains(&memoire)
        || !(1..=10).contains(&iterations)
        || !(1..=8).contains(&parallelisme)
    {
        return Err(());
    }
    Ok(())
}
fn nettoyer_temporaires_perimes(parent: &Path) {
    if let Ok(entrees) = fs::read_dir(parent) {
        for entree in entrees.flatten() {
            let nom = entree.file_name();
            if nom.to_string_lossy().starts_with(".utilisateurs-")
                && nom.to_string_lossy().ends_with(".tmp")
                && entree
                    .file_type()
                    .is_ok_and(|type_fichier| type_fichier.is_file())
            {
                let _ = fs::remove_file(entree.path());
            }
        }
    }
}
fn instant_relecture_initial(now: Instant) -> Instant {
    now.checked_sub(Duration::from_secs(2)).unwrap_or(now)
}
fn nom_temporaire() -> Result<String, ErreurNord> {
    let mut alea = [0u8; 8];
    remplir_aleatoire(Path::new("/dev/urandom"), &mut alea)?;
    let compteur = COMPTEUR_TEMPORAIRES.fetch_add(1, Ordering::Relaxed);
    Ok(format!(
        ".utilisateurs-{}-{compteur}-{}.tmp",
        std::process::id(),
        u64::from_ne_bytes(alea)
    ))
}
fn remplir_aleatoire(chemin: &Path, sortie: &mut [u8]) -> Result<(), ErreurNord> {
    File::open(chemin)
        .and_then(|mut source| source.read_exact(sortie))
        .map_err(|e| io_erreur(chemin, e))
}
fn io_erreur(chemin: &Path, e: std::io::Error) -> ErreurNord {
    io_raison(chemin, &e.to_string())
}
fn io_raison(chemin: &Path, message: &str) -> ErreurNord {
    ErreurNord::Io {
        chemin: chemin.to_path_buf(),
        message: message.to_owned(),
    }
}
fn hacher(mdp: &str) -> Result<String, ErreurNord> {
    use argon2::password_hash::PasswordHasher;
    let params = argon2::Params::new(
        ARGON2_MEMOIRE_KIO,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISME,
        Some(32),
    )
    .map_err(|_| ErreurNord::NomUtilisateurInvalide {
        raison: "paramètres argon2 invalides".to_owned(),
    })?;
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password(mdp.as_bytes())
        .map(|h| h.to_string())
        .map_err(|_| ErreurNord::NomUtilisateurInvalide {
            raison: "hachage du mot de passe impossible".to_owned(),
        })
}
fn parser_cle(ligne: &str) -> Result<russh::keys::PublicKey, ()> {
    let s = ligne.trim();
    let mut pieces = s.split_whitespace();
    let alg = pieces.next().ok_or(())?;
    let data = pieces.next().ok_or(())?;
    if pieces.next().is_some_and(|v| v.len() > 1024) {
        return Err(());
    }
    let key = russh::keys::PublicKey::from_openssh(&format!("{alg} {data}")).map_err(|_| ())?;
    let a = key.algorithm().to_string();
    if ![
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
    ]
    .contains(&a.as_str())
    {
        return Err(());
    }
    Ok(key)
}
fn canoniser_cle(ligne: &str) -> Result<String, ()> {
    let key = parser_cle(ligne)?;
    key.to_openssh().map_err(|_| ())
}
fn empreinte_cle(ligne: &str) -> Option<String> {
    parser_cle(ligne)
        .ok()
        .map(|k| k.fingerprint(russh::keys::HashAlg::Sha256).to_string())
}
fn cle_egale(a: &str, b: &str) -> bool {
    let (Ok(ka), Ok(kb)) = (parser_cle(a), parser_cle(b)) else {
        return false;
    };
    let (Ok(ba), Ok(bb)) = (ka.to_bytes(), kb.to_bytes()) else {
        return false;
    };
    egalite_temps_constant(&ba, &bb)
}

/// L'authentificateur local utilise la base et valide les noms de certificats configurés.
type EntreesCacheMotsDePasse = (HashMap<[u8; 32], (Instant, [u8; 32])>, VecDeque<[u8; 32]>);
type CacheMotsDePasse = Mutex<EntreesCacheMotsDePasse>;

fn retirer_cle_cache(cache: &mut EntreesCacheMotsDePasse, cle: &[u8; 32]) {
    cache.0.remove(cle);
    cache.1.retain(|ancienne| ancienne != cle);
}

fn inserer_cle_cache(cache: &mut EntreesCacheMotsDePasse, cle: [u8; 32], valeur: [u8; 32]) {
    retirer_cle_cache(cache, &cle);
    while cache.0.len() >= CACHE_MAX_ENTREES {
        if let Some(ancienne) = cache.1.pop_front() {
            cache.0.remove(&ancienne);
        } else {
            cache.0.clear();
        }
    }
    cache.1.push_back(cle);
    cache.0.insert(cle, (Instant::now(), valeur));
}

/// Authentificateur local des mots de passe, clés SSH et certificats clients.
pub struct AuthentificateurLocal {
    base: Arc<RwLock<BaseUtilisateurs>>,
    regles: Vec<RegleNomCertificat>,
    duree_cache: Duration,
    calculs_simultanes: usize,
    cle_cache: [u8; 32],
    empreinte_fictive: String,
    initialisation_ok: bool,
    cache: CacheMotsDePasse,
    actifs: Mutex<usize>,
    attenteurs: Mutex<usize>,
    signal: Condvar,
    derniere_relecture: Mutex<Instant>,
}
impl AuthentificateurLocal {
    /// Crée un authentificateur local, cache borné et concurrence de hachage réglable.
    pub fn nouveau(
        base: Arc<RwLock<BaseUtilisateurs>>,
        regles: Vec<RegleNomCertificat>,
        duree_cache: Duration,
        calculs_simultanes: usize,
    ) -> AuthentificateurLocal {
        match Self::try_nouveau(
            base.clone(),
            regles.clone(),
            duree_cache,
            calculs_simultanes,
        ) {
            Ok(auth) => auth,
            Err(e) => {
                tracing::error!(
                    erreur = %e,
                    "authentificateur local non initialisé : tous les mots de passe seront refusés"
                );
                Self::non_initialise(base, regles, duree_cache, calculs_simultanes)
            }
        }
    }

    /// Construit l'authentificateur ou renvoie l'erreur de génération d'aléa / d'empreinte.
    pub fn try_nouveau(
        base: Arc<RwLock<BaseUtilisateurs>>,
        regles: Vec<RegleNomCertificat>,
        duree_cache: Duration,
        calculs_simultanes: usize,
    ) -> Result<AuthentificateurLocal, ErreurNord> {
        let mut cle_cache = [0u8; 32];
        remplir_aleatoire(Path::new("/dev/urandom"), &mut cle_cache)?;
        let empreinte_fictive = hacher("valeur-factice-pour-cout-constant")?;
        let _ = EMPREINTE_FICTIVE.set(Some(empreinte_fictive.clone()));
        Ok(AuthentificateurLocal {
            base,
            regles,
            duree_cache,
            calculs_simultanes: calculs_simultanes.max(1),
            cle_cache,
            empreinte_fictive,
            initialisation_ok: true,
            cache: Mutex::new((HashMap::new(), VecDeque::new())),
            actifs: Mutex::new(0),
            attenteurs: Mutex::new(0),
            signal: Condvar::new(),
            derniere_relecture: Mutex::new(instant_relecture_initial(Instant::now())),
        })
    }
    fn non_initialise(
        base: Arc<RwLock<BaseUtilisateurs>>,
        regles: Vec<RegleNomCertificat>,
        duree_cache: Duration,
        calculs_simultanes: usize,
    ) -> AuthentificateurLocal {
        AuthentificateurLocal {
            base,
            regles,
            duree_cache,
            calculs_simultanes: calculs_simultanes.max(1),
            cle_cache: [0; 32],
            empreinte_fictive: String::new(),
            initialisation_ok: false,
            cache: Mutex::new((HashMap::new(), VecDeque::new())),
            actifs: Mutex::new(0),
            attenteurs: Mutex::new(0),
            signal: Condvar::new(),
            derniere_relecture: Mutex::new(Instant::now()),
        }
    }
    fn vider_cache(&self) {
        let mut c = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        c.0.clear();
        c.1.clear();
    }
    fn empreinte_cache(&self, nom: &str, mdp: &str) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(self.cle_cache);
        h.update((nom.len() as u64).to_be_bytes());
        h.update(nom.as_bytes());
        h.update(mdp.as_bytes());
        h.finalize().into()
    }
    fn recharger(&self) -> Result<(), ErreurNord> {
        let mut dernier = self
            .derniere_relecture
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if dernier.elapsed() >= Duration::from_secs(1) {
            *dernier = Instant::now();
            let mut base = self
                .base
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if base.recharger_si_modifie()? {
                self.vider_cache();
            }
        }
        Ok(())
    }
    fn identite(nom: &str, methode: Methode, adresse: IpAddr, porte: Porte) -> Identite {
        Identite::nouvelle(nom, methode, adresse, porte)
    }
    fn autorisation(&self) -> Option<GardeCalcul<'_>> {
        let mut actifs = self
            .actifs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *actifs >= self.calculs_simultanes {
            let mut attenteurs = self
                .attenteurs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *attenteurs >= 64 {
                return None;
            }
            *attenteurs += 1;
            drop(attenteurs);
            let limite = Instant::now()
                .checked_add(Duration::from_secs(2))
                .unwrap_or_else(Instant::now);
            while *actifs >= self.calculs_simultanes {
                let restant = limite.saturating_duration_since(Instant::now());
                if restant.is_zero() {
                    let mut attenteurs = self
                        .attenteurs
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *attenteurs = attenteurs.saturating_sub(1);
                    return None;
                }
                let resultat = self.signal.wait_timeout(actifs, restant);
                let (nouveaux_actifs, timeout) =
                    resultat.unwrap_or_else(std::sync::PoisonError::into_inner);
                actifs = nouveaux_actifs;
                if timeout.timed_out() && *actifs >= self.calculs_simultanes {
                    let mut attenteurs = self
                        .attenteurs
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *attenteurs = attenteurs.saturating_sub(1);
                    return None;
                }
            }
            let mut attenteurs = self
                .attenteurs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *attenteurs = attenteurs.saturating_sub(1);
        }
        *actifs += 1;
        Some(GardeCalcul { auth: self })
    }
}
struct GardeCalcul<'a> {
    auth: &'a AuthentificateurLocal,
}
impl Drop for GardeCalcul<'_> {
    fn drop(&mut self) {
        let mut n = self
            .auth
            .actifs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *n = n.saturating_sub(1);
        self.auth.signal.notify_one();
    }
}
impl std::fmt::Debug for AuthentificateurLocal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthentificateurLocal")
            .field("duree_cache", &self.duree_cache)
            .field("calculs_simultanes", &self.calculs_simultanes)
            .finish_non_exhaustive()
    }
}
impl Authentificateur for AuthentificateurLocal {
    fn verifier_mot_de_passe(
        &self,
        nom: &str,
        mot_de_passe: &str,
        adresse: IpAddr,
        porte: Porte,
    ) -> Result<Identite, ErreurNord> {
        if !self.initialisation_ok {
            return Err(refus_auth());
        }
        if valider_mot_de_passe(mot_de_passe).is_err() {
            return Err(refus_auth());
        }
        self.recharger().map_err(|_| refus_auth())?;
        let cle = self.empreinte_cache(nom, mot_de_passe);
        let empreinte = {
            let b = self
                .base
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            b.empreinte(nom)
        };
        let id_empreinte = empreinte.as_deref().map(|e| sha256(e.as_bytes()));
        if !self.duree_cache.is_zero() {
            let mut c = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if id_empreinte.is_some_and(|h| {
                c.0.get(&cle)
                    .is_some_and(|(t, attendu)| t.elapsed() < self.duree_cache && *attendu == h)
            }) {
                return Ok(Self::identite(nom, Methode::MotDePasse, adresse, porte));
            }
            retirer_cle_cache(&mut c, &cle);
        }
        let Some(_g) = self.autorisation() else {
            return Err(refus_auth());
        };
        if BaseUtilisateurs::verifier_empreinte_avec_factice(
            empreinte.as_deref(),
            mot_de_passe,
            &self.empreinte_fictive,
        ) {
            if !self.duree_cache.is_zero() {
                let mut c = self
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                inserer_cle_cache(&mut c, cle, id_empreinte.unwrap_or([0; 32]));
            }
            Ok(Self::identite(nom, Methode::MotDePasse, adresse, porte))
        } else {
            Err(refus_auth())
        }
    }
    fn verifier_cle_publique(
        &self,
        nom: &str,
        cle_openssh: &str,
        adresse: IpAddr,
        porte: Porte,
    ) -> Result<Identite, ErreurNord> {
        self.recharger().map_err(|_| refus_auth())?;
        let ok = {
            let b = self
                .base
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            b.cle_publique_connue(nom, cle_openssh)
        };
        if ok {
            Ok(Self::identite(nom, Methode::ClePublique, adresse, porte))
        } else {
            Err(refus_auth())
        }
    }
    fn identite_depuis_certificat(
        &self,
        der: &[u8],
        adresse: IpAddr,
        porte: Porte,
    ) -> Result<Identite, ErreurNord> {
        self.recharger().map_err(|_| refus_auth())?;
        let nom = crate::tls::nom_depuis_certificat(der, &self.regles)
            .filter(|n| valider_nom(n).is_ok())
            .ok_or_else(refus_auth)?;
        let existe = {
            let b = self
                .base
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            b.utilisateurs.contains_key(&nom)
        };
        if existe {
            Ok(Self::identite(&nom, Methode::Certificat, adresse, porte))
        } else {
            Err(refus_auth())
        }
    }
}
fn refus_auth() -> ErreurNord {
    ErreurNord::Authentification {
        raison: "identifiants refusés".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    // Un fichier d'utilisateurs modifiable par d'autres comptes est refusé au chargement.
    // exigence: BRIEF-SEC-1
    #[cfg(unix)]
    #[test]
    fn base_modifiable_par_les_autres_refusee() {
        use std::os::unix::fs::PermissionsExt;
        let dossier = std::env::temp_dir().join(format!(
            "nos-wp425-droits-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = fs::remove_dir_all(&dossier);
        assert!(fs::create_dir_all(&dossier).is_ok());
        let chemin = dossier.join("utilisateurs.json");
        assert!(fs::write(&chemin, b"{}").is_ok());
        assert!(fs::set_permissions(&chemin, fs::Permissions::from_mode(0o666)).is_ok());
        let resultat = BaseUtilisateurs::ouvrir(&chemin);
        let _ = fs::remove_dir_all(&dossier);
        assert!(resultat.is_err(), "base en 0666 acceptée");
    }

    use super::*;

    // Le nom combine une séquence atomique et huit octets du générateur système.
    // exigence: NSO-OPS-AAA-02
    #[test]
    fn ecriture_nettoie_les_temporaires_et_genere_des_noms_uniques() {
        let dossier = std::env::temp_dir().join(format!(
            "wp425-{}-{}",
            std::process::id(),
            COMPTEUR_TEMPORAIRES.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dossier).unwrap();
        let base_path = dossier.join("utilisateurs.json");
        let perime = dossier.join(".utilisateurs-perime.tmp");
        fs::write(&perime, b"ancien").unwrap();
        let nom_a = nom_temporaire().unwrap();
        let nom_b = nom_temporaire().unwrap();
        assert_ne!(nom_a, nom_b);
        let mut base = BaseUtilisateurs::vide();
        base.chemin = Some(base_path.clone());
        assert!(base.ecrire().is_ok());
        assert!(!perime.exists());
        assert!(base_path.is_file());
        fs::remove_dir_all(dossier).unwrap();
    }

    // Chaque expiration retire aussi son entrée FIFO; le cache reste borné après une longue série.
    // exigence: NSO-OPS-AAA-03
    #[test]
    fn dix_mille_expirations_gardent_table_et_file_coherentes() {
        let mut cache = (HashMap::new(), VecDeque::new());
        for i in 0..10_000u64 {
            let cle = sha256(&i.to_be_bytes());
            inserer_cle_cache(&mut cache, cle, [i as u8; 32]);
            retirer_cle_cache(&mut cache, &cle);
            assert_eq!(cache.0.len(), cache.1.len());
            assert!(cache.0.len() <= CACHE_MAX_ENTREES);
        }
        assert!(cache.0.is_empty());
        assert!(cache.1.is_empty());
    }

    // Le constructeur prépare l'empreinte factice avant toute vérification.
    // exigence: BRIEF-TECH-13
    #[test]
    fn constructeur_precalcule_empreinte_factice_argon2id() {
        let auth = AuthentificateurLocal::try_nouveau(
            Arc::new(RwLock::new(BaseUtilisateurs::vide())),
            Vec::new(),
            Duration::ZERO,
            1,
        );
        assert!(auth.is_ok());
        let auth = auth.unwrap();
        assert!(!auth.empreinte_fictive.is_empty());
        assert!(verifier_phc_charge(&auth.empreinte_fictive).is_ok());
    }

    // Une source d'entropie absente remonte une erreur au lieu d'une clé nulle.
    // exigence: BRIEF-SEC-5
    #[test]
    fn echec_aleatoire_est_propage() {
        let mut cle = [0u8; 32];
        let chemin =
            std::env::temp_dir().join(format!("wp425-aleatoire-absent-{}", std::process::id()));
        assert!(remplir_aleatoire(&chemin, &mut cle).is_err());
    }

    // L'instant de relecture reste valide même si le recul ne peut être représenté.
    // exigence: NSO-OPS-AAA-01
    #[test]
    fn instant_initial_de_relecture_est_borne() {
        let maintenant = Instant::now();
        assert!(instant_relecture_initial(maintenant) <= maintenant);
    }

    // Le chargement refuse un algorithme différent ou des paramètres trop coûteux.
    // exigence: BRIEF-TECH-13
    #[test]
    fn chargement_refuse_algorithme_et_parametres_phc_hors_bornes() {
        let valide = hacher("test-parametres-phc").unwrap();
        let autre_algo = valide.replacen("argon2id", "argon2i", 1);
        let memoire_geante = valide.replacen("m=19456", "m=999999999", 1);
        assert!(verifier_phc_charge(&valide).is_ok());
        assert!(verifier_phc_charge(&autre_algo).is_err());
        assert!(verifier_phc_charge(&memoire_geante).is_err());
    }

    // La longueur explicite sépare les frontières nom / mot de passe.
    // exigence: NSO-OPS-AAA-03
    #[test]
    fn empreinte_cache_prefixe_la_longueur_du_nom() {
        let auth = AuthentificateurLocal::try_nouveau(
            Arc::new(RwLock::new(BaseUtilisateurs::vide())),
            Vec::new(),
            Duration::ZERO,
            1,
        )
        .unwrap();
        assert_ne!(
            auth.empreinte_cache("a", "bc"),
            auth.empreinte_cache("ab", "c")
        );
    }

    #[test]
    fn valide_nom_borne() {
        assert!(valider_nom("admin").is_ok());
        assert!(valider_nom("-admin").is_err());
    }
    #[test]
    fn comparaison_constant_reconnait_egalite() {
        assert!(egalite_temps_constant(b"abc", b"abc"));
        assert!(!egalite_temps_constant(b"abc", b"abd"));
    }

    #[test]
    fn mesure_hachage_mot_de_passe_a_la_limite() {
        let mot_de_passe = "x".repeat(MOT_DE_PASSE_MAX);
        let debut = Instant::now();
        let empreinte = hacher(&mot_de_passe);
        let duree = debut.elapsed();
        assert!(empreinte.is_ok());
        eprintln!("WP425 hachage Argon2id pour {MOT_DE_PASSE_MAX} octets en release : {duree:?}");
    }
}
