//! Identifiants stockés **chiffrés** (contrat J2 de WP203, corps de WP215).
//!
//! L'utilisateur et le mot de passe SSH d'un équipement peuvent être gardés dans la fiche de
//! l'inventaire, chiffrés avec **AES-256-GCM** (`BRIEF-SEC-2`, `NSO-DEVICE-AUTHGROUP-13`). Le magasin
//! garde tout l'historique : un secret en clair y resterait pour toujours ; seul le chiffré y entre.
//!
//! # Clé maîtresse
//!
//! 32 octets, **jamais dans le magasin, le dépôt, les traces ni les erreurs**. Sources, dans cet
//! ordre ([`CleMaitresse::depuis_environnement`]) :
//!
//! 1. la variable d'environnement [`VARIABLE_CLE_MAITRESSE`] (`NOS_CLE_MAITRESSE`) : 32 octets en
//!    base 64 (alphabet standard, avec ou sans `=` final) ;
//! 2. sinon le fichier désigné par [`VARIABLE_CLE_MAITRESSE_FICHIER`] (`NOS_CLE_MAITRESSE_FICHIER`) :
//!    le même texte (espaces et sauts de ligne de fin ignorés). Sous Unix, un fichier lisible par le
//!    groupe ou les autres (`mode & 0o077 != 0`) est **refusé** (`CleMaitresseInvalide`).
//!
//! Les deux variables données ensemble : `CleMaitresseInvalide` (ambiguïté). Aucune des deux :
//! `CleMaitresseAbsente`, **dès** le premier usage des identifiants chiffrés (jamais plus tard).
//!
//! # Chiffrement
//!
//! `chiffrer` produit `nonce (12 octets aléatoires, neufs à chaque appel) ‖ chiffré ‖ étiquette (16 octets)`.
//! Le texte clair est `longueur(u32 LE) ‖ utilisateur ‖ longueur(u32 LE) ‖ mot de passe` (UTF-8). La
//! **donnée authentifiée** est `"nos-identifiants-v1" ‖ 0x00 ‖ identifiant de l'équipement` : un chiffré
//! copié dans la fiche d'un autre équipement est refusé (`DechiffrementImpossible`), de même qu'un
//! chiffré modifié, tronqué ou déchiffré avec une autre clé. Utilisateur et mot de passe doivent être
//! **non vides** (`ModificationInvalide`).
//!
//! # Aucun secret visible
//!
//! `Debug` et `Display` de [`CleMaitresse`], [`IdentifiantsChiffres`] et [`IdentifiantsEnClair`]
//! n'écrivent jamais un octet de secret (`***` ou une taille). Les erreurs ne recopient ni le secret,
//! ni la clé, ni un octet du chiffré.
//!
//! ```no_run
//! use nos_devices::identifiants::{chiffrer, dechiffrer, CleMaitresse};
//! use nos_store::moteur::IdEquipement;
//!
//! # fn exemple() -> Result<(), Box<dyn std::error::Error>> {
//! let cle = CleMaitresse::depuis_octets([7; 32]);
//! let r1 = IdEquipement::nouveau("r1")?;
//! let c = chiffrer("admin", "motdepasse", &cle, &r1)?;
//! let clair = dechiffrer(&c, &cle, &r1)?;
//! assert_eq!(clair.utilisateur(), "admin");
//! # Ok(()) }
//! ```

use std::fmt;
use std::io::Read;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

use nos_store::moteur::IdEquipement;

use crate::erreurs::ErreurEquipement;

/// Variable d'environnement qui porte la clé maîtresse (32 octets en base 64).
pub const VARIABLE_CLE_MAITRESSE: &str = "NOS_CLE_MAITRESSE";

/// Variable d'environnement qui désigne un fichier (hors dépôt) contenant la clé maîtresse.
pub const VARIABLE_CLE_MAITRESSE_FICHIER: &str = "NOS_CLE_MAITRESSE_FICHIER";

/// Taille de la clé maîtresse, en octets.
pub const TAILLE_CLE: usize = 32;

/// Taille du nonce d'AES-GCM, en octets.
pub const TAILLE_NONCE: usize = 12;

/// Clé maîtresse AES-256. Pas de `Clone` ni de `PartialEq` (une copie de plus est une fuite de plus) ;
/// `Debug` écrit `CleMaitresse(***)`.
///
/// ```
/// use nos_devices::identifiants::CleMaitresse;
///
/// let c = CleMaitresse::depuis_octets([1; 32]);
/// assert_eq!(format!("{c:?}"), "CleMaitresse(***)");
/// ```
pub struct CleMaitresse {
    _octets: [u8; TAILLE_CLE],
}

impl fmt::Debug for CleMaitresse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CleMaitresse(***)")
    }
}

impl CleMaitresse {
    /// Construit la clé à partir de ses 32 octets (tests, coffre-fort futur) : **sans** lire
    /// l'environnement.
    ///
    /// ```
    /// use nos_devices::identifiants::CleMaitresse;
    ///
    /// let _c = CleMaitresse::depuis_octets([0xAB; 32]);
    /// ```
    pub fn depuis_octets(octets: [u8; TAILLE_CLE]) -> CleMaitresse {
        CleMaitresse { _octets: octets }
    }

    /// Lit la clé dans l'environnement (règles du module). Appelée **une fois** par le serveur au
    /// premier usage d'identifiants chiffrés.
    ///
    /// # Erreurs
    ///
    /// [`ErreurEquipement::CleMaitresseAbsente`] (aucune source), [`ErreurEquipement::CleMaitresseInvalide`]
    /// (base 64 invalide, longueur ≠ 32 octets, deux sources, fichier illisible ou lisible par tous ;
    /// le message ne recopie jamais la valeur).
    ///
    /// ```no_run
    /// use nos_devices::identifiants::CleMaitresse;
    ///
    /// let _cle = CleMaitresse::depuis_environnement();
    /// ```
    pub fn depuis_environnement() -> Result<CleMaitresse, ErreurEquipement> {
        let variable = std::env::var(VARIABLE_CLE_MAITRESSE).ok();
        let fichier = std::env::var(VARIABLE_CLE_MAITRESSE_FICHIER).ok();
        match (variable, fichier) {
            (Some(_), Some(_)) => Err(ErreurEquipement::CleMaitresseInvalide {
                raison: "deux sources configurées".to_owned(),
            }),
            (Some(valeur), None) => Self::depuis_base64(&valeur),
            (None, Some(chemin)) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let meta = std::fs::metadata(&chemin).map_err(|_| {
                        ErreurEquipement::CleMaitresseInvalide {
                            raison: "fichier illisible".to_owned(),
                        }
                    })?;
                    if meta.permissions().mode() & 0o077 != 0 {
                        return Err(ErreurEquipement::CleMaitresseInvalide {
                            raison: "fichier lisible par le groupe ou les autres".to_owned(),
                        });
                    }
                }
                let contenu = std::fs::read_to_string(&chemin).map_err(|_| {
                    ErreurEquipement::CleMaitresseInvalide {
                        raison: "fichier illisible".to_owned(),
                    }
                })?;
                Self::depuis_base64(contenu.trim())
            }
            (None, None) => Err(ErreurEquipement::CleMaitresseAbsente {
                equipement: None,
                variable: VARIABLE_CLE_MAITRESSE.to_owned(),
            }),
        }
    }

    /// Lit la clé dans un texte base 64 (celui de la variable ou du fichier).
    ///
    /// # Erreurs
    ///
    /// [`ErreurEquipement::CleMaitresseInvalide`].
    ///
    /// ```no_run
    /// use nos_devices::identifiants::CleMaitresse;
    ///
    /// assert!(CleMaitresse::depuis_base64("pas du base 64").is_err());
    /// ```
    pub fn depuis_base64(texte: &str) -> Result<CleMaitresse, ErreurEquipement> {
        let invalide = || ErreurEquipement::CleMaitresseInvalide {
            raison: "base 64 standard invalide ou longueur différente de 32 octets".to_owned(),
        };
        let brut = texte.strip_suffix('=').unwrap_or(texte);
        if brut.len() != 43
            || texte.len() > 44
            || texte
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b == b'+' || b == b'/') && b != b'=')
        {
            return Err(invalide());
        }
        let mut sortie = Vec::with_capacity(32);
        let mut acc = 0u32;
        let mut bits = 0u8;
        for b in brut.bytes() {
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return Err(invalide()),
            };
            acc = (acc << 6) | u32::from(v);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                sortie.push((acc >> bits) as u8);
                acc &= (1 << bits) - 1;
            }
        }
        if sortie.len() != 32 || acc != 0 {
            return Err(invalide());
        }
        let mut cle = [0u8; 32];
        cle.copy_from_slice(&sortie);
        Ok(CleMaitresse::depuis_octets(cle))
    }
}

/// Identifiants chiffrés, tels que stockés dans la fiche (`nonce ‖ chiffré ‖ étiquette`). `Debug` :
/// la taille seulement.
///
/// ```
/// use nos_devices::identifiants::IdentifiantsChiffres;
///
/// let c = IdentifiantsChiffres::depuis_octets(vec![0; 40]);
/// assert_eq!(format!("{c:?}"), "IdentifiantsChiffres(40 octets)");
/// assert_eq!(c.octets().len(), 40);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct IdentifiantsChiffres {
    octets: Vec<u8>,
}

impl fmt::Debug for IdentifiantsChiffres {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentifiantsChiffres({} octets)", self.octets.len())
    }
}

impl IdentifiantsChiffres {
    /// Enveloppe des octets lus dans une fiche. **Aucun contrôle** (un chiffré trop court est refusé
    /// au déchiffrement : `DechiffrementImpossible`).
    ///
    /// ```
    /// let _c = nos_devices::identifiants::IdentifiantsChiffres::depuis_octets(Vec::new());
    /// ```
    pub fn depuis_octets(octets: Vec<u8>) -> IdentifiantsChiffres {
        IdentifiantsChiffres { octets }
    }

    /// Les octets à écrire dans la fiche.
    ///
    /// ```
    /// # fn exemple(c: &nos_devices::identifiants::IdentifiantsChiffres) {
    /// let _ = c.octets();
    /// # }
    /// ```
    pub fn octets(&self) -> &[u8] {
        &self.octets
    }
}

/// Identifiants déchiffrés, à n'utiliser que pour construire une cible SSH. `Debug` :
/// `IdentifiantsEnClair { utilisateur: "***", mot_de_passe: "***" }`. Pas de `Display`.
///
/// ```no_run
/// # fn exemple(c: &nos_devices::identifiants::IdentifiantsEnClair) {
/// assert!(!c.utilisateur().is_empty() && !c.mot_de_passe().is_empty());
/// # }
/// ```
pub struct IdentifiantsEnClair {
    utilisateur: String,
    mot_de_passe: String,
}

impl fmt::Debug for IdentifiantsEnClair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentifiantsEnClair")
            .field("utilisateur", &"***")
            .field("mot_de_passe", &"***")
            .finish()
    }
}

impl IdentifiantsEnClair {
    /// Nom d'utilisateur.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_devices::identifiants::IdentifiantsEnClair) {
    /// let _u = c.utilisateur();
    /// # }
    /// ```
    pub fn utilisateur(&self) -> &str {
        &self.utilisateur
    }

    /// Mot de passe.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_devices::identifiants::IdentifiantsEnClair) {
    /// let _m = c.mot_de_passe();
    /// # }
    /// ```
    pub fn mot_de_passe(&self) -> &str {
        &self.mot_de_passe
    }
}

/// Chiffre `utilisateur` et `mot_de_passe` pour l'équipement `equipement` (règles du module). Deux
/// appels avec les mêmes entrées donnent deux chiffrés **différents** (nonce frais).
///
/// # Erreurs
///
/// [`ErreurEquipement::ModificationInvalide`] (utilisateur ou mot de passe vide, ou de plus de 1 024
/// octets).
///
/// ```no_run
/// use nos_devices::identifiants::{chiffrer, CleMaitresse};
/// use nos_store::moteur::IdEquipement;
///
/// # fn exemple(r1: &IdEquipement) -> Result<(), nos_devices::erreurs::ErreurEquipement> {
/// let c = chiffrer("admin", "secret", &CleMaitresse::depuis_octets([3; 32]), r1)?;
/// assert!(c.octets().len() > 12 + 16);
/// # Ok(()) }
/// ```
pub fn chiffrer(
    utilisateur: &str,
    mot_de_passe: &str,
    cle: &CleMaitresse,
    equipement: &IdEquipement,
) -> Result<IdentifiantsChiffres, ErreurEquipement> {
    if utilisateur.is_empty()
        || mot_de_passe.is_empty()
        || utilisateur.len() > 1024
        || mot_de_passe.len() > 1024
    {
        return Err(ErreurEquipement::ModificationInvalide {
            equipement: equipement.clone(),
            champ: "identifiants".to_owned(),
            raison: "valeurs vides ou dépassant 1 024 octets".to_owned(),
        });
    }
    let mut clair = Vec::new();
    clair.extend_from_slice(&(utilisateur.len() as u32).to_le_bytes());
    clair.extend_from_slice(utilisateur.as_bytes());
    clair.extend_from_slice(&(mot_de_passe.len() as u32).to_le_bytes());
    clair.extend_from_slice(mot_de_passe.as_bytes());
    let mut nonce = [0u8; TAILLE_NONCE];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut nonce))
        .map_err(|_| ErreurEquipement::CleMaitresseInvalide {
            raison: "générateur aléatoire indisponible".to_owned(),
        })?;
    let cipher = Aes256Gcm::new_from_slice(&cle._octets).map_err(|_| {
        ErreurEquipement::CleMaitresseInvalide {
            raison: "clé AES invalide".to_owned(),
        }
    })?;
    let aad = [
        b"nos-identifiants-v1\0".as_slice(),
        equipement.as_str().as_bytes(),
    ]
    .concat();
    let nonce_array =
        Nonce::try_from(nonce.as_slice()).map_err(|_| ErreurEquipement::CleMaitresseInvalide {
            raison: "nonce invalide".to_owned(),
        })?;
    let chiffre = cipher
        .encrypt(
            &nonce_array,
            Payload {
                msg: &clair,
                aad: &aad,
            },
        )
        .map_err(|_| ErreurEquipement::CleMaitresseInvalide {
            raison: "chiffrement impossible".to_owned(),
        })?;
    let mut resultat = nonce.to_vec();
    resultat.extend_from_slice(&chiffre);
    Ok(IdentifiantsChiffres::depuis_octets(resultat))
}

/// Déchiffre. Échoue sans jamais rendre un secret faux ni vide.
///
/// # Erreurs
///
/// [`ErreurEquipement::DechiffrementImpossible`] : mauvaise clé, chiffré d'un autre équipement,
/// modifié, tronqué (moins de 28 octets), texte clair mal formé. Le message ne contient ni le secret,
/// ni la clé, ni un octet du chiffré.
///
/// ```no_run
/// use nos_devices::identifiants::{dechiffrer, CleMaitresse, IdentifiantsChiffres};
/// use nos_store::moteur::IdEquipement;
///
/// # fn exemple(r1: &IdEquipement) {
/// let r = dechiffrer(&IdentifiantsChiffres::depuis_octets(vec![0; 12]), &CleMaitresse::depuis_octets([3; 32]), r1);
/// assert!(r.is_err());
/// # }
/// ```
pub fn dechiffrer(
    chiffres: &IdentifiantsChiffres,
    cle: &CleMaitresse,
    equipement: &IdEquipement,
) -> Result<IdentifiantsEnClair, ErreurEquipement> {
    let err = || ErreurEquipement::DechiffrementImpossible {
        equipement: equipement.clone(),
    };
    if chiffres.octets.len() < TAILLE_NONCE + 16 {
        return Err(err());
    }
    let (nonce, reste) = chiffres.octets.split_at(TAILLE_NONCE);
    let cipher = Aes256Gcm::new_from_slice(&cle._octets).map_err(|_| err())?;
    let aad = [
        b"nos-identifiants-v1\0".as_slice(),
        equipement.as_str().as_bytes(),
    ]
    .concat();
    let nonce_array = Nonce::try_from(nonce).map_err(|_| err())?;
    let clair = cipher
        .decrypt(
            &nonce_array,
            Payload {
                msg: reste,
                aad: &aad,
            },
        )
        .map_err(|_| err())?;
    let mut pos = 0usize;
    let lire = |p: &mut usize| -> Option<String> {
        let fin_len = p.checked_add(4)?;
        let lb = clair.get(*p..fin_len)?;
        let n = u32::from_le_bytes([lb[0], lb[1], lb[2], lb[3]]) as usize;
        *p = fin_len;
        let fin = p.checked_add(n)?;
        let s = std::str::from_utf8(clair.get(*p..fin)?).ok()?.to_owned();
        *p = fin;
        Some(s)
    };
    let utilisateur = lire(&mut pos).ok_or_else(err)?;
    let mot_de_passe = lire(&mut pos).ok_or_else(err)?;
    if pos != clair.len() || utilisateur.is_empty() || mot_de_passe.is_empty() {
        return Err(err());
    }
    Ok(IdentifiantsEnClair {
        utilisateur,
        mot_de_passe,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: BRIEF-SEC-2
    #[test]
    fn aller_retour_et_authentification_par_equipement() {
        let cle = CleMaitresse::depuis_octets([0x5A; TAILLE_CLE]);
        let id = IdEquipement::nouveau("routeur-1").unwrap_or_else(|e| panic!("id valide: {e}"));
        let autre = IdEquipement::nouveau("routeur-2").unwrap_or_else(|e| panic!("id valide: {e}"));
        let chiffre = chiffrer("admin", "mot-de-passe", &cle, &id)
            .unwrap_or_else(|e| panic!("chiffrement valide: {e}"));
        let clair =
            dechiffrer(&chiffre, &cle, &id).unwrap_or_else(|e| panic!("déchiffrement valide: {e}"));
        assert_eq!(clair.utilisateur(), "admin");
        assert!(dechiffrer(&chiffre, &cle, &autre).is_err());
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn base64_refuse_une_cle_tronquee() {
        assert!(CleMaitresse::depuis_base64("AA==").is_err());
    }

    // exigence: BRIEF-SEC-2
    #[test]
    fn base64_refuse_les_bits_de_remplissage_non_nuls() {
        // 32 octets nuls encodés en base 64 sans remplissage ; le dernier symbole
        // change seulement les bits inutilisés et ne doit pas être accepté.
        let cle_non_canonique = format!("{}B", "A".repeat(42));
        assert!(CleMaitresse::depuis_base64(&cle_non_canonique).is_err());
    }

    // exigence: BRIEF-SEC-2
    #[test]
    fn dechiffrement_refuse_champs_vides_et_octets_trailing_authentifies() {
        let cle = CleMaitresse::depuis_octets([0x37; TAILLE_CLE]);
        let id = IdEquipement::nouveau("routeur-format").expect("id valide");
        let chiffrer_clair = |clair: &[u8]| {
            let cipher = Aes256Gcm::new_from_slice(&cle._octets).expect("clé AES valide");
            let nonce = [0x19; TAILLE_NONCE];
            let aad = [b"nos-identifiants-v1\0".as_slice(), id.as_str().as_bytes()].concat();
            let chiffre = cipher
                .encrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: clair,
                        aad: &aad,
                    },
                )
                .expect("chiffrement réussi");
            let mut octets = nonce.to_vec();
            octets.extend_from_slice(&chiffre);
            IdentifiantsChiffres::depuis_octets(octets)
        };

        let mut utilisateur_vide = Vec::new();
        utilisateur_vide.extend_from_slice(&0u32.to_le_bytes());
        utilisateur_vide.extend_from_slice(&1u32.to_le_bytes());
        utilisateur_vide.extend_from_slice(b"x");
        assert!(dechiffrer(&chiffrer_clair(&utilisateur_vide), &cle, &id).is_err());

        let mut trailing = Vec::new();
        trailing.extend_from_slice(&1u32.to_le_bytes());
        trailing.extend_from_slice(b"u");
        trailing.extend_from_slice(&1u32.to_le_bytes());
        trailing.extend_from_slice(b"p!");
        assert!(dechiffrer(&chiffrer_clair(&trailing), &cle, &id).is_err());
    }

    // exigence: BRIEF-SEC-2
    #[test]
    fn dechiffrement_refuse_la_longueur_exacte_du_nonce_et_de_l_etiquette() {
        let chiffres = IdentifiantsChiffres::depuis_octets(vec![0; TAILLE_NONCE + 16]);
        let cle = CleMaitresse::depuis_octets([0x61; TAILLE_CLE]);
        let id = IdEquipement::nouveau("routeur-limite").expect("id valide");

        assert!(dechiffrer(&chiffres, &cle, &id).is_err());
    }
}
