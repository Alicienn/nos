//! Inventaire des équipements (contrat WP105, J1).
//!
//! L'inventaire est la liste des équipements gérés (`NSO-DEVICE-ARBRE-01`). Il est **persisté dans
//! `nos-store`** : chaque ajout ou retrait est un commit du journal portant un changement
//! `ChangementEquipement::Fiche`. La fiche est encodée par [`encoder_fiche`] (format déterministe
//! décrit ci-dessous, sans nouvelle dépendance) et ne contient **jamais un secret** : seuls les
//! **noms** des variables d'environnement qui portent l'utilisateur et le mot de passe y figurent
//! (J1 ; le chiffrement des identifiants est prévu en J2, WP215).
//!
//! ## Règles
//!
//! - Le nom est un `IdEquipement` (1 à 64 caractères parmi `[A-Za-z0-9._-]`, jamais de `/`) ; il sert
//!   de clé dans le magasin. Un nom refusé donne [`ErreurEquipement::NomInvalide`].
//! - Le nom est unique et sensible à la casse (`NSO-DEVICE-ARBRE-02`) ; un doublon donne
//!   [`ErreurEquipement::Doublon`].
//! - `hote` est obligatoire (`NSO-DEVICE-ARBRE-03`) ; `port` vaut 830 par défaut
//!   (`NSO-DEVICE-ARBRE-04`, [`PORT_PAR_DEFAUT`]) ; `profil` désigne le type d'équipement et le
//!   protocole sud (`NSO-DEVICE-ARBRE-05`) : en J1, le nom d'un profil de `nos-connect`.
//! - Aucune limite sur le nombre d'équipements. J1 en exerce un seul.
//! - `capacites` est la liste des URI du dernier `<hello>` reçu (vide avant la première connexion
//!   réussie). Elle sert à calculer les `ReglagesEffectifs` **sans connexion** (contrat `nos-connect`
//!   §6.2) : voir [`Equipement::reglages_hors_ligne`] et [`Inventaire::memoriser_capacites`].
//!
//! ## Validation (`Equipement::valider`, appelée par `ajouter`)
//!
//! Dans cet ordre, la première règle violée donne [`ErreurEquipement::InventaireInvalide`] :
//! 1. `hote` : 1 à 255 octets, aucun caractère de contrôle, espace ni `/` ;
//! 2. `port` : différent de 0 ;
//! 3. `profil` : non vide ;
//! 4. noms de variables (utilisateur, mot de passe) : forme `[A-Za-z_][A-Za-z0-9_]*` ;
//! 5. `empreinte_hote` : non vide, sans caractère de contrôle (le **format** `SHA256:…` est contrôlé
//!    par `nos-connect` avant toute connexion ; M5 ne le contrôle pas, pour ne pas dupliquer la règle) ;
//! 6. `capacites` : aucune entrée vide, aucun caractère de contrôle. Ce contrôle ne vaut que pour
//!    `ajouter` : les capacités venues de M6 (synchronisation, `memoriser_capacites`) sont
//!    acceptées telles quelles, pour qu'une synchronisation réussie n'échoue jamais ensuite.
//!
//! ## Format de la fiche (version 1)
//!
//! ```text
//! "NOSEQ" (5 octets) | version u8 = 1
//! id : texte | hote : texte | port : u16 petit-boutiste | profil : texte
//! source : tag u8 (1 = Environnement) puis utilisateur : texte, mot_de_passe : texte
//! empreinte_hote : texte | n : u32 petit-boutiste | n × texte (capacites)
//! texte = longueur u32 petit-boutiste, puis octets UTF-8
//! ```
//!
//! Aucun octet après la dernière capacité. Tag de source 2 (J2, WP203) : identifiants chiffrés,
//! `2 | n u32 petit-boutiste | n octets` à la place de `utilisateur` et `mot_de_passe` ; les tags 3 et
//! suivants sont réservés ; une fiche sans identifiants chiffrés garde les octets de J1 (tag 1). Le
//! décodeur ne réserve jamais de mémoire d'après une longueur annoncée (`n` est borné par les octets
//! restants). Un octet qui ne respecte pas le format donne [`ErreurEquipement::FicheCorrompue`],
//! jamais un `panic!`.
//!
//! ## Atomicité
//!
//! `ajouter`, `retirer` et `memoriser_capacites` font leur vérification **et** leur écriture sous une
//! même transaction d'écriture du magasin. Procédé : ouvrir `Magasin::ecriture()`, lire la fiche par
//! `Magasin::lire_fiche` **dans le même fil**, puis `TransactionEcriture::ajouter` et `valider`
//! (le magasin refuse une seconde écriture dans le même fil et attend celle d'un autre fil : deux
//! ajouts concurrents du même nom, un seul réussit). M5 appelle le magasin directement
//! (appels bloquants courts) : l'appelant fournit un runtime tokio multi-fil.
//!
//! ```no_run
//! use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants};
//! use nos_store::moteur::{Horodatage, Magasin};
//!
//! # fn exemple() -> Result<(), Box<dyn std::error::Error>> {
//! let magasin = Magasin::en_memoire()?;
//! let inventaire = Inventaire::sur(&magasin);
//! let r1 = Equipement::nouveau(
//!     "r1",
//!     "192.0.2.10",
//!     "nokia-sros",
//!     SourceIdentifiants::Environnement {
//!         utilisateur: "NOS_R1_UTILISATEUR".to_owned(),
//!         mot_de_passe: "NOS_R1_MOT_DE_PASSE".to_owned(),
//!     },
//!     "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
//! )?;
//! inventaire.ajouter(r1, &["nokia-sros".to_owned()], "alice", Horodatage(1_700_000_000_000))?;
//! assert_eq!(inventaire.lister()?.len(), 1);
//! # Ok(()) }
//! ```

use std::fmt;

use nos_connect::netconf_client::Capacites;
use nos_connect::netconf_transport::{
    Authentification, CibleSsh, PORT_NETCONF_DEFAUT, Secret, VerificationHote,
};
use nos_connect::profil::{ProfilEquipement, ReglagesEffectifs};
use nos_store::moteur::{ChangementEquipement, Horodatage, IdEquipement, Magasin, NumeroCommit};

use crate::erreurs::ErreurEquipement;
use crate::identifiants::{CleMaitresse, IdentifiantsChiffres};

/// Port NETCONF par défaut (830, `NSO-DEVICE-ARBRE-04`).
pub const PORT_PAR_DEFAUT: u16 = PORT_NETCONF_DEFAUT;

const MAGIE_FICHE: &[u8; 5] = b"NOSEQ";
const VERSION_FICHE: u8 = 1;
const TAG_SOURCE_ENVIRONNEMENT: u8 = 1;
/// Tag de fiche des identifiants chiffrés (J2, WP203) : `2 | n u32 LE | n octets` (nonce, chiffré, étiquette).
const TAG_SOURCE_CHIFFRES: u8 = 2;

/// Vérifie la validité d'un nom de variable d'environnement : `[A-Za-z_][A-Za-z0-9_]*`.
fn est_nom_variable_valide(nom: &str) -> bool {
    let mut chars = nom.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// D'où viennent l'utilisateur et le mot de passe SSH d'un équipement.
///
/// J1 : seulement des variables d'environnement (catalogue §6.8). Ce type ne porte que des
/// **noms** de variables ; ses `Debug` et `Display` n'affichent jamais une valeur (elles ne sont
/// pas lues ici).
///
/// ```
/// use nos_devices::inventaire::SourceIdentifiants;
///
/// let s = SourceIdentifiants::Environnement {
///     utilisateur: "NOS_U".to_owned(),
///     mot_de_passe: "NOS_P".to_owned(),
/// };
/// assert_eq!(s.to_string(), "variables d'environnement NOS_U (utilisateur) et NOS_P (mot de passe)");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceIdentifiants {
    /// Variables d'environnement lues au moment de la connexion.
    Environnement {
        /// Nom de la variable qui porte l'utilisateur.
        utilisateur: String,
        /// Nom de la variable qui porte le mot de passe.
        mot_de_passe: String,
    },
    /// **J2** : utilisateur et mot de passe **chiffrés** (AES-256-GCM, voir `identifiants`), stockés
    /// dans la fiche (tag 2). `Debug` n'écrit qu'une taille.
    Chiffres(IdentifiantsChiffres),
}

impl fmt::Display for SourceIdentifiants {
    /// `variables d'environnement <U> (utilisateur) et <P> (mot de passe)` : des noms, jamais des
    /// valeurs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SourceIdentifiants::Environnement {
                utilisateur,
                mot_de_passe,
            } => write!(
                f,
                "variables d'environnement {utilisateur} (utilisateur) et {mot_de_passe} (mot de passe)"
            ),
            SourceIdentifiants::Chiffres(_) => f.write_str("identifiants chiffrés"),
        }
    }
}

/// Modification d'une fiche d'équipement (`Inventaire::modifier`). Chaque champ `Some` remplace la
/// valeur actuelle ; `None` la laisse **telle quelle** (octets identiques). `Default` : aucune
/// modification. Les capacités ne se modifient pas ici (`memoriser_capacites`).
///
/// `Debug` n'écrit jamais d'octet de secret (`SourceIdentifiants::Chiffres` n'écrit qu'une taille).
///
/// ```
/// use nos_devices::inventaire::ModificationEquipement;
///
/// let m = ModificationEquipement { port: Some(2022), ..ModificationEquipement::default() };
/// assert!(m.hote.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModificationEquipement {
    /// Nouvelle adresse (mêmes règles que `Equipement::valider`).
    pub hote: Option<String>,
    /// Nouveau port (≠ 0).
    pub port: Option<u16>,
    /// Nouveau profil (doit figurer dans `profils_connus`).
    pub profil: Option<String>,
    /// Nouvelle empreinte de clé d'hôte.
    pub empreinte_hote: Option<String>,
    /// Nouvelle source d'identifiants (typiquement `SourceIdentifiants::Chiffres`, produite par
    /// `chiffrer`).
    pub identifiants: Option<SourceIdentifiants>,
}

/// Une fiche d'équipement de l'inventaire.
///
/// Aucun champ ne porte un secret. `Debug` est dérivé et `Display` écrit
/// `<id> (<hote>:<port>, profil <profil>)`.
///
/// ```no_run
/// use nos_devices::inventaire::{Equipement, SourceIdentifiants};
///
/// # fn exemple() -> Result<(), nos_devices::erreurs::ErreurEquipement> {
/// let r1 = Equipement::nouveau(
///     "r1",
///     "192.0.2.10",
///     "nokia-sros",
///     SourceIdentifiants::Environnement {
///         utilisateur: "NOS_R1_UTILISATEUR".to_owned(),
///         mot_de_passe: "NOS_R1_MOT_DE_PASSE".to_owned(),
///     },
///     "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
/// )?
/// .avec_port(2022);
/// assert_eq!(r1.port, 2022);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Equipement {
    /// Nom unique (clé du magasin).
    pub id: IdEquipement,
    /// Adresse IP ou nom d'hôte de l'interface de gestion (`NSO-DEVICE-ARBRE-03`).
    pub hote: String,
    /// Port TCP ; 830 par défaut.
    pub port: u16,
    /// Nom du profil `nos-connect` de l'équipement.
    pub profil: String,
    /// D'où viennent l'utilisateur et le mot de passe (des noms de variables).
    pub identifiants: SourceIdentifiants,
    /// Empreinte attendue de la clé d'hôte SSH, au format d'OpenSSH (`SHA256:…`). La clé d'hôte est
    /// toujours vérifiée avant l'authentification (`nos-connect`, invariant C3).
    pub empreinte_hote: String,
    /// URI des capacités du dernier `<hello>` reçu, dans l'ordre reçu ; vide avant la première
    /// connexion réussie.
    pub capacites: Vec<String>,
}

impl Equipement {
    /// Construit une fiche : port [`PORT_PAR_DEFAUT`], `capacites` vide. Valide le nom avec
    /// [`nom_equipement`] ; ne valide **pas** les autres champs (c'est le rôle de
    /// [`Equipement::valider`], appelée par `Inventaire::ajouter`).
    ///
    /// # Erreurs
    ///
    /// [`ErreurEquipement::NomInvalide`] (nom vide, de plus de 64 caractères, ou avec un caractère
    /// hors `[A-Za-z0-9._-]`).
    ///
    /// ```no_run
    /// use nos_devices::inventaire::{Equipement, SourceIdentifiants, PORT_PAR_DEFAUT};
    ///
    /// # fn exemple() -> Result<(), nos_devices::erreurs::ErreurEquipement> {
    /// let r1 = Equipement::nouveau(
    ///     "r1",
    ///     "192.0.2.10",
    ///     "nokia-sros",
    ///     SourceIdentifiants::Environnement {
    ///         utilisateur: "NOS_U".to_owned(),
    ///         mot_de_passe: "NOS_P".to_owned(),
    ///     },
    ///     "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
    /// )?;
    /// assert_eq!(r1.port, PORT_PAR_DEFAUT);
    /// assert!(r1.capacites.is_empty());
    /// # Ok(()) }
    /// ```
    pub fn nouveau(
        nom: &str,
        hote: &str,
        profil: &str,
        identifiants: SourceIdentifiants,
        empreinte_hote: &str,
    ) -> Result<Equipement, ErreurEquipement> {
        let id = nom_equipement(nom)?;
        Ok(Equipement {
            id,
            hote: hote.to_owned(),
            port: PORT_PAR_DEFAUT,
            profil: profil.to_owned(),
            identifiants,
            empreinte_hote: empreinte_hote.to_owned(),
            capacites: Vec::new(),
        })
    }

    /// Remplace le port.
    ///
    /// ```no_run
    /// # fn exemple(r1: nos_devices::inventaire::Equipement) {
    /// let r1 = r1.avec_port(2022);
    /// assert_eq!(r1.port, 2022);
    /// # }
    /// ```
    pub fn avec_port(mut self, port: u16) -> Equipement {
        self.port = port;
        self
    }

    /// Remplace les capacités du dernier `<hello>`.
    ///
    /// ```no_run
    /// # fn exemple(r1: nos_devices::inventaire::Equipement) {
    /// let r1 = r1.avec_capacites(vec!["urn:ietf:params:netconf:base:1.1".to_owned()]);
    /// assert_eq!(r1.capacites.len(), 1);
    /// # }
    /// ```
    pub fn avec_capacites(mut self, capacites: Vec<String>) -> Equipement {
        self.capacites = capacites;
        self
    }

    /// Contrôle les champs (règles et ordre : documentation du module).
    ///
    /// # Erreurs
    ///
    /// [`ErreurEquipement::InventaireInvalide`], dont `raison` commence par `équipement <id> :`.
    ///
    /// ```no_run
    /// # fn exemple(r1: nos_devices::inventaire::Equipement) -> Result<(), nos_devices::erreurs::ErreurEquipement> {
    /// r1.avec_port(0).valider().unwrap_err();
    /// # Ok(()) }
    /// ```
    pub fn valider(&self) -> Result<(), ErreurEquipement> {
        let octets_hote = self.hote.as_bytes();
        if octets_hote.is_empty()
            || octets_hote.len() > 255
            || self
                .hote
                .chars()
                .any(|c| c.is_control() || c == ' ' || c == '/')
        {
            return Err(ErreurEquipement::InventaireInvalide {
                raison: format!("équipement {} : hôte invalide", self.id),
            });
        }

        if self.port == 0 {
            return Err(ErreurEquipement::InventaireInvalide {
                raison: format!("équipement {} : port 0 interdit", self.id),
            });
        }

        if self.profil.is_empty() {
            return Err(ErreurEquipement::InventaireInvalide {
                raison: format!("équipement {} : nom de profil vide", self.id),
            });
        }

        match &self.identifiants {
            SourceIdentifiants::Environnement {
                utilisateur,
                mot_de_passe,
            } => {
                if !est_nom_variable_valide(utilisateur) {
                    return Err(ErreurEquipement::InventaireInvalide {
                        raison: format!(
                            "équipement {} : variable d'utilisateur « {utilisateur} » invalide",
                            self.id
                        ),
                    });
                }
                if !est_nom_variable_valide(mot_de_passe) {
                    return Err(ErreurEquipement::InventaireInvalide {
                        raison: format!(
                            "équipement {} : variable de mot de passe « {mot_de_passe} » invalide",
                            self.id
                        ),
                    });
                }
            }
            // J2 : un chiffré n'a pas de forme à contrôler ici (contrôlé au déchiffrement).
            SourceIdentifiants::Chiffres(_) => {}
        }

        if self.empreinte_hote.is_empty() || self.empreinte_hote.chars().any(|c| c.is_control()) {
            return Err(ErreurEquipement::InventaireInvalide {
                raison: format!("équipement {} : empreinte d'hôte invalide", self.id),
            });
        }

        if self
            .capacites
            .iter()
            .any(|c| c.is_empty() || c.chars().any(|ch| ch.is_control()))
        {
            return Err(ErreurEquipement::InventaireInvalide {
                raison: format!("équipement {} : capacité invalide", self.id),
            });
        }

        Ok(())
    }

    /// Calcule les réglages effectifs **sans connexion**, d'après les capacités mémorisées du
    /// dernier `<hello>` : `Capacites::depuis_uris(&self.capacites)` puis
    /// `profil.reglages_effectifs(..)`. Fonction pure, aucune entrée-sortie. Le résultat est celui
    /// que la session aurait donné (contrat `nos-connect` §6.2 : les deux voies donnent les mêmes
    /// réglages) tant que l'équipement n'a pas changé de capacités.
    ///
    /// # Erreurs
    ///
    /// Dans cet ordre : [`ErreurEquipement::ProfilIncompatible`] si `profil.nom != self.profil` ;
    /// [`ErreurEquipement::CapacitesInconnues`] si `capacites` est vide ; puis, pour une erreur de
    /// `nos-connect` (capacité mal formée, cible `candidate` sans `:candidate`…),
    /// [`ErreurEquipement::depuis_connexion`].
    ///
    /// ```no_run
    /// # use nos_connect::profil::ProfilEquipement;
    /// # fn exemple(r1: nos_devices::inventaire::Equipement, profil: ProfilEquipement) -> Result<(), nos_devices::erreurs::ErreurEquipement> {
    /// let reglages = r1.reglages_hors_ligne(&profil)?;
    /// println!("{:?}", reglages.mode_defauts);
    /// # Ok(()) }
    /// ```
    pub fn reglages_hors_ligne(
        &self,
        profil: &ProfilEquipement,
    ) -> Result<ReglagesEffectifs, ErreurEquipement> {
        if profil.nom != self.profil {
            return Err(ErreurEquipement::ProfilIncompatible {
                equipement: self.id.clone(),
                raison: format!(
                    "profil « {} » différent de la fiche « {} »",
                    profil.nom, self.profil
                ),
            });
        }

        if self.capacites.is_empty() {
            return Err(ErreurEquipement::CapacitesInconnues {
                equipement: self.id.clone(),
            });
        }

        let caps = Capacites::depuis_uris(&self.capacites)
            .map_err(|e| ErreurEquipement::depuis_connexion(self.id.clone(), e))?;

        let reglages = profil
            .reglages_effectifs(&caps)
            .map_err(|e| ErreurEquipement::depuis_connexion(self.id.clone(), e))?;

        Ok(reglages)
    }
}

impl fmt::Display for Equipement {
    /// `<id> (<hote>:<port>, profil <profil>)`. Pas de secret, pas de nom de variable.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}:{}, profil {})",
            self.id, self.hote, self.port, self.profil
        )
    }
}

/// Valide un nom d'équipement avec `IdEquipement::nouveau`.
///
/// # Erreurs
///
/// [`ErreurEquipement::NomInvalide`] avec le nom reçu et la raison de `nos-store`.
///
/// ```no_run
/// use nos_devices::inventaire::nom_equipement;
///
/// assert!(nom_equipement("routeur-1").is_ok());
/// assert!(nom_equipement("a/b").is_err());
/// ```
pub fn nom_equipement(nom: &str) -> Result<IdEquipement, ErreurEquipement> {
    IdEquipement::nouveau(nom).map_err(|e| ErreurEquipement::NomInvalide {
        nom: nom.to_owned(),
        raison: e.to_string(),
    })
}

fn ecrire_texte(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len() as u32;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

/// Encode une fiche (format : documentation du module). Déterministe : mêmes champs, mêmes octets.
/// Ne contrôle rien (voir [`Equipement::valider`]).
///
/// ```no_run
/// # fn exemple(r1: &nos_devices::inventaire::Equipement) -> Result<(), nos_devices::erreurs::ErreurEquipement> {
/// use nos_devices::inventaire::{decoder_fiche, encoder_fiche};
/// let octets = encoder_fiche(r1);
/// assert_eq!(&decoder_fiche(&r1.id, &octets)?, r1);
/// # Ok(()) }
/// ```
pub fn encoder_fiche(equipement: &Equipement) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(MAGIE_FICHE);
    buf.push(VERSION_FICHE);
    ecrire_texte(&mut buf, equipement.id.as_str());
    ecrire_texte(&mut buf, &equipement.hote);
    buf.extend_from_slice(&equipement.port.to_le_bytes());
    ecrire_texte(&mut buf, &equipement.profil);
    match &equipement.identifiants {
        SourceIdentifiants::Environnement {
            utilisateur,
            mot_de_passe,
        } => {
            buf.push(TAG_SOURCE_ENVIRONNEMENT);
            ecrire_texte(&mut buf, utilisateur);
            ecrire_texte(&mut buf, mot_de_passe);
        }
        SourceIdentifiants::Chiffres(_) => {
            if let SourceIdentifiants::Chiffres(chiffres) = &equipement.identifiants {
                buf.push(TAG_SOURCE_CHIFFRES);
                buf.extend_from_slice(&(chiffres.octets().len() as u32).to_le_bytes());
                buf.extend_from_slice(chiffres.octets());
            }
        }
    }
    ecrire_texte(&mut buf, &equipement.empreinte_hote);
    let n = equipement.capacites.len() as u32;
    buf.extend_from_slice(&n.to_le_bytes());
    for cap in &equipement.capacites {
        ecrire_texte(&mut buf, cap);
    }
    buf
}

struct LecteurFiche<'a> {
    id_attendu: &'a IdEquipement,
    octets: &'a [u8],
    pos: usize,
}

impl<'a> LecteurFiche<'a> {
    fn nouveau(id_attendu: &'a IdEquipement, octets: &'a [u8]) -> Self {
        LecteurFiche {
            id_attendu,
            octets,
            pos: 0,
        }
    }

    fn erreur(&self, raison: impl Into<String>) -> ErreurEquipement {
        ErreurEquipement::FicheCorrompue {
            equipement: self.id_attendu.clone(),
            raison: raison.into(),
        }
    }

    fn lire_octets(&mut self, n: usize) -> Result<&'a [u8], ErreurEquipement> {
        if self
            .pos
            .checked_add(n)
            .is_none_or(|fin| fin > self.octets.len())
        {
            return Err(self.erreur("troncature inattendue"));
        }
        let debut = self.pos;
        self.pos += n;
        Ok(&self.octets[debut..self.pos])
    }

    fn lire_u8(&mut self) -> Result<u8, ErreurEquipement> {
        let b = self.lire_octets(1)?;
        Ok(b[0])
    }

    fn lire_u16(&mut self) -> Result<u16, ErreurEquipement> {
        let b = self.lire_octets(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn lire_u32(&mut self) -> Result<u32, ErreurEquipement> {
        let b = self.lire_octets(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn lire_texte(&mut self) -> Result<String, ErreurEquipement> {
        let len = self.lire_u32()? as usize;
        let b = self.lire_octets(len)?;
        std::str::from_utf8(b)
            .map(|s| s.to_owned())
            .map_err(|e| self.erreur(format!("UTF-8 invalide : {e}")))
    }
}

/// Décode une fiche lue sous la clé `id`.
///
/// # Erreurs
///
/// [`ErreurEquipement::FicheCorrompue`] (avec `id`) : magie ou version inconnue, tag de source
/// inconnu, longueur qui dépasse les octets restants, UTF-8 invalide, octets en trop, ou nom dans
/// la fiche différent de `id`. Jamais de `panic!`.
///
/// ```no_run
/// use nos_devices::inventaire::decoder_fiche;
/// use nos_store::moteur::IdEquipement;
///
/// # fn exemple() -> Result<(), Box<dyn std::error::Error>> {
/// let id = IdEquipement::nouveau("r1")?;
/// assert!(decoder_fiche(&id, b"pas une fiche").is_err());
/// # Ok(()) }
/// ```
pub fn decoder_fiche(id: &IdEquipement, octets: &[u8]) -> Result<Equipement, ErreurEquipement> {
    let mut lecteur = LecteurFiche::nouveau(id, octets);

    let magie = lecteur.lire_octets(5)?;
    if magie != MAGIE_FICHE {
        return Err(lecteur.erreur("magie invalide"));
    }

    let version = lecteur.lire_u8()?;
    if version != VERSION_FICHE {
        return Err(lecteur.erreur(format!("version de format inconnue : {version}")));
    }

    let nom_lu = lecteur.lire_texte()?;
    if nom_lu != id.as_str() {
        return Err(lecteur.erreur(format!(
            "nom lu « {nom_lu} » différent de l'identifiant attendu « {id} »"
        )));
    }

    let hote = lecteur.lire_texte()?;
    let port = lecteur.lire_u16()?;
    let profil = lecteur.lire_texte()?;

    let tag_source = lecteur.lire_u8()?;
    let identifiants = match tag_source {
        TAG_SOURCE_ENVIRONNEMENT => {
            let utilisateur = lecteur.lire_texte()?;
            let mot_de_passe = lecteur.lire_texte()?;
            SourceIdentifiants::Environnement {
                utilisateur,
                mot_de_passe,
            }
        }
        TAG_SOURCE_CHIFFRES => {
            let n = lecteur.lire_u32()? as usize;
            let valeur = lecteur.lire_octets(n)?.to_vec();
            SourceIdentifiants::Chiffres(IdentifiantsChiffres::depuis_octets(valeur))
        }
        autre => {
            return Err(lecteur.erreur(format!("tag de source d'identifiants inconnu : {autre}")));
        }
    };

    let empreinte_hote = lecteur.lire_texte()?;
    let n = lecteur.lire_u32()? as usize;
    let octets_restants = lecteur.octets.len() - lecteur.pos;
    if n > octets_restants / 4 {
        return Err(
            lecteur.erreur("nombre de capacités disproportionné par rapport aux octets restants")
        );
    }

    let mut capacites = Vec::with_capacity(n);
    for _ in 0..n {
        capacites.push(lecteur.lire_texte()?);
    }

    if lecteur.pos != lecteur.octets.len() {
        return Err(lecteur.erreur("octets supplémentaires après la fin de la fiche"));
    }

    Ok(Equipement {
        id: id.clone(),
        hote,
        port,
        profil,
        identifiants,
        empreinte_hote,
        capacites,
    })
}

/// Vue sur le magasin qui tient l'inventaire. Se copie librement (une référence).
///
/// ```no_run
/// use nos_devices::inventaire::Inventaire;
/// use nos_store::moteur::Magasin;
///
/// # fn exemple() -> Result<(), Box<dyn std::error::Error>> {
/// let magasin = Magasin::en_memoire()?;
/// let inventaire = Inventaire::sur(&magasin);
/// assert!(inventaire.lister()?.is_empty());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Inventaire<'m> {
    magasin: &'m Magasin,
}

impl<'m> Inventaire<'m> {
    /// Ouvre l'inventaire d'un magasin. Ne lit rien.
    ///
    /// ```no_run
    /// # fn exemple(magasin: &nos_store::moteur::Magasin) {
    /// let _inventaire = nos_devices::inventaire::Inventaire::sur(magasin);
    /// # }
    /// ```
    pub fn sur(magasin: &'m Magasin) -> Inventaire<'m> {
        Inventaire { magasin }
    }

    /// Le magasin sous-jacent.
    ///
    /// ```no_run
    /// # fn exemple(inventaire: nos_devices::inventaire::Inventaire<'_>) {
    /// let _dernier = inventaire.magasin().dernier_commit();
    /// # }
    /// ```
    pub fn magasin(&self) -> &'m Magasin {
        self.magasin
    }

    /// Ajoute un équipement : **un commit** du journal, message `inventaire : ajout de <id>`.
    ///
    /// Ordre des contrôles : [`Equipement::valider`] (`InventaireInvalide`) ; profil absent de
    /// `profils_connus` (`ProfilInconnu`, qui rend la liste reçue, `NSO-DEVICE-ARBRE-05`) ; nom déjà
    /// présent (`Doublon`, le premier équipement reste inchangé). Les contrôles de nom ont eu lieu à
    /// la construction (`NomInvalide`). Les secrets ne sont pas lus. En cas d'erreur, rien n'est
    /// écrit. `profils_connus` vient de `RegistreProfils::noms()` (`nos-connect`).
    ///
    /// # Erreurs
    ///
    /// Celles ci-dessus, plus [`ErreurEquipement::Stockage`] (écriture, lecture).
    ///
    /// ```no_run
    /// # use nos_devices::inventaire::{Equipement, Inventaire};
    /// # use nos_store::moteur::Horodatage;
    /// # fn exemple(inv: Inventaire<'_>, r1: Equipement) -> Result<(), nos_devices::erreurs::ErreurEquipement> {
    /// let numero = inv.ajouter(r1, &["nokia-sros".to_owned()], "alice", Horodatage(1))?;
    /// println!("commit {numero}");
    /// # Ok(()) }
    /// ```
    pub fn ajouter(
        &self,
        equipement: Equipement,
        profils_connus: &[String],
        auteur: &str,
        horodatage: Horodatage,
    ) -> Result<NumeroCommit, ErreurEquipement> {
        equipement.valider()?;

        if !profils_connus.contains(&equipement.profil) {
            return Err(ErreurEquipement::ProfilInconnu {
                profil: equipement.profil.clone(),
                connus: profils_connus.to_vec(),
            });
        }

        let mut tx = self
            .magasin
            .ecriture()
            .map_err(|e| ErreurEquipement::Stockage {
                equipement: equipement.id.clone(),
                source: e,
            })?;

        let deja_present = self
            .magasin
            .lire_fiche(&equipement.id)
            .map_err(|e| ErreurEquipement::Stockage {
                equipement: equipement.id.clone(),
                source: e,
            })?
            .is_some();

        if deja_present {
            return Err(ErreurEquipement::Doublon {
                id: equipement.id.clone(),
            });
        }

        let octets = encoder_fiche(&equipement);
        tx.ajouter(ChangementEquipement::Fiche {
            equipement: equipement.id.clone(),
            fiche: Some(octets),
        })
        .map_err(|e| ErreurEquipement::Stockage {
            equipement: equipement.id.clone(),
            source: e,
        })?;

        let message = format!("inventaire : ajout de {}", equipement.id);
        let numero = tx
            .valider(auteur.to_owned(), message, horodatage)
            .map_err(|e| ErreurEquipement::Stockage {
                equipement: equipement.id.clone(),
                source: e,
            })?;

        Ok(numero)
    }

    /// Retire un équipement : **un commit**, message `inventaire : retrait de <id>`. La fiche est
    /// retirée, donc la copie de config n'est plus lisible (`Magasin::lire_config` rend `None`) ;
    /// le journal garde tout.
    ///
    /// # Erreurs
    ///
    /// [`ErreurEquipement::EquipementInconnu`] (rien n'est écrit), [`ErreurEquipement::Stockage`].
    /// `retirer` ne décode pas la fiche : une fiche corrompue peut donc être retirée.
    ///
    /// ```no_run
    /// # use nos_devices::inventaire::{nom_equipement, Inventaire};
    /// # use nos_store::moteur::Horodatage;
    /// # fn exemple(inv: Inventaire<'_>) -> Result<(), nos_devices::erreurs::ErreurEquipement> {
    /// inv.retirer(&nom_equipement("r1")?, "alice", Horodatage(2))?;
    /// # Ok(()) }
    /// ```
    pub fn retirer(
        &self,
        id: &IdEquipement,
        auteur: &str,
        horodatage: Horodatage,
    ) -> Result<NumeroCommit, ErreurEquipement> {
        let mut tx = self
            .magasin
            .ecriture()
            .map_err(|e| ErreurEquipement::Stockage {
                equipement: id.clone(),
                source: e,
            })?;

        let fiche_existante =
            self.magasin
                .lire_fiche(id)
                .map_err(|e| ErreurEquipement::Stockage {
                    equipement: id.clone(),
                    source: e,
                })?;

        if fiche_existante.is_none() {
            return Err(ErreurEquipement::EquipementInconnu { id: id.clone() });
        }

        tx.ajouter(ChangementEquipement::Fiche {
            equipement: id.clone(),
            fiche: None,
        })
        .map_err(|e| ErreurEquipement::Stockage {
            equipement: id.clone(),
            source: e,
        })?;

        let message = format!("inventaire : retrait de {id}");
        let numero = tx
            .valider(auteur.to_owned(), message, horodatage)
            .map_err(|e| ErreurEquipement::Stockage {
                equipement: id.clone(),
                source: e,
            })?;

        Ok(numero)
    }

    /// Lit un équipement, `None` s'il n'existe pas.
    ///
    /// # Erreurs
    ///
    /// [`ErreurEquipement::FicheCorrompue`], [`ErreurEquipement::Stockage`].
    ///
    /// ```no_run
    /// # use nos_devices::inventaire::{nom_equipement, Inventaire};
    /// # use nos_store::moteur::Horodatage;
    /// # fn exemple(inv: Inventaire<'_>) -> Result<(), nos_devices::erreurs::ErreurEquipement> {
    /// let r1 = inv.obtenir(&nom_equipement("r1")?)?;
    /// # let _ = r1;
    /// # Ok(()) }
    /// ```
    pub fn obtenir(&self, id: &IdEquipement) -> Result<Option<Equipement>, ErreurEquipement> {
        let octets_opt = self
            .magasin
            .lire_fiche(id)
            .map_err(|e| ErreurEquipement::Stockage {
                equipement: id.clone(),
                source: e,
            })?;

        match octets_opt {
            Some(octets) => Ok(Some(decoder_fiche(id, &octets)?)),
            None => Ok(None),
        }
    }

    /// Tous les équipements, **triés par identifiant** (ordre des octets du nom), lus dans un même
    /// instantané du magasin. Une seule fiche corrompue fait échouer toute la liste
    /// ([`ErreurEquipement::FicheCorrompue`]) : jamais de liste partielle.
    ///
    /// # Erreurs
    ///
    /// [`ErreurEquipement::FicheCorrompue`], [`ErreurEquipement::StockageInventaire`].
    ///
    /// ```no_run
    /// # fn exemple(inv: nos_devices::inventaire::Inventaire<'_>) -> Result<(), nos_devices::erreurs::ErreurEquipement> {
    /// for e in inv.lister()? {
    ///     println!("{e}");
    /// }
    /// # Ok(()) }
    /// ```
    pub fn lister(&self) -> Result<Vec<Equipement>, ErreurEquipement> {
        let fiches = self
            .magasin
            .fiches()
            .map_err(|e| ErreurEquipement::StockageInventaire { source: e })?;

        let mut res = Vec::with_capacity(fiches.len());
        for (id, octets) in fiches {
            let eq = decoder_fiche(&id, &octets)?;
            res.push(eq);
        }
        res.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(res)
    }

    /// Mémorise les URI du dernier `<hello>` dans la fiche de l'équipement (pour
    /// [`Equipement::reglages_hors_ligne`]). Si `capacites` est égale (même suite) à celle de la
    /// fiche : `Ok(None)`, **aucun commit**. Sinon un commit (`inventaire : capacités de <id>`) et
    /// `Ok(Some(numero))`. Les capacités sont acceptées telles quelles (aucun contrôle).
    ///
    /// Utile surtout après `charger_modeles` sans synchronisation (`charger-modeles`) :
    /// `synchroniser_*` écrit déjà les capacités du `<hello>` dans son propre commit.
    ///
    /// # Erreurs
    ///
    /// [`ErreurEquipement::EquipementInconnu`], [`ErreurEquipement::FicheCorrompue`],
    /// [`ErreurEquipement::Stockage`].
    ///
    /// ```no_run
    /// # use nos_devices::inventaire::{nom_equipement, Inventaire};
    /// # use nos_store::moteur::Horodatage;
    /// # fn exemple(inv: Inventaire<'_>, uris: Vec<String>) -> Result<(), nos_devices::erreurs::ErreurEquipement> {
    /// let _commit = inv.memoriser_capacites(&nom_equipement("r1")?, &uris, "alice", Horodatage(3))?;
    /// # Ok(()) }
    /// ```
    pub fn memoriser_capacites(
        &self,
        id: &IdEquipement,
        capacites: &[String],
        auteur: &str,
        horodatage: Horodatage,
    ) -> Result<Option<NumeroCommit>, ErreurEquipement> {
        let mut tx = self
            .magasin
            .ecriture()
            .map_err(|e| ErreurEquipement::Stockage {
                equipement: id.clone(),
                source: e,
            })?;

        let octets_fiche =
            match self
                .magasin
                .lire_fiche(id)
                .map_err(|e| ErreurEquipement::Stockage {
                    equipement: id.clone(),
                    source: e,
                })? {
                Some(f) => f,
                None => return Err(ErreurEquipement::EquipementInconnu { id: id.clone() }),
            };

        let mut eq = decoder_fiche(id, &octets_fiche)?;
        if eq.capacites.as_slice() == capacites {
            return Ok(None);
        }

        eq.capacites = capacites.to_vec();
        let nouvelle_fiche = encoder_fiche(&eq);

        tx.ajouter(ChangementEquipement::Fiche {
            equipement: id.clone(),
            fiche: Some(nouvelle_fiche),
        })
        .map_err(|e| ErreurEquipement::Stockage {
            equipement: id.clone(),
            source: e,
        })?;

        let message = format!("inventaire : capacités de {id}");
        let numero = tx
            .valider(auteur.to_owned(), message, horodatage)
            .map_err(|e| ErreurEquipement::Stockage {
                equipement: id.clone(),
                source: e,
            })?;

        Ok(Some(numero))
    }

    /// Cible SSH d'un équipement : lit l'utilisateur et le mot de passe dans l'environnement **au
    /// moment de l'appel**, jamais avant. Fonction associée (elle n'utilise pas le magasin).
    ///
    /// Résultat : `CibleSsh::nouvelle(hote, utilisateur, Authentification::MotDePasse(secret),
    /// VerificationHote::Empreinte(empreinte_hote))` avec `port` de la fiche. L'utilisateur est lu
    /// avant le mot de passe.
    ///
    /// # Erreurs
    ///
    /// [`ErreurEquipement::IdentifiantsAbsents`] : variable absente, vide ou non UTF-8 ; l'erreur
    /// nomme la variable, jamais une valeur. Les `Debug` et `Display` de la cible rendue n'affichent
    /// jamais le mot de passe (`Secret` écrit `***`, `nos-connect` C8).
    ///
    /// ```no_run
    /// # use nos_devices::inventaire::{Equipement, Inventaire};
    /// # fn exemple(r1: &Equipement) -> Result<(), nos_devices::erreurs::ErreurEquipement> {
    /// let cible = Inventaire::cible_ssh(r1)?;
    /// println!("{}", cible.adresse());
    /// # Ok(()) }
    /// ```
    pub fn cible_ssh(equipement: &Equipement) -> Result<CibleSsh, ErreurEquipement> {
        match &equipement.identifiants {
            SourceIdentifiants::Environnement {
                utilisateur,
                mot_de_passe,
            } => {
                let user_val = match std::env::var(utilisateur) {
                    Ok(val) if !val.is_empty() => val,
                    _ => {
                        return Err(ErreurEquipement::IdentifiantsAbsents {
                            equipement: equipement.id.clone(),
                            variable: utilisateur.clone(),
                        });
                    }
                };
                let mdp_val = match std::env::var(mot_de_passe) {
                    Ok(val) if !val.is_empty() => val,
                    _ => {
                        return Err(ErreurEquipement::IdentifiantsAbsents {
                            equipement: equipement.id.clone(),
                            variable: mot_de_passe.clone(),
                        });
                    }
                };

                let mut cible = CibleSsh::nouvelle(
                    &equipement.hote,
                    &user_val,
                    Authentification::MotDePasse(Secret::nouveau(mdp_val)),
                    VerificationHote::Empreinte(equipement.empreinte_hote.clone()),
                );
                cible.port = equipement.port;
                Ok(cible)
            }
            SourceIdentifiants::Chiffres(_) => Err(ErreurEquipement::CleMaitresseAbsente {
                equipement: Some(equipement.id.clone()),
                variable: crate::identifiants::VARIABLE_CLE_MAITRESSE.to_owned(),
            }),
        }
    }

    /// **Modifie** la fiche d'un équipement : **un commit**, message `inventaire : modification de
    /// <id>`, auteur et horodatage donnés. Lecture et écriture sous une même transaction d'écriture du
    /// magasin (deux modifications concurrentes de champs différents ne se perdent pas).
    ///
    /// Ordre des contrôles : équipement présent (`EquipementInconnu`) ; fiche lisible
    /// (`FicheCorrompue`) ; champs refusés (`ModificationInvalide` qui nomme le champ : hôte vide ou
    /// invalide, port 0, empreinte vide, identifiants vides) ; profil absent de `profils_connus`
    /// (`ProfilInconnu`). Si la fiche modifiée est **égale** à l'actuelle : `Ok(None)`, aucun commit, fiche
    /// inchangée octet pour octet. Les capacités et les identifiants non visés sont conservés tels
    /// quels. Une fiche sans identifiants chiffrés garde le format de J1 (tag 1).
    ///
    /// # Erreurs
    ///
    /// Celles ci-dessus, plus [`ErreurEquipement::Stockage`].
    ///
    /// ```no_run
    /// # use nos_devices::inventaire::{Inventaire, ModificationEquipement, nom_equipement};
    /// # use nos_store::moteur::Horodatage;
    /// # fn exemple(inv: Inventaire<'_>) -> Result<(), nos_devices::erreurs::ErreurEquipement> {
    /// let m = ModificationEquipement { hote: Some("192.0.2.99".to_owned()), ..ModificationEquipement::default() };
    /// let commit = inv.modifier(&nom_equipement("r1")?, m, &["nokia-sros".to_owned()], "alice", Horodatage(5))?;
    /// println!("{commit:?}");
    /// # Ok(()) }
    /// ```
    pub fn modifier(
        &self,
        id: &IdEquipement,
        modification: ModificationEquipement,
        profils_connus: &[String],
        auteur: &str,
        horodatage: Horodatage,
    ) -> Result<Option<NumeroCommit>, ErreurEquipement> {
        let mut tx = self
            .magasin
            .ecriture()
            .map_err(|source| ErreurEquipement::Stockage {
                equipement: id.clone(),
                source,
            })?;
        let fiche = self
            .magasin
            .lire_fiche(id)
            .map_err(|source| ErreurEquipement::Stockage {
                equipement: id.clone(),
                source,
            })?
            .ok_or_else(|| ErreurEquipement::EquipementInconnu { id: id.clone() })?;
        let mut eq = decoder_fiche(id, &fiche)?;
        let invalide = |champ: &str, raison: &str| ErreurEquipement::ModificationInvalide {
            equipement: id.clone(),
            champ: champ.to_owned(),
            raison: raison.to_owned(),
        };
        if let Some(hote) = modification.hote {
            if hote.is_empty()
                || hote.len() > 255
                || hote.chars().any(|c| c.is_control() || c == ' ' || c == '/')
            {
                return Err(invalide("hote", "adresse vide ou invalide"));
            }
            eq.hote = hote;
        }
        if let Some(port) = modification.port {
            if port == 0 {
                return Err(invalide("port", "le port doit être différent de zéro"));
            }
            eq.port = port;
        }
        if let Some(profil) = modification.profil {
            if profil.is_empty() {
                return Err(invalide("profil", "nom vide"));
            }
            eq.profil = profil;
        }
        if let Some(fp) = modification.empreinte_hote {
            if fp.is_empty() || fp.chars().any(char::is_control) {
                return Err(invalide("empreinte_hote", "empreinte vide ou invalide"));
            }
            eq.empreinte_hote = fp;
        }
        if let Some(ids) = modification.identifiants {
            if let SourceIdentifiants::Chiffres(chiffres) = &ids
                && chiffres.octets().len() < 28
            {
                return Err(invalide("identifiants", "chiffré vide ou tronqué"));
            }
            if let SourceIdentifiants::Environnement {
                utilisateur,
                mot_de_passe,
            } = &ids
                && (!est_nom_variable_valide(utilisateur) || !est_nom_variable_valide(mot_de_passe))
            {
                return Err(invalide("identifiants", "nom de variable vide ou invalide"));
            }
            eq.identifiants = ids;
        }
        if !profils_connus.contains(&eq.profil) {
            return Err(ErreurEquipement::ProfilInconnu {
                profil: eq.profil.clone(),
                connus: profils_connus.to_vec(),
            });
        }
        let nouvelle = encoder_fiche(&eq);
        if nouvelle == fiche {
            return Ok(None);
        }
        tx.ajouter(ChangementEquipement::Fiche {
            equipement: id.clone(),
            fiche: Some(nouvelle),
        })
        .map_err(|source| ErreurEquipement::Stockage {
            equipement: id.clone(),
            source,
        })?;
        let numero = tx
            .valider(
                auteur.to_owned(),
                format!("inventaire : modification de {id}"),
                horodatage,
            )
            .map_err(|source| ErreurEquipement::Stockage {
                equipement: id.clone(),
                source,
            })?;
        Ok(Some(numero))
    }

    /// Comme [`Inventaire::cible_ssh`], et lit aussi les identifiants **chiffrés** (déchiffrés avec
    /// `cle`). Pour des identifiants par variables d'environnement, `cle` n'est pas utilisée.
    ///
    /// # Erreurs
    ///
    /// Celles de `cible_ssh`, plus [`ErreurEquipement::DechiffrementImpossible`]. `cible_ssh` (sans clé)
    /// sur une fiche chiffrée rend [`ErreurEquipement::CleMaitresseAbsente`] qui nomme l'équipement.
    ///
    /// ```no_run
    /// # use nos_devices::identifiants::CleMaitresse;
    /// # use nos_devices::inventaire::{Equipement, Inventaire};
    /// # fn exemple(r1: &Equipement, cle: &CleMaitresse) -> Result<(), nos_devices::erreurs::ErreurEquipement> {
    /// let cible = Inventaire::cible_ssh_avec(r1, cle)?;
    /// println!("{}", cible.adresse());
    /// # Ok(()) }
    /// ```
    pub fn cible_ssh_avec(
        equipement: &Equipement,
        cle: &CleMaitresse,
    ) -> Result<CibleSsh, ErreurEquipement> {
        let (utilisateur, mot_de_passe) = match &equipement.identifiants {
            SourceIdentifiants::Environnement {
                utilisateur,
                mot_de_passe,
            } => {
                let user = std::env::var(utilisateur)
                    .ok()
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| ErreurEquipement::IdentifiantsAbsents {
                        equipement: equipement.id.clone(),
                        variable: utilisateur.clone(),
                    })?;
                let pass = std::env::var(mot_de_passe)
                    .ok()
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| ErreurEquipement::IdentifiantsAbsents {
                        equipement: equipement.id.clone(),
                        variable: mot_de_passe.clone(),
                    })?;
                (user, pass)
            }
            SourceIdentifiants::Chiffres(chiffres) => {
                let clair = crate::identifiants::dechiffrer(chiffres, cle, &equipement.id)?;
                (
                    clair.utilisateur().to_owned(),
                    clair.mot_de_passe().to_owned(),
                )
            }
        };
        let mut cible = CibleSsh::nouvelle(
            &equipement.hote,
            &utilisateur,
            Authentification::MotDePasse(Secret::nouveau(mot_de_passe)),
            VerificationHote::Empreinte(equipement.empreinte_hote.clone()),
        );
        cible.port = equipement.port;
        Ok(cible)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: NSO-DEVICE-ARBRE-02
    #[test]
    fn nom_equipement_bornes() {
        // Noms valides
        assert!(nom_equipement("a").is_ok());
        assert!(nom_equipement("1").is_ok());
        assert!(nom_equipement("_").is_ok());
        assert!(nom_equipement("-").is_ok());
        assert!(nom_equipement(".").is_ok());
        assert!(nom_equipement(&"a".repeat(64)).is_ok());

        // Noms invalides
        assert!(nom_equipement("").is_err());
        assert!(nom_equipement(&"a".repeat(65)).is_err());
        assert!(nom_equipement("a b").is_err());
        assert!(nom_equipement("a/b").is_err());
        assert!(nom_equipement("a@b").is_err());
        assert!(nom_equipement("a:b").is_err());
        assert!(nom_equipement("é").is_err());
    }

    // exigence: NSO-DEVICE-ARBRE-02
    #[test]
    fn validation_champs_equipement_bornes() {
        let source = SourceIdentifiants::Environnement {
            utilisateur: "USER_1".to_owned(),
            mot_de_passe: "PASS_1".to_owned(),
        };

        // Hôte aux bornes (1 à 255 octets)
        let eq_hote_255 =
            Equipement::nouveau("r1", &"h".repeat(255), "prof", source.clone(), "fp").unwrap();
        assert!(eq_hote_255.valider().is_ok());

        let mut eq_hote_256 = eq_hote_255.clone();
        eq_hote_256.hote = "h".repeat(256);
        assert!(eq_hote_256.valider().is_err());

        let mut eq_hote_vide = eq_hote_255.clone();
        eq_hote_vide.hote = String::new();
        assert!(eq_hote_vide.valider().is_err());

        let mut eq_hote_espace = eq_hote_255.clone();
        eq_hote_espace.hote = "a b".to_owned();
        assert!(eq_hote_espace.valider().is_err());

        let mut eq_hote_slash = eq_hote_255.clone();
        eq_hote_slash.hote = "a/b".to_owned();
        assert!(eq_hote_slash.valider().is_err());

        // Port aux bornes (différent de 0)
        assert!(eq_hote_255.clone().avec_port(0).valider().is_err());
        assert!(eq_hote_255.clone().avec_port(1).valider().is_ok());
        assert!(eq_hote_255.clone().avec_port(65535).valider().is_ok());

        // Profil non vide
        let mut eq_sans_profil = eq_hote_255.clone();
        eq_sans_profil.profil = String::new();
        assert!(eq_sans_profil.valider().is_err());

        // Empreinte hôte non vide et sans contrôle
        let mut eq_sans_fp = eq_hote_255.clone();
        eq_sans_fp.empreinte_hote = String::new();
        assert!(eq_sans_fp.valider().is_err());

        let mut eq_fp_ctrl = eq_hote_255.clone();
        eq_fp_ctrl.empreinte_hote = "fp\n".to_owned();
        assert!(eq_fp_ctrl.valider().is_err());

        // Capacités non vides et sans contrôle
        let mut eq_cap_vide = eq_hote_255.clone();
        eq_cap_vide.capacites = vec!["".to_owned()];
        assert!(eq_cap_vide.valider().is_err());

        let mut eq_cap_ctrl = eq_hote_255.clone();
        eq_cap_ctrl.capacites = vec!["urn:test\0".to_owned()];
        assert!(eq_cap_ctrl.valider().is_err());

        let mut eq_cap_ok = eq_hote_255.clone();
        eq_cap_ok.capacites = vec!["urn:test:base".to_owned()];
        assert!(eq_cap_ok.valider().is_ok());
    }

    // exigence: NSO-DEVICE-ARBRE-03
    #[test]
    fn encodage_decodage_fiche_et_cas_corrompus() {
        let source = SourceIdentifiants::Environnement {
            utilisateur: "USER".to_owned(),
            mot_de_passe: "PASS".to_owned(),
        };
        let eq = Equipement::nouveau("r1", "10.0.0.1", "profil", source, "fp")
            .unwrap()
            .avec_port(830)
            .avec_capacites(vec!["cap1".to_owned(), "cap2".to_owned()]);

        let octets = encoder_fiche(&eq);
        let id = eq.id.clone();
        let relue = decoder_fiche(&id, &octets).unwrap();
        assert_eq!(relue, eq);

        // Id différent de l'argument
        let autre_id = nom_equipement("r2").unwrap();
        assert!(decoder_fiche(&autre_id, &octets).is_err());

        // Magie invalide
        let mut mauvaise_magie = octets.clone();
        mauvaise_magie[0] = b'X';
        assert!(decoder_fiche(&id, &mauvaise_magie).is_err());

        // Version invalide
        let mut mauvaise_ver = octets.clone();
        mauvaise_ver[5] = 99;
        assert!(decoder_fiche(&id, &mauvaise_ver).is_err());

        // Octets en trop
        let mut trop_octets = octets.clone();
        trop_octets.push(0);
        assert!(decoder_fiche(&id, &trop_octets).is_err());

        // Troncature
        assert!(decoder_fiche(&id, &octets[..10]).is_err());
    }
}
