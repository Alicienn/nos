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
//! Aucun octet après la dernière capacité. Le tag de source 2 et suivants sont réservés (J2). Le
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

use nos_connect::netconf_transport::{CibleSsh, PORT_NETCONF_DEFAUT};
use nos_connect::profil::{ProfilEquipement, ReglagesEffectifs};
use nos_store::moteur::{Horodatage, IdEquipement, Magasin, NumeroCommit};

use crate::erreurs::ErreurEquipement;

/// Port NETCONF par défaut (830, `NSO-DEVICE-ARBRE-04`).
pub const PORT_PAR_DEFAUT: u16 = PORT_NETCONF_DEFAUT;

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
        }
    }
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
        _nom: &str,
        _hote: &str,
        _profil: &str,
        _identifiants: SourceIdentifiants,
        _empreinte_hote: &str,
    ) -> Result<Equipement, ErreurEquipement> {
        unimplemented!("WP121")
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
        unimplemented!("WP121")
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
        _profil: &ProfilEquipement,
    ) -> Result<ReglagesEffectifs, ErreurEquipement> {
        unimplemented!("WP121")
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
pub fn nom_equipement(_nom: &str) -> Result<IdEquipement, ErreurEquipement> {
    unimplemented!("WP121")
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
pub fn encoder_fiche(_equipement: &Equipement) -> Vec<u8> {
    unimplemented!("WP121")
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
pub fn decoder_fiche(_id: &IdEquipement, _octets: &[u8]) -> Result<Equipement, ErreurEquipement> {
    unimplemented!("WP121")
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
        _equipement: Equipement,
        _profils_connus: &[String],
        _auteur: &str,
        _horodatage: Horodatage,
    ) -> Result<NumeroCommit, ErreurEquipement> {
        unimplemented!("WP121")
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
        _id: &IdEquipement,
        _auteur: &str,
        _horodatage: Horodatage,
    ) -> Result<NumeroCommit, ErreurEquipement> {
        unimplemented!("WP121")
    }

    /// Lit un équipement, `None` s'il n'existe pas.
    ///
    /// # Erreurs
    ///
    /// [`ErreurEquipement::FicheCorrompue`], [`ErreurEquipement::Stockage`].
    ///
    /// ```no_run
    /// # use nos_devices::inventaire::{nom_equipement, Inventaire};
    /// # fn exemple(inv: Inventaire<'_>) -> Result<(), nos_devices::erreurs::ErreurEquipement> {
    /// let r1 = inv.obtenir(&nom_equipement("r1")?)?;
    /// # let _ = r1;
    /// # Ok(()) }
    /// ```
    pub fn obtenir(&self, _id: &IdEquipement) -> Result<Option<Equipement>, ErreurEquipement> {
        unimplemented!("WP121")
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
        unimplemented!("WP121")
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
        _id: &IdEquipement,
        _capacites: &[String],
        _auteur: &str,
        _horodatage: Horodatage,
    ) -> Result<Option<NumeroCommit>, ErreurEquipement> {
        unimplemented!("WP121")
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
    pub fn cible_ssh(_equipement: &Equipement) -> Result<CibleSsh, ErreurEquipement> {
        unimplemented!("WP121")
    }
}
