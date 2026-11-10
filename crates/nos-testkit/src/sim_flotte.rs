//! Flotte de simulateurs NETCONF dans un seul processus.
//!
//! Contrat de WP016. Tous les corps sont `unimplemented!()` ici.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use crate::sim_comportements::Comportements;
use crate::sim_netconf::{ConfigSimulateur, ErreurSimulateur, PoigneeSimulateur};

/// Configuration d'une flotte.
///
/// Les équipements s'appellent `<prefixe_nom><index sur 5 chiffres>`, l'index commençant à 1
/// (`sim-00001`). Avec `port_base` à 0, le système choisit les ports ; sinon l'équipement
/// d'index `i` écoute sur `port_base + i - 1`.
///
/// Pas de `PartialEq` : le gabarit contient une clé d'hôte opaque.
#[derive(Debug, Clone)]
pub struct ConfigFlotte {
    /// Début du nom de chaque équipement.
    pub prefixe_nom: String,
    /// Nombre d'équipements.
    pub nombre: usize,
    /// Configuration commune ; `nom`, `ecoute` et les comportements sont réglés par équipement.
    pub gabarit: ConfigSimulateur,
    /// Adresse IP d'écoute commune.
    pub ip: IpAddr,
    /// Premier port (0 : ports choisis par le système).
    pub port_base: u16,
    /// Comportements propres à certains équipements, par index (à partir de 1) ; ils
    /// remplacent ceux du gabarit.
    pub surcharges: BTreeMap<usize, Comportements>,
}

/// Point d'entrée des flottes.
#[derive(Debug)]
pub struct Flotte;

impl Flotte {
    /// Démarre tous les équipements d'une flotte.
    ///
    /// Règle de mémoire : une seule clé d'hôte (`CleHote::Partagee`, générée ou chargée une
    /// fois si le gabarit dit `Generee` ou `Fichier`) et une seule configuration initiale
    /// (`Arc<NoeudXml>` du gabarit, partagée par tous les magasins) sont communes à toute la
    /// flotte ; la configuration n'est copiée que lorsqu'un équipement la modifie.
    ///
    /// # Erreurs
    ///
    /// - [`ErreurSimulateur::Configuration`] si `nombre == 0` ou si `port_base != 0` et que
    ///   `port_base + nombre - 1` dépasse 65535 (rien n'est démarré) ;
    /// - l'[`ErreurSimulateur`] du premier équipement qui ne démarre pas (port occupé...) ;
    ///   ceux déjà démarrés sont arrêtés.
    ///
    /// ```no_run
    /// use std::collections::BTreeMap;
    /// use nos_testkit::sim_flotte::{ConfigFlotte, Flotte};
    /// use nos_testkit::sim_netconf::{Authentification, ConfigSimulateur};
    /// # async fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let utilisateur = std::env::var("NOS_SIM_UTILISATEUR")?;
    /// let mot_de_passe = std::env::var("NOS_SIM_MOT_DE_PASSE")?;
    /// let gabarit = ConfigSimulateur::nouvelle(
    ///     "gabarit",
    ///     Authentification::MotDePasse { utilisateur, mot_de_passe },
    /// );
    /// let flotte = Flotte::demarrer(ConfigFlotte {
    ///     prefixe_nom: "sim-".into(),
    ///     nombre: 100,
    ///     gabarit,
    ///     ip: "127.0.0.1".parse()?,
    ///     port_base: 0,
    ///     surcharges: BTreeMap::new(),
    /// })
    /// .await?;
    /// assert_eq!(flotte.nombre(), 100);
    /// flotte.arreter().await;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn demarrer(_config: ConfigFlotte) -> Result<PoigneeFlotte, ErreurSimulateur> {
        unimplemented!()
    }
}

/// Poignée d'une flotte démarrée.
#[derive(Debug)]
pub struct PoigneeFlotte {
    _prive: (),
}

impl PoigneeFlotte {
    /// Nombre d'équipements démarrés.
    ///
    /// ```no_run
    /// # fn f(flotte: &nos_testkit::sim_flotte::PoigneeFlotte) {
    /// let _n = flotte.nombre();
    /// # }
    /// ```
    pub fn nombre(&self) -> usize {
        unimplemented!()
    }

    /// Nom et adresse de chaque équipement, dans l'ordre des index.
    ///
    /// ```no_run
    /// # fn f(flotte: &nos_testkit::sim_flotte::PoigneeFlotte) {
    /// for (_nom, _adresse) in flotte.equipements() {}
    /// # }
    /// ```
    pub fn equipements(&self) -> Vec<(String, SocketAddr)> {
        unimplemented!()
    }

    /// Poignée d'un équipement, par son nom.
    ///
    /// ```no_run
    /// # fn f(flotte: &nos_testkit::sim_flotte::PoigneeFlotte) {
    /// assert!(flotte.simulateur("sim-00001").is_some());
    /// # }
    /// ```
    pub fn simulateur(&self, _nom: &str) -> Option<&PoigneeSimulateur> {
        unimplemented!()
    }

    /// Arrête tous les équipements.
    ///
    /// ```no_run
    /// # async fn f(flotte: nos_testkit::sim_flotte::PoigneeFlotte) {
    /// flotte.arreter().await;
    /// # }
    /// ```
    pub async fn arreter(self) {
        unimplemented!()
    }
}

/// Mémoire résidente du processus courant, en octets.
///
/// Sous Linux, la valeur lue dans le système ; ailleurs, `None`.
///
/// ```no_run
/// use nos_testkit::sim_flotte::memoire_residente_octets;
/// if let Some(octets) = memoire_residente_octets() {
///     println!("{octets} octets");
/// }
/// ```
pub fn memoire_residente_octets() -> Option<u64> {
    unimplemented!()
}
