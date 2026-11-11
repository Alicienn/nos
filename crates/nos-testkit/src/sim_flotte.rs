//! Flotte de simulateurs NETCONF dans un seul processus.
//!
//! Contrat de WP016. Tous les corps sont `unimplemented!()` ici.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::sim_comportements::Comportements;
use crate::sim_netconf::{
    CleHote, CleHotePartagee, ConfigSimulateur, ErreurSimulateur, PoigneeSimulateur, Simulateur,
};

/// Nombre maximal de simulateurs en cours de démarrage au même instant.
const DEMARRAGES_PARALLELES: usize = 64;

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
    pub async fn demarrer(config: ConfigFlotte) -> Result<PoigneeFlotte, ErreurSimulateur> {
        let ConfigFlotte {
            prefixe_nom,
            nombre,
            mut gabarit,
            ip,
            port_base,
            surcharges,
        } = config;
        if nombre == 0 {
            return Err(ErreurSimulateur::Configuration {
                raison: "une flotte doit contenir au moins un équipement".to_string(),
            });
        }
        if port_base != 0 {
            let dernier = u64::from(port_base).saturating_add(nombre as u64 - 1);
            if dernier > u64::from(u16::MAX) {
                return Err(ErreurSimulateur::Configuration {
                    raison: format!(
                        "ports {port_base} à {dernier} : au-delà du port {}",
                        u16::MAX
                    ),
                });
            }
        }
        // Une seule clé d'hôte pour toute la flotte.
        let cle = match &gabarit.cle_hote {
            CleHote::Fichier(chemin) => Arc::new(CleHotePartagee::charger(chemin)?),
            CleHote::Generee => Arc::new(CleHotePartagee::generer()?),
            CleHote::Partagee(cle) => Arc::clone(cle),
        };
        gabarit.cle_hote = CleHote::Partagee(cle);

        let limite = Arc::new(Semaphore::new(DEMARRAGES_PARALLELES));
        let mut taches = JoinSet::new();
        for index in 1..=nombre {
            let mut equipement = gabarit.clone();
            equipement.nom = format!("{prefixe_nom}{index:05}");
            let port = if port_base == 0 {
                0
            } else {
                // Borne vérifiée plus haut : `port_base + index - 1 <= 65535`.
                u16::try_from(usize::from(port_base) + index - 1).unwrap_or(u16::MAX)
            };
            equipement.ecoute = SocketAddr::new(ip, port);
            if let Some(comportements) = surcharges.get(&index) {
                equipement.comportements = comportements.clone();
            }
            let limite = Arc::clone(&limite);
            taches.spawn(async move {
                // Le sémaphore n'est jamais fermé.
                let _permis = limite.acquire().await;
                (index, Simulateur::demarrer(equipement).await)
            });
        }
        let mut demarres: Vec<(usize, PoigneeSimulateur)> = Vec::with_capacity(nombre);
        let mut premiere_erreur: Option<(usize, ErreurSimulateur)> = None;
        while let Some(fin) = taches.join_next().await {
            match fin {
                Ok((index, Ok(sim))) => demarres.push((index, sim)),
                Ok((index, Err(erreur))) => {
                    if premiere_erreur.as_ref().is_none_or(|(i, _)| index < *i) {
                        premiere_erreur = Some((index, erreur));
                    }
                }
                Err(e) => {
                    if premiere_erreur.is_none() {
                        premiere_erreur = Some((
                            0,
                            ErreurSimulateur::Interne {
                                raison: format!("tâche de démarrage interrompue : {e}"),
                            },
                        ));
                    }
                }
            }
        }
        if let Some((_, erreur)) = premiere_erreur {
            arreter_tous(demarres.into_iter().map(|(_, sim)| sim).collect()).await;
            return Err(erreur);
        }
        demarres.sort_by_key(|(index, _)| *index);
        let simulateurs: Vec<PoigneeSimulateur> = demarres.into_iter().map(|(_, s)| s).collect();
        let index = simulateurs
            .iter()
            .enumerate()
            .map(|(rang, s)| (s.nom().to_string(), rang))
            .collect();
        Ok(PoigneeFlotte { simulateurs, index })
    }
}

/// Poignée d'une flotte démarrée.
#[derive(Debug)]
pub struct PoigneeFlotte {
    simulateurs: Vec<PoigneeSimulateur>,
    index: HashMap<String, usize>,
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
        self.simulateurs.len()
    }

    /// Nom et adresse de chaque équipement, dans l'ordre des index.
    ///
    /// ```no_run
    /// # fn f(flotte: &nos_testkit::sim_flotte::PoigneeFlotte) {
    /// for (_nom, _adresse) in flotte.equipements() {}
    /// # }
    /// ```
    pub fn equipements(&self) -> Vec<(String, SocketAddr)> {
        self.simulateurs
            .iter()
            .map(|s| (s.nom().to_string(), s.adresse()))
            .collect()
    }

    /// Poignée d'un équipement, par son nom.
    ///
    /// ```no_run
    /// # fn f(flotte: &nos_testkit::sim_flotte::PoigneeFlotte) {
    /// assert!(flotte.simulateur("sim-00001").is_some());
    /// # }
    /// ```
    pub fn simulateur(&self, nom: &str) -> Option<&PoigneeSimulateur> {
        self.index.get(nom).and_then(|i| self.simulateurs.get(*i))
    }

    /// Arrête tous les équipements.
    ///
    /// ```no_run
    /// # async fn f(flotte: nos_testkit::sim_flotte::PoigneeFlotte) {
    /// flotte.arreter().await;
    /// # }
    /// ```
    pub async fn arreter(self) {
        arreter_tous(self.simulateurs).await;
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
    if !cfg!(target_os = "linux") {
        return None;
    }
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    pages.checked_mul(TAILLE_PAGE)
}

/// Taille de page supposée pour `/proc/self/statm`.
const TAILLE_PAGE: u64 = 4096;

/// Arrête tous les simulateurs en parallèle (chacun attend jusqu'à 2 s ses connexions).
async fn arreter_tous(simulateurs: Vec<PoigneeSimulateur>) {
    let mut taches = JoinSet::new();
    for sim in simulateurs {
        taches.spawn(sim.arreter());
    }
    while taches.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim_netconf::Authentification;

    fn gabarit() -> ConfigSimulateur {
        ConfigSimulateur::nouvelle(
            "gabarit",
            Authentification::ClesPubliques {
                utilisateur: "u".into(),
                cles_openssh: Vec::new(),
            },
        )
    }

    fn flotte(nombre: usize, port_base: u16) -> ConfigFlotte {
        ConfigFlotte {
            prefixe_nom: "t-".into(),
            nombre,
            gabarit: gabarit(),
            ip: IpAddr::from([127, 0, 0, 1]),
            port_base,
            surcharges: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn refuse_zero_equipement_et_ports_hors_limites() {
        let r = Flotte::demarrer(flotte(0, 0)).await;
        assert!(matches!(r, Err(ErreurSimulateur::Configuration { .. })));
        let r = Flotte::demarrer(flotte(2, 65535)).await;
        assert!(matches!(r, Err(ErreurSimulateur::Configuration { .. })));
    }

    #[tokio::test]
    async fn dernier_port_permis_n_est_pas_une_erreur_de_configuration() {
        // La borne 65535 est incluse. Le port peut être occupé sur la machine : seule une
        // erreur de configuration serait un défaut.
        match Flotte::demarrer(flotte(1, 65535)).await {
            Ok(f) => {
                assert_eq!(f.nombre(), 1);
                f.arreter().await;
            }
            Err(e) => assert!(!matches!(e, ErreurSimulateur::Configuration { .. })),
        }
    }

    #[tokio::test]
    async fn port_occupe_donne_une_erreur_d_ecoute() {
        let Ok(occupe) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
            return;
        };
        let Ok(adresse) = occupe.local_addr() else {
            return;
        };
        let r = Flotte::demarrer(flotte(1, adresse.port())).await;
        assert!(matches!(r, Err(ErreurSimulateur::Ecoute { .. })));
    }

    #[tokio::test]
    async fn noms_index_et_recherche() {
        let Ok(f) = Flotte::demarrer(flotte(3, 0)).await else {
            panic!("la flotte doit démarrer");
        };
        let noms: Vec<String> = f.equipements().into_iter().map(|(n, _)| n).collect();
        assert_eq!(noms, vec!["t-00001", "t-00002", "t-00003"]);
        assert!(f.simulateur("t-00002").is_some());
        assert!(f.simulateur("t-00004").is_none());
        f.arreter().await;
    }

    #[test]
    fn memoire_residente_plausible() {
        if cfg!(target_os = "linux") {
            assert!(memoire_residente_octets().is_some_and(|m| m > 1024 * 1024));
        } else {
            assert_eq!(memoire_residente_octets(), None);
        }
    }
}
