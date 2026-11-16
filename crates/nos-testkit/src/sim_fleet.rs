//! Flotte de simulateurs NETCONF dans un seul processus.
//!
//! Contrat de WP016. Tous les corps sont `unimplemented!()` ici.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::sim_behaviors::Behaviors;
use crate::sim_netconf::{
    HostKey, SharedHostKey, ConfigSimulator, SimulatorError, SimulatorHandle, Simulator,
};

/// Nombre maximal de simulateurs en cours de démarrage au même instant.
const PARALLEL_STARTUPS: usize = 64;

/// Configuration d'une flotte.
///
/// Les équipements s'appellent `<prefix_name><index on 5 digits>`, l'index commençant à 1
/// (`sim-00001`). Avec `port_base` à 0, le système choisit les ports ; sinon l'équipement
/// d'index `i` écoute sur `port_base + i - 1`.
///
/// Pas de `PartialEq` : le gabarit contient une clé d'hôte opaque.
#[derive(Debug, Clone)]
pub struct ConfigFleet {
    /// Début du nom de chaque équipement.
    pub prefix_name: String,
    /// Nombre d'équipements.
    pub count: usize,
    /// Configuration commune ; `name`, `listen` et les comportements sont réglés par équipement.
    pub template: ConfigSimulator,
    /// Adresse IP d'écoute commune.
    pub ip: IpAddr,
    /// Premier port (0 : ports choisis par le système).
    pub port_base: u16,
    /// Comportements propres à certains équipements, par index (à partir de 1) ; ils
    /// remplacent ceux du gabarit.
    pub overloads: BTreeMap<usize, Behaviors>,
}

/// Point d'entrée des flottes.
#[derive(Debug)]
pub struct Fleet;

impl Fleet {
    /// Démarre tous les équipements d'une flotte.
    ///
    /// Règle de mémoire : une seule clé d'hôte (`HostKey::Shared`, générée ou chargée une
    /// fois si le gabarit dit `Generated` ou `File`) et une seule configuration initiale
    /// (`Arc<NodeXml>` du gabarit, partagée par tous les magasins) sont communes à toute la
    /// flotte ; la configuration n'est copiée que lorsqu'un équipement la modifie.
    ///
    /// # Erreurs
    ///
    /// - [`SimulatorError::Configuration`] si `count == 0` ou si `port_base != 0` et que
    ///   `port_base + count - 1` dépasse 65535 (rien n'est démarré) ;
    /// - l'[`SimulatorError`] du premier équipement qui ne démarre pas (port occupé...) ;
    ///   ceux déjà démarrés sont arrêtés.
    ///
    /// ```no_run
    /// use std::collections::BTreeMap;
    /// use nos_testkit::sim_fleet::{ConfigFleet, Fleet};
    /// use nos_testkit::sim_netconf::{Authentication, ConfigSimulator};
    /// # async fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let user = std::env::var("NOS_SIM_UTILISATEUR")?;
    /// let password = std::env::var("NOS_SIM_MOT_DE_PASSE")?;
    /// let template = ConfigSimulator::new_value(
    ///     "gabarit",
    ///     Authentication::Password { user, password },
    /// );
    /// let fleet = Fleet::start(ConfigFleet {
    ///     prefix_name: "sim-".into(),
    ///     count: 100,
    ///     template,
    ///     ip: "127.0.0.1".parse()?,
    ///     port_base: 0,
    ///     overloads: BTreeMap::new(),
    /// })
    /// .await?;
    /// assert_eq!(fleet.count(), 100);
    /// fleet.stop().await;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn start(config: ConfigFleet) -> Result<FleetHandle, SimulatorError> {
        let ConfigFleet {
            prefix_name,
            count,
            mut template,
            ip,
            port_base,
            overloads,
        } = config;
        if count == 0 {
            return Err(SimulatorError::Configuration {
                reason: "une flotte doit contenir au moins un équipement".to_string(),
            });
        }
        if port_base != 0 {
            let last = u64::from(port_base).saturating_add(count as u64 - 1);
            if last > u64::from(u16::MAX) {
                return Err(SimulatorError::Configuration {
                    reason: format!(
                        "ports {port_base} à {last} : au-delà du port {}",
                        u16::MAX
                    ),
                });
            }
        }
        // Une seule clé d'hôte pour toute la flotte.
        let key = match &template.host_key {
            HostKey::File(path) => Arc::new(SharedHostKey::do_load(path)?),
            HostKey::Generated => Arc::new(SharedHostKey::generate()?),
            HostKey::Shared(key) => Arc::clone(key),
        };
        template.host_key = HostKey::Shared(key);

        let limit = Arc::new(Semaphore::new(PARALLEL_STARTUPS));
        let mut tasks = JoinSet::new();
        for index in 1..=count {
            let mut device = template.clone();
            device.name = format!("{prefix_name}{index:05}");
            let port = if port_base == 0 {
                0
            } else {
                // Borne vérifiée plus haut : `port_base + index - 1 <= 65535`.
                u16::try_from(usize::from(port_base) + index - 1).unwrap_or(u16::MAX)
            };
            device.listen = SocketAddr::new(ip, port);
            if let Some(behaviors) = overloads.get(&index) {
                device.behaviors = behaviors.clone();
            }
            let limit = Arc::clone(&limit);
            tasks.spawn(async move {
                // Le sémaphore n'est jamais fermé.
                let _permitted = limit.acquire().await;
                (index, Simulator::start(device).await)
            });
        }
        let mut started: Vec<(usize, SimulatorHandle)> = Vec::with_capacity(count);
        let mut first_error: Option<(usize, SimulatorError)> = None;
        while let Some(end) = tasks.join_next().await {
            match end {
                Ok((index, Ok(sim))) => started.push((index, sim)),
                Ok((index, Err(error))) => {
                    if first_error.as_ref().is_none_or(|(i, _)| index < *i) {
                        first_error = Some((index, error));
                    }
                }
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some((
                            0,
                            SimulatorError::Internal {
                                reason: format!("tâche de démarrage interrompue : {e}"),
                            },
                        ));
                    }
                }
            }
        }
        if let Some((_, error)) = first_error {
            stop_all(started.into_iter().map(|(_, sim)| sim).collect()).await;
            return Err(error);
        }
        started.sort_by_key(|(index, _)| *index);
        let simulators: Vec<SimulatorHandle> = started.into_iter().map(|(_, s)| s).collect();
        let index = simulators
            .iter()
            .enumerate()
            .map(|(rank, s)| (s.name().to_string(), rank))
            .collect();
        Ok(FleetHandle { simulators, index })
    }
}

/// Poignée d'une flotte démarrée.
#[derive(Debug)]
pub struct FleetHandle {
    simulators: Vec<SimulatorHandle>,
    index: HashMap<String, usize>,
}

impl FleetHandle {
    /// Nombre d'équipements démarrés.
    ///
    /// ```no_run
    /// # fn f(fleet: &nos_testkit::sim_fleet::FleetHandle) {
    /// let _n = fleet.count();
    /// # }
    /// ```
    pub fn count(&self) -> usize {
        self.simulators.len()
    }

    /// Nom et adresse de chaque équipement, dans l'ordre des index.
    ///
    /// ```no_run
    /// # fn f(fleet: &nos_testkit::sim_fleet::FleetHandle) {
    /// for (_name, _address) in fleet.devices() {}
    /// # }
    /// ```
    pub fn devices(&self) -> Vec<(String, SocketAddr)> {
        self.simulators
            .iter()
            .map(|s| (s.name().to_string(), s.address()))
            .collect()
    }

    /// Poignée d'un équipement, par son nom.
    ///
    /// ```no_run
    /// # fn f(fleet: &nos_testkit::sim_fleet::FleetHandle) {
    /// assert!(fleet.simulator("sim-00001").is_some());
    /// # }
    /// ```
    pub fn simulator(&self, name: &str) -> Option<&SimulatorHandle> {
        self.index.get(name).and_then(|i| self.simulators.get(*i))
    }

    /// Arrête tous les équipements.
    ///
    /// ```no_run
    /// # async fn f(fleet: nos_testkit::sim_fleet::FleetHandle) {
    /// fleet.stop().await;
    /// # }
    /// ```
    pub async fn stop(self) {
        stop_all(self.simulators).await;
    }
}

/// Mémoire résidente du processus courant, en octets.
///
/// Sous Linux, la valeur lue dans le système ; ailleurs, `None`.
///
/// ```no_run
/// use nos_testkit::sim_fleet::resident_memory_bytes;
/// if let Some(bytes) = resident_memory_bytes() {
///     println!("{octets} octets");
/// }
/// ```
pub fn resident_memory_bytes() -> Option<u64> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    pages.checked_mul(PAGE_SIZE)
}

/// Taille de page supposée pour `/proc/self/statm`.
const PAGE_SIZE: u64 = 4096;

/// Arrête tous les simulateurs en parallèle (chacun attend jusqu'à 2 s ses connexions).
async fn stop_all(simulators: Vec<SimulatorHandle>) {
    let mut tasks = JoinSet::new();
    for sim in simulators {
        tasks.spawn(sim.stop());
    }
    while tasks.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim_netconf::Authentication;

    fn template() -> ConfigSimulator {
        ConfigSimulator::new_value(
            "gabarit",
            Authentication::PublicKeys {
                user: "u".into(),
                openssh_keys: Vec::new(),
            },
        )
    }

    fn fleet(count: usize, port_base: u16) -> ConfigFleet {
        ConfigFleet {
            prefix_name: "t-".into(),
            count,
            template: template(),
            ip: IpAddr::from([127, 0, 0, 1]),
            port_base,
            overloads: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn refuse_zero_devices_and_ports_out_of_limits() {
        let r = Fleet::start(fleet(0, 0)).await;
        assert!(matches!(r, Err(SimulatorError::Configuration { .. })));
        let r = Fleet::start(fleet(2, 65535)).await;
        assert!(matches!(r, Err(SimulatorError::Configuration { .. })));
    }

    #[tokio::test]
    async fn last_permitted_port_is_not_configuration_error() {
        // La borne 65535 est incluse. Le port peut être occupé sur la machine : seule une
        // erreur de configuration serait un défaut.
        match Fleet::start(fleet(1, 65535)).await {
            Ok(f) => {
                assert_eq!(f.count(), 1);
                f.stop().await;
            }
            Err(e) => assert!(!matches!(e, SimulatorError::Configuration { .. })),
        }
    }

    #[tokio::test]
    async fn port_busy_gives_listen_error() {
        let Ok(occupied) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
            return;
        };
        let Ok(address) = occupied.local_addr() else {
            return;
        };
        let r = Fleet::start(fleet(1, address.port())).await;
        assert!(matches!(r, Err(SimulatorError::Listen { .. })));
    }

    #[tokio::test]
    async fn index_and_lookup_names() {
        let Ok(f) = Fleet::start(fleet(3, 0)).await else {
            panic!("la flotte doit démarrer");
        };
        let names: Vec<String> = f.devices().into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, vec!["t-00001", "t-00002", "t-00003"]);
        assert!(f.simulator("t-00002").is_some());
        assert!(f.simulator("t-00004").is_none());
        f.stop().await;
    }

    #[test]
    fn resident_memory_plausible() {
        if cfg!(target_os = "linux") {
            assert!(resident_memory_bytes().is_some_and(|m| m > 1024 * 1024));
        } else {
            assert_eq!(resident_memory_bytes(), None);
        }
    }
}
