//! Fleet of NETCONF simulators in a single process.
//!
//! Contract of WP016. All the bodies are `unimplemented!()` here.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::sim_behaviors::Behaviors;
use crate::sim_netconf::{
    HostKey, SharedHostKey, ConfigSimulator, SimulatorError, SimulatorHandle, Simulator,
};

/// Maximum number of simulators starting at the same time.
const PARALLEL_STARTUPS: usize = 64;

/// Configuration of a fleet.
///
/// The devices are named `<prefix_name><index on 5 digits>`, with the index starting at 1
/// (`sim-00001`). With `port_base` at 0, the system chooses the ports; otherwise the device
/// of index `i` listens on `port_base + i - 1`.
///
/// No `PartialEq`: the template contains an opaque host key.
#[derive(Debug, Clone)]
pub struct ConfigFleet {
    /// Start of each device's name.
    pub prefix_name: String,
    /// Number of devices.
    pub count: usize,
    /// Common configuration; `name`, `listen` and the behaviors are set per device.
    pub template: ConfigSimulator,
    /// Common listening IP address.
    pub ip: IpAddr,
    /// First port (0: ports chosen by the system).
    pub port_base: u16,
    /// Behaviors specific to certain devices, by index (starting at 1); they
    /// replace those of the template.
    pub overloads: BTreeMap<usize, Behaviors>,
}

/// Entry point of the fleets.
#[derive(Debug)]
pub struct Fleet;

impl Fleet {
    /// Starts all devices of a fleet.
    ///
    /// Memory rule: a single host key (`HostKey::Shared`, generated or loaded once
    /// if the template says `Generated` or `File`) and a single initial configuration
    /// (`Arc<NodeXml>` of the template, shared by all stores) are common to the whole
    /// fleet; the configuration is copied only when a device modifies it.
    ///
    /// # Errors
    ///
    /// - [`SimulatorError::Configuration`] if `count == 0` or if `port_base != 0` and that
    ///   `port_base + count - 1` exceeds 65535 (nothing is started);
    /// - the [`SimulatorError`] of the first device that does not start (port in use...);
    ///   those already started are stopped.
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
        // A single host key for the whole fleet.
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
                // Bound checked above: `port_base + index - 1 <= 65535`.
                u16::try_from(usize::from(port_base) + index - 1).unwrap_or(u16::MAX)
            };
            device.listen = SocketAddr::new(ip, port);
            if let Some(behaviors) = overloads.get(&index) {
                device.behaviors = behaviors.clone();
            }
            let limit = Arc::clone(&limit);
            tasks.spawn(async move {
                // The semaphore is never closed.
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

/// Handle of a started fleet.
#[derive(Debug)]
pub struct FleetHandle {
    simulators: Vec<SimulatorHandle>,
    index: HashMap<String, usize>,
}

impl FleetHandle {
    /// Number of started devices.
    ///
    /// ```no_run
    /// # fn f(fleet: &nos_testkit::sim_fleet::FleetHandle) {
    /// let _n = fleet.count();
    /// # }
    /// ```
    pub fn count(&self) -> usize {
        self.simulators.len()
    }

    /// Name and address of each device, in index order.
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

    /// Handle of a device, by its name.
    ///
    /// ```no_run
    /// # fn f(fleet: &nos_testkit::sim_fleet::FleetHandle) {
    /// assert!(fleet.simulator("sim-00001").is_some());
    /// # }
    /// ```
    pub fn simulator(&self, name: &str) -> Option<&SimulatorHandle> {
        self.index.get(name).and_then(|i| self.simulators.get(*i))
    }

    /// Stops all devices.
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

/// Resident memory of the current process, in bytes.
///
/// On Linux, the value read from the system; elsewhere, `None`.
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

/// Assumed page size for `/proc/self/statm`.
const PAGE_SIZE: u64 = 4096;

/// Stops all simulators in parallel (each waits up to 2 s for its connections).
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
        // The bound 65535 is included. The port may be in use on the machine: only a
        // configuration error would be a defect.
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
