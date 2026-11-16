//! Couche OpenConfig (contrat de WP501, réalisation WP514).
//!
//! OpenConfig donne **quatre** fonctions communes à plusieurs marques : interfaces, VLAN, BGP et
//! routage statique (`BRIEF-PROD-5`). La couche construit des fragments `DataTree` conformes aux
//! modules OpenConfig officiels, à partir d'**intentions** typées, et applique les **déviations** que
//! le profil déclare pour l'équipement.
//!
//! # Règles
//!
//! - **Périmètre fermé** : exactement les quatre fonctions de [`CurrentFunction`]. Pas de MPLS, ACL,
//!   Segment Routing (hors J5).
//! - **Le natif d'abord** (`BRIEF-PROD-6`) : OpenConfig est une **option**, jamais une traduction
//!   silencieuse. Une fonction que le profil ne déclare pas est refusée
//!   ([`ConnectionError::UnsupportedFunction`]), sans repli vers un modèle natif.
//! - Une déviation est **déclarée dans le profil** (YAML), jamais codée en dur pour une marque.
//! - Un fragment est **validé** contre le schéma avant d'être rendu ; une intention hors plage est
//!   refusée avant toute construction ([`ConnectionError::IntentInvalid`]).
//! - Fonctions pures et déterministes ; aucune entrée-sortie.
//!
//! # Valeurs implicites des fragments (fixées ici, pas laissées à l'implémenteur)
//!
//! - **Instance de réseau** : `network-instance` de nom `DEFAULT`, `type` `DEFAULT_INSTANCE` (BGP et
//!   routes statiques y vivent).
//! - **Protocoles** : BGP : `protocol` d'`identifier` `BGP` et de `name` `BGP` ; routes statiques :
//!   `identifier` `STATIC` et `name` `STATIC`. Un autre nom d'instance est une déviation du profil.
//! - **Sous-interface** : `index` `0` quand l'intention n'en donne pas ; l'adresse IPv4 va dans
//!   `subinterfaces/subinterface[index]/openconfig-if-ip:ipv4/addresses`. `enabled` est toujours écrit.
//! - **BGP** : `global/config` : `as` et `router-id` ; chaque voisin : `neighbor-address`, `peer-as`,
//!   et un `afi-safi` `IPV4_UNICAST` (voisin IPv4) ou `IPV6_UNICAST` (voisin IPv6) **activé**
//!   (`enabled: true`).
//! - **Sémantique des voisins** : le fragment dit les voisins **voulus** ; il n'en retire aucun. Un
//!   voisin qui disparaît de l'intention disparaît de la configuration par la différence de M4 sur la
//!   configuration voulue complète, pas par la couche OpenConfig. Même règle pour les ports d'un VLAN
//!   et les sous-interfaces.
//! - **Routes statiques** : `static` de clé `prefix` (`a.b.c.d/n`), un `next-hop` d'`index` `0`
//!   avec `next-hop` = adresse du saut.
//! - **VLAN** : `vlan` de clé `vlan-id` ; l'affectation d'un port d'accès passe par
//!   `openconfig-vlan` sous `interface/ethernet/switched-vlan` (`interface-mode` `ACCESS`,
//!   `access-vlan`).
//! - **Type d'interface** : `config/type` vaut `iana-if-type:ethernetCsmacd` pour les noms
//!   Ethernet reconnus ; les autres familles de noms n'ont pas de type implicite.
//!
//! # Déviations et lecture
//!
//! Une déviation s'applique à l'**écriture** (`apply_deviations`) **et** se défait à la
//! **relecture** (`invert_deviations`) : sinon la différence de M4 verrait un écart permanent. `Relocate`
//! se remet à sa place ; `Fix` : la valeur fixée relue est retirée ; `Ignore` : le nœud n'existe pas
//! côté équipement, il est réintroduit absent (rien à faire) ; `Restrict` : sans inverse.
//!
//! ```no_run
//! use nos_connect::openconfig::{build_fragment, Intention, IntentionVlan};
//! # fn exemple(ctx: &std::sync::Arc<nos_yang::context::YangContext>, profile: &nos_connect::profile::DeviceProfile) -> Result<(), nos_connect::errors::ConnectionError> {
//! let intention = Intention::Vlan(IntentionVlan { id: 100, name: Some("DMZ".to_owned()), access_ports: vec!["Ethernet2".to_owned()] });
//! let fragment = build_fragment(ctx, profile, &intention)?;
//! println!("{} nœuds", fragment.size());
//! # Ok(()) }
//! ```

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::validation::{OptionsValidation, validate};
use nos_yang::context::YangContext;

use crate::errors::ConnectionError;
use crate::profile::ActionDeviation;
use crate::profile::{DeviationOpenconfig, DeviceProfile};

/// Les quatre fonctions courantes (`BRIEF-PROD-5`).
///
/// ```
/// use nos_connect::openconfig::CurrentFunction;
/// assert_eq!(CurrentFunction::StaticRouting.name(), "routage-statique");
/// assert_eq!(CurrentFunction::from_name("bgp"), Some(CurrentFunction::Bgp));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CurrentFunction {
    /// Interfaces et sous-interfaces (`openconfig-interfaces`).
    Interfaces,
    /// BGP (`openconfig-network-instance`, protocole BGP).
    Bgp,
    /// VLAN (`openconfig-vlan`).
    Vlan,
    /// Routes statiques (`openconfig-network-instance`, protocole STATIC).
    StaticRouting,
}

impl CurrentFunction {
    /// Nom employé dans le YAML et les erreurs : `interfaces`, `bgp`, `vlan`, `routage-fixed`.
    ///
    /// ```
    /// use nos_connect::openconfig::CurrentFunction;
    /// assert_eq!(CurrentFunction::Interfaces.name(), "interfaces");
    /// ```
    pub fn name(&self) -> &'static str {
        match self {
            CurrentFunction::Interfaces => "interfaces",
            CurrentFunction::Bgp => "bgp",
            CurrentFunction::Vlan => "vlan",
            CurrentFunction::StaticRouting => "routage-statique",
        }
    }

    /// Lit un nom (sensible à la casse) ; `None` s'il n'est pas l'un des quatre.
    ///
    /// ```
    /// use nos_connect::openconfig::CurrentFunction;
    /// assert_eq!(CurrentFunction::from_name("mpls"), None);
    /// ```
    pub fn from_name(name: &str) -> Option<CurrentFunction> {
        match name {
            "interfaces" => Some(CurrentFunction::Interfaces),
            "bgp" => Some(CurrentFunction::Bgp),
            "vlan" => Some(CurrentFunction::Vlan),
            "routage-statique" => Some(CurrentFunction::StaticRouting),
            _ => None,
        }
    }

    /// Les quatre fonctions, dans l'ordre de la déclaration.
    ///
    /// ```
    /// use nos_connect::openconfig::CurrentFunction;
    /// assert_eq!(CurrentFunction::all_of_them().len(), 4);
    /// ```
    pub fn all_of_them() -> [CurrentFunction; 4] {
        [
            CurrentFunction::Interfaces,
            CurrentFunction::Bgp,
            CurrentFunction::Vlan,
            CurrentFunction::StaticRouting,
        ]
    }
}

/// Description d'une fonction du catalogue.
///
/// ```
/// use nos_connect::openconfig::{OpenConfigCatalog, CurrentFunction};
/// let catalog = OpenConfigCatalog::standard();
/// let d = catalog.descriptor(CurrentFunction::Vlan);
/// assert_eq!(d.root_modules, ["openconfig-vlan"]);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FunctionDescriptor {
    /// Fonction décrite.
    pub function: CurrentFunction,
    /// Modules YANG racines (`openconfig-interfaces`, `openconfig-vlan`,
    /// `openconfig-network-instance` pour BGP et le routage statique).
    pub root_modules: &'static [&'static str],
    /// Résumé en une phrase.
    pub summary: &'static str,
}

/// Catalogue des quatre fonctions. Statique : pas de fichier à lire.
///
/// ```
/// use nos_connect::openconfig::OpenConfigCatalog;
/// assert_eq!(OpenConfigCatalog::standard().descriptors().len(), 4);
/// ```
#[derive(Debug, Clone, Copy)]
pub struct OpenConfigCatalog {
    descriptors: [FunctionDescriptor; 4],
}

impl OpenConfigCatalog {
    /// Le catalogue du projet (test `c01`).
    ///
    /// ```
    /// use nos_connect::openconfig::OpenConfigCatalog;
    /// let _ = OpenConfigCatalog::standard();
    /// ```
    pub fn standard() -> OpenConfigCatalog {
        OpenConfigCatalog {
            descriptors: [
                FunctionDescriptor {
                    function: CurrentFunction::Interfaces,
                    root_modules: &["openconfig-interfaces"],
                    summary: "interfaces et sous-interfaces",
                },
                FunctionDescriptor {
                    function: CurrentFunction::Bgp,
                    root_modules: &["openconfig-network-instance"],
                    summary: "instance BGP et voisins",
                },
                FunctionDescriptor {
                    function: CurrentFunction::Vlan,
                    root_modules: &["openconfig-vlan"],
                    summary: "VLAN et affectation de ports d'accès",
                },
                FunctionDescriptor {
                    function: CurrentFunction::StaticRouting,
                    root_modules: &["openconfig-network-instance"],
                    summary: "routes statiques IPv4 et IPv6",
                },
            ],
        }
    }

    /// Les descripteurs, dans l'ordre de [`CurrentFunction::all_of_them`].
    ///
    /// ```
    /// use nos_connect::openconfig::OpenConfigCatalog;
    /// assert_eq!(OpenConfigCatalog::standard().descriptors().len(), 4);
    /// ```
    pub fn descriptors(&self) -> &[FunctionDescriptor] {
        &self.descriptors
    }

    /// Le descripteur d'une fonction.
    ///
    /// ```
    /// use nos_connect::openconfig::{OpenConfigCatalog, CurrentFunction};
    /// assert!(!OpenConfigCatalog::standard().descriptor(CurrentFunction::Bgp).summary.is_empty());
    /// ```
    pub fn descriptor(&self, function: CurrentFunction) -> &FunctionDescriptor {
        let rank = match function {
            CurrentFunction::Interfaces => 0,
            CurrentFunction::Bgp => 1,
            CurrentFunction::Vlan => 2,
            CurrentFunction::StaticRouting => 3,
        };
        &self.descriptors[rank]
    }
}

/// Ce qu'un profil prend en charge, calculé depuis sa section `openconfig` (test `c02`).
///
/// Un profil sans section `openconfig` (Nokia SR OS) ne prend en charge **aucune** fonction.
///
/// ```no_run
/// use nos_connect::openconfig::{CurrentFunction, ProfileSupport};
/// # fn exemple(profile: &nos_connect::profile::DeviceProfile) {
/// let p = ProfileSupport::from_profile(profile);
/// assert!(p.takes_charge(CurrentFunction::Interfaces) || p.functions().is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct ProfileSupport {
    profile: String,
    functions: BTreeSet<CurrentFunction>,
    deviations: Vec<DeviationOpenconfig>,
}

impl ProfileSupport {
    /// Lit la section `openconfig` du profil : une fonction est prise en charge si **tous** les modules
    /// racines de son descripteur sont dans `openconfig.modules` du profil.
    ///
    /// ```no_run
    /// # fn exemple(profile: &nos_connect::profile::DeviceProfile) {
    /// let _ = nos_connect::openconfig::ProfileSupport::from_profile(profile);
    /// # }
    /// ```
    pub fn from_profile(profile: &DeviceProfile) -> ProfileSupport {
        let (modules, deviations) = profile
            .extensions
            .openconfig
            .as_ref()
            .map(|o| (o.modules.as_slice(), o.deviations.clone()))
            .unwrap_or((&[], Vec::new()));
        let catalog = OpenConfigCatalog::standard();
        let functions = catalog
            .descriptors()
            .iter()
            .filter_map(|d| {
                d.root_modules
                    .iter()
                    .all(|m| modules.iter().any(|taken| taken == m))
                    .then_some(d.function)
            })
            .collect();
        ProfileSupport {
            profile: profile.name.clone(),
            functions,
            deviations,
        }
    }

    /// Nom du profil.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::openconfig::ProfileSupport) -> &str { p.profile() }
    /// ```
    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// Fonctions prises en charge.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::openconfig::ProfileSupport) -> usize { p.functions().len() }
    /// ```
    pub fn functions(&self) -> &BTreeSet<CurrentFunction> {
        &self.functions
    }

    /// La fonction est-elle prise en charge ?
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::openconfig::ProfileSupport) -> bool { p.takes_charge(nos_connect::openconfig::CurrentFunction::Vlan) }
    /// ```
    pub fn takes_charge(&self, function: CurrentFunction) -> bool {
        self.functions.contains(&function)
    }

    /// Exige une fonction.
    ///
    /// # Erreurs
    ///
    /// [`ConnectionError::UnsupportedFunction`] (`profile`, `function` = nom de la fonction) ; test
    /// `f06`.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::openconfig::ProfileSupport) -> Result<(), nos_connect::errors::ConnectionError> {
    /// p.require(nos_connect::openconfig::CurrentFunction::Bgp)?;
    /// # Ok(()) }
    /// ```
    pub fn require(&self, function: CurrentFunction) -> Result<(), ConnectionError> {
        if self.takes_charge(function) {
            Ok(())
        } else {
            Err(ConnectionError::UnsupportedFunction {
                profile: self.profile.clone(),
                function: function.name().to_owned(),
            })
        }
    }

    /// Déviations déclarées pour une fonction, dans l'ordre du profil.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::openconfig::ProfileSupport) -> usize { p.deviations_of(nos_connect::openconfig::CurrentFunction::Vlan).len() }
    /// ```
    pub fn deviations_of(&self, function: CurrentFunction) -> Vec<&DeviationOpenconfig> {
        self.deviations
            .iter()
            .filter(|d| d.function == function)
            .collect()
    }
}

/// Une adresse IPv4 de sous-interface.
///
/// ```
/// use std::net::Ipv4Addr;
/// use nos_connect::openconfig::Ipv4Address;
/// let a = Ipv4Address { address: Ipv4Addr::new(10, 0, 0, 1), length: 24 };
/// assert_eq!(a.length, 24);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Address {
    /// Adresse.
    pub address: Ipv4Addr,
    /// Longueur du préfixe, 1 à 32.
    pub length: u8,
}

/// Une sous-interface.
///
/// ```
/// use nos_connect::openconfig::SubInterface;
/// let s = SubInterface { index_value: 0, ipv4_address: None };
/// assert_eq!(s.index_value, 0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubInterface {
    /// Indice (0 par défaut en OpenConfig).
    pub index_value: u32,
    /// Adresse IPv4, ou `None`.
    pub ipv4_address: Option<Ipv4Address>,
}

/// Intention « interface » (test `f01`).
///
/// Plages : `name` non vide (au plus 255 caractères) ; `mtu` de 68 à 65 535 si présent ;
/// `description` au plus 255 caractères ; au plus 4 096 sous-interfaces.
///
/// ```
/// use nos_connect::openconfig::IntentionInterface;
/// let i = IntentionInterface { name: "Ethernet1".to_owned(), description: None, active: true, mtu: Some(1500), sub_interfaces: Vec::new() };
/// assert!(i.active);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentionInterface {
    /// Nom de l'interface (clé).
    pub name: String,
    /// Description.
    pub description: Option<String>,
    /// `enabled`.
    pub active: bool,
    /// MTU.
    pub mtu: Option<u32>,
    /// Sous-interfaces.
    pub sub_interfaces: Vec<SubInterface>,
}

/// Intention « VLAN » (test `f02`). Plages : `id` de 1 à 4 094 ; `name` au plus 128 caractères ; ports
/// non vides, sans doublon.
///
/// ```
/// use nos_connect::openconfig::IntentionVlan;
/// let v = IntentionVlan { id: 100, name: Some("DMZ".to_owned()), access_ports: Vec::new() };
/// assert_eq!(v.id, 100);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentionVlan {
    /// Numéro de VLAN.
    pub id: u16,
    /// Nom.
    pub name: Option<String>,
    /// Ports d'accès affectés au VLAN.
    pub access_ports: Vec<String>,
}

/// Un voisin BGP.
///
/// ```
/// use std::net::{IpAddr, Ipv4Addr};
/// use nos_connect::openconfig::BgpNeighbor;
/// let v = BgpNeighbor { address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), as_remote: 65002, description: None };
/// assert_eq!(v.as_remote, 65002);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BgpNeighbor {
    /// Adresse du voisin.
    pub address: IpAddr,
    /// Numéro d'AS distant, 1 à 4 294 967 295.
    pub as_remote: u32,
    /// Description.
    pub description: Option<String>,
}

/// Intention « BGP » (test `f03`). Plages : `as_local` de 1 à 4 294 967 295 ; au plus 10 000 voisins,
/// sans adresse en double.
///
/// ```
/// use std::net::Ipv4Addr;
/// use nos_connect::openconfig::IntentionBgp;
/// let b = IntentionBgp { as_local: 65001, id_router: Ipv4Addr::new(1, 1, 1, 1), neighbors: Vec::new() };
/// assert_eq!(b.as_local, 65001);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentionBgp {
    /// AS local.
    pub as_local: u32,
    /// Identifiant du routeur.
    pub id_router: Ipv4Addr,
    /// Voisins.
    pub neighbors: Vec<BgpNeighbor>,
}

/// Intention « route statique » (test `f04`). Le préfixe est de la même famille (IPv4 ou IPv6) que le
/// prochain saut ; longueur de 0 à 32 (IPv4) ou 0 à 128 (IPv6).
///
/// ```
/// use std::net::{IpAddr, Ipv4Addr};
/// use nos_connect::openconfig::StaticRoutingIntent;
/// let r = StaticRoutingIntent { path_prefix: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), length: 24, next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)) };
/// assert_eq!(r.length, 24);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticRoutingIntent {
    /// Adresse du préfixe.
    pub path_prefix: IpAddr,
    /// Longueur du préfixe.
    pub length: u8,
    /// Prochain saut.
    pub next_hop: IpAddr,
}

/// Intention d'une des quatre fonctions.
///
/// ```
/// use nos_connect::openconfig::{CurrentFunction, Intention, IntentionVlan};
/// let i = Intention::Vlan(IntentionVlan { id: 100, name: None, access_ports: Vec::new() });
/// assert_eq!(i.function(), CurrentFunction::Vlan);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Intention {
    /// Interface.
    Interface(IntentionInterface),
    /// VLAN.
    Vlan(IntentionVlan),
    /// BGP.
    Bgp(IntentionBgp),
    /// Route statique.
    StaticRoute(StaticRoutingIntent),
}

impl Intention {
    /// Fonction de l'intention.
    ///
    /// ```
    /// use nos_connect::openconfig::{CurrentFunction, Intention, IntentionVlan};
    /// assert_eq!(Intention::Vlan(IntentionVlan { id: 1, name: None, access_ports: Vec::new() }).function(), CurrentFunction::Vlan);
    /// ```
    pub fn function(&self) -> CurrentFunction {
        match self {
            Intention::Interface(_) => CurrentFunction::Interfaces,
            Intention::Vlan(_) => CurrentFunction::Vlan,
            Intention::Bgp(_) => CurrentFunction::Bgp,
            Intention::StaticRoute(_) => CurrentFunction::StaticRouting,
        }
    }

    /// Contrôle les plages décrites sur chaque type d'intention, **sans** schéma (VLAN 4096 et MTU
    /// 100 000 sont refusés ici : test `f07`, propriété `p02`).
    ///
    /// # Erreurs
    ///
    /// [`ConnectionError::IntentInvalid`] pour le **premier** champ fautif dans l'ordre de
    /// déclaration des champs ; `reason` donne la valeur reçue et la plage permise. Ne panique jamais.
    ///
    /// ```no_run
    /// use nos_connect::openconfig::{Intention, IntentionVlan};
    /// let i = Intention::Vlan(IntentionVlan { id: 4096, name: None, access_ports: Vec::new() });
    /// assert!(i.validate().is_err());
    /// ```
    pub fn validate(&self) -> Result<(), ConnectionError> {
        let function = self.function().name();
        let invalid =
            |field: &str, value: String, range: &str| ConnectionError::IntentInvalid {
                function: function.to_owned(),
                field: field.to_owned(),
                reason: format!("valeur reçue {value}; plage permise {range}"),
            };
        match self {
            Intention::Interface(i) => {
                if i.name.is_empty() || i.name.chars().count() > 255 {
                    return Err(invalid("nom", summary_value(&i.name), "1 à 255 caractères"));
                }
                if i.name.contains('\'')
                    || i.name.contains('\\')
                    || i.name.chars().any(char::is_control)
                {
                    return Err(invalid(
                        "nom",
                        summary_value(&i.name),
                        "nom sans apostrophe, barre oblique inverse ni contrôle",
                    ));
                }
                if let Some(mtu) = i.mtu
                    && !(68..=65_535).contains(&mtu)
                {
                    return Err(invalid("mtu", mtu.to_string(), "68 à 65535"));
                }
                if let Some(d) = &i.description
                    && d.chars().count() > 255
                {
                    return Err(invalid(
                        "description",
                        d.chars().count().to_string(),
                        "0 à 255 caractères",
                    ));
                }
                if i.sub_interfaces.len() > 4096 {
                    return Err(invalid(
                        "sous_interfaces",
                        i.sub_interfaces.len().to_string(),
                        "0 à 4096 éléments",
                    ));
                }
                let mut indices = BTreeSet::new();
                for s in &i.sub_interfaces {
                    if !indices.insert(s.index_value) {
                        return Err(invalid(
                            "sous_interfaces.indice",
                            s.index_value.to_string(),
                            "indices uniques",
                        ));
                    }
                    if let Some(a) = s.ipv4_address
                        && !(1..=32).contains(&a.length)
                    {
                        return Err(invalid(
                            "adresse_ipv4.longueur",
                            a.length.to_string(),
                            "1 à 32",
                        ));
                    }
                }
            }
            Intention::Vlan(v) => {
                if !(1..=4094).contains(&v.id) {
                    return Err(invalid("id", v.id.to_string(), "1 à 4094"));
                }
                if let Some(n) = &v.name
                    && n.chars().count() > 128
                {
                    return Err(invalid(
                        "nom",
                        n.chars().count().to_string(),
                        "0 à 128 caractères",
                    ));
                }
                if let Some(n) = &v.name
                    && n.chars().any(char::is_control)
                {
                    return Err(invalid(
                        "nom",
                        summary_value(n),
                        "nom sans caractère de contrôle",
                    ));
                }
                if v.access_ports.len() > 4096 {
                    return Err(invalid(
                        "ports_acces",
                        v.access_ports.len().to_string(),
                        "0 à 4096 éléments",
                    ));
                }
                let mut ports = BTreeSet::new();
                for port in &v.access_ports {
                    if port.is_empty() {
                        return Err(invalid(
                            "ports_acces",
                            "chaîne vide".to_owned(),
                            "noms non vides et uniques",
                        ));
                    }
                    if port.chars().count() > 255
                        || port.contains('\'')
                        || port.contains('\\')
                        || port.chars().any(char::is_control)
                    {
                        return Err(invalid(
                            "ports_acces",
                            summary_value(port),
                            "noms de 1 à 255 caractères sans apostrophe, barre oblique inverse ni contrôle",
                        ));
                    }
                    if !ports.insert(port) {
                        return Err(invalid(
                            "ports_acces",
                            summary_value(port),
                            "noms non vides et uniques",
                        ));
                    }
                }
            }
            Intention::Bgp(b) => {
                if b.as_local == 0 {
                    return Err(invalid("as_local", "0".to_owned(), "1 à 4294967295"));
                }
                if b.neighbors.len() > 10_000 {
                    return Err(invalid(
                        "voisins",
                        b.neighbors.len().to_string(),
                        "0 à 10000 éléments",
                    ));
                }
                let mut addresses = BTreeSet::new();
                for v in &b.neighbors {
                    if v.as_remote == 0 {
                        return Err(invalid(
                            "voisins.as_distant",
                            "0".to_owned(),
                            "1 à 4294967295",
                        ));
                    }
                    if !addresses.insert(v.address) {
                        return Err(invalid(
                            "voisins.adresse",
                            v.address.to_string(),
                            "adresses uniques",
                        ));
                    }
                    if let Some(d) = &v.description
                        && d.chars().count() > 255
                    {
                        return Err(invalid(
                            "voisins.description",
                            d.chars().count().to_string(),
                            "0 à 255 caractères",
                        ));
                    }
                }
            }
            Intention::StaticRoute(r) => {
                let max = if r.path_prefix.is_ipv4() { 32 } else { 128 };
                if r.path_prefix.is_ipv4() != r.next_hop.is_ipv4() {
                    return Err(invalid(
                        "prochain_saut",
                        r.next_hop.to_string(),
                        "même famille IP que prefixe",
                    ));
                }
                if r.length > max {
                    return Err(invalid(
                        "longueur",
                        r.length.to_string(),
                        format!("0 à {max}").as_str(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Construit le fragment `DataTree` d'une intention, **validé** contre `context`, avec les
/// déviations du profil appliquées.
///
/// Ordre : `Intention::validate` ; le profil prend-il la fonction en charge
/// ([`ProfileSupport::require`]) ; construction depuis les modules officiels ; déviations dans
/// l'ordre du profil ; validation de M2 (`validate` en portée `Config`). Fonction pure : même entrée,
/// même arbre. Deux profils qui ne diffèrent que par leurs déviations donnent deux fragments qui ne
/// diffèrent que par elles (`f05`).
///
/// # Erreurs
///
/// [`ConnectionError::IntentInvalid`], [`ConnectionError::UnsupportedFunction`],
/// [`ConnectionError::Data`] (le schéma refuse un nœud : module OpenConfig absent du contexte).
///
/// ```no_run
/// use nos_connect::openconfig::{build_fragment, Intention, StaticRoutingIntent};
/// use std::net::{IpAddr, Ipv4Addr};
/// # fn exemple(ctx: &std::sync::Arc<nos_yang::context::YangContext>, profile: &nos_connect::profile::DeviceProfile) -> Result<(), nos_connect::errors::ConnectionError> {
/// let i = Intention::StaticRoute(StaticRoutingIntent { path_prefix: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), length: 24, next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)) });
/// let _arbre = build_fragment(ctx, profile, &i)?;
/// # Ok(()) }
/// ```
pub fn build_fragment(
    context: &Arc<YangContext>,
    profile: &DeviceProfile,
    intention: &Intention,
) -> Result<DataTree, ConnectionError> {
    intention.validate()?;
    let function = intention.function();
    ProfileSupport::from_profile(profile).require(function)?;
    let mut tree = DataTree::new(Arc::clone(context));
    {
        let mut c = tree.builder();
        match intention {
            Intention::Interface(i) => {
                let base = format!(
                    "/openconfig-interfaces:interfaces/interface[name='{}']",
                    escape_key(&i.name)
                );
                for (suffix, value) in [
                    ("/config/name", Some(i.name.as_str())),
                    (
                        "/config/enabled",
                        Some(if i.active { "true" } else { "false" }),
                    ),
                ] {
                    c.insert(&format!("{base}{suffix}"), value)?;
                }
                if is_ethernet_interface(&i.name) {
                    c.insert(
                        &format!("{base}/config/type"),
                        Some("iana-if-type:ethernetCsmacd"),
                    )?;
                }
                if let Some(mtu) = i.mtu {
                    c.insert(&format!("{base}/config/mtu"), Some(&mtu.to_string()))?;
                }
                if let Some(d) = &i.description {
                    c.insert(&format!("{base}/config/description"), Some(d))?;
                }
                for s in &i.sub_interfaces {
                    let sub = format!("{base}/subinterfaces/subinterface[index='{}']", s.index_value);
                    c.insert(&format!("{sub}/config/index"), Some(&s.index_value.to_string()))?;
                    c.insert(&format!("{sub}/config/enabled"), Some("true"))?;
                    if let Some(a) = s.ipv4_address {
                        let ip = a.address.to_string();
                        let addr =
                            format!("{sub}/openconfig-if-ip:ipv4/addresses/address[ip='{ip}']");
                        c.insert(&format!("{addr}/config/ip"), Some(&ip))?;
                        c.insert(
                            &format!("{addr}/config/prefix-length"),
                            Some(&a.length.to_string()),
                        )?;
                    }
                }
            }
            Intention::Vlan(v) => {
                let vlan = format!("/openconfig-vlan:vlans/vlan[vlan-id='{}']", v.id);
                c.insert(&format!("{vlan}/config/vlan-id"), Some(&v.id.to_string()))?;
                if let Some(n) = &v.name {
                    c.insert(&format!("{vlan}/config/name"), Some(n))?;
                }
                for port in &v.access_ports {
                    let base = format!(
                        "/openconfig-interfaces:interfaces/interface[name='{}']",
                        escape_key(port)
                    );
                    c.insert(
                        &format!("{base}/openconfig-if-ethernet:ethernet/openconfig-vlan:switched-vlan/config/interface-mode"),
                        Some("ACCESS"),
                    )?;
                    c.insert(
                        &format!("{base}/openconfig-if-ethernet:ethernet/openconfig-vlan:switched-vlan/config/access-vlan"),
                        Some(&v.id.to_string()),
                    )?;
                }
            }
            Intention::Bgp(b) => {
                let base = "/openconfig-network-instance:network-instances/network-instance[name='DEFAULT']";
                c.insert(&format!("{base}/config/name"), Some("DEFAULT"))?;
                c.insert(&format!("{base}/config/type"), Some("DEFAULT_INSTANCE"))?;
                let p = format!("{base}/protocols/protocol[identifier='BGP'][name='BGP']");
                c.insert(&format!("{p}/config/identifier"), Some("BGP"))?;
                c.insert(&format!("{p}/config/name"), Some("BGP"))?;
                c.insert(
                    &format!("{p}/bgp/global/config/as"),
                    Some(&b.as_local.to_string()),
                )?;
                c.insert(
                    &format!("{p}/bgp/global/config/router-id"),
                    Some(&b.id_router.to_string()),
                )?;
                for v in &b.neighbors {
                    let ip = v.address.to_string();
                    let n = if v.address.is_ipv4() {
                        "IPV4_UNICAST"
                    } else {
                        "IPV6_UNICAST"
                    };
                    let count = format!(
                        "{p}/bgp/neighbors/neighbor[neighbor-address='{}']",
                        escape_key(&ip)
                    );
                    c.insert(&format!("{count}/config/neighbor-address"), Some(&ip))?;
                    c.insert(
                        &format!("{count}/config/peer-as"),
                        Some(&v.as_remote.to_string()),
                    )?;
                    if let Some(d) = &v.description {
                        c.insert(&format!("{count}/config/description"), Some(d))?;
                    }
                    let afi = format!("{count}/afi-safis/afi-safi[afi-safi-name='{n}']");
                    c.insert(&format!("{afi}/config/afi-safi-name"), Some(n))?;
                    c.insert(&format!("{afi}/config/enabled"), Some("true"))?;
                }
            }
            Intention::StaticRoute(r) => {
                let nor = "/openconfig-network-instance:network-instances/network-instance[name='DEFAULT']";
                c.insert(&format!("{nor}/config/name"), Some("DEFAULT"))?;
                c.insert(&format!("{nor}/config/type"), Some("DEFAULT_INSTANCE"))?;
                let p = format!("{nor}/protocols/protocol[identifier='STATIC'][name='STATIC']");
                c.insert(&format!("{p}/config/identifier"), Some("STATIC"))?;
                c.insert(&format!("{p}/config/name"), Some("STATIC"))?;
                let path_prefix = format!("{}/{}", r.path_prefix, r.length);
                let route = format!("{p}/static-routes/static[prefix='{}']", path_prefix);
                c.insert(&format!("{route}/config/prefix"), Some(&path_prefix))?;
                let nh = format!("{route}/next-hops/next-hop[index='0']");
                c.insert(&format!("{nh}/config/index"), Some("0"))?;
                c.insert(
                    &format!("{nh}/config/next-hop"),
                    Some(&r.next_hop.to_string()),
                )?;
            }
        }
    }
    tree = apply_deviations(profile, function, tree)?;
    validate(&tree, &OptionsValidation::default())
        .map_err(|e| ConnectionError::Data(nos_data::errors::DataError::Validation(e)))?;
    Ok(tree)
}

/// Défait les déviations d'un profil sur une configuration **relue** de l'équipement, pour retrouver la
/// forme OpenConfig standard que M4 compare à la configuration voulue (inverse de
/// [`apply_deviations`], règles dans la documentation du module). Appliquer puis inverser un
/// fragment donne le fragment de départ, sauf pour `Ignore` et `Restrict` (propriété `p05`).
///
/// # Erreurs
///
/// [`ConnectionError::Data`] si une déviation désigne un chemin absent du schéma.
///
/// ```no_run
/// # fn exemple(profile: &nos_connect::profile::DeviceProfile, reread: nos_data::tree::DataTree) -> Result<(), nos_connect::errors::ConnectionError> {
/// let standard = nos_connect::openconfig::invert_deviations(profile, nos_connect::openconfig::CurrentFunction::Vlan, reread)?;
/// println!("{}", standard.size());
/// # Ok(()) }
/// ```
pub fn invert_deviations(
    profile: &DeviceProfile,
    function: CurrentFunction,
    reread: DataTree,
) -> Result<DataTree, ConnectionError> {
    transform_deviations(profile, function, reread, false)
}

/// Applique les déviations d'un profil à un fragment déjà construit (étape exposée pour les tests et
/// pour WP513).
///
/// # Erreurs
///
/// [`ConnectionError::Data`] si une déviation désigne un chemin absent du schéma.
///
/// ```no_run
/// # fn exemple(profile: &nos_connect::profile::DeviceProfile, f: nos_data::tree::DataTree) -> Result<(), nos_connect::errors::ConnectionError> {
/// let f2 = nos_connect::openconfig::apply_deviations(profile, nos_connect::openconfig::CurrentFunction::Vlan, f)?;
/// println!("{}", f2.size());
/// # Ok(()) }
/// ```
pub fn apply_deviations(
    profile: &DeviceProfile,
    function: CurrentFunction,
    fragment: DataTree,
) -> Result<DataTree, ConnectionError> {
    transform_deviations(profile, function, fragment, true)
}

fn escape_key(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

fn summary_value(value: &str) -> String {
    const MAX: usize = 64;
    let mut chars = value.chars();
    let path_prefix: String = chars.by_ref().take(MAX).collect();
    if chars.next().is_some() {
        format!("{}… ({} caractères)", path_prefix, value.chars().count())
    } else {
        path_prefix
    }
}

fn is_ethernet_interface(name: &str) -> bool {
    [
        "Ethernet",
        "GigabitEthernet",
        "FastEthernet",
        "TenGigE",
        "TwentyFiveGigE",
        "HundredGigE",
        "et-",
        "xe-",
        "ge-",
    ]
    .iter()
    .any(|path_prefix| name.starts_with(path_prefix))
}

fn path_error(path: &str) -> ConnectionError {
    ConnectionError::Data(nos_data::errors::DataError::SyntaxPath {
        text: path.to_owned(),
        position: 0,
        reason: "chemin de déviation invalide".to_owned(),
    })
}

fn schema_path(path: &DataPath) -> String {
    let mut out = String::new();
    for step in path.steps() {
        out.push('/');
        out.push_str(&step.name);
    }
    out
}

fn find_paths(tree: &DataTree, wanted: &str) -> Vec<DataPath> {
    tree
        .browse()
        .filter_map(|(p, _)| (schema_path(&p) == wanted).then_some(p))
        .collect()
}

fn deviation_path(
    tree: &DataTree,
    text: &str,
) -> Result<(String, DataPath, nos_yang::schema::NodeKind), ConnectionError> {
    let bare = text.trim_start_matches('/');
    let root = bare.split('/').next().unwrap_or_default();
    let module = match root.split(':').next_back().unwrap_or(root) {
        "interfaces" => "openconfig-interfaces",
        "vlans" => "openconfig-vlan",
        "network-instances" => "openconfig-network-instance",
        _ => return Err(path_error(text)),
    };
    let normalized = if root.contains(':') {
        format!("/{bare}")
    } else {
        format!("/{module}:{bare}")
    };
    let wanted = DataPath::parse(&normalized).map_err(|_| path_error(text))?;
    if wanted
        .steps()
        .iter()
        .any(|step| step.predicate != nos_data::path::Predicate::NoneValue)
    {
        return Err(ConnectionError::DeniedOperation {
            reason: "les chemins de déviation ne peuvent pas cibler une instance de liste"
                .to_owned(),
        });
    }
    let schema = schema_path(&wanted);
    // Vérifie le chemin même si l'instance n'existe pas dans les données.
    let schema_node = tree.schema().node(&normalized).map_err(|_| {
        ConnectionError::Data(nos_data::errors::DataError::UnknownPath {
            path: wanted.clone(),
        })
    })?;
    Ok((schema, wanted, schema_node.kind()))
}

fn transform_deviations(
    profile: &DeviceProfile,
    function: CurrentFunction,
    mut tree: DataTree,
    writing: bool,
) -> Result<DataTree, ConnectionError> {
    let Some(config) = profile.extensions.openconfig.as_ref() else {
        return Ok(tree);
    };
    let deviations: Box<dyn Iterator<Item = &DeviationOpenconfig>> = if writing {
        Box::new(config.deviations.iter())
    } else {
        Box::new(config.deviations.iter().rev())
    };
    for dev in deviations.filter(|d| d.function == function) {
        let (source_schema, _, source_genre) = deviation_path(&tree, &dev.path)?;
        let paths = find_paths(&tree, &source_schema);
        match &dev.action {
            ActionDeviation::Ignore => {
                if writing {
                    for p in paths {
                        tree.delete(&p)?;
                    }
                }
            }
            ActionDeviation::Fix { value } => {
                let (_, target, _) = deviation_path(&tree, &dev.path)?;
                if writing {
                    for p in paths {
                        tree.define_text(&p, value)?;
                    }
                } else {
                    for p in paths {
                        if let Some(v) = tree
                            .obtain(&p)
                            .and_then(|n| n.value())
                            .map(|v| v.canonical_form())
                            && v == *value
                        {
                            tree.delete(&p)?;
                        }
                    }
                    let _ = target;
                }
            }
            ActionDeviation::Restrict { min, max } => {
                if min > max {
                    return Err(ConnectionError::Data(
                        nos_data::errors::DataError::InvalidValue {
                            path: DataPath::parse(&dev.path)?,
                            value: format!("{min}..{max}"),
                            reason: "plage de déviation inversée".to_owned(),
                            label_app: None,
                        },
                    ));
                }
                if writing {
                    for p in paths {
                        if let Some(v) = tree.obtain(&p).and_then(|n| n.value()) {
                            let Ok(n) = v.canonical_form().parse::<i64>() else {
                                continue;
                            };
                            if n < *min || n > *max {
                                return Err(ConnectionError::Data(
                                    nos_data::errors::DataError::InvalidValue {
                                        path: p,
                                        value: n.to_string(),
                                        reason: format!("hors plage de déviation {min}..{max}"),
                                        label_app: None,
                                    },
                                ));
                            }
                        }
                    }
                }
            }
            ActionDeviation::Relocate { to } => {
                if writing && source_genre != nos_yang::schema::NodeKind::Leaf {
                    return Err(ConnectionError::DeniedOperation {
                        reason: "Deplacer ne prend en charge que les feuilles".to_owned(),
                    });
                }
                let (source_schema, target_path, sources) = if writing {
                    let (_, target_path, _) = deviation_path(&tree, to)?;
                    (source_schema.clone(), target_path, paths)
                } else {
                    let (source_schema, source_path, kind) = deviation_path(&tree, to)?;
                    if kind != nos_yang::schema::NodeKind::Leaf {
                        return Err(ConnectionError::DeniedOperation {
                            reason: "Deplacer ne prend en charge que les feuilles".to_owned(),
                        });
                    }
                    (
                        source_schema.clone(),
                        source_path,
                        find_paths(&tree, &source_schema),
                    )
                };
                let destination_schema = if writing {
                    schema_path(&target_path)
                } else {
                    let (_, original, _) = deviation_path(&tree, &dev.path)?;
                    schema_path(&original)
                };
                let common = source_schema
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .zip(destination_schema.split('/').filter(|s| !s.is_empty()))
                    .take_while(|(a, b)| a == b)
                    .count();
                let destination_path = if writing {
                    target_path
                } else {
                    deviation_path(&tree, &dev.path)?.1
                };
                for source in sources {
                    let Some(node) = tree.obtain(&source) else {
                        continue;
                    };
                    let Some(value) = node.value().map(|v| v.canonical_form()) else {
                        return Err(ConnectionError::DeniedOperation {
                            reason: "Deplacer ne prend en charge que les feuilles".to_owned(),
                        });
                    };
                    let mut steps = source.steps()[..common].to_vec();
                    steps.extend(destination_path.steps().iter().skip(common).cloned());
                    let dest = DataPath::from_steps(steps);
                    if dest == source {
                        continue;
                    }
                    tree.define_text(&dest, &value)?;
                    tree.delete(&source)?;
                }
            }
        }
    }
    Ok(tree)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::context::{ContextBuilder, FormatSource};

    const IF_SCHEMA: &str = r#"module openconfig-interfaces {
      yang-version 1.1; namespace "urn:oc:test:if"; prefix if;
      container interfaces { list interface { key "name"; leaf name { type string; }
        container config { leaf name { type string; } leaf type { type string; }
          leaf enabled { type boolean; } leaf mtu { type uint16; } leaf description { type string; } }
        container hardware-port { container config { leaf mtu { type uint16; } leaf description { type string; } leaf alias { type string; } } }
      } }
    }"#;
    const ETH_SCHEMA: &str = r#"module openconfig-if-ethernet {
      yang-version 1.1; namespace "urn:oc:test:eth"; prefix eth;
      import openconfig-interfaces { prefix if; }
      augment "/if:interfaces/if:interface" { container ethernet { } }
    }"#;
    const VLAN_SCHEMA: &str = r#"module openconfig-vlan {
      yang-version 1.1; namespace "urn:oc:test:vlan"; prefix vlan;
      import openconfig-interfaces { prefix if; }
      import openconfig-if-ethernet { prefix eth; }
      augment "/if:interfaces/if:interface/eth:ethernet" { container switched-vlan {
        container config { leaf interface-mode { type string; } leaf access-vlan { type uint16; } }
      } }
      container vlans { list vlan { key "vlan-id"; leaf vlan-id { type uint16; }
        container config { leaf vlan-id { type uint16; } leaf name { type string; } }
      } }
    }"#;

    fn test_context() -> Arc<YangContext> {
        let builder = ContextBuilder::new()
            .add_module_text(IF_SCHEMA, FormatSource::Yang)
            .expect("if schema")
            .add_module_text(ETH_SCHEMA, FormatSource::Yang)
            .expect("ethernet schema")
            .add_module_text(VLAN_SCHEMA, FormatSource::Yang)
            .expect("vlan schema");
        Arc::new(builder.compile().expect("compile schéma"))
    }

    fn profile_test(deviations: Vec<DeviationOpenconfig>) -> DeviceProfile {
        let mut p = DeviceProfile::from_yaml(
            "name: test\nbrand: exemple\nmodel: test\nfamily: test\nsupport_level: simulateur\nrecognition: [\"urn:test\"]\nmodules: {departure: [\"test\"]}\ntarget_datastore: running\nread_filters: ['<x/>']\n",
        ).expect("profil");
        p.extensions.openconfig = Some(crate::profile::OpenconfigParameters {
            modules: vec!["openconfig-interfaces".into(), "openconfig-vlan".into()],
            deviations,
        });
        p
    }

    fn deviation(path: &str, action: ActionDeviation) -> DeviationOpenconfig {
        DeviationOpenconfig {
            function: CurrentFunction::Interfaces,
            path: path.into(),
            action,
            explanation: "test".into(),
        }
    }

    fn leaves_test(tree: &DataTree) -> BTreeSet<(DataPath, String)> {
        tree
            .browse()
            .filter_map(|(path, node)| node.value().map(|value| (path, value.canonical_form())))
            .collect()
    }

    #[test]
    fn catalog_closed_to_four_functions() {
        let c = OpenConfigCatalog::standard();
        assert_eq!(c.descriptors().len(), 4);
        assert_eq!(CurrentFunction::from_name("mpls"), None);
    }

    #[test]
    fn validation_refuses_next_hop_of_different_family() {
        let i = Intention::StaticRoute(StaticRoutingIntent {
            path_prefix: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
            length: 24,
            next_hop: IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        });
        assert!(matches!(
            i.validate(),
            Err(ConnectionError::IntentInvalid { .. })
        ));
    }

    // exigence-na: BRIEF-PROD-5 L'ordre inverse d'annulation des déviations est un détail interne absent du brief.
    #[test]
    fn reading_undone_deviations_in_reverse_order() {
        let ctx = test_context();
        let i = IntentionInterface {
            name: "Ethernet1".into(),
            active: true,
            mtu: None,
            description: None,
            sub_interfaces: vec![],
        };
        let standard =
            build_fragment(&ctx, &profile_test(vec![]), &Intention::Interface(i.clone()))
                .expect("standard");
        let fix_then_move = profile_test(vec![
            deviation(
                "/interfaces/interface/config/mtu",
                ActionDeviation::Fix {
                    value: "9000".into(),
                },
            ),
            deviation(
                "/interfaces/interface/config/mtu",
                ActionDeviation::Relocate {
                    to: "/interfaces/interface/hardware-port/config/mtu".into(),
                },
            ),
        ]);
        let reread =
            build_fragment(&ctx, &fix_then_move, &Intention::Interface(i.clone()))
                .expect("écriture");
        assert_eq!(
            invert_deviations(&fix_then_move, CurrentFunction::Interfaces, reread)
                .expect("lecture"),
            standard
        );

        let i_moved = IntentionInterface {
            description: Some("original".into()),
            ..i.clone()
        };
        let standard_moved = build_fragment(
            &ctx,
            &profile_test(vec![]),
            &Intention::Interface(i_moved.clone()),
        )
        .expect("standard sans déviation");
        let two_moves = profile_test(vec![
            deviation(
                "/interfaces/interface/config/description",
                ActionDeviation::Relocate {
                    to: "/interfaces/interface/hardware-port/config/description".into(),
                },
            ),
            deviation(
                "/interfaces/interface/hardware-port/config/description",
                ActionDeviation::Relocate {
                    to: "/interfaces/interface/hardware-port/config/alias".into(),
                },
            ),
        ]);
        let reread = build_fragment(&ctx, &two_moves, &Intention::Interface(i_moved))
            .expect("écriture");
        let inverse = invert_deviations(&two_moves, CurrentFunction::Interfaces, reread)
            .expect("lecture");
        assert_eq!(leaves_test(&inverse), leaves_test(&standard_moved));
    }

    // exigence-na: BRIEF-PROD-5 La validation des noms sans échappement est un détail interne absent du brief.
    #[test]
    fn not_escapable_names_refused_without_widening_keys() {
        let ctx = test_context();
        let profile = profile_test(vec![]);
        for name in ["a'b", "a\\b"] {
            let intention = Intention::Interface(IntentionInterface {
                name: name.into(),
                active: true,
                mtu: None,
                description: None,
                sub_interfaces: vec![],
            });
            assert!(
                matches!(build_fragment(&ctx, &profile, &intention), Err(ConnectionError::IntentInvalid { ref field, .. }) if field == "nom")
            );
        }
    }

    // exigence-na: BRIEF-PROD-5 Les plafonds précis des ports VLAN sont un détail interne absent du brief.
    #[test]
    fn vlan_rejects_count_and_length_of_ports_beyond_caps() {
        let mut ports = IntentionVlan {
            id: 10,
            name: None,
            // Noms distincts : sans le plafond, aucun autre contrôle ne refuserait cette liste.
            access_ports: (0..4097).map(|i| format!("e{i}")).collect(),
        };
        assert!(
            matches!(Intention::Vlan(ports.clone()).validate(), Err(ConnectionError::IntentInvalid { ref field, .. }) if field == "ports_acces")
        );
        ports.access_ports = (0..4096).map(|i| format!("e{i}")).collect();
        assert!(Intention::Vlan(ports.clone()).validate().is_ok());
        ports.access_ports = vec!["e".repeat(256)];
        assert!(
            matches!(Intention::Vlan(ports.clone()).validate(), Err(ConnectionError::IntentInvalid { ref field, .. }) if field == "ports_acces")
        );
        // Une barre oblique inverse serait écrite `a\\b` dans le chemin (aucun échappement entre apostrophes).
        ports.access_ports = vec!["a\\b".to_owned()];
        assert!(
            matches!(Intention::Vlan(ports).validate(), Err(ConnectionError::IntentInvalid { ref field, .. }) if field == "ports_acces")
        );
    }

    // exigence-na: BRIEF-PROD-5 Le refus des prédicats dans les déviations est un détail interne absent du brief.
    #[test]
    fn deviation_with_predicate_is_refused_explicitly() {
        let ctx = test_context();
        let profile = profile_test(vec![deviation(
            "/interfaces/interface[name='Ethernet1']/config/mtu",
            ActionDeviation::Ignore,
        )]);
        let intention = Intention::Interface(IntentionInterface {
            name: "Ethernet1".into(),
            active: true,
            mtu: Some(1500),
            description: None,
            sub_interfaces: vec![],
        });
        assert!(matches!(
            build_fragment(&ctx, &profile, &intention),
            Err(ConnectionError::DeniedOperation { .. })
        ));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn vlan_place_switched_vlan_under_ethernet() {
        let ctx = test_context();
        let profile = profile_test(vec![]);
        let intention = Intention::Vlan(IntentionVlan {
            id: 10,
            name: None,
            access_ports: vec!["Ethernet1".into()],
        });
        let fragment = build_fragment(&ctx, &profile, &intention).expect("fragment");
        let path = DataPath::parse("/openconfig-interfaces:interfaces/interface[name='Ethernet1']/openconfig-if-ethernet:ethernet/openconfig-vlan:switched-vlan/config/access-vlan").expect("path");
        assert_eq!(
            fragment
                .obtain(&path)
                .and_then(|node| node.value())
                .map(|value| value.canonical_form()),
            Some("10".into())
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn type_is_emitted_only_for_ethernet_interfaces() {
        let ctx = test_context();
        let profile = profile_test(vec![]);
        for (name, expected) in [
            ("Ethernet1", Some("iana-if-type:ethernetCsmacd")),
            ("Loopback0", None),
            ("Vlan10", None),
        ] {
            let intention = Intention::Interface(IntentionInterface {
                name: name.into(),
                active: true,
                mtu: None,
                description: None,
                sub_interfaces: vec![],
            });
            let fragment = build_fragment(&ctx, &profile, &intention).expect("fragment");
            let path = DataPath::parse(&format!(
                "/openconfig-interfaces:interfaces/interface[name='{name}']/config/type"
            ))
            .expect("path");
            assert_eq!(
                fragment
                    .obtain(&path)
                    .and_then(|node| node.value())
                    .map(|value| value.canonical_form())
                    .as_deref(),
                expected
            );
        }
    }

    // exigence-na: BRIEF-PROD-5 Le comportement précis des déviations est un détail interne absent du brief.
    #[test]
    fn relocate_to_self_keeps_value_and_container_is_refused() {
        let ctx = test_context();
        let intention = Intention::Interface(IntentionInterface {
            name: "Ethernet1".into(),
            active: true,
            mtu: Some(1500),
            description: None,
            sub_interfaces: vec![],
        });
        let same = profile_test(vec![deviation(
            "/interfaces/interface/config/mtu",
            ActionDeviation::Relocate {
                to: "/interfaces/interface/config/mtu".into(),
            },
        )]);
        let fragment =
            build_fragment(&ctx, &profile_test(vec![]), &intention).expect("standard");
        assert_eq!(
            apply_deviations(&same, CurrentFunction::Interfaces, fragment.clone())
                .expect("same move"),
            fragment
        );
        let container = profile_test(vec![deviation(
            "/interfaces/interface/config",
            ActionDeviation::Relocate {
                to: "/interfaces/interface/hardware-port/config".into(),
            },
        )]);
        assert!(matches!(
            build_fragment(&ctx, &container, &intention),
            Err(ConnectionError::DeniedOperation { .. })
        ));
    }

    // exigence-na: BRIEF-PROD-5 La longueur des messages d'erreur est un détail interne absent du brief.
    #[test]
    fn error_does_not_reproduce_port_name_of_several_mib() {
        let long = "p".repeat(2_000_000);
        let intention = Intention::Vlan(IntentionVlan {
            id: 10,
            name: None,
            access_ports: vec![long],
        });
        let error = intention.validate().expect_err("port trop long").to_string();
        assert!(
            error.len() < 512,
            "message trop long: {} octets",
            error.len()
        );
        assert!(!error.contains(&"p".repeat(4096)));
    }
}
