//! Couche OpenConfig (contrat de WP501, réalisation WP514).
//!
//! OpenConfig donne **quatre** fonctions communes à plusieurs marques : interfaces, VLAN, BGP et
//! routage statique (`BRIEF-PROD-5`). La couche construit des fragments `ArbreDonnees` conformes aux
//! modules OpenConfig officiels, à partir d'**intentions** typées, et applique les **déviations** que
//! le profil déclare pour l'équipement.
//!
//! # Règles
//!
//! - **Périmètre fermé** : exactement les quatre fonctions de [`FonctionCourante`]. Pas de MPLS, ACL,
//!   Segment Routing (hors J5).
//! - **Le natif d'abord** (`BRIEF-PROD-6`) : OpenConfig est une **option**, jamais une traduction
//!   silencieuse. Une fonction que le profil ne déclare pas est refusée
//!   ([`ErreurConnexion::FonctionNonSupportee`]), sans repli vers un modèle natif.
//! - Une déviation est **déclarée dans le profil** (YAML), jamais codée en dur pour une marque.
//! - Un fragment est **validé** contre le schéma avant d'être rendu ; une intention hors plage est
//!   refusée avant toute construction ([`ErreurConnexion::IntentionInvalide`]).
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
//! Une déviation s'applique à l'**écriture** (`appliquer_deviations`) **et** se défait à la
//! **relecture** (`inverser_deviations`) : sinon la différence de M4 verrait un écart permanent. `Deplacer`
//! se remet à sa place ; `Fixer` : la valeur fixée relue est retirée ; `Ignorer` : le nœud n'existe pas
//! côté équipement, il est réintroduit absent (rien à faire) ; `Restreindre` : sans inverse.
//!
//! ```no_run
//! use nos_connect::openconfig::{construire_fragment, Intention, IntentionVlan};
//! # fn exemple(ctx: &std::sync::Arc<nos_yang::contexte::ContexteYang>, profil: &nos_connect::profil::ProfilEquipement) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
//! let intention = Intention::Vlan(IntentionVlan { id: 100, nom: Some("DMZ".to_owned()), ports_acces: vec!["Ethernet2".to_owned()] });
//! let fragment = construire_fragment(ctx, profil, &intention)?;
//! println!("{} nœuds", fragment.taille());
//! # Ok(()) }
//! ```

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::validation::{OptionsValidation, valider};
use nos_yang::contexte::ContexteYang;

use crate::erreurs::ErreurConnexion;
use crate::profil::ActionDeviation;
use crate::profil::{DeviationOpenconfig, ProfilEquipement};

/// Les quatre fonctions courantes (`BRIEF-PROD-5`).
///
/// ```
/// use nos_connect::openconfig::FonctionCourante;
/// assert_eq!(FonctionCourante::RoutageStatique.nom(), "routage-statique");
/// assert_eq!(FonctionCourante::depuis_nom("bgp"), Some(FonctionCourante::Bgp));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FonctionCourante {
    /// Interfaces et sous-interfaces (`openconfig-interfaces`).
    Interfaces,
    /// BGP (`openconfig-network-instance`, protocole BGP).
    Bgp,
    /// VLAN (`openconfig-vlan`).
    Vlan,
    /// Routes statiques (`openconfig-network-instance`, protocole STATIC).
    RoutageStatique,
}

impl FonctionCourante {
    /// Nom employé dans le YAML et les erreurs : `interfaces`, `bgp`, `vlan`, `routage-statique`.
    ///
    /// ```
    /// use nos_connect::openconfig::FonctionCourante;
    /// assert_eq!(FonctionCourante::Interfaces.nom(), "interfaces");
    /// ```
    pub fn nom(&self) -> &'static str {
        match self {
            FonctionCourante::Interfaces => "interfaces",
            FonctionCourante::Bgp => "bgp",
            FonctionCourante::Vlan => "vlan",
            FonctionCourante::RoutageStatique => "routage-statique",
        }
    }

    /// Lit un nom (sensible à la casse) ; `None` s'il n'est pas l'un des quatre.
    ///
    /// ```
    /// use nos_connect::openconfig::FonctionCourante;
    /// assert_eq!(FonctionCourante::depuis_nom("mpls"), None);
    /// ```
    pub fn depuis_nom(nom: &str) -> Option<FonctionCourante> {
        match nom {
            "interfaces" => Some(FonctionCourante::Interfaces),
            "bgp" => Some(FonctionCourante::Bgp),
            "vlan" => Some(FonctionCourante::Vlan),
            "routage-statique" => Some(FonctionCourante::RoutageStatique),
            _ => None,
        }
    }

    /// Les quatre fonctions, dans l'ordre de la déclaration.
    ///
    /// ```
    /// use nos_connect::openconfig::FonctionCourante;
    /// assert_eq!(FonctionCourante::toutes().len(), 4);
    /// ```
    pub fn toutes() -> [FonctionCourante; 4] {
        [
            FonctionCourante::Interfaces,
            FonctionCourante::Bgp,
            FonctionCourante::Vlan,
            FonctionCourante::RoutageStatique,
        ]
    }
}

/// Description d'une fonction du catalogue.
///
/// ```
/// use nos_connect::openconfig::{CatalogueOpenConfig, FonctionCourante};
/// let catalogue = CatalogueOpenConfig::standard();
/// let d = catalogue.descripteur(FonctionCourante::Vlan);
/// assert_eq!(d.modules_racines, ["openconfig-vlan"]);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescripteurFonction {
    /// Fonction décrite.
    pub fonction: FonctionCourante,
    /// Modules YANG racines (`openconfig-interfaces`, `openconfig-vlan`,
    /// `openconfig-network-instance` pour BGP et le routage statique).
    pub modules_racines: &'static [&'static str],
    /// Résumé en une phrase.
    pub resume: &'static str,
}

/// Catalogue des quatre fonctions. Statique : pas de fichier à lire.
///
/// ```
/// use nos_connect::openconfig::CatalogueOpenConfig;
/// assert_eq!(CatalogueOpenConfig::standard().descripteurs().len(), 4);
/// ```
#[derive(Debug, Clone, Copy)]
pub struct CatalogueOpenConfig {
    descripteurs: [DescripteurFonction; 4],
}

impl CatalogueOpenConfig {
    /// Le catalogue du projet (test `c01`).
    ///
    /// ```
    /// use nos_connect::openconfig::CatalogueOpenConfig;
    /// let _ = CatalogueOpenConfig::standard();
    /// ```
    pub fn standard() -> CatalogueOpenConfig {
        CatalogueOpenConfig {
            descripteurs: [
                DescripteurFonction {
                    fonction: FonctionCourante::Interfaces,
                    modules_racines: &["openconfig-interfaces"],
                    resume: "interfaces et sous-interfaces",
                },
                DescripteurFonction {
                    fonction: FonctionCourante::Bgp,
                    modules_racines: &["openconfig-network-instance"],
                    resume: "instance BGP et voisins",
                },
                DescripteurFonction {
                    fonction: FonctionCourante::Vlan,
                    modules_racines: &["openconfig-vlan"],
                    resume: "VLAN et affectation de ports d'accès",
                },
                DescripteurFonction {
                    fonction: FonctionCourante::RoutageStatique,
                    modules_racines: &["openconfig-network-instance"],
                    resume: "routes statiques IPv4 et IPv6",
                },
            ],
        }
    }

    /// Les descripteurs, dans l'ordre de [`FonctionCourante::toutes`].
    ///
    /// ```
    /// use nos_connect::openconfig::CatalogueOpenConfig;
    /// assert_eq!(CatalogueOpenConfig::standard().descripteurs().len(), 4);
    /// ```
    pub fn descripteurs(&self) -> &[DescripteurFonction] {
        &self.descripteurs
    }

    /// Le descripteur d'une fonction.
    ///
    /// ```
    /// use nos_connect::openconfig::{CatalogueOpenConfig, FonctionCourante};
    /// assert!(!CatalogueOpenConfig::standard().descripteur(FonctionCourante::Bgp).resume.is_empty());
    /// ```
    pub fn descripteur(&self, fonction: FonctionCourante) -> &DescripteurFonction {
        let rang = match fonction {
            FonctionCourante::Interfaces => 0,
            FonctionCourante::Bgp => 1,
            FonctionCourante::Vlan => 2,
            FonctionCourante::RoutageStatique => 3,
        };
        &self.descripteurs[rang]
    }
}

/// Ce qu'un profil prend en charge, calculé depuis sa section `openconfig` (test `c02`).
///
/// Un profil sans section `openconfig` (Nokia SR OS) ne prend en charge **aucune** fonction.
///
/// ```no_run
/// use nos_connect::openconfig::{FonctionCourante, PriseEnChargeProfil};
/// # fn exemple(profil: &nos_connect::profil::ProfilEquipement) {
/// let p = PriseEnChargeProfil::depuis_profil(profil);
/// assert!(p.prend_en_charge(FonctionCourante::Interfaces) || p.fonctions().is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct PriseEnChargeProfil {
    profil: String,
    fonctions: BTreeSet<FonctionCourante>,
    deviations: Vec<DeviationOpenconfig>,
}

impl PriseEnChargeProfil {
    /// Lit la section `openconfig` du profil : une fonction est prise en charge si **tous** les modules
    /// racines de son descripteur sont dans `openconfig.modules` du profil.
    ///
    /// ```no_run
    /// # fn exemple(profil: &nos_connect::profil::ProfilEquipement) {
    /// let _ = nos_connect::openconfig::PriseEnChargeProfil::depuis_profil(profil);
    /// # }
    /// ```
    pub fn depuis_profil(profil: &ProfilEquipement) -> PriseEnChargeProfil {
        let (modules, deviations) = profil
            .extensions
            .openconfig
            .as_ref()
            .map(|o| (o.modules.as_slice(), o.deviations.clone()))
            .unwrap_or((&[], Vec::new()));
        let catalogue = CatalogueOpenConfig::standard();
        let fonctions = catalogue
            .descripteurs()
            .iter()
            .filter_map(|d| {
                d.modules_racines
                    .iter()
                    .all(|m| modules.iter().any(|pris| pris == m))
                    .then_some(d.fonction)
            })
            .collect();
        PriseEnChargeProfil {
            profil: profil.nom.clone(),
            fonctions,
            deviations,
        }
    }

    /// Nom du profil.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::openconfig::PriseEnChargeProfil) -> &str { p.profil() }
    /// ```
    pub fn profil(&self) -> &str {
        &self.profil
    }

    /// Fonctions prises en charge.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::openconfig::PriseEnChargeProfil) -> usize { p.fonctions().len() }
    /// ```
    pub fn fonctions(&self) -> &BTreeSet<FonctionCourante> {
        &self.fonctions
    }

    /// La fonction est-elle prise en charge ?
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::openconfig::PriseEnChargeProfil) -> bool { p.prend_en_charge(nos_connect::openconfig::FonctionCourante::Vlan) }
    /// ```
    pub fn prend_en_charge(&self, fonction: FonctionCourante) -> bool {
        self.fonctions.contains(&fonction)
    }

    /// Exige une fonction.
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::FonctionNonSupportee`] (`profil`, `fonction` = nom de la fonction) ; test
    /// `f06`.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::openconfig::PriseEnChargeProfil) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// p.exiger(nos_connect::openconfig::FonctionCourante::Bgp)?;
    /// # Ok(()) }
    /// ```
    pub fn exiger(&self, fonction: FonctionCourante) -> Result<(), ErreurConnexion> {
        if self.prend_en_charge(fonction) {
            Ok(())
        } else {
            Err(ErreurConnexion::FonctionNonSupportee {
                profil: self.profil.clone(),
                fonction: fonction.nom().to_owned(),
            })
        }
    }

    /// Déviations déclarées pour une fonction, dans l'ordre du profil.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::openconfig::PriseEnChargeProfil) -> usize { p.deviations_de(nos_connect::openconfig::FonctionCourante::Vlan).len() }
    /// ```
    pub fn deviations_de(&self, fonction: FonctionCourante) -> Vec<&DeviationOpenconfig> {
        self.deviations
            .iter()
            .filter(|d| d.fonction == fonction)
            .collect()
    }
}

/// Une adresse IPv4 de sous-interface.
///
/// ```
/// use std::net::Ipv4Addr;
/// use nos_connect::openconfig::AdresseIpv4;
/// let a = AdresseIpv4 { adresse: Ipv4Addr::new(10, 0, 0, 1), longueur: 24 };
/// assert_eq!(a.longueur, 24);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdresseIpv4 {
    /// Adresse.
    pub adresse: Ipv4Addr,
    /// Longueur du préfixe, 1 à 32.
    pub longueur: u8,
}

/// Une sous-interface.
///
/// ```
/// use nos_connect::openconfig::SousInterface;
/// let s = SousInterface { indice: 0, adresse_ipv4: None };
/// assert_eq!(s.indice, 0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SousInterface {
    /// Indice (0 par défaut en OpenConfig).
    pub indice: u32,
    /// Adresse IPv4, ou `None`.
    pub adresse_ipv4: Option<AdresseIpv4>,
}

/// Intention « interface » (test `f01`).
///
/// Plages : `nom` non vide (au plus 255 caractères) ; `mtu` de 68 à 65 535 si présent ;
/// `description` au plus 255 caractères ; au plus 4 096 sous-interfaces.
///
/// ```
/// use nos_connect::openconfig::IntentionInterface;
/// let i = IntentionInterface { nom: "Ethernet1".to_owned(), description: None, active: true, mtu: Some(1500), sous_interfaces: Vec::new() };
/// assert!(i.active);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentionInterface {
    /// Nom de l'interface (clé).
    pub nom: String,
    /// Description.
    pub description: Option<String>,
    /// `enabled`.
    pub active: bool,
    /// MTU.
    pub mtu: Option<u32>,
    /// Sous-interfaces.
    pub sous_interfaces: Vec<SousInterface>,
}

/// Intention « VLAN » (test `f02`). Plages : `id` de 1 à 4 094 ; `nom` au plus 128 caractères ; ports
/// non vides, sans doublon.
///
/// ```
/// use nos_connect::openconfig::IntentionVlan;
/// let v = IntentionVlan { id: 100, nom: Some("DMZ".to_owned()), ports_acces: Vec::new() };
/// assert_eq!(v.id, 100);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentionVlan {
    /// Numéro de VLAN.
    pub id: u16,
    /// Nom.
    pub nom: Option<String>,
    /// Ports d'accès affectés au VLAN.
    pub ports_acces: Vec<String>,
}

/// Un voisin BGP.
///
/// ```
/// use std::net::{IpAddr, Ipv4Addr};
/// use nos_connect::openconfig::VoisinBgp;
/// let v = VoisinBgp { adresse: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), as_distant: 65002, description: None };
/// assert_eq!(v.as_distant, 65002);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoisinBgp {
    /// Adresse du voisin.
    pub adresse: IpAddr,
    /// Numéro d'AS distant, 1 à 4 294 967 295.
    pub as_distant: u32,
    /// Description.
    pub description: Option<String>,
}

/// Intention « BGP » (test `f03`). Plages : `as_local` de 1 à 4 294 967 295 ; au plus 10 000 voisins,
/// sans adresse en double.
///
/// ```
/// use std::net::Ipv4Addr;
/// use nos_connect::openconfig::IntentionBgp;
/// let b = IntentionBgp { as_local: 65001, id_routeur: Ipv4Addr::new(1, 1, 1, 1), voisins: Vec::new() };
/// assert_eq!(b.as_local, 65001);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentionBgp {
    /// AS local.
    pub as_local: u32,
    /// Identifiant du routeur.
    pub id_routeur: Ipv4Addr,
    /// Voisins.
    pub voisins: Vec<VoisinBgp>,
}

/// Intention « route statique » (test `f04`). Le préfixe est de la même famille (IPv4 ou IPv6) que le
/// prochain saut ; longueur de 0 à 32 (IPv4) ou 0 à 128 (IPv6).
///
/// ```
/// use std::net::{IpAddr, Ipv4Addr};
/// use nos_connect::openconfig::IntentionRoutageStatique;
/// let r = IntentionRoutageStatique { prefixe: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), longueur: 24, prochain_saut: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)) };
/// assert_eq!(r.longueur, 24);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentionRoutageStatique {
    /// Adresse du préfixe.
    pub prefixe: IpAddr,
    /// Longueur du préfixe.
    pub longueur: u8,
    /// Prochain saut.
    pub prochain_saut: IpAddr,
}

/// Intention d'une des quatre fonctions.
///
/// ```
/// use nos_connect::openconfig::{FonctionCourante, Intention, IntentionVlan};
/// let i = Intention::Vlan(IntentionVlan { id: 100, nom: None, ports_acces: Vec::new() });
/// assert_eq!(i.fonction(), FonctionCourante::Vlan);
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
    RouteStatique(IntentionRoutageStatique),
}

impl Intention {
    /// Fonction de l'intention.
    ///
    /// ```
    /// use nos_connect::openconfig::{FonctionCourante, Intention, IntentionVlan};
    /// assert_eq!(Intention::Vlan(IntentionVlan { id: 1, nom: None, ports_acces: Vec::new() }).fonction(), FonctionCourante::Vlan);
    /// ```
    pub fn fonction(&self) -> FonctionCourante {
        match self {
            Intention::Interface(_) => FonctionCourante::Interfaces,
            Intention::Vlan(_) => FonctionCourante::Vlan,
            Intention::Bgp(_) => FonctionCourante::Bgp,
            Intention::RouteStatique(_) => FonctionCourante::RoutageStatique,
        }
    }

    /// Contrôle les plages décrites sur chaque type d'intention, **sans** schéma (VLAN 4096 et MTU
    /// 100 000 sont refusés ici : test `f07`, propriété `p02`).
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::IntentionInvalide`] pour le **premier** champ fautif dans l'ordre de
    /// déclaration des champs ; `raison` donne la valeur reçue et la plage permise. Ne panique jamais.
    ///
    /// ```no_run
    /// use nos_connect::openconfig::{Intention, IntentionVlan};
    /// let i = Intention::Vlan(IntentionVlan { id: 4096, nom: None, ports_acces: Vec::new() });
    /// assert!(i.valider().is_err());
    /// ```
    pub fn valider(&self) -> Result<(), ErreurConnexion> {
        let fonction = self.fonction().nom();
        let invalide =
            |champ: &str, valeur: String, plage: &str| ErreurConnexion::IntentionInvalide {
                fonction: fonction.to_owned(),
                champ: champ.to_owned(),
                raison: format!("valeur reçue {valeur}; plage permise {plage}"),
            };
        match self {
            Intention::Interface(i) => {
                if i.nom.is_empty() || i.nom.chars().count() > 255 {
                    return Err(invalide("nom", resume_valeur(&i.nom), "1 à 255 caractères"));
                }
                if i.nom.contains('\'')
                    || i.nom.contains('\\')
                    || i.nom.chars().any(char::is_control)
                {
                    return Err(invalide(
                        "nom",
                        resume_valeur(&i.nom),
                        "nom sans apostrophe, barre oblique inverse ni contrôle",
                    ));
                }
                if let Some(mtu) = i.mtu
                    && !(68..=65_535).contains(&mtu)
                {
                    return Err(invalide("mtu", mtu.to_string(), "68 à 65535"));
                }
                if let Some(d) = &i.description
                    && d.chars().count() > 255
                {
                    return Err(invalide(
                        "description",
                        d.chars().count().to_string(),
                        "0 à 255 caractères",
                    ));
                }
                if i.sous_interfaces.len() > 4096 {
                    return Err(invalide(
                        "sous_interfaces",
                        i.sous_interfaces.len().to_string(),
                        "0 à 4096 éléments",
                    ));
                }
                let mut indices = BTreeSet::new();
                for s in &i.sous_interfaces {
                    if !indices.insert(s.indice) {
                        return Err(invalide(
                            "sous_interfaces.indice",
                            s.indice.to_string(),
                            "indices uniques",
                        ));
                    }
                    if let Some(a) = s.adresse_ipv4
                        && !(1..=32).contains(&a.longueur)
                    {
                        return Err(invalide(
                            "adresse_ipv4.longueur",
                            a.longueur.to_string(),
                            "1 à 32",
                        ));
                    }
                }
            }
            Intention::Vlan(v) => {
                if !(1..=4094).contains(&v.id) {
                    return Err(invalide("id", v.id.to_string(), "1 à 4094"));
                }
                if let Some(n) = &v.nom
                    && n.chars().count() > 128
                {
                    return Err(invalide(
                        "nom",
                        n.chars().count().to_string(),
                        "0 à 128 caractères",
                    ));
                }
                if let Some(n) = &v.nom
                    && n.chars().any(char::is_control)
                {
                    return Err(invalide(
                        "nom",
                        resume_valeur(n),
                        "nom sans caractère de contrôle",
                    ));
                }
                if v.ports_acces.len() > 4096 {
                    return Err(invalide(
                        "ports_acces",
                        v.ports_acces.len().to_string(),
                        "0 à 4096 éléments",
                    ));
                }
                let mut ports = BTreeSet::new();
                for port in &v.ports_acces {
                    if port.is_empty() {
                        return Err(invalide(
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
                        return Err(invalide(
                            "ports_acces",
                            resume_valeur(port),
                            "noms de 1 à 255 caractères sans apostrophe, barre oblique inverse ni contrôle",
                        ));
                    }
                    if !ports.insert(port) {
                        return Err(invalide(
                            "ports_acces",
                            resume_valeur(port),
                            "noms non vides et uniques",
                        ));
                    }
                }
            }
            Intention::Bgp(b) => {
                if b.as_local == 0 {
                    return Err(invalide("as_local", "0".to_owned(), "1 à 4294967295"));
                }
                if b.voisins.len() > 10_000 {
                    return Err(invalide(
                        "voisins",
                        b.voisins.len().to_string(),
                        "0 à 10000 éléments",
                    ));
                }
                let mut adresses = BTreeSet::new();
                for v in &b.voisins {
                    if v.as_distant == 0 {
                        return Err(invalide(
                            "voisins.as_distant",
                            "0".to_owned(),
                            "1 à 4294967295",
                        ));
                    }
                    if !adresses.insert(v.adresse) {
                        return Err(invalide(
                            "voisins.adresse",
                            v.adresse.to_string(),
                            "adresses uniques",
                        ));
                    }
                    if let Some(d) = &v.description
                        && d.chars().count() > 255
                    {
                        return Err(invalide(
                            "voisins.description",
                            d.chars().count().to_string(),
                            "0 à 255 caractères",
                        ));
                    }
                }
            }
            Intention::RouteStatique(r) => {
                let max = if r.prefixe.is_ipv4() { 32 } else { 128 };
                if r.prefixe.is_ipv4() != r.prochain_saut.is_ipv4() {
                    return Err(invalide(
                        "prochain_saut",
                        r.prochain_saut.to_string(),
                        "même famille IP que prefixe",
                    ));
                }
                if r.longueur > max {
                    return Err(invalide(
                        "longueur",
                        r.longueur.to_string(),
                        format!("0 à {max}").as_str(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Construit le fragment `ArbreDonnees` d'une intention, **validé** contre `contexte`, avec les
/// déviations du profil appliquées.
///
/// Ordre : `Intention::valider` ; le profil prend-il la fonction en charge
/// ([`PriseEnChargeProfil::exiger`]) ; construction depuis les modules officiels ; déviations dans
/// l'ordre du profil ; validation de M2 (`valider` en portée `Config`). Fonction pure : même entrée,
/// même arbre. Deux profils qui ne diffèrent que par leurs déviations donnent deux fragments qui ne
/// diffèrent que par elles (`f05`).
///
/// # Erreurs
///
/// [`ErreurConnexion::IntentionInvalide`], [`ErreurConnexion::FonctionNonSupportee`],
/// [`ErreurConnexion::Donnees`] (le schéma refuse un nœud : module OpenConfig absent du contexte).
///
/// ```no_run
/// use nos_connect::openconfig::{construire_fragment, Intention, IntentionRoutageStatique};
/// use std::net::{IpAddr, Ipv4Addr};
/// # fn exemple(ctx: &std::sync::Arc<nos_yang::contexte::ContexteYang>, profil: &nos_connect::profil::ProfilEquipement) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let i = Intention::RouteStatique(IntentionRoutageStatique { prefixe: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)), longueur: 24, prochain_saut: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)) });
/// let _arbre = construire_fragment(ctx, profil, &i)?;
/// # Ok(()) }
/// ```
pub fn construire_fragment(
    contexte: &Arc<ContexteYang>,
    profil: &ProfilEquipement,
    intention: &Intention,
) -> Result<ArbreDonnees, ErreurConnexion> {
    intention.valider()?;
    let fonction = intention.fonction();
    PriseEnChargeProfil::depuis_profil(profil).exiger(fonction)?;
    let mut arbre = ArbreDonnees::nouveau(Arc::clone(contexte));
    {
        let mut c = arbre.constructeur();
        match intention {
            Intention::Interface(i) => {
                let base = format!(
                    "/openconfig-interfaces:interfaces/interface[name='{}']",
                    echapper_cle(&i.nom)
                );
                for (suffixe, valeur) in [
                    ("/config/name", Some(i.nom.as_str())),
                    (
                        "/config/enabled",
                        Some(if i.active { "true" } else { "false" }),
                    ),
                ] {
                    c.inserer(&format!("{base}{suffixe}"), valeur)?;
                }
                if est_interface_ethernet(&i.nom) {
                    c.inserer(
                        &format!("{base}/config/type"),
                        Some("iana-if-type:ethernetCsmacd"),
                    )?;
                }
                if let Some(mtu) = i.mtu {
                    c.inserer(&format!("{base}/config/mtu"), Some(&mtu.to_string()))?;
                }
                if let Some(d) = &i.description {
                    c.inserer(&format!("{base}/config/description"), Some(d))?;
                }
                for s in &i.sous_interfaces {
                    let sub = format!("{base}/subinterfaces/subinterface[index='{}']", s.indice);
                    c.inserer(&format!("{sub}/config/index"), Some(&s.indice.to_string()))?;
                    c.inserer(&format!("{sub}/config/enabled"), Some("true"))?;
                    if let Some(a) = s.adresse_ipv4 {
                        let ip = a.adresse.to_string();
                        let addr =
                            format!("{sub}/openconfig-if-ip:ipv4/addresses/address[ip='{ip}']");
                        c.inserer(&format!("{addr}/config/ip"), Some(&ip))?;
                        c.inserer(
                            &format!("{addr}/config/prefix-length"),
                            Some(&a.longueur.to_string()),
                        )?;
                    }
                }
            }
            Intention::Vlan(v) => {
                let vlan = format!("/openconfig-vlan:vlans/vlan[vlan-id='{}']", v.id);
                c.inserer(&format!("{vlan}/config/vlan-id"), Some(&v.id.to_string()))?;
                if let Some(n) = &v.nom {
                    c.inserer(&format!("{vlan}/config/name"), Some(n))?;
                }
                for port in &v.ports_acces {
                    let base = format!(
                        "/openconfig-interfaces:interfaces/interface[name='{}']",
                        echapper_cle(port)
                    );
                    c.inserer(
                        &format!("{base}/openconfig-if-ethernet:ethernet/openconfig-vlan:switched-vlan/config/interface-mode"),
                        Some("ACCESS"),
                    )?;
                    c.inserer(
                        &format!("{base}/openconfig-if-ethernet:ethernet/openconfig-vlan:switched-vlan/config/access-vlan"),
                        Some(&v.id.to_string()),
                    )?;
                }
            }
            Intention::Bgp(b) => {
                let base = "/openconfig-network-instance:network-instances/network-instance[name='DEFAULT']";
                c.inserer(&format!("{base}/config/name"), Some("DEFAULT"))?;
                c.inserer(&format!("{base}/config/type"), Some("DEFAULT_INSTANCE"))?;
                let p = format!("{base}/protocols/protocol[identifier='BGP'][name='BGP']");
                c.inserer(&format!("{p}/config/identifier"), Some("BGP"))?;
                c.inserer(&format!("{p}/config/name"), Some("BGP"))?;
                c.inserer(
                    &format!("{p}/bgp/global/config/as"),
                    Some(&b.as_local.to_string()),
                )?;
                c.inserer(
                    &format!("{p}/bgp/global/config/router-id"),
                    Some(&b.id_routeur.to_string()),
                )?;
                for v in &b.voisins {
                    let ip = v.adresse.to_string();
                    let n = if v.adresse.is_ipv4() {
                        "IPV4_UNICAST"
                    } else {
                        "IPV6_UNICAST"
                    };
                    let nb = format!(
                        "{p}/bgp/neighbors/neighbor[neighbor-address='{}']",
                        echapper_cle(&ip)
                    );
                    c.inserer(&format!("{nb}/config/neighbor-address"), Some(&ip))?;
                    c.inserer(
                        &format!("{nb}/config/peer-as"),
                        Some(&v.as_distant.to_string()),
                    )?;
                    if let Some(d) = &v.description {
                        c.inserer(&format!("{nb}/config/description"), Some(d))?;
                    }
                    let afi = format!("{nb}/afi-safis/afi-safi[afi-safi-name='{n}']");
                    c.inserer(&format!("{afi}/config/afi-safi-name"), Some(n))?;
                    c.inserer(&format!("{afi}/config/enabled"), Some("true"))?;
                }
            }
            Intention::RouteStatique(r) => {
                let ni = "/openconfig-network-instance:network-instances/network-instance[name='DEFAULT']";
                c.inserer(&format!("{ni}/config/name"), Some("DEFAULT"))?;
                c.inserer(&format!("{ni}/config/type"), Some("DEFAULT_INSTANCE"))?;
                let p = format!("{ni}/protocols/protocol[identifier='STATIC'][name='STATIC']");
                c.inserer(&format!("{p}/config/identifier"), Some("STATIC"))?;
                c.inserer(&format!("{p}/config/name"), Some("STATIC"))?;
                let prefixe = format!("{}/{}", r.prefixe, r.longueur);
                let route = format!("{p}/static-routes/static[prefix='{}']", prefixe);
                c.inserer(&format!("{route}/config/prefix"), Some(&prefixe))?;
                let nh = format!("{route}/next-hops/next-hop[index='0']");
                c.inserer(&format!("{nh}/config/index"), Some("0"))?;
                c.inserer(
                    &format!("{nh}/config/next-hop"),
                    Some(&r.prochain_saut.to_string()),
                )?;
            }
        }
    }
    arbre = appliquer_deviations(profil, fonction, arbre)?;
    valider(&arbre, &OptionsValidation::default())
        .map_err(|e| ErreurConnexion::Donnees(nos_data::erreurs::ErreurDonnees::Validation(e)))?;
    Ok(arbre)
}

/// Défait les déviations d'un profil sur une configuration **relue** de l'équipement, pour retrouver la
/// forme OpenConfig standard que M4 compare à la configuration voulue (inverse de
/// [`appliquer_deviations`], règles dans la documentation du module). Appliquer puis inverser un
/// fragment donne le fragment de départ, sauf pour `Ignorer` et `Restreindre` (propriété `p05`).
///
/// # Erreurs
///
/// [`ErreurConnexion::Donnees`] si une déviation désigne un chemin absent du schéma.
///
/// ```no_run
/// # fn exemple(profil: &nos_connect::profil::ProfilEquipement, relu: nos_data::arbre::ArbreDonnees) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let standard = nos_connect::openconfig::inverser_deviations(profil, nos_connect::openconfig::FonctionCourante::Vlan, relu)?;
/// println!("{}", standard.taille());
/// # Ok(()) }
/// ```
pub fn inverser_deviations(
    profil: &ProfilEquipement,
    fonction: FonctionCourante,
    relu: ArbreDonnees,
) -> Result<ArbreDonnees, ErreurConnexion> {
    transformer_deviations(profil, fonction, relu, false)
}

/// Applique les déviations d'un profil à un fragment déjà construit (étape exposée pour les tests et
/// pour WP513).
///
/// # Erreurs
///
/// [`ErreurConnexion::Donnees`] si une déviation désigne un chemin absent du schéma.
///
/// ```no_run
/// # fn exemple(profil: &nos_connect::profil::ProfilEquipement, f: nos_data::arbre::ArbreDonnees) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let f2 = nos_connect::openconfig::appliquer_deviations(profil, nos_connect::openconfig::FonctionCourante::Vlan, f)?;
/// println!("{}", f2.taille());
/// # Ok(()) }
/// ```
pub fn appliquer_deviations(
    profil: &ProfilEquipement,
    fonction: FonctionCourante,
    fragment: ArbreDonnees,
) -> Result<ArbreDonnees, ErreurConnexion> {
    transformer_deviations(profil, fonction, fragment, true)
}

fn echapper_cle(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

fn resume_valeur(value: &str) -> String {
    const MAX: usize = 64;
    let mut chars = value.chars();
    let prefixe: String = chars.by_ref().take(MAX).collect();
    if chars.next().is_some() {
        format!("{}… ({} caractères)", prefixe, value.chars().count())
    } else {
        prefixe
    }
}

fn est_interface_ethernet(nom: &str) -> bool {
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
    .any(|prefixe| nom.starts_with(prefixe))
}

fn erreur_chemin(chemin: &str) -> ErreurConnexion {
    ErreurConnexion::Donnees(nos_data::erreurs::ErreurDonnees::CheminSyntaxe {
        texte: chemin.to_owned(),
        position: 0,
        raison: "chemin de déviation invalide".to_owned(),
    })
}

fn schema_path(path: &CheminDonnees) -> String {
    let mut out = String::new();
    for step in path.etapes() {
        out.push('/');
        out.push_str(&step.nom);
    }
    out
}

fn trouver_chemins(arbre: &ArbreDonnees, wanted: &str) -> Vec<CheminDonnees> {
    arbre
        .parcourir()
        .filter_map(|(p, _)| (schema_path(&p) == wanted).then_some(p))
        .collect()
}

fn chemin_deviation(
    arbre: &ArbreDonnees,
    text: &str,
) -> Result<(String, CheminDonnees, nos_yang::schema::GenreNoeud), ErreurConnexion> {
    let bare = text.trim_start_matches('/');
    let racine = bare.split('/').next().unwrap_or_default();
    let module = match racine.split(':').next_back().unwrap_or(racine) {
        "interfaces" => "openconfig-interfaces",
        "vlans" => "openconfig-vlan",
        "network-instances" => "openconfig-network-instance",
        _ => return Err(erreur_chemin(text)),
    };
    let normalise = if racine.contains(':') {
        format!("/{bare}")
    } else {
        format!("/{module}:{bare}")
    };
    let wanted = CheminDonnees::analyser(&normalise).map_err(|_| erreur_chemin(text))?;
    if wanted
        .etapes()
        .iter()
        .any(|step| step.predicat != nos_data::chemin::Predicat::Aucun)
    {
        return Err(ErreurConnexion::OperationRefusee {
            raison: "les chemins de déviation ne peuvent pas cibler une instance de liste"
                .to_owned(),
        });
    }
    let schema = schema_path(&wanted);
    // Vérifie le chemin même si l'instance n'existe pas dans les données.
    let schema_node = arbre.schema().noeud(&normalise).map_err(|_| {
        ErreurConnexion::Donnees(nos_data::erreurs::ErreurDonnees::CheminInconnu {
            chemin: wanted.clone(),
        })
    })?;
    Ok((schema, wanted, schema_node.genre()))
}

fn transformer_deviations(
    profil: &ProfilEquipement,
    fonction: FonctionCourante,
    mut arbre: ArbreDonnees,
    ecriture: bool,
) -> Result<ArbreDonnees, ErreurConnexion> {
    let Some(config) = profil.extensions.openconfig.as_ref() else {
        return Ok(arbre);
    };
    let deviations: Box<dyn Iterator<Item = &DeviationOpenconfig>> = if ecriture {
        Box::new(config.deviations.iter())
    } else {
        Box::new(config.deviations.iter().rev())
    };
    for dev in deviations.filter(|d| d.fonction == fonction) {
        let (source_schema, _, source_genre) = chemin_deviation(&arbre, &dev.chemin)?;
        let chemins = trouver_chemins(&arbre, &source_schema);
        match &dev.action {
            ActionDeviation::Ignorer => {
                if ecriture {
                    for p in chemins {
                        arbre.supprimer(&p)?;
                    }
                }
            }
            ActionDeviation::Fixer { valeur } => {
                let (_, target, _) = chemin_deviation(&arbre, &dev.chemin)?;
                if ecriture {
                    for p in chemins {
                        arbre.definir_texte(&p, valeur)?;
                    }
                } else {
                    for p in chemins {
                        if let Some(v) = arbre
                            .obtenir(&p)
                            .and_then(|n| n.valeur())
                            .map(|v| v.canonique())
                            && v == *valeur
                        {
                            arbre.supprimer(&p)?;
                        }
                    }
                    let _ = target;
                }
            }
            ActionDeviation::Restreindre { min, max } => {
                if min > max {
                    return Err(ErreurConnexion::Donnees(
                        nos_data::erreurs::ErreurDonnees::ValeurInvalide {
                            chemin: CheminDonnees::analyser(&dev.chemin)?,
                            valeur: format!("{min}..{max}"),
                            raison: "plage de déviation inversée".to_owned(),
                            etiquette_app: None,
                        },
                    ));
                }
                if ecriture {
                    for p in chemins {
                        if let Some(v) = arbre.obtenir(&p).and_then(|n| n.valeur()) {
                            let Ok(n) = v.canonique().parse::<i64>() else {
                                continue;
                            };
                            if n < *min || n > *max {
                                return Err(ErreurConnexion::Donnees(
                                    nos_data::erreurs::ErreurDonnees::ValeurInvalide {
                                        chemin: p,
                                        valeur: n.to_string(),
                                        raison: format!("hors plage de déviation {min}..{max}"),
                                        etiquette_app: None,
                                    },
                                ));
                            }
                        }
                    }
                }
            }
            ActionDeviation::Deplacer { vers } => {
                if ecriture && source_genre != nos_yang::schema::GenreNoeud::Feuille {
                    return Err(ErreurConnexion::OperationRefusee {
                        raison: "Deplacer ne prend en charge que les feuilles".to_owned(),
                    });
                }
                let (source_schema, target_path, sources) = if ecriture {
                    let (_, target_path, _) = chemin_deviation(&arbre, vers)?;
                    (source_schema.clone(), target_path, chemins)
                } else {
                    let (source_schema, source_path, genre) = chemin_deviation(&arbre, vers)?;
                    if genre != nos_yang::schema::GenreNoeud::Feuille {
                        return Err(ErreurConnexion::OperationRefusee {
                            raison: "Deplacer ne prend en charge que les feuilles".to_owned(),
                        });
                    }
                    (
                        source_schema.clone(),
                        source_path,
                        trouver_chemins(&arbre, &source_schema),
                    )
                };
                let destination_schema = if ecriture {
                    schema_path(&target_path)
                } else {
                    let (_, original, _) = chemin_deviation(&arbre, &dev.chemin)?;
                    schema_path(&original)
                };
                let common = source_schema
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .zip(destination_schema.split('/').filter(|s| !s.is_empty()))
                    .take_while(|(a, b)| a == b)
                    .count();
                let destination_path = if ecriture {
                    target_path
                } else {
                    chemin_deviation(&arbre, &dev.chemin)?.1
                };
                for source in sources {
                    let Some(node) = arbre.obtenir(&source) else {
                        continue;
                    };
                    let Some(value) = node.valeur().map(|v| v.canonique()) else {
                        return Err(ErreurConnexion::OperationRefusee {
                            raison: "Deplacer ne prend en charge que les feuilles".to_owned(),
                        });
                    };
                    let mut steps = source.etapes()[..common].to_vec();
                    steps.extend(destination_path.etapes().iter().skip(common).cloned());
                    let dest = CheminDonnees::depuis_etapes(steps);
                    if dest == source {
                        continue;
                    }
                    arbre.definir_texte(&dest, &value)?;
                    arbre.supprimer(&source)?;
                }
            }
        }
    }
    Ok(arbre)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};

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

    fn contexte_test() -> Arc<ContexteYang> {
        let builder = ConstructeurContexte::nouveau()
            .ajouter_module_texte(IF_SCHEMA, FormatSource::Yang)
            .expect("if schema")
            .ajouter_module_texte(ETH_SCHEMA, FormatSource::Yang)
            .expect("ethernet schema")
            .ajouter_module_texte(VLAN_SCHEMA, FormatSource::Yang)
            .expect("vlan schema");
        Arc::new(builder.compiler().expect("compile schéma"))
    }

    fn profil_test(deviations: Vec<DeviationOpenconfig>) -> ProfilEquipement {
        let mut p = ProfilEquipement::depuis_yaml(
            "nom: test\nmarque: exemple\nmodele: test\nfamille: test\nniveau_support: simulateur\nreconnaissance: [\"urn:test\"]\nmodules: {depart: [\"test\"]}\ndatastore_cible: running\nfiltres_lecture: ['<x/>']\n",
        ).expect("profil");
        p.extensions.openconfig = Some(crate::profil::ParametresOpenconfig {
            modules: vec!["openconfig-interfaces".into(), "openconfig-vlan".into()],
            deviations,
        });
        p
    }

    fn deviation(chemin: &str, action: ActionDeviation) -> DeviationOpenconfig {
        DeviationOpenconfig {
            fonction: FonctionCourante::Interfaces,
            chemin: chemin.into(),
            action,
            explication: "test".into(),
        }
    }

    fn feuilles_test(arbre: &ArbreDonnees) -> BTreeSet<(CheminDonnees, String)> {
        arbre
            .parcourir()
            .filter_map(|(chemin, noeud)| noeud.valeur().map(|valeur| (chemin, valeur.canonique())))
            .collect()
    }

    #[test]
    fn catalogue_ferme_aux_quatre_fonctions() {
        let c = CatalogueOpenConfig::standard();
        assert_eq!(c.descripteurs().len(), 4);
        assert_eq!(FonctionCourante::depuis_nom("mpls"), None);
    }

    #[test]
    fn validation_refuse_un_prochain_saut_de_famille_differente() {
        let i = Intention::RouteStatique(IntentionRoutageStatique {
            prefixe: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
            longueur: 24,
            prochain_saut: IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        });
        assert!(matches!(
            i.valider(),
            Err(ErreurConnexion::IntentionInvalide { .. })
        ));
    }

    // exigence-na: BRIEF-PROD-5 L'ordre inverse d'annulation des déviations est un détail interne absent du brief.
    #[test]
    fn lecture_defait_les_deviations_en_ordre_inverse() {
        let ctx = contexte_test();
        let i = IntentionInterface {
            nom: "Ethernet1".into(),
            active: true,
            mtu: None,
            description: None,
            sous_interfaces: vec![],
        };
        let standard =
            construire_fragment(&ctx, &profil_test(vec![]), &Intention::Interface(i.clone()))
                .expect("standard");
        let fixer_puis_deplacer = profil_test(vec![
            deviation(
                "/interfaces/interface/config/mtu",
                ActionDeviation::Fixer {
                    valeur: "9000".into(),
                },
            ),
            deviation(
                "/interfaces/interface/config/mtu",
                ActionDeviation::Deplacer {
                    vers: "/interfaces/interface/hardware-port/config/mtu".into(),
                },
            ),
        ]);
        let relu =
            construire_fragment(&ctx, &fixer_puis_deplacer, &Intention::Interface(i.clone()))
                .expect("écriture");
        assert_eq!(
            inverser_deviations(&fixer_puis_deplacer, FonctionCourante::Interfaces, relu)
                .expect("lecture"),
            standard
        );

        let i_deplace = IntentionInterface {
            description: Some("original".into()),
            ..i.clone()
        };
        let standard_deplace = construire_fragment(
            &ctx,
            &profil_test(vec![]),
            &Intention::Interface(i_deplace.clone()),
        )
        .expect("standard sans déviation");
        let deux_deplacements = profil_test(vec![
            deviation(
                "/interfaces/interface/config/description",
                ActionDeviation::Deplacer {
                    vers: "/interfaces/interface/hardware-port/config/description".into(),
                },
            ),
            deviation(
                "/interfaces/interface/hardware-port/config/description",
                ActionDeviation::Deplacer {
                    vers: "/interfaces/interface/hardware-port/config/alias".into(),
                },
            ),
        ]);
        let relu = construire_fragment(&ctx, &deux_deplacements, &Intention::Interface(i_deplace))
            .expect("écriture");
        let inverse = inverser_deviations(&deux_deplacements, FonctionCourante::Interfaces, relu)
            .expect("lecture");
        assert_eq!(feuilles_test(&inverse), feuilles_test(&standard_deplace));
    }

    // exigence-na: BRIEF-PROD-5 La validation des noms sans échappement est un détail interne absent du brief.
    #[test]
    fn noms_non_echappables_sont_refuses_sans_elargir_les_cles() {
        let ctx = contexte_test();
        let profile = profil_test(vec![]);
        for nom in ["a'b", "a\\b"] {
            let intention = Intention::Interface(IntentionInterface {
                nom: nom.into(),
                active: true,
                mtu: None,
                description: None,
                sous_interfaces: vec![],
            });
            assert!(
                matches!(construire_fragment(&ctx, &profile, &intention), Err(ErreurConnexion::IntentionInvalide { ref champ, .. }) if champ == "nom")
            );
        }
    }

    // exigence-na: BRIEF-PROD-5 Les plafonds précis des ports VLAN sont un détail interne absent du brief.
    #[test]
    fn vlan_refuse_nombre_et_longueur_de_ports_au_dela_des_plafonds() {
        let mut ports = IntentionVlan {
            id: 10,
            nom: None,
            // Noms distincts : sans le plafond, aucun autre contrôle ne refuserait cette liste.
            ports_acces: (0..4097).map(|i| format!("e{i}")).collect(),
        };
        assert!(
            matches!(Intention::Vlan(ports.clone()).valider(), Err(ErreurConnexion::IntentionInvalide { ref champ, .. }) if champ == "ports_acces")
        );
        ports.ports_acces = (0..4096).map(|i| format!("e{i}")).collect();
        assert!(Intention::Vlan(ports.clone()).valider().is_ok());
        ports.ports_acces = vec!["e".repeat(256)];
        assert!(
            matches!(Intention::Vlan(ports.clone()).valider(), Err(ErreurConnexion::IntentionInvalide { ref champ, .. }) if champ == "ports_acces")
        );
        // Une barre oblique inverse serait écrite `a\\b` dans le chemin (aucun échappement entre apostrophes).
        ports.ports_acces = vec!["a\\b".to_owned()];
        assert!(
            matches!(Intention::Vlan(ports).valider(), Err(ErreurConnexion::IntentionInvalide { ref champ, .. }) if champ == "ports_acces")
        );
    }

    // exigence-na: BRIEF-PROD-5 Le refus des prédicats dans les déviations est un détail interne absent du brief.
    #[test]
    fn deviation_avec_predicat_est_refusee_explicitement() {
        let ctx = contexte_test();
        let profile = profil_test(vec![deviation(
            "/interfaces/interface[name='Ethernet1']/config/mtu",
            ActionDeviation::Ignorer,
        )]);
        let intention = Intention::Interface(IntentionInterface {
            nom: "Ethernet1".into(),
            active: true,
            mtu: Some(1500),
            description: None,
            sous_interfaces: vec![],
        });
        assert!(matches!(
            construire_fragment(&ctx, &profile, &intention),
            Err(ErreurConnexion::OperationRefusee { .. })
        ));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn vlan_place_switched_vlan_sous_ethernet() {
        let ctx = contexte_test();
        let profile = profil_test(vec![]);
        let intention = Intention::Vlan(IntentionVlan {
            id: 10,
            nom: None,
            ports_acces: vec!["Ethernet1".into()],
        });
        let fragment = construire_fragment(&ctx, &profile, &intention).expect("fragment");
        let path = CheminDonnees::analyser("/openconfig-interfaces:interfaces/interface[name='Ethernet1']/openconfig-if-ethernet:ethernet/openconfig-vlan:switched-vlan/config/access-vlan").expect("path");
        assert_eq!(
            fragment
                .obtenir(&path)
                .and_then(|node| node.valeur())
                .map(|value| value.canonique()),
            Some("10".into())
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn le_type_est_emis_seulement_pour_les_interfaces_ethernet() {
        let ctx = contexte_test();
        let profile = profil_test(vec![]);
        for (nom, expected) in [
            ("Ethernet1", Some("iana-if-type:ethernetCsmacd")),
            ("Loopback0", None),
            ("Vlan10", None),
        ] {
            let intention = Intention::Interface(IntentionInterface {
                nom: nom.into(),
                active: true,
                mtu: None,
                description: None,
                sous_interfaces: vec![],
            });
            let fragment = construire_fragment(&ctx, &profile, &intention).expect("fragment");
            let path = CheminDonnees::analyser(&format!(
                "/openconfig-interfaces:interfaces/interface[name='{nom}']/config/type"
            ))
            .expect("path");
            assert_eq!(
                fragment
                    .obtenir(&path)
                    .and_then(|node| node.valeur())
                    .map(|value| value.canonique())
                    .as_deref(),
                expected
            );
        }
    }

    // exigence-na: BRIEF-PROD-5 Le comportement précis des déviations est un détail interne absent du brief.
    #[test]
    fn deplacer_vers_soi_conserve_la_valeur_et_conteneur_est_refuse() {
        let ctx = contexte_test();
        let intention = Intention::Interface(IntentionInterface {
            nom: "Ethernet1".into(),
            active: true,
            mtu: Some(1500),
            description: None,
            sous_interfaces: vec![],
        });
        let same = profil_test(vec![deviation(
            "/interfaces/interface/config/mtu",
            ActionDeviation::Deplacer {
                vers: "/interfaces/interface/config/mtu".into(),
            },
        )]);
        let fragment =
            construire_fragment(&ctx, &profil_test(vec![]), &intention).expect("standard");
        assert_eq!(
            appliquer_deviations(&same, FonctionCourante::Interfaces, fragment.clone())
                .expect("same move"),
            fragment
        );
        let container = profil_test(vec![deviation(
            "/interfaces/interface/config",
            ActionDeviation::Deplacer {
                vers: "/interfaces/interface/hardware-port/config".into(),
            },
        )]);
        assert!(matches!(
            construire_fragment(&ctx, &container, &intention),
            Err(ErreurConnexion::OperationRefusee { .. })
        ));
    }

    // exigence-na: BRIEF-PROD-5 La longueur des messages d'erreur est un détail interne absent du brief.
    #[test]
    fn erreur_ne_reproduit_pas_un_nom_de_port_de_plusieurs_mio() {
        let long = "p".repeat(2_000_000);
        let intention = Intention::Vlan(IntentionVlan {
            id: 10,
            nom: None,
            ports_acces: vec![long],
        });
        let error = intention.valider().expect_err("port trop long").to_string();
        assert!(
            error.len() < 512,
            "message trop long: {} octets",
            error.len()
        );
        assert!(!error.contains(&"p".repeat(4096)));
    }
}
