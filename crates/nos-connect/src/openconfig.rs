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
//! - **Routes statiques** : `static-route` de clé `prefix` (`a.b.c.d/n`), un `next-hop` d'`index` `0`
//!   avec `next-hop` = adresse du saut.
//! - **VLAN** : `vlan` de clé `vlan-id` ; l'affectation d'un port d'accès passe par
//!   `openconfig-vlan` sous l'interface (`switched-vlan`, `interface-mode` `ACCESS`,
//!   `access-vlan`).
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
use nos_yang::contexte::ContexteYang;

use crate::erreurs::ErreurConnexion;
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
        let _ = profil;
        unimplemented!("WP514")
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
        unimplemented!("WP514")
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
    let _ = (contexte, profil, intention);
    unimplemented!("WP514")
}

/// Défait les déviations d'un profil sur une configuration **relue** de l'équipement, pour retrouver la
/// forme OpenConfig standard que M4 compare à la configuration voulue (inverse de
/// [`appliquer_deviations`], règles dans la documentation du module). Appliquer puis inverser un
/// fragment donne le fragment de départ, sauf pour `Ignorer` et `Restreindre` (propriété `p03` à
/// ajouter par WP514T).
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
    let _ = (profil, fonction, relu);
    unimplemented!("WP514")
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
    let _ = (profil, fonction, fragment);
    unimplemented!("WP514")
}
