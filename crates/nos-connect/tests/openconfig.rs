//! Tests d'acceptation verrouillés (WP514T) : couche OpenConfig de `nos-connect` (interfaces, VLAN,
//! BGP, routage statique), contrat WP501 section 2.3 et documentation du module `openconfig`.
//!
//! Aucun réseau. Les modèles YANG OpenConfig ne sont pas chargés depuis leur dépôt (contrat WP501,
//! section 8) : les schémas ci-dessous sont **inventés et minimaux**. Ils reprennent seulement la
//! forme des chemins publics d'OpenConfig (`/interfaces/interface/config/mtu`, `/vlans/vlan`,
//! `/network-instances/network-instance/protocols/protocol/bgp`...), sans copier aucun modèle. Les
//! profils sont inventés (marque fictive `exemple`).
//!
//! Choix de lecture (les contrats sont parfois ambigus) :
//! - Les modules racines du catalogue sont ceux du **code** du contrat (`CatalogueOpenConfig::standard`) :
//!   le routage statique a `openconfig-network-instance` seul (la spec du paquet cite aussi
//!   `openconfig-local-routing` ; le code du contrat fait foi).
//! - Les routes statiques suivent le nom public OpenConfig : liste `static` sous `static-routes`
//!   (la prose du module dit « static-route »).
//! - VLAN : emplacement standard `/vlans/vlan[vlan-id]` (module racine `openconfig-vlan`). Le schéma de
//!   test permet aussi `network-instance/vlans`, et `switched-vlan` sous l'interface comme sous
//!   `ethernet` : les tests des VLAN cherchent par suite de noms, pas par chemin entier.
//! - Les chemins de déviation sont des chemins de schéma sans clés ; un `Deplacer` de test garde un
//!   ancêtre de liste commun avec sa cible (les clés se reportent) : le nœud
//!   `hardware-port/config/mtu` du schéma de test existe pour cela.
//! - Une déviation `Restreindre` hors plage est un refus (jamais une valeur rognée en silence) ; le
//!   contrat ne nomme pas la variante d'erreur, les tests exigent seulement `Err`.
//! - Les tests `a01` à `a03` passent par l'édition de M4 (`Edition`), `PlanSet`, le codec XML et le
//!   codec gNMI, sans simulateur : le simulateur gNMI (WP511) et la banque EOS/Junos (WP519T) ne
//!   sont pas des dépendances de ce paquet.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::{Arc, OnceLock};

    use nos_connect::erreurs::ErreurConnexion;
    use nos_connect::gnmi::{
        GenreMessageGnmi, MasqueValeurs, MessageGnmi, OptionsProjection, OrigineGnmi, PlanSet,
        decoder_message_gnmi, encoder_message_gnmi,
    };
    use nos_connect::openconfig::{
        AdresseIpv4, CatalogueOpenConfig, FonctionCourante, Intention, IntentionBgp,
        IntentionInterface, IntentionRoutageStatique, IntentionVlan, PriseEnChargeProfil,
        SousInterface, VoisinBgp, appliquer_deviations, construire_fragment, inverser_deviations,
    };
    use nos_connect::profil::{
        ActionDeviation, DeviationOpenconfig, ParametresOpenconfig, ProfilEquipement,
    };
    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::CheminDonnees;
    use nos_data::codec_xml::{OptionsDecodage, OptionsEncodage, decoder_xml, encoder_xml};
    use nos_data::erreurs::ErreurDonnees;
    use nos_data::fusion::{Edition, GenreOperation, OperationParDefaut, appliquer_edition};
    use nos_data::validation::{OptionsValidation, valider};
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

    // ------------------------------------------------------------------ schémas inventés

    const OC_INTERFACES: &str = r#"
module openconfig-interfaces {
  yang-version 1.1;
  namespace "urn:nos:test:oc:interfaces";
  prefix oc-if;
  container interfaces {
    list interface {
      key "name";
      leaf name { type string; }
      container config {
        leaf name { type string; }
        leaf type { type string; }
        leaf mtu { type uint16 { range "68..65535"; } }
        leaf description { type string; }
        leaf enabled { type boolean; }
      }
      container hardware-port {
        container config {
          leaf mtu { type uint16 { range "68..65535"; } }
        }
      }
      container subinterfaces {
        list subinterface {
          key "index";
          leaf index { type uint32; }
          container config {
            leaf index { type uint32; }
            leaf description { type string; }
            leaf enabled { type boolean; }
          }
        }
      }
    }
  }
}
"#;

    const OC_IF_IP: &str = r#"
module openconfig-if-ip {
  yang-version 1.1;
  namespace "urn:nos:test:oc:if-ip";
  prefix oc-ip;
  import openconfig-interfaces { prefix oc-if; }
  augment "/oc-if:interfaces/oc-if:interface/oc-if:subinterfaces/oc-if:subinterface" {
    container ipv4 {
      container addresses {
        list address {
          key "ip";
          leaf ip { type string; }
          container config {
            leaf ip { type string; }
            leaf prefix-length { type uint8 { range "1..32"; } }
          }
        }
      }
    }
  }
}
"#;

    const OC_IF_ETHERNET: &str = r#"
module openconfig-if-ethernet {
  yang-version 1.1;
  namespace "urn:nos:test:oc:if-ethernet";
  prefix oc-eth;
  import openconfig-interfaces { prefix oc-if; }
  augment "/oc-if:interfaces/oc-if:interface" {
    container ethernet {
      container config {
        leaf port-speed { type string; }
      }
    }
  }
}
"#;

    const OC_VLAN: &str = r#"
module openconfig-vlan {
  yang-version 1.1;
  namespace "urn:nos:test:oc:vlan";
  prefix oc-vlan;
  import openconfig-interfaces { prefix oc-if; }
  import openconfig-if-ethernet { prefix oc-eth; }
  grouping switched-vlan-top {
    container switched-vlan {
      container config {
        leaf interface-mode { type string; }
        leaf access-vlan { type uint16 { range "1..4094"; } }
        leaf native-vlan { type uint16 { range "1..4094"; } }
      }
    }
  }
  augment "/oc-if:interfaces/oc-if:interface/oc-eth:ethernet" {
    uses switched-vlan-top;
  }
  augment "/oc-if:interfaces/oc-if:interface" {
    uses switched-vlan-top;
  }
  container vlans {
    list vlan {
      key "vlan-id";
      leaf vlan-id { type uint16 { range "1..4094"; } }
      container config {
        leaf vlan-id { type uint16 { range "1..4094"; } }
        leaf name { type string; }
        leaf status { type string; }
      }
    }
  }
}
"#;

    const OC_NETWORK_INSTANCE: &str = r#"
module openconfig-network-instance {
  yang-version 1.1;
  namespace "urn:nos:test:oc:network-instance";
  prefix oc-ni;
  container network-instances {
    list network-instance {
      key "name";
      leaf name { type string; }
      container config {
        leaf name { type string; }
        leaf type { type string; }
        leaf description { type string; }
        leaf enabled { type boolean; }
      }
      container vlans {
        list vlan {
          key "vlan-id";
          leaf vlan-id { type uint16 { range "1..4094"; } }
          container config {
            leaf vlan-id { type uint16 { range "1..4094"; } }
            leaf name { type string; }
            leaf status { type string; }
          }
        }
      }
      container protocols {
        list protocol {
          key "identifier name";
          leaf identifier { type string; }
          leaf name { type string; }
          container config {
            leaf identifier { type string; }
            leaf name { type string; }
            leaf enabled { type boolean; }
          }
          container bgp {
            container global {
              container config {
                leaf as { type uint32 { range "1..4294967295"; } }
                leaf router-id { type string; }
              }
            }
            container neighbors {
              list neighbor {
                key "neighbor-address";
                leaf neighbor-address { type string; }
                container config {
                  leaf neighbor-address { type string; }
                  leaf peer-as { type uint32 { range "1..4294967295"; } }
                  leaf description { type string; }
                  leaf enabled { type boolean; }
                }
                container afi-safis {
                  list afi-safi {
                    key "afi-safi-name";
                    leaf afi-safi-name { type string; }
                    container config {
                      leaf afi-safi-name { type string; }
                      leaf enabled { type boolean; }
                    }
                  }
                }
              }
            }
          }
          container static-routes {
            list static {
              key "prefix";
              leaf prefix { type string; }
              container config {
                leaf prefix { type string; }
              }
              container next-hops {
                list next-hop {
                  key "index";
                  leaf index { type string; }
                  container config {
                    leaf index { type string; }
                    leaf next-hop { type string; }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}
"#;

    const PROFIL_J1: &str = "\
nom: exemple-oc
marque: exemple
modele: boite-oc
famille: boite
niveau_support: simulateur
reconnaissance:
  - \"urn:example:oc*\"
modules:
  depart: [\"oc-conf\"]
datastore_cible: running
filtres_lecture:
  - '<oc xmlns=\"urn:example:oc\"/>'
";

    const TOUS_MODULES: [&str; 3] = [
        "openconfig-interfaces",
        "openconfig-vlan",
        "openconfig-network-instance",
    ];

    const IF1: &str = "/interfaces/interface[name='Ethernet1']";
    const NI: &str = "/network-instances/network-instance[name='DEFAULT']";
    const BGP_P: &str = "/protocols/protocol[identifier='BGP'][name='BGP']";
    const STATIC_P: &str = "/protocols/protocol[identifier='STATIC'][name='STATIC']";
    const MTU: &str = "/interfaces/interface/config/mtu";
    const DESCRIPTION: &str = "/interfaces/interface/config/description";
    const MTU_MATERIEL: &str = "/interfaces/interface/hardware-port/config/mtu";

    // ------------------------------------------------------------------ aides

    fn compiler(textes: &[&str]) -> Arc<ContexteYang> {
        let mut c = ConstructeurContexte::nouveau();
        for texte in textes {
            c = c
                .ajouter_module_texte(texte, FormatSource::Yang)
                .expect("module de test");
        }
        Arc::new(c.compiler().expect("compilation du schéma de test"))
    }

    /// Schéma complet des quatre fonctions.
    fn contexte() -> Arc<ContexteYang> {
        static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
        CTX.get_or_init(|| {
            compiler(&[
                OC_INTERFACES,
                OC_IF_IP,
                OC_IF_ETHERNET,
                OC_VLAN,
                OC_NETWORK_INSTANCE,
            ])
        })
        .clone()
    }

    fn profil(
        nom: &str,
        modules: &[&str],
        deviations: Vec<DeviationOpenconfig>,
    ) -> ProfilEquipement {
        let mut p = ProfilEquipement::depuis_yaml(PROFIL_J1).expect("profil de test");
        p.nom = nom.to_owned();
        p.extensions.openconfig = Some(ParametresOpenconfig {
            modules: modules.iter().map(|m| (*m).to_owned()).collect(),
            deviations,
        });
        p
    }

    fn profil_complet(nom: &str) -> ProfilEquipement {
        profil(nom, &TOUS_MODULES, Vec::new())
    }

    fn profil_dev(dev: Vec<DeviationOpenconfig>) -> ProfilEquipement {
        profil("exemple-dev", &TOUS_MODULES, dev)
    }

    /// Profil sans section `openconfig` (comme Nokia SR OS).
    fn profil_sans_openconfig() -> ProfilEquipement {
        let mut p = ProfilEquipement::depuis_yaml(PROFIL_J1).expect("profil de test");
        p.nom = "exemple-natif".to_owned();
        p
    }

    fn deviation(
        fonction: FonctionCourante,
        chemin: &str,
        action: ActionDeviation,
    ) -> DeviationOpenconfig {
        DeviationOpenconfig {
            fonction,
            chemin: chemin.to_owned(),
            action,
            explication: "écart inventé pour le test".to_owned(),
        }
    }

    fn erreur_de<T: std::fmt::Debug>(r: Result<T, ErreurConnexion>) -> ErreurConnexion {
        match r {
            Ok(v) => panic!("succès inattendu : {v:?}"),
            Err(e) => e,
        }
    }

    /// Retire les préfixes de module (`module:nom`) d'un chemin, sans toucher aux valeurs de clés
    /// (qui peuvent contenir `:` ou `/`), et normalise les guillemets.
    fn simplifier(chemin: &str) -> String {
        let c: Vec<char> = chemin.chars().collect();
        let mut sortie = String::new();
        let mut citation: Option<char> = None;
        let mut i = 0;
        while i < c.len() {
            let ch = c[i];
            if let Some(q) = citation {
                sortie.push(if ch == q { '\'' } else { ch });
                if ch == q {
                    citation = None;
                }
                i += 1;
                continue;
            }
            match ch {
                '\'' | '"' => {
                    citation = Some(ch);
                    sortie.push('\'');
                    i += 1;
                }
                '/' => {
                    sortie.push('/');
                    i += 1;
                    let mut j = i;
                    while j < c.len() && c[j] != '/' && c[j] != '[' && c[j] != ':' {
                        j += 1;
                    }
                    if j < c.len() && c[j] == ':' {
                        i = j + 1;
                    }
                }
                _ => {
                    sortie.push(ch);
                    i += 1;
                }
            }
        }
        sortie
    }

    /// Toutes les feuilles de l'arbre : chemin simplifié vers valeur canonique.
    fn feuilles(arbre: &ArbreDonnees) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        for (chemin, vue) in arbre.parcourir() {
            if let Some(v) = vue.valeur() {
                m.insert(simplifier(&chemin.to_string()), v.canonique());
            }
        }
        m
    }

    fn avec_suffixe<'a>(
        m: &'a BTreeMap<String, String>,
        suffixe: &str,
    ) -> Vec<(&'a String, &'a String)> {
        m.iter().filter(|(k, _)| k.ends_with(suffixe)).collect()
    }

    fn joindre(parties: &[&str]) -> String {
        parties.concat()
    }

    fn valeur_de<'a>(m: &'a BTreeMap<String, String>, chemin: &[&str]) -> Option<&'a str> {
        m.get(&joindre(chemin)).map(String::as_str)
    }

    fn adresse(a: u8, b: u8, c: u8, d: u8, longueur: u8) -> AdresseIpv4 {
        AdresseIpv4 {
            adresse: Ipv4Addr::new(a, b, c, d),
            longueur,
        }
    }

    fn interface() -> IntentionInterface {
        IntentionInterface {
            nom: "Ethernet1".to_owned(),
            description: Some("lien vers le coeur".to_owned()),
            active: true,
            mtu: Some(1500),
            sous_interfaces: vec![SousInterface {
                indice: 0,
                adresse_ipv4: Some(adresse(10, 0, 0, 1, 24)),
            }],
        }
    }

    fn vlan() -> IntentionVlan {
        IntentionVlan {
            id: 100,
            nom: Some("DMZ".to_owned()),
            ports_acces: vec!["Ethernet2".to_owned()],
        }
    }

    fn voisin(a: u8, b: u8, c: u8, d: u8, as_distant: u32) -> VoisinBgp {
        VoisinBgp {
            adresse: IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
            as_distant,
            description: None,
        }
    }

    fn bgp() -> IntentionBgp {
        IntentionBgp {
            as_local: 65001,
            id_routeur: Ipv4Addr::new(1, 1, 1, 1),
            voisins: vec![voisin(10, 0, 0, 2, 65002)],
        }
    }

    fn route() -> IntentionRoutageStatique {
        IntentionRoutageStatique {
            prefixe: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)),
            longueur: 24,
            prochain_saut: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
        }
    }

    fn les_quatre() -> [Intention; 4] {
        [
            Intention::Interface(interface()),
            Intention::Vlan(vlan()),
            Intention::Bgp(bgp()),
            Intention::RouteStatique(route()),
        ]
    }

    fn construire(p: &ProfilEquipement, i: &Intention) -> ArbreDonnees {
        construire_fragment(&contexte(), p, i).expect("fragment")
    }

    /// Édition de fusion (aucune opération propre) des feuilles d'un fragment. Les clés d'entrée
    /// existent déjà quand une entrée est créée : `ElementDuplique` est attendu pour elles.
    fn edition_depuis(arbre: &ArbreDonnees) -> Edition {
        let mut edition = Edition::nouvelle(arbre.schema().clone());
        for (chemin, vue) in arbre.parcourir() {
            if let Some(v) = vue.valeur() {
                match edition.ajouter(&chemin, None, Some(v.clone()), None) {
                    Ok(()) | Err(ErreurDonnees::ElementDuplique { .. }) => {}
                    Err(e) => panic!("édition de {chemin} : {e}"),
                }
            }
        }
        edition
    }

    // ================================================================== catalogue et prise en charge

    // exigence: BRIEF-PROD-5
    #[test]
    fn c01_catalogue_fonctions_courantes() {
        let catalogue = CatalogueOpenConfig::standard();
        let d = catalogue.descripteurs();
        assert_eq!(d.len(), 4);
        let ordre: Vec<FonctionCourante> = d.iter().map(|x| x.fonction).collect();
        assert_eq!(ordre, FonctionCourante::toutes().to_vec());
        assert_eq!(
            catalogue
                .descripteur(FonctionCourante::Interfaces)
                .modules_racines,
            ["openconfig-interfaces"]
        );
        assert_eq!(
            catalogue
                .descripteur(FonctionCourante::Vlan)
                .modules_racines,
            ["openconfig-vlan"]
        );
        assert_eq!(
            catalogue.descripteur(FonctionCourante::Bgp).modules_racines,
            ["openconfig-network-instance"]
        );
        assert_eq!(
            catalogue
                .descripteur(FonctionCourante::RoutageStatique)
                .modules_racines,
            ["openconfig-network-instance"]
        );
        assert!(d.iter().all(|x| !x.resume.is_empty()));
        // Le catalogue et la prise en charge disent la même chose : un profil qui déclare exactement
        // les modules racines d'une fonction la prend en charge.
        for x in d {
            let p = profil("exemple-un", x.modules_racines, Vec::new());
            let prise = PriseEnChargeProfil::depuis_profil(&p);
            assert!(prise.prend_en_charge(x.fonction), "{:?}", x.fonction);
        }
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn c02_validation_support_par_profil() {
        let complet = PriseEnChargeProfil::depuis_profil(&profil_complet("exemple-complet"));
        assert_eq!(complet.profil(), "exemple-complet");
        assert_eq!(complet.fonctions().len(), 4);
        for f in FonctionCourante::toutes() {
            assert!(complet.prend_en_charge(f), "{f:?}");
            assert_eq!(complet.exiger(f), Ok(()));
        }
        // Profil sans section `openconfig` (SR OS) : rien, pour les quatre fonctions.
        let natif = PriseEnChargeProfil::depuis_profil(&profil_sans_openconfig());
        assert!(natif.fonctions().is_empty());
        for f in FonctionCourante::toutes() {
            assert!(!natif.prend_en_charge(f), "{f:?}");
        }
        // Section présente mais sans module : rien non plus.
        let vide = PriseEnChargeProfil::depuis_profil(&profil("exemple-vide", &[], Vec::new()));
        assert!(vide.fonctions().is_empty());
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn c03_noms_et_intentions_des_fonctions() {
        let attendus = [
            (FonctionCourante::Interfaces, "interfaces"),
            (FonctionCourante::Bgp, "bgp"),
            (FonctionCourante::Vlan, "vlan"),
            (FonctionCourante::RoutageStatique, "routage-statique"),
        ];
        for (f, nom) in attendus {
            assert_eq!(f.nom(), nom);
            assert_eq!(FonctionCourante::depuis_nom(nom), Some(f));
        }
        assert_eq!(FonctionCourante::depuis_nom("BGP"), None);
        assert_eq!(FonctionCourante::depuis_nom("mpls"), None);
        assert_eq!(FonctionCourante::depuis_nom(""), None);
        let fonctions: Vec<FonctionCourante> =
            les_quatre().iter().map(Intention::fonction).collect();
        assert_eq!(
            fonctions,
            [
                FonctionCourante::Interfaces,
                FonctionCourante::Vlan,
                FonctionCourante::Bgp,
                FonctionCourante::RoutageStatique,
            ]
        );
        // Les intentions types des tests sont toutes valides.
        for i in les_quatre() {
            assert_eq!(i.valider(), Ok(()), "{:?}", i.fonction());
        }
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn c04_prise_en_charge_modules_partiels_et_deviations() {
        let seul_interfaces = PriseEnChargeProfil::depuis_profil(&profil(
            "exemple-i",
            &["openconfig-interfaces"],
            Vec::new(),
        ));
        assert_eq!(
            seul_interfaces
                .fonctions()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            vec![FonctionCourante::Interfaces]
        );
        // `openconfig-network-instance` donne BGP et routage statique, pas les VLAN ni les interfaces.
        let ni = PriseEnChargeProfil::depuis_profil(&profil(
            "exemple-ni",
            &["openconfig-network-instance"],
            Vec::new(),
        ));
        assert!(ni.prend_en_charge(FonctionCourante::Bgp));
        assert!(ni.prend_en_charge(FonctionCourante::RoutageStatique));
        assert!(!ni.prend_en_charge(FonctionCourante::Vlan));
        assert!(!ni.prend_en_charge(FonctionCourante::Interfaces));
        // Un module hors catalogue ne donne aucune fonction.
        let hors = PriseEnChargeProfil::depuis_profil(&profil(
            "exemple-h",
            &["openconfig-mpls"],
            Vec::new(),
        ));
        assert!(hors.fonctions().is_empty());
        // Déviations : filtrées par fonction, dans l'ordre du profil.
        let d1 = deviation(
            FonctionCourante::Vlan,
            "/vlans/vlan/config/name",
            ActionDeviation::Ignorer,
        );
        let d2 = deviation(
            FonctionCourante::Interfaces,
            MTU,
            ActionDeviation::Restreindre { min: 68, max: 9000 },
        );
        let d3 = deviation(
            FonctionCourante::Vlan,
            "/vlans/vlan/config/status",
            ActionDeviation::Fixer {
                valeur: "ACTIVE".to_owned(),
            },
        );
        let prise = PriseEnChargeProfil::depuis_profil(&profil(
            "exemple-d",
            &TOUS_MODULES,
            vec![d1.clone(), d2.clone(), d3.clone()],
        ));
        assert_eq!(prise.deviations_de(FonctionCourante::Vlan), vec![&d1, &d3]);
        assert_eq!(prise.deviations_de(FonctionCourante::Interfaces), vec![&d2]);
        assert!(prise.deviations_de(FonctionCourante::Bgp).is_empty());
    }

    // exigence: BRIEF-PROD-6
    #[test]
    fn c05_exiger_nomme_le_profil_et_la_fonction() {
        let prise = PriseEnChargeProfil::depuis_profil(&profil_sans_openconfig());
        let e = erreur_de(prise.exiger(FonctionCourante::RoutageStatique));
        assert_eq!(
            e,
            ErreurConnexion::FonctionNonSupportee {
                profil: "exemple-natif".to_owned(),
                fonction: "routage-statique".to_owned(),
            }
        );
        let partielle = PriseEnChargeProfil::depuis_profil(&profil(
            "exemple-i",
            &["openconfig-interfaces"],
            Vec::new(),
        ));
        assert_eq!(partielle.exiger(FonctionCourante::Interfaces), Ok(()));
        assert!(matches!(
            partielle.exiger(FonctionCourante::Vlan),
            Err(ErreurConnexion::FonctionNonSupportee { ref fonction, .. }) if fonction == "vlan"
        ));
    }

    // ================================================================== fragments

    // exigence: BRIEF-PROD-5
    #[test]
    fn f01_fragment_interface() {
        let p = profil_complet("exemple-a");
        let fragment = construire(&p, &Intention::Interface(interface()));
        let f = feuilles(&fragment);
        assert_eq!(valeur_de(&f, &[IF1, "/name"]), Some("Ethernet1"));
        assert_eq!(
            valeur_de(&f, &[IF1, "/config/description"]),
            Some("lien vers le coeur")
        );
        assert_eq!(valeur_de(&f, &[IF1, "/config/enabled"]), Some("true"));
        assert_eq!(valeur_de(&f, &[IF1, "/config/mtu"]), Some("1500"));
        let adr = joindre(&[
            IF1,
            "/subinterfaces/subinterface[index='0']/ipv4/addresses/address[ip='10.0.0.1']",
        ]);
        assert_eq!(valeur_de(&f, &[&adr, "/config/prefix-length"]), Some("24"));
        assert_eq!(valeur_de(&f, &[&adr, "/ip"]), Some("10.0.0.1"));
        // Rien d'une autre fonction n'est écrit.
        assert!(f.keys().all(|k| k.starts_with("/interfaces/")), "{f:?}");
        // La valeur de `enabled` est toujours écrite, même fausse ; description et MTU absents s'ils
        // ne sont pas dans l'intention.
        let mut i = interface();
        i.active = false;
        i.description = None;
        i.mtu = None;
        let f2 = feuilles(&construire(&p, &Intention::Interface(i)));
        assert_eq!(valeur_de(&f2, &[IF1, "/config/enabled"]), Some("false"));
        assert!(!f2.contains_key(&joindre(&[IF1, "/config/description"])));
        assert!(!f2.contains_key(&joindre(&[IF1, "/config/mtu"])));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f02_fragment_vlan() {
        let p = profil_complet("exemple-a");
        let fragment = construire(&p, &Intention::Vlan(vlan()));
        let f = feuilles(&fragment);
        // Le VLAN : clé `vlan-id` = 100, nom DMZ (emplacement standard `/vlans/vlan`, voir l'en-tête).
        assert_eq!(
            f.get("/vlans/vlan[vlan-id='100']/vlan-id")
                .map(String::as_str),
            Some("100")
        );
        assert_eq!(
            f.get("/vlans/vlan[vlan-id='100']/config/name")
                .map(String::as_str),
            Some("DMZ")
        );
        // Le port d'accès : sous l'interface, `switched-vlan` en mode ACCESS sur le VLAN 100.
        let port = "/interfaces/interface[name='Ethernet2']";
        let mode = avec_suffixe(&f, "/switched-vlan/config/interface-mode");
        assert_eq!(mode.len(), 1, "{f:?}");
        assert!(mode[0].0.starts_with(port));
        assert_eq!(mode[0].1, "ACCESS");
        let acces = avec_suffixe(&f, "/switched-vlan/config/access-vlan");
        assert_eq!(acces.len(), 1, "{f:?}");
        assert_eq!(acces[0].1, "100");
        // Rien d'autre que le VLAN et son port : pas d'adresse, pas de BGP.
        assert!(
            f.keys()
                .all(|k| k.starts_with("/vlans/") || k.starts_with(port)),
            "{f:?}"
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f03_fragment_bgp() {
        let p = profil_complet("exemple-a");
        let fragment = construire(&p, &Intention::Bgp(bgp()));
        let f = feuilles(&fragment);
        // Instance de réseau DEFAULT de type DEFAULT_INSTANCE ; protocole BGP / BGP.
        assert_eq!(
            valeur_de(&f, &[NI, "/config/type"]),
            Some("DEFAULT_INSTANCE")
        );
        let global = joindre(&[NI, BGP_P, "/bgp/global/config"]);
        assert_eq!(valeur_de(&f, &[&global, "/as"]), Some("65001"));
        assert_eq!(valeur_de(&f, &[&global, "/router-id"]), Some("1.1.1.1"));
        let voisin = joindre(&[
            NI,
            BGP_P,
            "/bgp/neighbors/neighbor[neighbor-address='10.0.0.2']",
        ]);
        assert_eq!(valeur_de(&f, &[&voisin, "/config/peer-as"]), Some("65002"));
        assert_eq!(
            valeur_de(&f, &[&voisin, "/config/neighbor-address"]),
            Some("10.0.0.2")
        );
        // `afi-safi` IPV4_UNICAST activé pour un voisin IPv4.
        assert_eq!(
            valeur_de(
                &f,
                &[
                    &voisin,
                    "/afi-safis/afi-safi[afi-safi-name='IPV4_UNICAST']/config/enabled"
                ]
            ),
            Some("true")
        );
        assert!(!f.keys().any(|k| k.contains("IPV6_UNICAST")));
        // Un seul voisin.
        assert_eq!(avec_suffixe(&f, "/config/peer-as").len(), 1);
        // Une description de voisin n'est écrite que si l'intention en donne une.
        assert!(!f.keys().any(|k| k.ends_with("/config/description")));
        let mut i = bgp();
        i.voisins[0].description = Some("transit A".to_owned());
        let f2 = feuilles(&construire(&p, &Intention::Bgp(i)));
        assert_eq!(
            valeur_de(&f2, &[&voisin, "/config/description"]),
            Some("transit A")
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f04_fragment_routage_statique() {
        let p = profil_complet("exemple-a");
        let fragment = construire(&p, &Intention::RouteStatique(route()));
        let f = feuilles(&fragment);
        assert_eq!(
            valeur_de(&f, &[NI, "/config/type"]),
            Some("DEFAULT_INSTANCE")
        );
        let statique = joindre(&[
            NI,
            STATIC_P,
            "/static-routes/static[prefix='192.168.1.0/24']",
        ]);
        assert_eq!(
            valeur_de(&f, &[&statique, "/prefix"]),
            Some("192.168.1.0/24")
        );
        let saut = joindre(&[&statique, "/next-hops/next-hop[index='0']"]);
        assert_eq!(
            valeur_de(&f, &[&saut, "/config/next-hop"]),
            Some("10.0.0.254")
        );
        // Pas de BGP dans un fragment de routes statiques.
        assert!(!f.keys().any(|k| k.contains("/bgp/")));
        // IPv6 : préfixe et saut de la même famille, clé `prefix` en `a:b::/n`.
        let v6 = IntentionRoutageStatique {
            prefixe: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0)),
            longueur: 48,
            prochain_saut: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xfe)),
        };
        let f6 = feuilles(&construire(&p, &Intention::RouteStatique(v6)));
        let cle = joindre(&[
            NI,
            STATIC_P,
            "/static-routes/static[prefix='2001:db8:1::/48']",
        ]);
        assert_eq!(
            valeur_de(
                &f6,
                &[&cle, "/next-hops/next-hop[index='0']/config/next-hop"]
            ),
            Some("2001:db8::fe")
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f05_comparaison_deviations_constructeurs() {
        // Deux profils sans déviation : le nom (et la « marque ») ne changent rien.
        let a = profil_complet("exemple-alpha");
        let mut b = profil_complet("exemple-beta");
        b.marque = "autre".to_owned();
        for i in les_quatre() {
            assert_eq!(construire(&a, &i), construire(&b, &i), "{:?}", i.fonction());
        }
        // Un profil dont une seule déviation retire la description : les deux fragments ne diffèrent
        // que par cette feuille.
        let c = profil_dev(vec![deviation(
            FonctionCourante::Interfaces,
            DESCRIPTION,
            ActionDeviation::Ignorer,
        )]);
        let i = Intention::Interface(interface());
        let fa = feuilles(&construire(&a, &i));
        let fc = feuilles(&construire(&c, &i));
        let mut attendu = fa.clone();
        let retire = attendu.remove(&joindre(&[IF1, "/config/description"]));
        assert_eq!(retire.as_deref(), Some("lien vers le coeur"));
        assert_eq!(fc, attendu);
        // Les trois autres fonctions ne bougent pas pour ce profil.
        for autre in [
            Intention::Vlan(vlan()),
            Intention::Bgp(bgp()),
            Intention::RouteStatique(route()),
        ] {
            assert_eq!(
                construire(&a, &autre),
                construire(&c, &autre),
                "{:?}",
                autre.fonction()
            );
        }
    }

    // exigence: BRIEF-PROD-6
    #[test]
    fn f06_rejet_fonction_non_supportee() {
        let natif = profil_sans_openconfig();
        for i in les_quatre() {
            let e = erreur_de(construire_fragment(&contexte(), &natif, &i));
            assert_eq!(
                e,
                ErreurConnexion::FonctionNonSupportee {
                    profil: "exemple-natif".to_owned(),
                    fonction: i.fonction().nom().to_owned(),
                }
            );
        }
        // Un profil qui ne déclare que les interfaces refuse le VLAN, sans repli.
        let partiel = profil("exemple-i", &["openconfig-interfaces"], Vec::new());
        assert!(
            construire_fragment(&contexte(), &partiel, &Intention::Interface(interface())).is_ok()
        );
        let e = erreur_de(construire_fragment(
            &contexte(),
            &partiel,
            &Intention::Vlan(vlan()),
        ));
        assert!(
            matches!(e, ErreurConnexion::FonctionNonSupportee { ref fonction, .. } if fonction == "vlan")
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f07_rejet_valeur_hors_limites() {
        let p = profil_complet("exemple-a");
        // VLAN 4096 : refusé avec la valeur reçue et la plage permise.
        let mut v = vlan();
        v.id = 4096;
        let e = erreur_de(construire_fragment(&contexte(), &p, &Intention::Vlan(v)));
        match e {
            ErreurConnexion::IntentionInvalide {
                fonction,
                champ,
                raison,
            } => {
                assert_eq!(fonction, "vlan");
                assert!(champ.contains("id"), "{champ}");
                assert!(raison.contains("4096"), "{raison}");
                assert!(raison.contains("4094"), "{raison}");
            }
            autre => panic!("autre erreur : {autre:?}"),
        }
        // MTU 100000.
        let mut i = interface();
        i.mtu = Some(100_000);
        let e = erreur_de(construire_fragment(
            &contexte(),
            &p,
            &Intention::Interface(i),
        ));
        match e {
            ErreurConnexion::IntentionInvalide {
                fonction,
                champ,
                raison,
            } => {
                assert_eq!(fonction, "interfaces");
                assert!(champ.contains("mtu"), "{champ}");
                assert!(raison.contains("100000"), "{raison}");
                assert!(raison.contains("65535"), "{raison}");
            }
            autre => panic!("autre erreur : {autre:?}"),
        }
        // Les bornes elles-mêmes passent.
        for id in [1u16, 4094] {
            let mut v = vlan();
            v.id = id;
            assert!(
                construire_fragment(&contexte(), &p, &Intention::Vlan(v)).is_ok(),
                "{id}"
            );
        }
        for mtu in [68u32, 65_535] {
            let mut i = interface();
            i.mtu = Some(mtu);
            assert!(
                construire_fragment(&contexte(), &p, &Intention::Interface(i)).is_ok(),
                "{mtu}"
            );
        }
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f08_bgp_voisin_ipv6_afi_safi_ipv6() {
        let p = profil_complet("exemple-a");
        let mut i = bgp();
        i.voisins.push(VoisinBgp {
            adresse: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
            as_distant: 65003,
            description: None,
        });
        let f = feuilles(&construire(&p, &Intention::Bgp(i)));
        let v6 = joindre(&[
            NI,
            BGP_P,
            "/bgp/neighbors/neighbor[neighbor-address='2001:db8::2']",
        ]);
        assert_eq!(
            valeur_de(
                &f,
                &[
                    &v6,
                    "/afi-safis/afi-safi[afi-safi-name='IPV6_UNICAST']/config/enabled"
                ]
            ),
            Some("true")
        );
        assert!(
            !f.keys()
                .any(|k| k.starts_with(&v6) && k.contains("IPV4_UNICAST"))
        );
        let v4 = joindre(&[
            NI,
            BGP_P,
            "/bgp/neighbors/neighbor[neighbor-address='10.0.0.2']",
        ]);
        assert_eq!(
            valeur_de(
                &f,
                &[
                    &v4,
                    "/afi-safis/afi-safi[afi-safi-name='IPV4_UNICAST']/config/enabled"
                ]
            ),
            Some("true")
        );
        assert!(
            !f.keys()
                .any(|k| k.starts_with(&v4) && k.contains("IPV6_UNICAST"))
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f09_fragment_dit_les_voisins_voulus_sans_en_retirer() {
        let p = profil_complet("exemple-a");
        let un = feuilles(&construire(&p, &Intention::Bgp(bgp())));
        let mut deux_voisins = bgp();
        deux_voisins.voisins.push(voisin(10, 0, 0, 3, 65003));
        let deux = feuilles(&construire(&p, &Intention::Bgp(deux_voisins)));
        // Le fragment à deux voisins contient tout le fragment à un voisin, plus des feuilles.
        assert!(un.iter().all(|(k, v)| deux.get(k) == Some(v)));
        assert!(deux.len() > un.len());
        // Sans voisin : la configuration globale seule, aucune feuille de voisin.
        let mut sans = bgp();
        sans.voisins.clear();
        let f0 = feuilles(&construire(&p, &Intention::Bgp(sans)));
        assert!(!f0.keys().any(|k| k.contains("/neighbors/")), "{f0:?}");
        assert_eq!(
            valeur_de(&f0, &[NI, BGP_P, "/bgp/global/config/as"]),
            Some("65001")
        );
        // Les sous-interfaces : même règle (seulement ce qui est voulu).
        let mut sans_sous = interface();
        sans_sous.sous_interfaces.clear();
        let fi = feuilles(&construire(&p, &Intention::Interface(sans_sous)));
        assert!(!fi.keys().any(|k| k.contains("subinterface")), "{fi:?}");
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f10_sous_interface_indice_et_sans_adresse() {
        let p = profil_complet("exemple-a");
        let mut i = interface();
        i.sous_interfaces = vec![
            SousInterface {
                indice: 0,
                adresse_ipv4: None,
            },
            SousInterface {
                indice: 7,
                adresse_ipv4: Some(adresse(192, 0, 2, 9, 30)),
            },
        ];
        let f = feuilles(&construire(&p, &Intention::Interface(i)));
        let sous0 = joindre(&[IF1, "/subinterfaces/subinterface[index='0']"]);
        assert_eq!(valeur_de(&f, &[&sous0, "/index"]), Some("0"));
        assert!(
            !f.keys()
                .any(|k| k.starts_with(&sous0) && k.contains("/ipv4/")),
            "{f:?}"
        );
        let sous7 = joindre(&[IF1, "/subinterfaces/subinterface[index='7']"]);
        assert_eq!(
            valeur_de(
                &f,
                &[
                    &sous7,
                    "/ipv4/addresses/address[ip='192.0.2.9']/config/prefix-length"
                ]
            ),
            Some("30")
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f11_construction_pure_et_deterministe() {
        let p = profil_complet("exemple-a");
        for i in les_quatre() {
            let un = construire(&p, &i);
            let deux = construire(&p, &i);
            assert_eq!(un, deux, "{:?}", i.fonction());
            assert!(un.taille() > 0);
        }
        // Le fragment porte le schéma du contexte reçu.
        let ctx = contexte();
        let a = construire_fragment(&ctx, &p, &Intention::Vlan(vlan())).expect("fragment");
        assert_eq!(a.empreinte_schema(), ctx.empreinte());
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f12_fragments_valides_contre_le_schema() {
        let p = profil_complet("exemple-a");
        for i in les_quatre() {
            let fragment = construire(&p, &i);
            assert!(
                valider(&fragment, &OptionsValidation::default()).is_ok(),
                "{:?}",
                i.fonction()
            );
        }
    }

    // exigence: BRIEF-PROD-6
    #[test]
    fn f13_intention_invalide_avant_prise_en_charge() {
        // L'ordre du contrat : l'intention est validée d'abord, puis le profil.
        let natif = profil_sans_openconfig();
        let mut v = vlan();
        v.id = 0;
        let e = erreur_de(construire_fragment(
            &contexte(),
            &natif,
            &Intention::Vlan(v),
        ));
        assert!(
            matches!(e, ErreurConnexion::IntentionInvalide { .. }),
            "{e:?}"
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f14_module_absent_du_contexte_donne_erreur_de_donnees() {
        // Contexte sans `openconfig-vlan` : le schéma refuse le fragment VLAN, l'erreur est typée.
        let sans_vlan = compiler(&[OC_INTERFACES, OC_IF_IP, OC_NETWORK_INSTANCE]);
        let p = profil_complet("exemple-a");
        let e = erreur_de(construire_fragment(
            &sans_vlan,
            &p,
            &Intention::Vlan(vlan()),
        ));
        assert!(matches!(e, ErreurConnexion::Donnees(_)), "{e:?}");
        // Les interfaces, elles, se construisent dans ce contexte.
        assert!(construire_fragment(&sans_vlan, &p, &Intention::Interface(interface())).is_ok());
    }

    // ================================================================== validation des intentions

    // exigence: BRIEF-PROD-5
    #[test]
    fn i01_interface_hors_plage() {
        let mut nom_vide = interface();
        nom_vide.nom = String::new();
        let mut nom_long = interface();
        nom_long.nom = "e".repeat(256);
        let mut description_longue = interface();
        description_longue.description = Some("d".repeat(256));
        let mut mtu_bas = interface();
        mtu_bas.mtu = Some(67);
        let mut mtu_haut = interface();
        mtu_haut.mtu = Some(65_536);
        let mut mtu_max = interface();
        mtu_max.mtu = Some(u32::MAX);
        let mut trop_de_sous = interface();
        trop_de_sous.sous_interfaces = (0..4097)
            .map(|n| SousInterface {
                indice: n,
                adresse_ipv4: None,
            })
            .collect();
        let mauvaises = vec![
            (nom_vide, "nom"),
            (nom_long, "nom"),
            (description_longue, "description"),
            (mtu_bas, "mtu"),
            (mtu_haut, "mtu"),
            (mtu_max, "mtu"),
            (trop_de_sous, "sous"),
        ];
        for (i, champ) in mauvaises {
            match Intention::Interface(i).valider() {
                Err(ErreurConnexion::IntentionInvalide {
                    fonction,
                    champ: c,
                    raison,
                }) => {
                    assert_eq!(fonction, "interfaces");
                    assert!(c.contains(champ), "{c} / {champ}");
                    assert!(!raison.is_empty());
                }
                autre => panic!("attendu IntentionInvalide({champ}) : {autre:?}"),
            }
        }
        // Les bornes valides.
        let mut limite = interface();
        limite.nom = "e".repeat(255);
        limite.description = Some("d".repeat(255));
        limite.mtu = Some(68);
        limite.sous_interfaces = (0..4096)
            .map(|n| SousInterface {
                indice: n,
                adresse_ipv4: None,
            })
            .collect();
        assert_eq!(Intention::Interface(limite).valider(), Ok(()));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn i02_vlan_hors_plage() {
        for id in [0u16, 4095, 4096, u16::MAX] {
            let mut v = vlan();
            v.id = id;
            match Intention::Vlan(v).valider() {
                Err(ErreurConnexion::IntentionInvalide {
                    fonction,
                    champ,
                    raison,
                }) => {
                    assert_eq!(fonction, "vlan");
                    assert!(champ.contains("id"), "{champ}");
                    assert!(raison.contains(&id.to_string()), "{raison}");
                }
                autre => panic!("VLAN {id} : {autre:?}"),
            }
        }
        let mut nom_long = vlan();
        nom_long.nom = Some("n".repeat(129));
        assert!(matches!(
            Intention::Vlan(nom_long).valider(),
            Err(ErreurConnexion::IntentionInvalide { .. })
        ));
        let mut port_vide = vlan();
        port_vide.ports_acces = vec![String::new()];
        assert!(matches!(
            Intention::Vlan(port_vide).valider(),
            Err(ErreurConnexion::IntentionInvalide { .. })
        ));
        let mut doublon = vlan();
        doublon.ports_acces = vec!["Ethernet2".to_owned(), "Ethernet2".to_owned()];
        assert!(matches!(
            Intention::Vlan(doublon).valider(),
            Err(ErreurConnexion::IntentionInvalide { .. })
        ));
        let mut limite = vlan();
        limite.nom = Some("n".repeat(128));
        limite.ports_acces = vec!["Ethernet2".to_owned(), "Ethernet3".to_owned()];
        assert_eq!(Intention::Vlan(limite).valider(), Ok(()));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn i03_bgp_hors_plage() {
        let mut as_nul = bgp();
        as_nul.as_local = 0;
        assert!(matches!(
            Intention::Bgp(as_nul).valider(),
            Err(ErreurConnexion::IntentionInvalide { ref fonction, ref champ, .. })
                if fonction == "bgp" && champ.contains("as")
        ));
        let mut as_distant_nul = bgp();
        as_distant_nul.voisins[0].as_distant = 0;
        assert!(matches!(
            Intention::Bgp(as_distant_nul).valider(),
            Err(ErreurConnexion::IntentionInvalide { .. })
        ));
        let mut doublon = bgp();
        doublon.voisins.push(voisin(10, 0, 0, 2, 65009));
        assert!(matches!(
            Intention::Bgp(doublon).valider(),
            Err(ErreurConnexion::IntentionInvalide { .. })
        ));
        let mut trop = bgp();
        trop.voisins = (0..10_001u32)
            .map(|n| VoisinBgp {
                adresse: IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n)),
                as_distant: 65_002,
                description: None,
            })
            .collect();
        assert!(matches!(
            Intention::Bgp(trop.clone()).valider(),
            Err(ErreurConnexion::IntentionInvalide { .. })
        ));
        trop.voisins.truncate(10_000);
        assert_eq!(Intention::Bgp(trop).valider(), Ok(()));
        let mut maxi = bgp();
        maxi.as_local = u32::MAX;
        maxi.voisins[0].as_distant = u32::MAX;
        assert_eq!(Intention::Bgp(maxi).valider(), Ok(()));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn i04_route_statique_hors_plage() {
        let v4 = |longueur: u8| IntentionRoutageStatique {
            longueur,
            ..route()
        };
        for longueur in [33u8, 64, 255] {
            assert!(
                matches!(
                    Intention::RouteStatique(v4(longueur)).valider(),
                    Err(ErreurConnexion::IntentionInvalide { ref fonction, .. })
                        if fonction == "routage-statique"
                ),
                "{longueur}"
            );
        }
        for longueur in [0u8, 1, 32] {
            let mut r = v4(longueur);
            r.prefixe = IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0));
            assert_eq!(Intention::RouteStatique(r).valider(), Ok(()), "{longueur}");
        }
        let v6 = |longueur: u8| IntentionRoutageStatique {
            prefixe: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            longueur,
            prochain_saut: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        };
        assert_eq!(Intention::RouteStatique(v6(128)).valider(), Ok(()));
        assert_eq!(Intention::RouteStatique(v6(0)).valider(), Ok(()));
        assert!(matches!(
            Intention::RouteStatique(v6(129)).valider(),
            Err(ErreurConnexion::IntentionInvalide { .. })
        ));
        // Familles différentes : refusé, dans les deux sens.
        let mixte = IntentionRoutageStatique {
            prochain_saut: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            ..route()
        };
        assert!(matches!(
            Intention::RouteStatique(mixte).valider(),
            Err(ErreurConnexion::IntentionInvalide { .. })
        ));
        let mixte2 = IntentionRoutageStatique {
            prefixe: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            longueur: 64,
            prochain_saut: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
        };
        assert!(matches!(
            Intention::RouteStatique(mixte2).valider(),
            Err(ErreurConnexion::IntentionInvalide { .. })
        ));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn i05_premier_champ_fautif_dans_l_ordre_de_declaration() {
        // `nom` (premier champ) et `mtu` fautifs ensemble : l'erreur nomme `nom`.
        let mut i = interface();
        i.nom = String::new();
        i.mtu = Some(100_000);
        match Intention::Interface(i).valider() {
            Err(ErreurConnexion::IntentionInvalide { champ, .. }) => {
                assert!(champ.contains("nom"), "{champ}");
            }
            autre => panic!("{autre:?}"),
        }
        // `id` et `nom` fautifs ensemble : `id` d'abord.
        let mut v = vlan();
        v.id = 5000;
        v.nom = Some("n".repeat(200));
        match Intention::Vlan(v).valider() {
            Err(ErreurConnexion::IntentionInvalide { champ, .. }) => {
                assert!(champ.contains("id"), "{champ}");
            }
            autre => panic!("{autre:?}"),
        }
        // BGP : `as_local` avant les voisins.
        let mut b = bgp();
        b.as_local = 0;
        b.voisins[0].as_distant = 0;
        match Intention::Bgp(b).valider() {
            Err(ErreurConnexion::IntentionInvalide { champ, .. }) => {
                assert!(champ.contains("as"), "{champ}");
            }
            autre => panic!("{autre:?}"),
        }
    }

    // ================================================================== déviations du profil

    // exigence: BRIEF-PROD-5
    #[test]
    fn d01_deviation_ignorer_omet_le_noeud() {
        let p = profil_dev(vec![deviation(
            FonctionCourante::Interfaces,
            DESCRIPTION,
            ActionDeviation::Ignorer,
        )]);
        let i = Intention::Interface(interface());
        let avec = feuilles(&construire(&p, &i));
        let standard = feuilles(&construire(&profil_complet("exemple-a"), &i));
        let mut attendu = standard.clone();
        assert!(
            attendu
                .remove(&joindre(&[IF1, "/config/description"]))
                .is_some()
        );
        assert_eq!(avec, attendu);
        // Nœud absent du fragment : rien à omettre, le reste est inchangé.
        let mut sans_description = interface();
        sans_description.description = None;
        let i2 = Intention::Interface(sans_description);
        assert_eq!(
            construire(&p, &i2),
            construire(&profil_complet("exemple-a"), &i2)
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn d02_deviation_fixer_impose_la_valeur() {
        let p = profil_dev(vec![deviation(
            FonctionCourante::Interfaces,
            MTU,
            ActionDeviation::Fixer {
                valeur: "9000".to_owned(),
            },
        )]);
        let f = feuilles(&construire(&p, &Intention::Interface(interface())));
        assert_eq!(valeur_de(&f, &[IF1, "/config/mtu"]), Some("9000"));
        assert_eq!(valeur_de(&f, &[IF1, "/config/enabled"]), Some("true"));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn d03_deviation_deplacer_change_l_emplacement() {
        let p = profil_dev(vec![deviation(
            FonctionCourante::Interfaces,
            MTU,
            ActionDeviation::Deplacer {
                vers: MTU_MATERIEL.to_owned(),
            },
        )]);
        let i = Intention::Interface(interface());
        let deplace = feuilles(&construire(&p, &i));
        let mut attendu = feuilles(&construire(&profil_complet("exemple-a"), &i));
        assert_eq!(
            attendu.remove(&joindre(&[IF1, "/config/mtu"])).as_deref(),
            Some("1500")
        );
        attendu.insert(
            joindre(&[IF1, "/hardware-port/config/mtu"]),
            "1500".to_owned(),
        );
        assert_eq!(deplace, attendu);
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn d04_deviation_restreindre_refuse_hors_plage() {
        let p = profil_dev(vec![deviation(
            FonctionCourante::Interfaces,
            MTU,
            ActionDeviation::Restreindre {
                min: 576,
                max: 1600,
            },
        )]);
        // Dans la plage : le fragment est celui du profil standard.
        let dans = Intention::Interface(interface());
        assert_eq!(
            construire(&p, &dans),
            construire(&profil_complet("exemple-a"), &dans)
        );
        // Hors plage : refus, jamais une valeur rognée en silence.
        let mut haut = interface();
        haut.mtu = Some(9000);
        assert!(construire_fragment(&contexte(), &p, &Intention::Interface(haut)).is_err());
        let mut bas = interface();
        bas.mtu = Some(100);
        assert!(construire_fragment(&contexte(), &p, &Intention::Interface(bas)).is_err());
        // Les bornes de la restriction passent.
        for mtu in [576u32, 1600] {
            let mut i = interface();
            i.mtu = Some(mtu);
            let f = feuilles(&construire(&p, &Intention::Interface(i)));
            assert_eq!(
                valeur_de(&f, &[IF1, "/config/mtu"]),
                Some(mtu.to_string().as_str())
            );
        }
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn d05_deviations_appliquees_dans_l_ordre_du_profil() {
        let restreindre = deviation(
            FonctionCourante::Interfaces,
            MTU,
            ActionDeviation::Restreindre { min: 68, max: 1600 },
        );
        let fixer = deviation(
            FonctionCourante::Interfaces,
            MTU,
            ActionDeviation::Fixer {
                valeur: "9000".to_owned(),
            },
        );
        let i = Intention::Interface(interface());
        // Restreindre (1500 est dans la plage) puis Fixer 9000 : 9000 gagne.
        let p1 = profil_dev(vec![restreindre.clone(), fixer.clone()]);
        let f1 = feuilles(&construire(&p1, &i));
        assert_eq!(valeur_de(&f1, &[IF1, "/config/mtu"]), Some("9000"));
        // Fixer 9000 puis Restreindre à 1600 : la plage voit 9000 et refuse.
        let p2 = profil_dev(vec![fixer, restreindre]);
        assert!(construire_fragment(&contexte(), &p2, &i).is_err());
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn d06_deviation_chemin_absent_du_schema() {
        let p = profil_dev(vec![deviation(
            FonctionCourante::Interfaces,
            "/interfaces/interface/config/inexistant",
            ActionDeviation::Ignorer,
        )]);
        let e = erreur_de(construire_fragment(
            &contexte(),
            &p,
            &Intention::Interface(interface()),
        ));
        assert!(matches!(e, ErreurConnexion::Donnees(_)), "{e:?}");
        // Un Deplacer vers un chemin absent du schéma : même erreur.
        let q = profil_dev(vec![deviation(
            FonctionCourante::Interfaces,
            MTU,
            ActionDeviation::Deplacer {
                vers: "/interfaces/interface/nulle-part/mtu".to_owned(),
            },
        )]);
        let e = erreur_de(construire_fragment(
            &contexte(),
            &q,
            &Intention::Interface(interface()),
        ));
        assert!(matches!(e, ErreurConnexion::Donnees(_)), "{e:?}");
    }

    // exigence: BRIEF-PROD-6
    #[test]
    fn d07_deviation_d_une_autre_fonction_sans_effet() {
        // La déviation est déclarée pour BGP : un fragment d'interface n'est pas touché, même si le
        // chemin désigne une feuille d'interface.
        let p = profil_dev(vec![deviation(
            FonctionCourante::Bgp,
            DESCRIPTION,
            ActionDeviation::Ignorer,
        )]);
        let i = Intention::Interface(interface());
        assert_eq!(
            construire(&p, &i),
            construire(&profil_complet("exemple-a"), &i)
        );
        let fragment = construire(&profil_complet("exemple-a"), &i);
        let apres = appliquer_deviations(&p, FonctionCourante::Interfaces, fragment.clone());
        assert_eq!(apres, Ok(fragment));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn d08_appliquer_deviations_est_l_etape_de_construire_fragment() {
        let p = profil_dev(vec![
            deviation(
                FonctionCourante::Interfaces,
                DESCRIPTION,
                ActionDeviation::Ignorer,
            ),
            deviation(
                FonctionCourante::Interfaces,
                MTU,
                ActionDeviation::Fixer {
                    valeur: "9000".to_owned(),
                },
            ),
        ]);
        let i = Intention::Interface(interface());
        let standard = construire(&profil_complet("exemple-a"), &i);
        let etape =
            appliquer_deviations(&p, FonctionCourante::Interfaces, standard).expect("déviations");
        assert_eq!(etape, construire(&p, &i));
        // Sans déviation : identité.
        let sans = profil_complet("exemple-b");
        let fragment = construire(&sans, &i);
        assert_eq!(
            appliquer_deviations(&sans, FonctionCourante::Interfaces, fragment.clone()),
            Ok(fragment)
        );
    }

    // ================================================================== inverse à la relecture

    // exigence: BRIEF-PROD-5
    #[test]
    fn r01_inverse_deplacer_remet_le_noeud_a_sa_place() {
        let p = profil_dev(vec![deviation(
            FonctionCourante::Interfaces,
            MTU,
            ActionDeviation::Deplacer {
                vers: MTU_MATERIEL.to_owned(),
            },
        )]);
        let i = Intention::Interface(interface());
        let standard = construire(&profil_complet("exemple-a"), &i);
        let relu = construire(&p, &i);
        assert_ne!(relu, standard);
        let inverse = inverser_deviations(&p, FonctionCourante::Interfaces, relu).expect("inverse");
        assert_eq!(inverse, standard);
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn r02_inverse_fixer_retire_la_valeur_fixee_relue() {
        let p = profil_dev(vec![deviation(
            FonctionCourante::Interfaces,
            MTU,
            ActionDeviation::Fixer {
                valeur: "9000".to_owned(),
            },
        )]);
        let relu = construire(&p, &Intention::Interface(interface()));
        let inverse = inverser_deviations(&p, FonctionCourante::Interfaces, relu).expect("inverse");
        let f = feuilles(&inverse);
        assert!(!f.contains_key(&joindre(&[IF1, "/config/mtu"])), "{f:?}");
        // Le reste de l'interface est intact.
        assert_eq!(valeur_de(&f, &[IF1, "/config/enabled"]), Some("true"));
        assert_eq!(
            valeur_de(&f, &[IF1, "/config/description"]),
            Some("lien vers le coeur")
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn r03_inverse_ignorer_et_restreindre_sans_effet() {
        let ignorer = deviation(
            FonctionCourante::Interfaces,
            DESCRIPTION,
            ActionDeviation::Ignorer,
        );
        let restreindre = deviation(
            FonctionCourante::Interfaces,
            MTU,
            ActionDeviation::Restreindre { min: 68, max: 9000 },
        );
        let p = profil_dev(vec![ignorer, restreindre]);
        let relu = construire(
            &profil_complet("exemple-a"),
            &Intention::Interface(interface()),
        );
        let inverse = inverser_deviations(&p, FonctionCourante::Interfaces, relu.clone());
        assert_eq!(inverse, Ok(relu));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn r04_inverse_chemin_absent_du_schema() {
        let p = profil_dev(vec![deviation(
            FonctionCourante::Interfaces,
            "/interfaces/interface/config/inexistant",
            ActionDeviation::Fixer {
                valeur: "1".to_owned(),
            },
        )]);
        let relu = construire(
            &profil_complet("exemple-a"),
            &Intention::Interface(interface()),
        );
        let e = erreur_de(inverser_deviations(&p, FonctionCourante::Interfaces, relu));
        assert!(matches!(e, ErreurConnexion::Donnees(_)), "{e:?}");
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn r05_inverse_ne_touche_pas_les_autres_fonctions() {
        let p = profil_dev(vec![deviation(
            FonctionCourante::Interfaces,
            MTU,
            ActionDeviation::Deplacer {
                vers: MTU_MATERIEL.to_owned(),
            },
        )]);
        // Un arbre relu pour la fonction VLAN : la déviation d'interface ne s'y applique pas.
        let relu = construire(&profil_complet("exemple-a"), &Intention::Vlan(vlan()));
        let inverse = inverser_deviations(&p, FonctionCourante::Vlan, relu.clone());
        assert_eq!(inverse, Ok(relu));
    }

    // ================================================================== chaîne vers les équipements

    // exigence: BRIEF-PROD-5
    #[test]
    fn a01_application_multi_transport() {
        let p = profil_complet("exemple-a");
        for i in les_quatre() {
            let fragment = construire(&p, &i);
            // NETCONF : le fragment passe par XML (contenu de `<config>`) et se relit à l'identique.
            let xml = encoder_xml(&fragment, &OptionsEncodage::default());
            let relu = decoder_xml(&contexte(), xml.as_bytes(), &OptionsDecodage::default())
                .expect("XML relu");
            assert_eq!(relu, fragment, "{:?}", i.fonction());
            // gNMI : la même donnée devient des `update`, rien d'autre, tous en origine `openconfig`.
            let plan = PlanSet::depuis_edition(
                &edition_depuis(&fragment),
                &OptionsProjection::nouvelles(OrigineGnmi::Openconfig),
            )
            .expect("plan gNMI");
            assert!(!plan.mises_a_jour.is_empty(), "{:?}", i.fonction());
            assert!(plan.suppressions.is_empty());
            assert!(plan.remplacements.is_empty());
            assert!(
                plan.mises_a_jour
                    .iter()
                    .all(|m| m.chemin.origine == OrigineGnmi::Openconfig)
            );
        }
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn a02_plan_egal_trames_envoyees() {
        let p = profil_complet("exemple-a");
        let fragment = construire(&p, &Intention::Interface(interface()));
        let plan = PlanSet::depuis_edition(
            &edition_depuis(&fragment),
            &OptionsProjection::nouvelles(OrigineGnmi::Openconfig),
        )
        .expect("plan gNMI");
        // Le `SetRequest` encodé se décode en un plan égal : ce qui est affiché est ce qui part.
        let octets =
            encoder_message_gnmi(&MessageGnmi::RequeteEcriture(plan.clone())).expect("encodage");
        let decode =
            decoder_message_gnmi(&octets, GenreMessageGnmi::RequeteEcriture).expect("décodage");
        assert_eq!(decode, MessageGnmi::RequeteEcriture(plan.clone()));
        // Le texte du plan : une ligne par opération, dans l'ordre d'envoi.
        let texte = plan.decrire(Some(&contexte()), &MasqueValeurs::par_defaut());
        let lignes: Vec<&str> = texte.lines().collect();
        assert_eq!(lignes.len(), plan.nombre_operations());
        assert!(lignes.iter().all(|l| l.starts_with("update ")), "{texte}");
        // NETCONF : le XML envoyé se relit en l'arbre du plan (même fragment).
        let xml = encoder_xml(&fragment, &OptionsEncodage::default());
        let relu = decoder_xml(&contexte(), xml.as_bytes(), &OptionsDecodage::default())
            .expect("XML relu");
        assert_eq!(relu, fragment);
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn a03_suppression_fragment() {
        let p = profil_complet("exemple-a");
        let ctx = contexte();
        // Configuration de départ : une autre interface.
        let autre = IntentionInterface {
            nom: "Ethernet9".to_owned(),
            ..interface()
        };
        let mut depart = construire(&p, &Intention::Interface(autre));
        let reference = depart.clone();
        let fragment = construire(&p, &Intention::Interface(interface()));
        appliquer_edition(
            &mut depart,
            &edition_depuis(&fragment),
            OperationParDefaut::Fusion,
        )
        .expect("ajout");
        assert_ne!(depart, reference);
        // Suppression de l'entrée d'interface du fragment : retour à la configuration de départ.
        let entree = CheminDonnees::analyser(
            "/openconfig-interfaces:interfaces/interface[name='Ethernet1']",
        )
        .expect("chemin");
        let mut retrait = Edition::nouvelle(ctx);
        retrait
            .ajouter(&entree, Some(GenreOperation::Retrait), None, None)
            .expect("retrait");
        appliquer_edition(&mut depart, &retrait, OperationParDefaut::Fusion).expect("suppression");
        assert_eq!(depart, reference);
        // gNMI : le même retrait est un `delete` du chemin de l'entrée, rien d'autre.
        let plan = PlanSet::depuis_edition(
            &retrait,
            &OptionsProjection::nouvelles(OrigineGnmi::Openconfig),
        )
        .expect("plan");
        assert_eq!(plan.suppressions.len(), 1);
        assert!(plan.mises_a_jour.is_empty() && plan.remplacements.is_empty());
        assert_eq!(
            plan.suppressions[0].to_string(),
            "openconfig:/interfaces/interface[name=Ethernet1]"
        );
    }
}
