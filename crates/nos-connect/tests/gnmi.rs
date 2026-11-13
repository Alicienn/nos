//! Tests d'acceptation verrouillés (WP510T) : client gNMI de `nos-connect` (session TLS, `Capabilities`,
//! `Get`, `Set` transactionnel, conversions M2 <-> gNMI, erreurs).
//!
//! Écrits contre les signatures du contrat WP501 (`gnmi.rs`, `erreurs.rs`) et le simulateur gNMI du
//! testkit (contrat WP502, réalisation WP511), sans lire le code du client. Le simulateur écoute en TLS
//! sur `127.0.0.1` ; son **journal** (octets protobuf exacts) et ses **données** servent d'oracle
//! indépendant : ce que le client dit avoir envoyé est comparé à ce que le simulateur a reçu.
//!
//! Ces tests sont rouges pour deux raisons tant que le code n'existe pas : le client (WP510) et le
//! simulateur (WP511) sont encore des squelettes (`unimplemented!`). Le codec JSON de `nos-data`
//! (WP410) l'est aussi : les tests qui passent par lui ne seront verts qu'après lui.
//!
//! Le module YANG d'exemple (`t-reseau`, avec `t-types` pour les identités) est inventé pour ces
//! tests. Les identifiants et certificats sont des valeurs de test générées en mémoire.
//!
//! Choix de lecture du contrat (les plus prudents) :
//! - une erreur d'une méthode de `ClientGnmi` est `Operation { .. }` ; on teste sa nature par `cause()` ;
//! - le client écrit toujours l'origine dans chaque chemin (pas de préfixe, sauf `target`) ;
//! - les valeurs JSON se comparent après décodage (ordre des membres d'objet sans effet), jamais en
//!   texte ; le JSON de test est lu par `ValeurControle::vers_json` du testkit (le fichier ne nomme pas
//!   `serde_json`, qui n'est pas une dépendance de test de `nos-connect`) ;
//! - un refus **définitif** (code gRPC de la table 3.1 de WP501 : `Inchange`) ne rend pas la session
//!   inutilisable ; seul un résultat incertain ou la fermeture le fait.

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Duration;

    use nos_connect::erreurs::{EffetEcriture, ErreurConnexion};
    use nos_connect::gnmi::{
        CapacitesGnmi, CheminGnmi, ClientGnmi, ElementCheminGnmi, EncodageGnmi, GenreMessageGnmi,
        GenreOperationSet, IdentiteClientTls, MasqueValeurs, MessageGnmi, MiseAJourGnmi,
        ModeleGnmi, NotificationGnmi, ObservateurGnmi, OperationGnmi, OptionsProjection,
        OrigineGnmi, ParametresGnmi, PlanSet, PrefixeGnmi, ScalaireGnmi, TypeDonneesGnmi,
        ValeurGnmi, VerificationTls, decoder_message_gnmi, decoder_valeur_gnmi,
        encoder_message_gnmi, encoder_valeur_gnmi, notifications_vers_arbre,
    };
    use nos_connect::netconf_transport::{DelaisTransport, Secret};
    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::{CheminDonnees, Etape, Predicat};
    use nos_data::fusion::{Edition, GenreOperation, Insertion};
    use nos_data::valeur::Valeur;
    use nos_testkit::sim_comportements::Repetition;
    use nos_testkit::sim_gnmi::{
        AuthentificationGnmi, ConfigSimulateurGnmi, DeclencheurGnmi, EffetGnmi, FeuilleSimulee,
        FixtureTls, IdentifiantGnmi, ListeSimulee, ModeleControle, OptionsFixtureTls, PanneGnmi,
        PoigneeSimulateurGnmi, RequeteCaptureeGnmi, RpcGnmi, SchemaGnmiLeger, SecretGnmi,
        SimulateurGnmi, TypeDonneesControle, TypeFeuille, ValeurControle, decoder_demande_set,
    };
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource, Identite};
    use tokio::io::AsyncReadExt;

    // ------------------------------------------------------------------ schéma de test

    const YANG_TYPES: &str = r#"
module t-types {
  yang-version 1.1; namespace "urn:nos:test:types"; prefix tt;
  identity type-if;
  identity ethernet { base type-if; }
  identity cuivre { base type-if; }
}
"#;

    const YANG_RESEAU: &str = r#"
module t-reseau {
  yang-version 1.1; namespace "urn:nos:test:reseau"; prefix tr;
  import t-types { prefix tt; }
  container interfaces {
    list interface {
      key name;
      leaf name { type string; }
      leaf description { type string; }
      leaf mtu { type uint16 { range "68..9216"; } }
      leaf enabled { type boolean; }
      leaf type { type identityref { base tt:type-if; } }
      leaf debit { type uint64; }
      leaf delta { type int64; }
      leaf poids { type decimal64 { fraction-digits 2; } }
      leaf boucle { type empty; }
      leaf vitesse { type union { type uint32; type enumeration { enum auto; } } }
      container etat { config false; leaf oper { type string; } }
    }
  }
  container systeme {
    leaf nom-hote { type string; }
    leaf password { type string; }
    leaf-list serveurs { type string; }
    leaf-list ordres { type string; ordered-by user; }
  }
  list vlan {
    key nom;
    leaf nom { type string; }
    leaf id { type uint16; }
    leaf description { type string; }
  }
}
"#;

    const MDP: &str = "mdp-de-test-7f3a91";
    const NS: i64 = 1_700_000_000_000_000_000;

    // ------------------------------------------------------------------ aides : JSON

    /// JSON de test : lu par le testkit (le type de retour n'est pas nommé).
    macro_rules! jv {
        ($texte:expr) => {
            ValeurControle::JsonIetf($texte.as_bytes().to_vec())
                .vers_json()
                .expect("JSON de test valide")
        };
    }

    /// JSON d'une valeur gNMI `JSON_IETF` ou `JSON`.
    macro_rules! json_de {
        ($valeur:expr) => {
            match $valeur {
                ValeurGnmi::JsonIetf(octets) | ValeurGnmi::Json(octets) => {
                    ValeurControle::JsonIetf(octets.clone())
                        .vers_json()
                        .expect("JSON valide dans la valeur gNMI")
                }
                autre => panic!("valeur JSON attendue, obtenu {autre:?}"),
            }
        };
    }

    // ------------------------------------------------------------------ aides : M2

    fn ctx() -> Arc<ContexteYang> {
        static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
        CTX.get_or_init(|| {
            let c = ConstructeurContexte::nouveau()
                .ajouter_module_texte(YANG_TYPES, FormatSource::Yang)
                .expect("module t-types")
                .ajouter_module_texte(YANG_RESEAU, FormatSource::Yang)
                .expect("module t-reseau")
                .compiler()
                .expect("compilation du schéma de test");
            Arc::new(c)
        })
        .clone()
    }

    fn p(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte).expect("chemin M2 de test")
    }

    fn arbre() -> ArbreDonnees {
        ArbreDonnees::nouveau(ctx())
    }

    fn txt(a: &mut ArbreDonnees, chemin: &str, texte: &str) {
        a.definir_texte(&p(chemin), texte).expect("valeur de test");
    }

    fn valeur_de(a: &ArbreDonnees, chemin: &str) -> Option<Valeur> {
        a.obtenir(&p(chemin)).and_then(|v| v.valeur().cloned())
    }

    fn edition() -> Edition {
        Edition::nouvelle(ctx())
    }

    fn ajoute(
        e: &mut Edition,
        chemin: &str,
        operation: Option<GenreOperation>,
        valeur: Option<Valeur>,
    ) {
        e.ajouter(&p(chemin), operation, valeur, None)
            .expect("édition de test");
    }

    // ------------------------------------------------------------------ aides : chemins gNMI

    fn el(nom: &str) -> ElementCheminGnmi {
        ElementCheminGnmi::nouveau(nom)
    }

    fn ek(nom: &str, cle: &str, valeur: &str) -> ElementCheminGnmi {
        ElementCheminGnmi::nouveau(nom).avec_cle(cle, valeur)
    }

    fn oc(elements: Vec<ElementCheminGnmi>) -> CheminGnmi {
        CheminGnmi {
            origine: OrigineGnmi::Openconfig,
            elements,
        }
    }

    fn chemin_iface(nom: &str, feuille: Option<&str>) -> CheminGnmi {
        let mut e = vec![el("interfaces"), ek("interface", "name", nom)];
        if let Some(f) = feuille {
            e.push(el(f));
        }
        oc(e)
    }

    fn maj(chemin: CheminGnmi, json: &str) -> MiseAJourGnmi {
        MiseAJourGnmi {
            chemin,
            valeur: ValeurGnmi::JsonIetf(json.as_bytes().to_vec()),
        }
    }

    // ------------------------------------------------------------------ aides : erreurs

    fn erreur<T: std::fmt::Debug>(resultat: Result<T, ErreurConnexion>) -> ErreurConnexion {
        match resultat {
            Err(e) => e,
            Ok(v) => panic!("une erreur était attendue, obtenu {v:?}"),
        }
    }

    fn operation(e: &ErreurConnexion) -> &str {
        match e {
            ErreurConnexion::Operation { operation, .. } => operation,
            _ => "",
        }
    }

    fn est_certificat_invalide(e: &ErreurConnexion) -> bool {
        operation(e) == "connexion"
            && matches!(e.cause(), ErreurConnexion::CertificatInvalide { .. })
    }

    // ------------------------------------------------------------------ aides : simulateur

    struct Banc {
        sim: PoigneeSimulateurGnmi,
        tls: FixtureTls,
    }

    fn modele(nom: &str, organisation: &str, version: &str) -> ModeleControle {
        ModeleControle {
            nom: nom.to_owned(),
            organisation: organisation.to_owned(),
            version: version.to_owned(),
        }
    }

    fn config(tls: &FixtureTls) -> ConfigSimulateurGnmi {
        let mut c = ConfigSimulateurGnmi::nouvelle("sim-test", tls.identite_serveur());
        c.authentification = AuthentificationGnmi::Identifiants(vec![IdentifiantGnmi {
            utilisateur: "admin".to_owned(),
            mot_de_passe: SecretGnmi::nouveau(MDP),
        }]);
        c.modeles = vec![
            modele("t-reseau", "exemple", "1.0"),
            modele("openconfig-interfaces", "OpenConfig working group", "2.4.3"),
        ];
        c.horodatage_fixe_ns = Some(NS);
        c.donnees_initiales.insert(
            "openconfig".to_owned(),
            jv!(
                r#"{
                  "interfaces":{"interface":[
                    {"name":"eth0","mtu":1500,"description":"coeur","enabled":true,"debit":"1000000000"},
                    {"name":"eth1","mtu":9000}]},
                  "systeme":{"nom-hote":"pe1","serveurs":["ntp1","ntp2"]},
                  "vlan":[{"nom":"v20","id":20},{"nom":"v21","id":21}]
                }"#
            ),
        );
        c
    }

    /// Schéma léger du simulateur : valeurs typées pour les refus.
    fn schema_leger() -> SchemaGnmiLeger {
        let feuille = |chemin: &str, type_feuille: TypeFeuille| FeuilleSimulee {
            chemin: chemin.to_owned(),
            type_feuille,
            config: true,
        };
        SchemaGnmiLeger {
            listes: vec![ListeSimulee {
                chemin: "/interfaces/interface".to_owned(),
                cles: vec!["name".to_owned()],
            }],
            feuilles: vec![
                feuille(
                    "/interfaces/interface/name",
                    TypeFeuille::Chaine { longueur_max: None },
                ),
                feuille(
                    "/interfaces/interface/description",
                    TypeFeuille::Chaine { longueur_max: None },
                ),
                feuille(
                    "/interfaces/interface/mtu",
                    TypeFeuille::Entier { min: 68, max: 9216 },
                ),
            ],
        }
    }

    async fn banc_avec(adapter: impl FnOnce(&mut ConfigSimulateurGnmi)) -> Banc {
        let tls = FixtureTls::generer(&OptionsFixtureTls::par_defaut()).expect("fixture TLS");
        let mut c = config(&tls);
        adapter(&mut c);
        let sim = SimulateurGnmi::demarrer(c)
            .await
            .expect("démarrage du simulateur");
        Banc { sim, tls }
    }

    async fn banc() -> Banc {
        banc_avec(|_| {}).await
    }

    fn params_vers(b: &Banc, verification: VerificationTls) -> ParametresGnmi {
        ParametresGnmi::nouveau(
            "eos-test",
            "127.0.0.1",
            "localhost",
            verification,
            "admin",
            Secret::nouveau(MDP.to_owned()),
        )
        .avec_port(b.sim.adresse().port())
        .avec_delais(DelaisTransport {
            connexion: Duration::from_secs(10),
            reponse: Duration::from_secs(20),
        })
    }

    fn params(b: &Banc) -> ParametresGnmi {
        params_vers(b, VerificationTls::Autorite(b.tls.autorite_pem.clone()))
    }

    async fn connecter(b: &Banc) -> ClientGnmi {
        ClientGnmi::connecter(params(b))
            .await
            .expect("connexion au simulateur")
    }

    fn requetes(b: &Banc, rpc: RpcGnmi) -> Vec<RequeteCaptureeGnmi> {
        b.sim
            .journal_requetes()
            .into_iter()
            .filter(|r| r.rpc == rpc)
            .collect()
    }

    /// Panne gNMI sur le `Set`, à chaque fois.
    fn panne_set(effet: EffetGnmi) -> PanneGnmi {
        PanneGnmi {
            declencheur: DeclencheurGnmi::Rpc(RpcGnmi::Set),
            effet,
            repetition: Repetition::Toujours,
        }
    }

    fn plan_simple() -> PlanSet {
        PlanSet {
            mises_a_jour: vec![maj(chemin_iface("eth1", Some("description")), "\"x\"")],
            ..PlanSet::default()
        }
    }

    /// Observateur : garde les messages protobuf envoyés et reçus.
    #[derive(Default)]
    struct Capteur {
        envoyes: Mutex<Vec<(OperationGnmi, Vec<u8>)>>,
        recus: Mutex<Vec<(OperationGnmi, Vec<u8>)>>,
    }

    impl ObservateurGnmi for Capteur {
        fn envoye(&self, operation: OperationGnmi, message: &[u8]) {
            if let Ok(mut v) = self.envoyes.lock() {
                v.push((operation, message.to_vec()));
            }
        }

        fn recu(&self, operation: OperationGnmi, message: &[u8]) {
            if let Ok(mut v) = self.recus.lock() {
                v.push((operation, message.to_vec()));
            }
        }
    }

    impl Capteur {
        fn envoyes_de(&self, operation: OperationGnmi) -> Vec<Vec<u8>> {
            self.envoyes
                .lock()
                .map(|v| {
                    v.iter()
                        .filter(|(o, _)| *o == operation)
                        .map(|(_, m)| m.clone())
                        .collect()
                })
                .unwrap_or_default()
        }
    }

    // ------------------------------------------------------------------ capture des traces

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, tampon: &[u8]) -> std::io::Result<usize> {
            if let Ok(mut v) = self.0.lock() {
                v.extend_from_slice(tampon);
            }
            Ok(tampon.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;

        fn make_writer(&'a self) -> Capture {
            self.clone()
        }
    }

    /// Abonné global (une seule fois par processus) : les tâches du client et du simulateur peuvent
    /// tourner sur d'autres fils que celui du test.
    fn capture() -> &'static Capture {
        static C: OnceLock<Capture> = OnceLock::new();
        C.get_or_init(|| {
            let c = Capture::default();
            let abonne = tracing_subscriber::fmt()
                .with_writer(c.clone())
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .finish();
            let _ = tracing::subscriber::set_global_default(abonne);
            c
        })
    }

    fn traces() -> String {
        let octets = capture().0.lock().map(|t| t.clone()).unwrap_or_default();
        String::from_utf8_lossy(&octets).into_owned()
    }

    // ================================================================== session et TLS

    // exigence: gNMI-spec-3.1-MUST-1, BRIEF-SEC-1, gNMI-spec-3.1-MUST-3, gNMI-spec-3.2-MUST-1
    #[tokio::test]
    async fn n01_connexion_tls_reussie() {
        let b = banc().await;
        let client = connecter(&b).await;
        assert!(client.est_utilisable());
        assert_eq!(client.nom(), "eos-test");
        assert_eq!(client.capacites_negociees().version_gnmi, "0.10.0");
        assert!(
            client
                .capacites_negociees()
                .prend_en_charge(EncodageGnmi::JsonIetf)
        );
        // La connexion a fait exactement une demande `Capabilities`, authentifiée.
        let journal = b.sim.journal_requetes();
        assert_eq!(journal.len(), 1);
        assert_eq!(journal[0].rpc, RpcGnmi::Capabilities);
        assert!(journal[0].authentifiee);
        assert_eq!(journal[0].utilisateur.as_deref(), Some("admin"));
        assert!(client.fermer().await.is_ok());
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-3.1-MUST-1
    #[tokio::test]
    async fn n01b_empreinte_acceptee_nom_non_controle() {
        let b = banc().await;
        // Casse libre et séparateurs `:` permis ; le nom du certificat n'est pas contrôlé.
        let majuscules = b.tls.empreinte_sha256.to_uppercase();
        let avec_deux_points: Vec<String> = majuscules
            .as_bytes()
            .chunks(2)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect();
        for texte in [
            b.tls.empreinte_sha256.clone(),
            majuscules,
            avec_deux_points.join(":"),
        ] {
            let mut p = params_vers(&b, VerificationTls::Empreinte(texte.clone()));
            p.nom_tls = "autre-nom.exemple.test".to_owned();
            let client = ClientGnmi::connecter(p).await;
            assert!(client.is_ok(), "empreinte {texte} : {client:?}");
        }
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-3.1-MUST-1
    #[tokio::test]
    async fn n02_certificat_inconnu_refuse() {
        let b = banc().await;
        // Une autre autorité de test : le certificat du serveur ne s'y chaîne pas.
        let autre = FixtureTls::generer(&OptionsFixtureTls::par_defaut()).expect("autre fixture");
        let p = params_vers(&b, VerificationTls::Autorite(autre.autorite_pem.clone()));
        let e = erreur(ClientGnmi::connecter(p).await);
        assert!(est_certificat_invalide(&e), "{e:?}");
        assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
        // Refus avant toute authentification : le simulateur n'a reçu aucun appel (pas d'identifiants).
        assert!(b.sim.journal_requetes().is_empty());
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Capabilities), 0);
        // Aucun secret dans l'erreur.
        assert!(!e.to_string().contains(MDP));
        assert!(!format!("{e:?}").contains(MDP));
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-3.1-MUST-1
    #[tokio::test]
    async fn n02b_nom_du_certificat_faux_refuse() {
        let b = banc().await;
        let mut p = params(&b);
        p.nom_tls = "autre-nom.exemple.test".to_owned();
        let e = erreur(ClientGnmi::connecter(p).await);
        assert!(est_certificat_invalide(&e), "{e:?}");
        assert!(b.sim.journal_requetes().is_empty());
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-3.1-MUST-1
    #[tokio::test]
    async fn n02c_autorite_lue_dans_un_fichier() {
        let b = banc().await;
        let mut chemin: PathBuf = std::env::temp_dir();
        chemin.push(format!("nos-gnmi-ca-{}-{NS}.pem", std::process::id()));
        std::fs::write(&chemin, &b.tls.autorite_pem).expect("écriture du PEM de test");
        let bon = ClientGnmi::connecter(params_vers(
            &b,
            VerificationTls::FichierAutorite(chemin.clone()),
        ))
        .await;
        let _ = std::fs::remove_file(&chemin);
        assert!(bon.is_ok(), "{bon:?}");
        // Fichier absent : erreur d'entrée-sortie, jamais une connexion sans vérification.
        let mut absent = std::env::temp_dir();
        absent.push("nos-gnmi-ca-qui-n-existe-pas.pem");
        let e = erreur(
            ClientGnmi::connecter(params_vers(&b, VerificationTls::FichierAutorite(absent))).await,
        );
        assert!(matches!(e.cause(), ErreurConnexion::Io { .. }), "{e:?}");
    }

    // exigence: BRIEF-SEC-1
    #[tokio::test]
    async fn n03_empreinte_sha256_invalide() {
        let b = banc().await;
        // 64 chiffres hexadécimaux bien formés, mais pas ceux du certificat.
        let fausse = "ab".repeat(32);
        assert_ne!(fausse, b.tls.empreinte_sha256);
        let e = erreur(
            ClientGnmi::connecter(params_vers(&b, VerificationTls::Empreinte(fausse))).await,
        );
        assert!(est_certificat_invalide(&e), "{e:?}");
        assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
        assert!(b.sim.journal_requetes().is_empty());
        // Même certificat valide en date : seule l'empreinte compte.
        let bonne = ClientGnmi::connecter(params_vers(
            &b,
            VerificationTls::Empreinte(b.tls.empreinte_sha256.clone()),
        ))
        .await;
        assert!(bonne.is_ok(), "{bonne:?}");
    }

    // exigence: BRIEF-SEC-1
    #[tokio::test]
    async fn n03b_empreinte_mal_formee_refusee_avant_le_reseau() {
        // Personne n'écoute sur le port 1 : si le client touchait au réseau, l'erreur serait `Reseau`.
        for texte in [
            "".to_owned(),
            "pas-une-empreinte".to_owned(),
            "ab".repeat(31),
            format!("{}a", "ab".repeat(32)),
            "zz".repeat(32),
        ] {
            let p = ParametresGnmi::nouveau(
                "eos-test",
                "127.0.0.1",
                "localhost",
                VerificationTls::Empreinte(texte.clone()),
                "admin",
                Secret::nouveau(MDP.to_owned()),
            )
            .avec_port(1);
            let e = erreur(ClientGnmi::connecter(p).await);
            assert!(
                matches!(e.cause(), ErreurConnexion::CertificatInvalide { .. }),
                "empreinte {texte:?} : {e:?}"
            );
        }
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-2.3.1-MUST-2
    #[test]
    fn n03c_verifier_controle_sans_reseau() {
        type Modif = Box<dyn Fn(&mut ParametresGnmi)>;
        let base = || {
            ParametresGnmi::nouveau(
                "eos",
                "198.51.100.8",
                "eos.exemple.test",
                VerificationTls::Empreinte("ab".repeat(32)),
                "admin",
                Secret::nouveau(MDP.to_owned()),
            )
        };
        assert!(base().verifier().is_ok());
        // Champs refusés par `OperationRefusee`.
        let refus: Vec<(&str, Modif)> = vec![
            ("hôte vide", Box::new(|p| p.hote.clear())),
            ("nom TLS vide", Box::new(|p| p.nom_tls.clear())),
            ("port nul", Box::new(|p| p.port = 0)),
            (
                "délai de connexion nul",
                Box::new(|p| p.delais.connexion = Duration::ZERO),
            ),
            (
                "délai de connexion de plus d'une heure",
                Box::new(|p| p.delais.connexion = Duration::from_secs(3601)),
            ),
            (
                "délai de réponse nul",
                Box::new(|p| p.delais.reponse = Duration::ZERO),
            ),
            (
                "délai de réponse de plus d'une heure",
                Box::new(|p| p.delais.reponse = Duration::from_secs(3601)),
            ),
            (
                "message reçu max nul",
                Box::new(|p| p.limites.message_recu_max = 0),
            ),
            (
                "message envoyé max nul",
                Box::new(|p| p.limites.message_envoye_max = 0),
            ),
            ("chemins max nul", Box::new(|p| p.limites.chemins_max = 0)),
            (
                "notifications max nul",
                Box::new(|p| p.limites.notifications_max = 0),
            ),
            (
                "profondeur JSON nulle",
                Box::new(|p| p.limites.profondeur_json_max = 0),
            ),
            (
                "nœuds JSON nuls",
                Box::new(|p| p.limites.noeuds_json_max = 0),
            ),
            (
                "éléments par chemin nuls",
                Box::new(|p| p.limites.elements_par_chemin_max = 0),
            ),
            ("nom max nul", Box::new(|p| p.limites.nom_max = 0)),
            ("clé max nulle", Box::new(|p| p.limites.cle_max = 0)),
            (
                "encodage exigé JSON",
                Box::new(|p| p.encodage_requis = EncodageGnmi::Json),
            ),
        ];
        for (nom, modif) in &refus {
            let mut p = base();
            modif(&mut p);
            let e = erreur(p.verifier());
            assert!(
                matches!(e, ErreurConnexion::OperationRefusee { .. }),
                "{nom} : {e:?}"
            );
        }
        // Bornes acceptées : 1 ms et une heure.
        let mut p = base();
        p.delais = DelaisTransport {
            connexion: Duration::from_millis(1),
            reponse: Duration::from_secs(3600),
        };
        assert!(p.verifier().is_ok());
        // Empreinte mal formée : `CertificatInvalide`.
        for texte in [
            "",
            "ab",
            &"ab".repeat(31),
            &"ab".repeat(33),
            &"gh".repeat(32),
        ] {
            let mut p = base();
            p.verification = VerificationTls::Empreinte(texte.to_owned());
            let e = erreur(p.verifier());
            assert!(
                matches!(e, ErreurConnexion::CertificatInvalide { .. }),
                "{texte:?} : {e:?}"
            );
        }
        // Casse libre et `:` permis.
        let mut p = base();
        p.verification = VerificationTls::Empreinte(vec!["AB"; 32].join(":"));
        assert!(p.verifier().is_ok());
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-3.1-MUST-1
    #[tokio::test]
    async fn n04_tls_invalide_refuse() {
        // Certificat expiré : refusé par les deux modes de vérification.
        let tls = FixtureTls::generer(&OptionsFixtureTls::expiree()).expect("fixture expirée");
        let sim = SimulateurGnmi::demarrer(config(&tls))
            .await
            .expect("simulateur");
        let b = Banc { sim, tls };
        for verification in [
            VerificationTls::Autorite(b.tls.autorite_pem.clone()),
            VerificationTls::Empreinte(b.tls.empreinte_sha256.clone()),
        ] {
            let e = erreur(ClientGnmi::connecter(params_vers(&b, verification.clone())).await);
            assert!(est_certificat_invalide(&e), "{verification:?} : {e:?}");
            assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
        }
        // Autorité non déclarée : une autre autorité, un autre certificat.
        let autre = FixtureTls::generer(&OptionsFixtureTls::par_defaut()).expect("autre fixture");
        let e = erreur(
            ClientGnmi::connecter(params_vers(
                &b,
                VerificationTls::Autorite(autre.autorite_pem),
            ))
            .await,
        );
        assert!(est_certificat_invalide(&e), "{e:?}");
        // Rien n'a été envoyé au simulateur : le refus précède l'authentification.
        assert!(b.sim.journal_requetes().is_empty());
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-3.1-MUST-1
    #[tokio::test]
    async fn n04b_certificat_pas_encore_valide_refuse() {
        let options = OptionsFixtureTls {
            jours_avant: -2,
            jours_apres: 30,
            ..OptionsFixtureTls::par_defaut()
        };
        let tls = FixtureTls::generer(&options).expect("fixture future");
        let sim = SimulateurGnmi::demarrer(config(&tls))
            .await
            .expect("simulateur");
        let b = Banc { sim, tls };
        for verification in [
            VerificationTls::Autorite(b.tls.autorite_pem.clone()),
            VerificationTls::Empreinte(b.tls.empreinte_sha256.clone()),
        ] {
            let e = erreur(ClientGnmi::connecter(params_vers(&b, verification.clone())).await);
            assert!(est_certificat_invalide(&e), "{verification:?} : {e:?}");
        }
        assert!(b.sim.journal_requetes().is_empty());
    }

    // exigence: gNMI-spec-3.1-MUST-3, gNMI-spec-3.1-MUST-1
    #[tokio::test]
    async fn n05_authentification_invalide() {
        let b = banc().await;
        let faux_mdp = "pas-le-bon-mdp-91c2";
        let mut mauvais_mot_de_passe = params(&b);
        mauvais_mot_de_passe.mot_de_passe = Some(Secret::nouveau(faux_mdp.to_owned()));
        let mut mauvais_nom = params(&b);
        mauvais_nom.utilisateur = "inconnu".to_owned();
        let mut sans_mot_de_passe = params(&b);
        sans_mot_de_passe.mot_de_passe = None;
        for p in [mauvais_mot_de_passe, mauvais_nom, sans_mot_de_passe] {
            let e = erreur(ClientGnmi::connecter(p).await);
            assert_eq!(operation(&e), "connexion", "{e:?}");
            assert!(
                matches!(e.cause(), ErreurConnexion::GnmiStatut { code: 16, .. }),
                "{e:?}"
            );
            assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
            for texte in [e.to_string(), format!("{e:?}")] {
                assert!(!texte.contains(faux_mdp), "{texte}");
                assert!(!texte.contains(MDP), "{texte}");
            }
        }
        // Le simulateur a refusé trois appels `Capabilities` non authentifiés.
        let journal = requetes(&b, RpcGnmi::Capabilities);
        assert_eq!(journal.len(), 3);
        assert!(journal.iter().all(|r| !r.authentifiee));
    }

    // exigence: BRIEF-SEC-1, BRIEF-SEC-5
    #[tokio::test]
    async fn n06_secrets_non_divulgues_dans_traces() {
        let _ = capture();
        let b = banc().await;
        let faux_mdp = "faux-mdp-unique-5d0e77";
        let faux_cle = "MIIEvgIBADANBgkq-fausse-cle-unique-b3c914";

        // Échec d'authentification puis session réussie avec lecture et écriture, traces ouvertes.
        let mut mauvais = params(&b);
        mauvais.mot_de_passe = Some(Secret::nouveau(faux_mdp.to_owned()));
        let e = erreur(ClientGnmi::connecter(mauvais.clone()).await);
        let mut client = connecter(&b).await.avec_schema(ctx());
        let _ = client
            .lire(&[oc(vec![el("systeme")])], TypeDonneesGnmi::Config)
            .await;
        let _ = client.appliquer(&plan_simple()).await;
        let _ = client.capacites().await;

        // Identité client : la clé privée n'apparaît dans aucun `Debug`.
        let mut avec_identite = params(&b);
        avec_identite.identite_client = Some(IdentiteClientTls {
            certificat_pem:
                "-----BEGIN CERTIFICATE-----\ncertificat-public\n-----END CERTIFICATE-----"
                    .to_owned(),
            // Pas de marqueur PEM : aucune clé privée, même factice, dans le dépôt (BRIEF-SEC-5).
            cle_privee_pem: Secret::nouveau(format!("cle-privee-factice\n{faux_cle}\n")),
        });

        let affichages = [
            e.to_string(),
            format!("{e:?}"),
            format!("{mauvais:?}"),
            format!("{:?}", params(&b)),
            format!("{avec_identite:?}"),
            format!("{:?}", avec_identite.identite_client),
            format!("{client:?}"),
        ];
        let toutes_les_traces = traces();
        for secret in [faux_mdp, MDP, faux_cle] {
            for affichage in &affichages {
                assert!(!affichage.contains(secret), "secret dans : {affichage}");
            }
            assert!(
                !toutes_les_traces.contains(secret),
                "un secret est apparu dans les traces"
            );
        }
        // Le mot de passe en métadonnées n'est jamais vu par l'observateur non plus.
        assert!(!e.to_string().is_empty());
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-3.1-MUST-1
    #[tokio::test]
    async fn n07_aucun_repli_en_clair() {
        // Un faux « équipement » qui parle en clair : il note ce que le client lui envoie.
        let ecouteur = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("écoute");
        let port = ecouteur.local_addr().expect("adresse").port();
        let recu = Arc::new(Mutex::new(Vec::<u8>::new()));
        let recu_tache = recu.clone();
        let tache = tokio::spawn(async move {
            if let Ok((mut socket, _)) = ecouteur.accept().await {
                let mut tampon = vec![0u8; 4096];
                let _ = tokio::time::timeout(Duration::from_secs(4), async {
                    loop {
                        match socket.read(&mut tampon).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if let Ok(mut v) = recu_tache.lock() {
                                    v.extend_from_slice(&tampon[..n]);
                                }
                            }
                        }
                    }
                })
                .await;
            }
        });
        let p = ParametresGnmi::nouveau(
            "eos-test",
            "127.0.0.1",
            "localhost",
            VerificationTls::Empreinte("ab".repeat(32)),
            "admin",
            Secret::nouveau(MDP.to_owned()),
        )
        .avec_port(port)
        .avec_delais(DelaisTransport {
            connexion: Duration::from_secs(2),
            reponse: Duration::from_secs(2),
        });
        let e = erreur(ClientGnmi::connecter(p).await);
        let _ = tache.await;
        let octets = recu.lock().map(|v| v.clone()).unwrap_or_default();
        // Le premier octet est une poignée de main TLS (0x16), jamais le préambule HTTP/2 en clair.
        assert!(octets.len() > 5, "le client n'a rien envoyé : {e:?}");
        assert_eq!(octets[0], 0x16);
        assert!(!octets.windows(3).any(|f| f == b"PRI"));
        assert!(!octets.windows(MDP.len()).any(|f| f == MDP.as_bytes()));
        assert!(!octets.windows(8).any(|f| f == b"username"));
        assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
    }

    // ================================================================== Capabilities

    // exigence: gNMI-spec-3.2-MUST-1, gNMI-spec-3.2.2-MUST-1
    #[tokio::test]
    async fn p01_capacites_recues() {
        let b = banc().await;
        let mut client = connecter(&b).await;
        let c = client.capacites().await.expect("Capabilities");
        assert_eq!(
            c,
            CapacitesGnmi {
                version_gnmi: "0.10.0".to_owned(),
                encodages: vec![EncodageGnmi::JsonIetf, EncodageGnmi::Json],
                modeles: vec![
                    ModeleGnmi {
                        nom: "t-reseau".to_owned(),
                        organisation: "exemple".to_owned(),
                        version: "1.0".to_owned(),
                    },
                    ModeleGnmi {
                        nom: "openconfig-interfaces".to_owned(),
                        organisation: "OpenConfig working group".to_owned(),
                        version: "2.4.3".to_owned(),
                    },
                ],
            }
        );
        assert_eq!(client.capacites_negociees(), &c);
        assert!(c.a_modele("openconfig-*"));
        assert!(!c.a_modele("openconfig-bgp"));
        // `capacites()` est une nouvelle demande : connexion + ce rappel = deux.
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Capabilities), 2);
    }

    // exigence: gNMI-spec-3.2-MUST-1, gNMI-spec-2.3.1-MUST-2
    #[tokio::test]
    async fn p02_encodage_json_ietf_absent() {
        let b =
            banc_avec(|c| c.encodages = vec![nos_testkit::sim_gnmi::EncodageControle::Json]).await;
        let e = erreur(ClientGnmi::connecter(params(&b)).await);
        assert_eq!(operation(&e), "connexion");
        match e.cause() {
            ErreurConnexion::FonctionNonSupportee { fonction, .. } => {
                assert_eq!(fonction, "encodage JSON_IETF");
            }
            autre => panic!("FonctionNonSupportee attendue, obtenu {autre:?}"),
        }
        assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
        // Rien d'autre que `Capabilities` n'a été demandé.
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Get), 0);
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Set), 0);
    }

    // ================================================================== conversions M2 <-> gNMI

    // exigence: gNMI-spec-2.2.2-MUST-1
    #[test]
    fn v01_conversion_chemins() {
        let c = ctx();
        let cas = [
            (
                "/t-reseau:interfaces/interface[name='eth0']/mtu",
                OrigineGnmi::Openconfig,
                "openconfig:/interfaces/interface[name=eth0]/mtu",
            ),
            (
                "/t-reseau:interfaces/interface[name='eth0']/mtu",
                OrigineGnmi::Native,
                "/interfaces/interface[name=eth0]/mtu",
            ),
            (
                "/t-reseau:interfaces/interface[name='eth0']/mtu",
                OrigineGnmi::Rfc7951,
                "rfc7951:/t-reseau:interfaces/interface[name=eth0]/mtu",
            ),
            (
                "/t-reseau:systeme/serveurs[.='ntp1']",
                OrigineGnmi::Openconfig,
                "openconfig:/systeme/serveurs[.=ntp1]",
            ),
            (
                "/t-reseau:vlan[nom='v20']",
                OrigineGnmi::Openconfig,
                "openconfig:/vlan[nom=v20]",
            ),
        ];
        for (texte, origine, attendu) in cas {
            let m2 = p(texte);
            let g = CheminGnmi::depuis_chemin_donnees(&m2, origine.clone()).expect("M2 vers gNMI");
            assert_eq!(g.to_string(), attendu);
            assert_eq!(g.origine, origine);
            // Aller-retour sans perte.
            let retour = g.vers_chemin_donnees(&c).expect("gNMI vers M2");
            assert_eq!(
                retour.to_string(),
                m2.to_string(),
                "aller-retour de {texte}"
            );
            // Le texte affiché s'analyse en le même chemin.
            assert_eq!(CheminGnmi::analyser(attendu, origine).expect("analyse"), g);
        }
        // Éléments : nom, clés ; entrée de liste de feuilles = clé spéciale `.`.
        let g = CheminGnmi::depuis_chemin_donnees(
            &p("/t-reseau:systeme/serveurs[.='ntp1']"),
            OrigineGnmi::Openconfig,
        )
        .expect("M2 vers gNMI");
        assert_eq!(g.elements, vec![el("systeme"), ek("serveurs", ".", "ntp1")]);
        // La racine.
        let racine = CheminGnmi::racine(OrigineGnmi::Native);
        assert_eq!(racine.to_string(), "/");
        assert_eq!(
            CheminGnmi::analyser("/", OrigineGnmi::Native).expect("racine"),
            racine
        );
    }

    // exigence: gNMI-spec-2.2.2-MUST-1
    #[test]
    fn v01b_valeur_de_cle_avec_caracteres_speciaux() {
        let c = ctx();
        let nom = "a/b]c\\d";
        let m2 = CheminDonnees::racine()
            .joindre(Etape::nouvelle(
                Some("t-reseau"),
                "interfaces",
                Predicat::Aucun,
            ))
            .joindre(Etape::nouvelle(
                Some("t-reseau"),
                "interface",
                Predicat::Cles(vec![("name".to_owned(), nom.to_owned())]),
            ));
        let g = CheminGnmi::depuis_chemin_donnees(&m2, OrigineGnmi::Native).expect("M2 vers gNMI");
        assert_eq!(
            g.elements[1].cles.get("name").map(String::as_str),
            Some(nom)
        );
        assert_eq!(g.to_string(), "/interfaces/interface[name=a\\/b\\]c\\\\d]");
        assert_eq!(
            CheminGnmi::analyser(&g.to_string(), OrigineGnmi::Native).expect("analyse"),
            g
        );
        assert_eq!(g.vers_chemin_donnees(&c).expect("gNMI vers M2"), m2);
    }

    // exigence: gNMI-spec-2.2.2-MUST-1, BRIEF-TEST-7
    #[test]
    fn v01c_chemin_refus_et_limites() {
        let c = ctx();
        let analyse = |texte: &str| CheminGnmi::analyser(texte, OrigineGnmi::Openconfig);
        // Formes refusées.
        for texte in [
            "interfaces/interface",
            "//interfaces",
            "/interfaces//interface",
            "/interfaces/interface[name=a][name=b]",
            "/interfaces/interface[name=a",
            "/interfaces/",
            "/[name=a]",
        ] {
            let e = erreur(analyse(texte));
            assert!(
                matches!(e, ErreurConnexion::CheminGnmiInvalide { .. }),
                "{texte:?} : {e:?}"
            );
        }
        // Limites : 64 éléments, nom de 256 octets, valeur de clé de 1 024 octets, texte de 4 096.
        let soixante_quatre = format!("/{}", vec!["a"; 64].join("/"));
        assert_eq!(
            analyse(&soixante_quatre)
                .expect("64 éléments")
                .elements
                .len(),
            64
        );
        let soixante_cinq = format!("/{}", vec!["a"; 65].join("/"));
        assert!(matches!(
            erreur(analyse(&soixante_cinq)),
            ErreurConnexion::CheminGnmiInvalide { .. }
        ));
        assert!(analyse(&format!("/{}", "n".repeat(256))).is_ok());
        assert!(matches!(
            erreur(analyse(&format!("/{}", "n".repeat(257)))),
            ErreurConnexion::CheminGnmiInvalide { .. }
        ));
        assert!(analyse(&format!("/a[k={}]", "v".repeat(1024))).is_ok());
        assert!(matches!(
            erreur(analyse(&format!("/a[k={}]", "v".repeat(1025)))),
            ErreurConnexion::CheminGnmiInvalide { .. }
        ));
        assert!(matches!(
            erreur(analyse(&format!("/{}", "n/".repeat(2100)))),
            ErreurConnexion::CheminGnmiInvalide { .. }
        ));
        // Joker : permis à l'analyse (lecture), refusé en M2.
        let joker = analyse("/interfaces/interface[name=*]/mtu").expect("joker de lecture");
        assert!(joker.a_joker());
        assert!(matches!(
            erreur(joker.vers_chemin_donnees(&c)),
            ErreurConnexion::CheminGnmiInvalide { .. }
        ));
        let sous_arbre = analyse("/interfaces/...").expect("joker ...");
        assert!(sous_arbre.a_joker());
        // Résolution : nœud inconnu, clé manquante.
        for texte in [
            "/inconnu",
            "/interfaces/interface/mtu",
            "/interfaces/interface[name=a]/zzz",
        ] {
            let g = analyse(texte).expect("analyse");
            let e = erreur(g.vers_chemin_donnees(&c));
            assert!(
                matches!(e, ErreurConnexion::CheminGnmiInvalide { .. }),
                "{texte} : {e:?}"
            );
        }
    }

    // exigence: gNMI-spec-2.3.1-MUST-1, gNMI-spec-2.3.1-MUST-2, RFC7951-6.8-MUST-1, RFC7951-6.10-MUST-1
    #[test]
    fn v02_encodage_valeurs_json_ietf() {
        let mut a = arbre();
        let eth0 = "/t-reseau:interfaces/interface[name='eth0']";
        txt(&mut a, &format!("{eth0}/description"), "coeur");
        txt(&mut a, &format!("{eth0}/mtu"), "1400");
        txt(&mut a, &format!("{eth0}/enabled"), "true");
        txt(&mut a, &format!("{eth0}/debit"), "18446744073709551615");
        txt(&mut a, &format!("{eth0}/delta"), "-5");
        txt(&mut a, &format!("{eth0}/poids"), "1.50");
        txt(&mut a, &format!("{eth0}/vitesse"), "100");
        a.creer(&p(&format!("{eth0}/boucle")))
            .expect("feuille empty");
        a.definir_feuille(
            &p(&format!("{eth0}/type")),
            Valeur::Identityref(Identite::nouvelle("t-types", "cuivre")),
        )
        .expect("identityref");
        fn enc(a: &ArbreDonnees, chemin: &str) -> ValeurGnmi {
            encoder_valeur_gnmi(a, &p(chemin), EncodageGnmi::JsonIetf).expect("encodage")
        }
        // 64 bits en chaîne (RFC 7951, 6.1), décimal en chaîne, autres entiers en nombre.
        assert_eq!(
            json_de!(&enc(&a, &format!("{eth0}/debit"))),
            jv!("\"18446744073709551615\"")
        );
        assert_eq!(json_de!(&enc(&a, &format!("{eth0}/delta"))), jv!("\"-5\""));
        assert_eq!(
            json_de!(&enc(&a, &format!("{eth0}/poids"))),
            jv!("\"1.50\"")
        );
        assert_eq!(json_de!(&enc(&a, &format!("{eth0}/mtu"))), jv!("1400"));
        assert_eq!(json_de!(&enc(&a, &format!("{eth0}/enabled"))), jv!("true"));
        // `empty` : `[null]`.
        assert_eq!(json_de!(&enc(&a, &format!("{eth0}/boucle"))), jv!("[null]"));
        // `identityref` d'un autre module : qualifié par le nom du module (RFC 7951, 6.8).
        assert_eq!(
            json_de!(&enc(&a, &format!("{eth0}/type"))),
            jv!("\"t-types:cuivre\"")
        );
        // `union` : selon le type retenu (RFC 7951, 6.10).
        assert_eq!(json_de!(&enc(&a, &format!("{eth0}/vitesse"))), jv!("100"));
        // Une feuille est une valeur nue ; une entrée de liste un objet.
        let entree = enc(&a, eth0);
        assert!(matches!(entree, ValeurGnmi::JsonIetf(_)));
        assert_eq!(
            json_de!(&entree),
            jv!(
                r#"{"name":"eth0","description":"coeur","mtu":1400,"enabled":true,
                    "type":"t-types:cuivre","debit":"18446744073709551615","delta":"-5",
                    "poids":"1.50","boucle":[null],"vitesse":100}"#
            )
        );
        // Aller-retour : le décodage rend le même arbre.
        let decode = decoder_valeur_gnmi(&ctx(), &p(eth0), &entree).expect("décodage");
        assert_eq!(decode, a);
        // `union` énumérée.
        txt(&mut a, &format!("{eth0}/vitesse"), "auto");
        assert_eq!(
            json_de!(&enc(&a, &format!("{eth0}/vitesse"))),
            jv!("\"auto\"")
        );
        // Chemin absent de l'arbre : erreur de données ; `JSON` n'est pas pris en charge en J5.
        let e = erreur(encoder_valeur_gnmi(
            &a,
            &p("/t-reseau:systeme/nom-hote"),
            EncodageGnmi::JsonIetf,
        ));
        assert!(matches!(e, ErreurConnexion::Donnees(_)), "{e:?}");
        let e = erreur(encoder_valeur_gnmi(&a, &p(eth0), EncodageGnmi::Json));
        assert!(
            matches!(e, ErreurConnexion::FonctionNonSupportee { .. }),
            "{e:?}"
        );
    }

    // exigence: gNMI-spec-2.3.1-MUST-1, gNMI-spec-2.2.3-MUST-1, gNMI-spec-2.2.3-MUST-2
    #[test]
    fn v02b_decodage_des_scalaires_et_formes() {
        let c = ctx();
        let eth0 = "/t-reseau:interfaces/interface[name='eth0']";
        let decode =
            |chemin: &str, valeur: ValeurGnmi| decoder_valeur_gnmi(&c, &p(chemin), &valeur);
        // Scalaires typés : convertis en JSON RFC 7951 avant le codec de M2.
        let a = decode(
            &format!("{eth0}/mtu"),
            ValeurGnmi::Scalaire(ScalaireGnmi::Entier(1400)),
        )
        .expect("entier");
        assert_eq!(
            valeur_de(&a, &format!("{eth0}/mtu")),
            Some(Valeur::Uint16(1400))
        );
        let a = decode(
            &format!("{eth0}/debit"),
            ValeurGnmi::Scalaire(ScalaireGnmi::EntierNonSigne(u64::MAX)),
        )
        .expect("entier non signé");
        assert_eq!(
            valeur_de(&a, &format!("{eth0}/debit")),
            Some(Valeur::Uint64(u64::MAX))
        );
        let a = decode(
            &format!("{eth0}/delta"),
            ValeurGnmi::Scalaire(ScalaireGnmi::Entier(-5)),
        )
        .expect("int64");
        assert_eq!(
            valeur_de(&a, &format!("{eth0}/delta")),
            Some(Valeur::Int64(-5))
        );
        let a = decode(
            &format!("{eth0}/description"),
            ValeurGnmi::Scalaire(ScalaireGnmi::Texte("coeur".to_owned())),
        )
        .expect("texte");
        assert_eq!(
            valeur_de(&a, &format!("{eth0}/description")),
            Some(Valeur::Chaine("coeur".to_owned()))
        );
        let a = decode(
            &format!("{eth0}/enabled"),
            ValeurGnmi::Scalaire(ScalaireGnmi::Booleen(true)),
        )
        .expect("booléen");
        assert_eq!(
            valeur_de(&a, &format!("{eth0}/enabled")),
            Some(Valeur::Booleen(true))
        );
        // Liste de feuilles : éléments scalaires.
        let a = decode(
            "/t-reseau:systeme/serveurs",
            ValeurGnmi::Tableau(vec![
                ScalaireGnmi::Texte("ntp1".to_owned()),
                ScalaireGnmi::Texte("ntp2".to_owned()),
            ]),
        )
        .expect("leaf-list");
        assert!(
            a.obtenir(&p("/t-reseau:systeme/serveurs[.='ntp1']"))
                .is_some()
        );
        assert!(
            a.obtenir(&p("/t-reseau:systeme/serveurs[.='ntp2']"))
                .is_some()
        );
        // Formes refusées : `JSON` (pas `JSON_IETF`), forme non supportée.
        for valeur in [
            ValeurGnmi::Json(b"1400".to_vec()),
            ValeurGnmi::NonSupportee("PROTO".to_owned()),
        ] {
            let e = erreur(decode(&format!("{eth0}/mtu"), valeur));
            assert!(
                matches!(e, ErreurConnexion::ReponseGnmiInvalide { .. }),
                "{e:?}"
            );
        }
    }

    // exigence: gNMI-spec-2.4.1-MUST-1
    #[test]
    fn v03_expansion_prefixe() {
        let prefixe = PrefixeGnmi {
            cible: None,
            chemin: oc(vec![el("interfaces"), ek("interface", "name", "eth0")]),
        };
        let relatif = |nom: &str| CheminGnmi {
            origine: OrigineGnmi::Native,
            elements: vec![el(nom)],
        };
        let n = NotificationGnmi {
            horodatage_ns: NS,
            prefixe,
            mises_a_jour: vec![
                MiseAJourGnmi {
                    chemin: relatif("mtu"),
                    valeur: ValeurGnmi::JsonIetf(b"1400".to_vec()),
                },
                MiseAJourGnmi {
                    chemin: relatif("description"),
                    valeur: ValeurGnmi::JsonIetf(b"\"coeur\"".to_vec()),
                },
            ],
            suppressions: Vec::new(),
        };
        let absolues = n.chemins_absolus().expect("préfixe et chemin");
        assert_eq!(absolues.len(), 2);
        assert_eq!(absolues[0].chemin, chemin_iface("eth0", Some("mtu")));
        assert_eq!(
            absolues[1].chemin,
            chemin_iface("eth0", Some("description"))
        );
        assert_eq!(absolues[0].valeur, ValeurGnmi::JsonIetf(b"1400".to_vec()));
        // Origine donnée à la fois par le préfixe et par le chemin : refus.
        let mut double = n.clone();
        double.mises_a_jour[0].chemin.origine = OrigineGnmi::Openconfig;
        let e = erreur(double.chemins_absolus());
        assert!(
            matches!(e, ErreurConnexion::ReponseGnmiInvalide { .. }),
            "{e:?}"
        );
        // Chemin cité deux fois : la dernière mise à jour l'emporte, ordre des dernières apparitions.
        let mut repete = n.clone();
        repete.mises_a_jour = vec![
            MiseAJourGnmi {
                chemin: relatif("mtu"),
                valeur: ValeurGnmi::JsonIetf(b"1".to_vec()),
            },
            MiseAJourGnmi {
                chemin: relatif("description"),
                valeur: ValeurGnmi::JsonIetf(b"\"d\"".to_vec()),
            },
            MiseAJourGnmi {
                chemin: relatif("mtu"),
                valeur: ValeurGnmi::JsonIetf(b"2".to_vec()),
            },
        ];
        let absolues = repete.chemins_absolus().expect("dernier gagnant");
        assert_eq!(absolues.len(), 2);
        assert_eq!(
            absolues[0].chemin,
            chemin_iface("eth0", Some("description"))
        );
        assert_eq!(absolues[1].chemin, chemin_iface("eth0", Some("mtu")));
        assert_eq!(absolues[1].valeur, ValeurGnmi::JsonIetf(b"2".to_vec()));
    }

    // exigence: gNMI-spec-2.4.1-MUST-1, gNMI-spec-3.3.2-MUST-1, BRIEF-TEST-7
    #[test]
    fn v03b_notifications_vers_arbre_tout_ou_rien() {
        let c = ctx();
        let avec_prefixe = NotificationGnmi {
            horodatage_ns: NS,
            prefixe: PrefixeGnmi {
                cible: None,
                chemin: oc(vec![el("interfaces"), ek("interface", "name", "eth0")]),
            },
            mises_a_jour: vec![
                MiseAJourGnmi {
                    chemin: CheminGnmi {
                        origine: OrigineGnmi::Native,
                        elements: vec![el("mtu")],
                    },
                    valeur: ValeurGnmi::JsonIetf(b"1400".to_vec()),
                },
                MiseAJourGnmi {
                    chemin: CheminGnmi {
                        origine: OrigineGnmi::Native,
                        elements: vec![el("mtu")],
                    },
                    valeur: ValeurGnmi::JsonIetf(b"1300".to_vec()),
                },
            ],
            // Une suppression dans un `Get` est ignorée.
            suppressions: vec![chemin_iface("eth9", None)],
        };
        let a =
            notifications_vers_arbre(&c, std::slice::from_ref(&avec_prefixe)).expect("assemblage");
        let mtu = "/t-reseau:interfaces/interface[name='eth0']/mtu";
        assert_eq!(valeur_de(&a, mtu), Some(Valeur::Uint16(1300)));
        assert!(
            a.obtenir(&p("/t-reseau:interfaces/interface[name='eth9']"))
                .is_none()
        );
        // Un nœud rendu dans deux notifications : la dernière valeur l'emporte.
        let seconde = NotificationGnmi {
            horodatage_ns: NS,
            mises_a_jour: vec![maj(chemin_iface("eth0", Some("mtu")), "1200")],
            ..NotificationGnmi::default()
        };
        let a = notifications_vers_arbre(&c, &[avec_prefixe.clone(), seconde]).expect("assemblage");
        assert_eq!(valeur_de(&a, mtu), Some(Valeur::Uint16(1200)));
        // Tout ou rien : une notification invalide (valeur hors plage) fait échouer l'ensemble.
        let invalide = NotificationGnmi {
            horodatage_ns: NS,
            mises_a_jour: vec![maj(chemin_iface("eth1", Some("mtu")), "99999")],
            ..NotificationGnmi::default()
        };
        let e = erreur(notifications_vers_arbre(&c, &[avec_prefixe, invalide]));
        assert!(
            matches!(e, ErreurConnexion::ReponseGnmiInvalide { .. }),
            "{e:?}"
        );
    }

    // exigence: gNMI-spec-2.2.2-MUST-1, gNMI-spec-2.7-MUST-2, BRIEF-SIG-1
    #[test]
    fn v04_origine_openconfig() {
        let mut e = edition();
        ajoute(
            &mut e,
            "/t-reseau:interfaces/interface[name='eth0']/mtu",
            None,
            Some(Valeur::Uint16(1400)),
        );
        ajoute(
            &mut e,
            "/t-reseau:vlan[nom='v21']",
            Some(GenreOperation::Effacement),
            None,
        );
        // Origine du profil : dans chaque chemin, sans préfixe.
        let plan =
            PlanSet::depuis_edition(&e, &OptionsProjection::nouvelles(OrigineGnmi::Openconfig))
                .expect("projection");
        assert_eq!(plan.cible, None);
        assert_eq!(plan.nombre_operations(), 2);
        let tous: Vec<&CheminGnmi> = plan
            .suppressions
            .iter()
            .chain(plan.remplacements.iter().map(|m| &m.chemin))
            .chain(plan.mises_a_jour.iter().map(|m| &m.chemin))
            .collect();
        assert!(tous.iter().all(|c| c.origine == OrigineGnmi::Openconfig));
        assert!(
            tous.iter()
                .all(|c| c.to_string().starts_with("openconfig:/"))
        );
        let octets =
            encoder_message_gnmi(&MessageGnmi::RequeteEcriture(plan.clone())).expect("encodage");
        let demande = decoder_demande_set(&octets).expect("décodage indépendant");
        assert!(
            demande
                .prefixe
                .as_ref()
                .is_none_or(|p| p.cible.is_none() && p.origine.is_none())
        );
        let chemins = demande
            .suppressions
            .iter()
            .chain(demande.mises_a_jour.iter().map(|m| &m.chemin));
        for chemin in chemins {
            assert_eq!(chemin.origine.as_deref(), Some("openconfig"));
        }
        // Avec `target` : l'origine passe dans le préfixe et dans aucun chemin (gNMI-spec-2.7-MUST-2).
        let mut options = OptionsProjection::nouvelles(OrigineGnmi::Openconfig);
        options.cible = Some("eos1".to_owned());
        let plan = PlanSet::depuis_edition(&e, &options).expect("projection avec cible");
        assert_eq!(plan.cible.as_deref(), Some("eos1"));
        assert!(
            plan.suppressions
                .iter()
                .all(|c| c.origine == OrigineGnmi::Openconfig)
        );
        let octets =
            encoder_message_gnmi(&MessageGnmi::RequeteEcriture(plan.clone())).expect("encodage");
        let demande = decoder_demande_set(&octets).expect("décodage indépendant");
        let prefixe = demande.prefixe.as_ref().expect("préfixe avec target");
        assert_eq!(prefixe.cible.as_deref(), Some("eos1"));
        assert_eq!(prefixe.origine.as_deref(), Some("openconfig"));
        let chemins = demande
            .suppressions
            .iter()
            .chain(demande.mises_a_jour.iter().map(|m| &m.chemin));
        for chemin in chemins {
            assert!(
                chemin.origine.as_deref().unwrap_or("").is_empty(),
                "{chemin}"
            );
        }
        // L'aller-retour par le décodeur du client redonne le même plan.
        assert_eq!(
            decoder_message_gnmi(&octets, GenreMessageGnmi::RequeteEcriture).expect("décodage"),
            MessageGnmi::RequeteEcriture(plan)
        );
    }

    // ================================================================== Get

    // exigence: gNMI-spec-3.3-MUST-1, gNMI-spec-3.3.1-MUST-2, gNMI-spec-3.3.2-MUST-1
    #[tokio::test]
    async fn r01_lecture_config_complete() {
        let b = banc().await;
        let mut client = connecter(&b).await.avec_schema(ctx());
        let chemins = [
            oc(vec![el("interfaces")]),
            oc(vec![el("systeme")]),
            oc(vec![el("vlan")]),
        ];
        let a = client
            .lire(&chemins, TypeDonneesGnmi::Config)
            .await
            .expect("Get");
        let eth0 = "/t-reseau:interfaces/interface[name='eth0']";
        let eth1 = "/t-reseau:interfaces/interface[name='eth1']";
        assert_eq!(
            valeur_de(&a, &format!("{eth0}/mtu")),
            Some(Valeur::Uint16(1500))
        );
        assert_eq!(
            valeur_de(&a, &format!("{eth0}/description")),
            Some(Valeur::Chaine("coeur".to_owned()))
        );
        assert_eq!(
            valeur_de(&a, &format!("{eth0}/enabled")),
            Some(Valeur::Booleen(true))
        );
        assert_eq!(
            valeur_de(&a, &format!("{eth0}/debit")),
            Some(Valeur::Uint64(1_000_000_000))
        );
        assert_eq!(
            valeur_de(&a, &format!("{eth1}/mtu")),
            Some(Valeur::Uint16(9000))
        );
        assert_eq!(
            valeur_de(&a, "/t-reseau:systeme/nom-hote"),
            Some(Valeur::Chaine("pe1".to_owned()))
        );
        assert!(
            a.obtenir(&p("/t-reseau:systeme/serveurs[.='ntp1']"))
                .is_some()
        );
        assert!(
            a.obtenir(&p("/t-reseau:systeme/serveurs[.='ntp2']"))
                .is_some()
        );
        assert_eq!(
            valeur_de(&a, "/t-reseau:vlan[nom='v20']/id"),
            Some(Valeur::Uint16(20))
        );
        // Un seul `GetRequest`, avec tous les chemins, l'encodage `JSON_IETF` et le type demandé.
        let gets = requetes(&b, RpcGnmi::Get);
        assert_eq!(gets.len(), 1);
        let demande = gets[0]
            .demande_get()
            .expect("décodage")
            .expect("un GetRequest");
        assert_eq!(demande.chemins.len(), 3);
        assert_eq!(demande.type_donnees, TypeDonneesControle::Config);
        assert_eq!(
            demande.encodage,
            nos_testkit::sim_gnmi::EncodageControle::JsonIetf
        );
        for chemin in &demande.chemins {
            assert_eq!(chemin.origine.as_deref(), Some("openconfig"));
        }
    }

    // exigence: gNMI-spec-3.3-MUST-1, gNMI-spec-2.4.1-MUST-1, gNMI-spec-3.3.2-MUST-1
    #[tokio::test]
    async fn r01b_notifications_brutes() {
        let b = banc().await;
        let mut client = connecter(&b).await;
        let chemin = oc(vec![el("systeme"), el("nom-hote")]);
        let notifications = client
            .lire_notifications(
                &[chemin.clone(), oc(vec![el("vlan")])],
                TypeDonneesGnmi::Config,
            )
            .await
            .expect("Get");
        // Une notification par chemin demandé, dans l'ordre.
        assert_eq!(notifications.len(), 2);
        assert_eq!(notifications[0].horodatage_ns, NS);
        let absolues = notifications[0].chemins_absolus().expect("chemins absolus");
        assert_eq!(absolues.len(), 1);
        assert_eq!(absolues[0].chemin, chemin);
        assert_eq!(json_de!(&absolues[0].valeur), jv!("\"pe1\""));
        let vlans = notifications[1].chemins_absolus().expect("chemins absolus");
        assert_eq!(vlans[0].chemin, oc(vec![el("vlan")]));
        assert_eq!(
            json_de!(&vlans[0].valeur),
            jv!(r#"[{"nom":"v20","id":20},{"nom":"v21","id":21}]"#)
        );
    }

    // exigence: gNMI-spec-3.3-MUST-1, BRIEF-SEC-1
    #[tokio::test]
    async fn r01c_lecture_refusee_avant_envoi() {
        let b = banc().await;
        // Pas de schéma joint.
        let mut sans_schema = connecter(&b).await;
        let e = erreur(
            sans_schema
                .lire(&[oc(vec![el("systeme")])], TypeDonneesGnmi::Config)
                .await,
        );
        assert!(
            matches!(e.cause(), ErreurConnexion::OperationRefusee { .. }),
            "{e:?}"
        );
        // Liste de chemins vide.
        let mut client = connecter(&b).await.avec_schema(ctx());
        let e = erreur(client.lire(&[], TypeDonneesGnmi::Config).await);
        assert!(
            matches!(e.cause(), ErreurConnexion::OperationRefusee { .. }),
            "{e:?}"
        );
        // Plus de chemins que `chemins_max`.
        let mut p = params(&b);
        p.limites.chemins_max = 3;
        let mut limite = ClientGnmi::connecter(p)
            .await
            .expect("connexion")
            .avec_schema(ctx());
        let quatre = vec![oc(vec![el("systeme")]); 4];
        let e = erreur(limite.lire(&quatre, TypeDonneesGnmi::Config).await);
        assert!(
            matches!(e.cause(), ErreurConnexion::OperationRefusee { .. }),
            "{e:?}"
        );
        assert_eq!(operation(&e), "get");
        // Aucun `Get` n'est parti.
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Get), 0);
        assert!(
            limite
                .lire(&quatre[..3], TypeDonneesGnmi::Config)
                .await
                .is_ok()
        );
    }

    // exigence: gNMI-spec-3.3-MUST-1, gNMI-spec-3.3.4-MUST-1, gNMI-spec-2.5-MUST-1
    #[tokio::test]
    async fn r02_chemin_inexistant() {
        let b = banc().await;
        let mut client = connecter(&b).await.avec_schema(ctx());
        let e = erreur(
            client
                .lire(&[oc(vec![el("n-existe-pas")])], TypeDonneesGnmi::Config)
                .await,
        );
        assert_eq!(operation(&e), "get");
        match e.cause() {
            ErreurConnexion::GnmiStatut { code, message, .. } => {
                assert_eq!(*code, 5);
                assert!(message.chars().count() <= 513);
            }
            autre => panic!("GnmiStatut attendue, obtenu {autre:?}"),
        }
        // Un refus définitif d'un `Get` ne ferme pas la session.
        assert!(client.est_utilisable());
        assert!(
            client
                .lire(&[oc(vec![el("systeme")])], TypeDonneesGnmi::Config)
                .await
                .is_ok()
        );
    }

    // exigence: gNMI-spec-2.3.1-MUST-1, BRIEF-TEST-7, gNMI-spec-3.3-MUST-1
    #[tokio::test]
    async fn r03_donnees_malformees_rejetees() {
        // Données que le simulateur sert telles quelles, mais que le schéma de M2 refuse.
        let invalides = [
            r#"{"interfaces":{"interface":[{"name":"eth0","mtu":99999}]}}"#,
            r#"{"interfaces":{"interface":[{"name":"eth0","inconnu":1}]}}"#,
            r#"{"interfaces":{"interface":[{"name":"eth0","mtu":"texte"}]}}"#,
            r#"{"interfaces":{"interface":[{"name":"eth0","debit":12}]}}"#,
        ];
        for json in invalides {
            let b = banc().await;
            b.sim
                .remplacer_donnees("openconfig", jv!(json))
                .expect("données hors bande");
            let mut client = connecter(&b).await.avec_schema(ctx());
            let e = erreur(
                client
                    .lire(&[oc(vec![el("interfaces")])], TypeDonneesGnmi::Config)
                    .await,
            );
            assert!(
                matches!(e.cause(), ErreurConnexion::ReponseGnmiInvalide { .. }),
                "{json} : {e:?}"
            );
        }
        // Charges corrompues rendues directement au décodeur : l'arbre local n'est pas touché.
        let c = ctx();
        let eth0 = p("/t-reseau:interfaces/interface[name='eth0']");
        for corrompu in [
            &b"{\"mtu\": "[..],
            &b"{\"mtu\": 1400}}"[..],
            &b"\xff\xfe"[..],
            &b""[..],
            &b"{\"mtu\": 1400, \"mtu\": 1500}"[..],
        ] {
            let e = erreur(decoder_valeur_gnmi(
                &c,
                &eth0,
                &ValeurGnmi::JsonIetf(corrompu.to_vec()),
            ));
            assert!(
                matches!(e, ErreurConnexion::ReponseGnmiInvalide { .. }),
                "{corrompu:?} : {e:?}"
            );
        }
        // Protobuf corrompu ou tronqué.
        for octets in [
            &[0x0a_u8, 0xff, 0xff, 0xff, 0xff, 0x0f][..],
            &[0x0a_u8, 0x05, 0x01][..],
            &[0xff_u8][..],
        ] {
            let e = erreur(decoder_message_gnmi(
                octets,
                GenreMessageGnmi::ReponseLecture,
            ));
            assert!(
                matches!(e, ErreurConnexion::ReponseGnmiInvalide { .. }),
                "{octets:?} : {e:?}"
            );
        }
    }

    // exigence: gNMI-spec-2.3.1-MUST-1, BRIEF-TEST-7, BRIEF-SEC-1
    #[test]
    fn r03b_limites_json_avant_allocation() {
        let c = ctx();
        let serveurs = p("/t-reseau:systeme/serveurs");
        // Profondeur : un JSON imbriqué sur 100 000 niveaux est refusé sans dépasser la pile.
        let profond = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        let e = erreur(decoder_valeur_gnmi(
            &c,
            &serveurs,
            &ValeurGnmi::JsonIetf(profond.into_bytes()),
        ));
        assert!(
            matches!(e, ErreurConnexion::ReponseGnmiInvalide { .. }),
            "{e:?}"
        );
        let profond_objet = format!("{}1{}", "{\"a\":".repeat(10_000), "}".repeat(10_000));
        let e = erreur(decoder_valeur_gnmi(
            &c,
            &p("/t-reseau:systeme"),
            &ValeurGnmi::JsonIetf(profond_objet.into_bytes()),
        ));
        assert!(
            matches!(e, ErreurConnexion::ReponseGnmiInvalide { .. }),
            "{e:?}"
        );
        // Nœuds : 1 000 elements distincts passent, plus d'un million sont refusés.
        let tableau = |n: usize| {
            let elements: Vec<String> = (0..n).map(|i| format!("\"s{i}\"")).collect();
            format!("[{}]", elements.join(","))
        };
        let ok = decoder_valeur_gnmi(
            &c,
            &serveurs,
            &ValeurGnmi::JsonIetf(tableau(1000).into_bytes()),
        )
        .expect("1 000 éléments");
        assert!(
            ok.obtenir(&p("/t-reseau:systeme/serveurs[.='s999']"))
                .is_some()
        );
        let e = erreur(decoder_valeur_gnmi(
            &c,
            &serveurs,
            &ValeurGnmi::JsonIetf(tableau(1_000_001).into_bytes()),
        ));
        assert!(
            matches!(e, ErreurConnexion::ReponseGnmiInvalide { .. }),
            "{e:?}"
        );
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-2.5-MUST-1
    #[tokio::test]
    async fn r04_message_recu_trop_gros_refuse() {
        let b = banc().await;
        let gros = format!(r#"{{"systeme":{{"nom-hote":"{}"}}}}"#, "x".repeat(20_000));
        b.sim
            .remplacer_donnees("openconfig", jv!(gros))
            .expect("données hors bande");
        let mut p = params(&b);
        p.limites.message_recu_max = 4096;
        let mut client = ClientGnmi::connecter(p)
            .await
            .expect("connexion")
            .avec_schema(ctx());
        let e = erreur(
            client
                .lire(&[oc(vec![el("systeme")])], TypeDonneesGnmi::Config)
                .await,
        );
        assert!(
            matches!(e.cause(), ErreurConnexion::ReponseGnmiInvalide { .. }),
            "{e:?}"
        );
    }

    // ================================================================== Set : projection

    // exigence: gNMI-spec-3.4-MUST-1, BRIEF-SIG-1, gNMI-spec-3.4.3-MUST-3, gNMI-spec-3.4-MUST-3
    #[tokio::test]
    async fn s01_projection_plan_set_request() {
        // Édition dans le désordre : mise à jour, remplacement, mise à jour, suppression.
        let mut e = edition();
        ajoute(
            &mut e,
            "/t-reseau:vlan[nom='v20']/description",
            None,
            Some(Valeur::Chaine("vingt".to_owned())),
        );
        ajoute(
            &mut e,
            "/t-reseau:systeme",
            Some(GenreOperation::Remplacement),
            None,
        );
        ajoute(
            &mut e,
            "/t-reseau:systeme/nom-hote",
            None,
            Some(Valeur::Chaine("pe2".to_owned())),
        );
        ajoute(
            &mut e,
            "/t-reseau:interfaces/interface[name='eth0']/mtu",
            None,
            Some(Valeur::Uint16(1400)),
        );
        ajoute(
            &mut e,
            "/t-reseau:vlan[nom='v21']",
            Some(GenreOperation::Effacement),
            None,
        );
        let plan =
            PlanSet::depuis_edition(&e, &OptionsProjection::nouvelles(OrigineGnmi::Openconfig))
                .expect("projection");

        // Ordre des opérations : suppressions, remplacements, mises à jour (dans l'ordre de l'édition).
        assert_eq!(plan.cible, None);
        assert_eq!(plan.suppressions, vec![oc(vec![ek("vlan", "nom", "v21")])]);
        assert_eq!(plan.remplacements.len(), 1);
        assert_eq!(plan.remplacements[0].chemin, oc(vec![el("systeme")]));
        assert_eq!(
            json_de!(&plan.remplacements[0].valeur),
            jv!(r#"{"nom-hote":"pe2"}"#)
        );
        assert_eq!(plan.mises_a_jour.len(), 2);
        assert_eq!(
            plan.mises_a_jour[0].chemin,
            oc(vec![ek("vlan", "nom", "v20"), el("description")])
        );
        assert_eq!(json_de!(&plan.mises_a_jour[0].valeur), jv!("\"vingt\""));
        assert_eq!(
            plan.mises_a_jour[1].chemin,
            chemin_iface("eth0", Some("mtu"))
        );
        assert_eq!(json_de!(&plan.mises_a_jour[1].valeur), jv!("1400"));
        // Le plan est déterministe.
        assert_eq!(
            plan,
            PlanSet::depuis_edition(&e, &OptionsProjection::nouvelles(OrigineGnmi::Openconfig))
                .expect("projection")
        );

        // Envoi : un seul `SetRequest`, dont les octets sont ceux du plan, observés des deux côtés.
        let b = banc().await;
        let capteur = Arc::new(Capteur::default());
        let mut client = connecter(&b).await.avec_observateur(capteur.clone());
        let resultat = client.appliquer(&plan).await.expect("Set");
        assert_eq!(resultat.operations.len(), 4);
        let genres: Vec<GenreOperationSet> = resultat.operations.iter().map(|o| o.genre).collect();
        assert_eq!(
            genres,
            vec![
                GenreOperationSet::Suppression,
                GenreOperationSet::Remplacement,
                GenreOperationSet::MiseAJour,
                GenreOperationSet::MiseAJour
            ]
        );
        assert_eq!(resultat.effet(), EffetEcriture::Modifie);
        assert!(resultat.horodatage_ns > 0);

        let sets = requetes(&b, RpcGnmi::Set);
        assert_eq!(sets.len(), 1, "un plan = exactement un SetRequest");
        let observes = capteur.envoyes_de(OperationGnmi::Set);
        assert_eq!(observes.len(), 1);
        assert_eq!(
            observes[0], sets[0].octets,
            "octets observés = octets reçus"
        );
        assert_eq!(
            decoder_message_gnmi(&sets[0].octets, GenreMessageGnmi::RequeteEcriture)
                .expect("décodage"),
            MessageGnmi::RequeteEcriture(plan.clone())
        );
        // Décodeur indépendant du testkit.
        let demande = sets[0]
            .demande_set()
            .expect("décodage")
            .expect("un SetRequest");
        assert_eq!(demande.suppressions.len(), 1);
        assert_eq!(demande.remplacements.len(), 1);
        assert_eq!(demande.mises_a_jour.len(), 2);
        // Plan affiché = plan envoyé : mêmes opérations, même ordre.
        let affiche = plan.decrire(None, &MasqueValeurs::par_defaut());
        let verbes_affiches: Vec<&str> = affiche
            .lines()
            .filter_map(|l| l.split(' ').next())
            .collect();
        let decrit = demande.decrire();
        let verbes_recus: Vec<&str> = decrit.lines().filter_map(|l| l.split(' ').next()).collect();
        assert_eq!(
            verbes_affiches,
            vec!["delete", "replace", "update", "update"]
        );
        assert_eq!(verbes_affiches, verbes_recus);
        // Effet sur l'équipement.
        let donnees = b.sim.donnees("openconfig").expect("données");
        assert_eq!(donnees["systeme"], jv!(r#"{"nom-hote":"pe2"}"#));
        assert_eq!(
            donnees["vlan"],
            jv!(r#"[{"nom":"v20","id":20,"description":"vingt"}]"#)
        );
        assert_eq!(donnees["interfaces"]["interface"][0]["mtu"], jv!("1400"));
    }

    // exigence: gNMI-spec-3.4-MUST-1, BRIEF-SIG-1
    #[test]
    fn s01b_projection_regles_de_forme() {
        let options = OptionsProjection::nouvelles(OrigineGnmi::Openconfig);
        // Entrée de liste créée : écrite entière, clés comprises, sans descendre.
        let mut e = edition();
        ajoute(
            &mut e,
            "/t-reseau:vlan[nom='v40']",
            Some(GenreOperation::Creation),
            None,
        );
        ajoute(
            &mut e,
            "/t-reseau:vlan[nom='v40']/description",
            None,
            Some(Valeur::Chaine("quarante".to_owned())),
        );
        let plan = PlanSet::depuis_edition(&e, &options).expect("création");
        assert!(plan.suppressions.is_empty() && plan.remplacements.is_empty());
        assert_eq!(plan.mises_a_jour.len(), 1);
        assert_eq!(
            plan.mises_a_jour[0].chemin,
            oc(vec![ek("vlan", "nom", "v40")])
        );
        assert_eq!(
            json_de!(&plan.mises_a_jour[0].valeur),
            jv!(r#"{"nom":"v40","description":"quarante"}"#)
        );
        // `Effacement` et `Retrait` : un `delete` du nœud, ses enfants sont ignorés.
        for operation in [GenreOperation::Effacement, GenreOperation::Retrait] {
            let mut e = edition();
            ajoute(&mut e, "/t-reseau:vlan[nom='v20']", Some(operation), None);
            ajoute(
                &mut e,
                "/t-reseau:vlan[nom='v20']/description",
                None,
                Some(Valeur::Chaine("x".to_owned())),
            );
            let plan = PlanSet::depuis_edition(&e, &options).expect("suppression");
            assert_eq!(plan.suppressions, vec![oc(vec![ek("vlan", "nom", "v20")])]);
            assert!(plan.remplacements.is_empty() && plan.mises_a_jour.is_empty());
        }
        // `Remplacement` : un `replace` du nœud avec tout son sous-arbre.
        let mut e = edition();
        ajoute(
            &mut e,
            "/t-reseau:systeme",
            Some(GenreOperation::Remplacement),
            None,
        );
        ajoute(
            &mut e,
            "/t-reseau:systeme/nom-hote",
            None,
            Some(Valeur::Chaine("pe2".to_owned())),
        );
        ajoute(
            &mut e,
            "/t-reseau:systeme/password",
            None,
            Some(Valeur::Chaine("x".to_owned())),
        );
        let plan = PlanSet::depuis_edition(&e, &options).expect("remplacement");
        assert_eq!(plan.remplacements.len(), 1);
        assert_eq!(
            json_de!(&plan.remplacements[0].valeur),
            jv!(r#"{"nom-hote":"pe2","password":"x"}"#)
        );
        // Fusion d'un conteneur à plusieurs enfants : écrit entier (pas de descente).
        let mut e = edition();
        ajoute(
            &mut e,
            "/t-reseau:systeme/nom-hote",
            None,
            Some(Valeur::Chaine("pe2".to_owned())),
        );
        ajoute(
            &mut e,
            "/t-reseau:systeme/password",
            None,
            Some(Valeur::Chaine("x".to_owned())),
        );
        let plan = PlanSet::depuis_edition(&e, &options).expect("fusion");
        assert_eq!(plan.mises_a_jour.len(), 1);
        assert_eq!(plan.mises_a_jour[0].chemin, oc(vec![el("systeme")]));
        // Fusion d'une feuille seule : descente jusqu'à la feuille, valeur nue.
        let mut e = edition();
        ajoute(
            &mut e,
            "/t-reseau:systeme/nom-hote",
            None,
            Some(Valeur::Chaine("pe2".to_owned())),
        );
        let plan = PlanSet::depuis_edition(&e, &options).expect("feuille");
        assert_eq!(
            plan.mises_a_jour[0].chemin,
            oc(vec![el("systeme"), el("nom-hote")])
        );
        assert_eq!(json_de!(&plan.mises_a_jour[0].valeur), jv!("\"pe2\""));
        // Une édition vide donne un plan vide.
        let vide = PlanSet::depuis_edition(&edition(), &options).expect("édition vide");
        assert!(vide.est_vide());
        assert_eq!(vide, PlanSet::default());
    }

    // exigence: gNMI-spec-3.4-MUST-1, BRIEF-SIG-1
    #[test]
    fn s01c_projection_refus() {
        let options = OptionsProjection::nouvelles(OrigineGnmi::Openconfig);
        // Un `replace` dont un descendant porte une autre opération : refusé, jamais réécrit en silence.
        let mut e = edition();
        ajoute(
            &mut e,
            "/t-reseau:systeme",
            Some(GenreOperation::Remplacement),
            None,
        );
        ajoute(
            &mut e,
            "/t-reseau:systeme/nom-hote",
            Some(GenreOperation::Effacement),
            None,
        );
        let err = erreur(PlanSet::depuis_edition(&e, &options));
        assert!(
            matches!(err, ErreurConnexion::OperationRefusee { .. }),
            "{err:?}"
        );
        // Insertion `ordered-by user` : sans équivalent gNMI.
        let mut e = edition();
        e.ajouter(
            &p("/t-reseau:systeme/ordres[.='x']"),
            None,
            Some(Valeur::Chaine("x".to_owned())),
            Some(Insertion {
                position: nos_data::arbre::Position::Premier,
            }),
        )
        .expect("édition avec insertion");
        let err = erreur(PlanSet::depuis_edition(&e, &options));
        match err {
            ErreurConnexion::FonctionNonSupportee { fonction, .. } => {
                assert_eq!(fonction, "insertion ordered-by user");
            }
            autre => panic!("FonctionNonSupportee attendue, obtenu {autre:?}"),
        }
        // Encodage autre que `JSON_IETF` : refusé.
        let mut e = edition();
        ajoute(
            &mut e,
            "/t-reseau:systeme/nom-hote",
            None,
            Some(Valeur::Chaine("x".to_owned())),
        );
        let mut json = OptionsProjection::nouvelles(OrigineGnmi::Openconfig);
        json.encodage = EncodageGnmi::Json;
        let err = erreur(PlanSet::depuis_edition(&e, &json));
        assert!(
            matches!(err, ErreurConnexion::FonctionNonSupportee { .. }),
            "{err:?}"
        );
    }

    // exigence: BRIEF-SIG-1, gNMI-spec-3.4.3-MUST-1
    #[tokio::test]
    async fn s02_difference_vide_aucun_envoi() {
        let e = PlanSet::depuis_edition(
            &edition(),
            &OptionsProjection::nouvelles(OrigineGnmi::Openconfig),
        )
        .expect("édition vide");
        assert!(e.est_vide());
        let b = banc().await;
        let capteur = Arc::new(Capteur::default());
        let mut client = connecter(&b).await.avec_observateur(capteur.clone());
        let avant = b.sim.donnees("openconfig");
        // Un plan vide, même avec une cible : rien ne part.
        for plan in [
            e,
            PlanSet {
                cible: Some("eos1".to_owned()),
                ..PlanSet::default()
            },
        ] {
            let r = client.appliquer(&plan).await.expect("plan vide");
            assert_eq!(r, nos_connect::gnmi::SetResultat::vide());
            assert!(r.operations.is_empty());
            assert_eq!(r.effet(), EffetEcriture::Inchange);
        }
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Set), 0);
        assert!(capteur.envoyes_de(OperationGnmi::Set).is_empty());
        assert_eq!(b.sim.donnees("openconfig"), avant);
        assert!(client.est_utilisable());
    }

    // ================================================================== Set : erreurs

    // exigence: gNMI-spec-3.4-MUST-1, gNMI-spec-2.5-MUST-1, gNMI-spec-3.4.3-MUST-1
    #[tokio::test]
    async fn s03_erreur_set_rollback_simule() {
        let b = banc_avec(|c| {
            c.schemas.insert("openconfig".to_owned(), schema_leger());
        })
        .await;
        let mut client = connecter(&b).await;
        let avant = b.sim.donnees("openconfig");
        // Première opération valide, seconde refusée (MTU hors plage) : rien n'est appliqué.
        let plan = PlanSet {
            mises_a_jour: vec![
                maj(chemin_iface("eth1", Some("description")), "\"nouveau\""),
                maj(chemin_iface("eth0", Some("mtu")), "99999"),
            ],
            ..PlanSet::default()
        };
        let e = erreur(client.appliquer(&plan).await);
        assert_eq!(operation(&e), "set");
        match e.cause() {
            ErreurConnexion::GnmiStatut {
                code,
                message,
                details,
            } => {
                assert_eq!(*code, 3, "code de l'opération fautive, pas ABORTED");
                assert!(message.chars().count() <= 513);
                // Le simulateur ne donne pas de détails : le client n'invente aucun rang.
                assert!(!details.contains("opération"), "{details}");
            }
            autre => panic!("GnmiStatut attendue, obtenu {autre:?}"),
        }
        assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
        assert_eq!(b.sim.donnees("openconfig"), avant, "état initial préservé");
        // Refus définitif : la session reste utilisable, une écriture valide passe ensuite.
        assert!(client.est_utilisable());
        let bon = PlanSet {
            mises_a_jour: vec![maj(
                chemin_iface("eth1", Some("description")),
                "\"nouveau\"",
            )],
            ..PlanSet::default()
        };
        assert!(client.appliquer(&bon).await.is_ok());
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Set), 2);
    }

    // exigence: gNMI-spec-3.4.7-MUST-2, gNMI-spec-3.4.7-MUST-3, gNMI-spec-2.5-MUST-1
    #[tokio::test]
    async fn s03b_operation_fautive_et_rang_quand_les_resultats_le_portent() {
        let b = banc_avec(|c| {
            c.schemas.insert("openconfig".to_owned(), schema_leger());
            c.particularites.details_set_precis = true;
        })
        .await;
        let mut client = connecter(&b).await;
        let avant = b.sim.donnees("openconfig");
        let plan = PlanSet {
            mises_a_jour: vec![
                maj(chemin_iface("eth1", Some("description")), "\"nouveau\""),
                maj(chemin_iface("eth0", Some("mtu")), "99999"),
            ],
            ..PlanSet::default()
        };
        let e = erreur(client.appliquer(&plan).await);
        match e.cause() {
            ErreurConnexion::GnmiStatut { code, details, .. } => {
                // La première opération porte ABORTED (10) : l'erreur est celle de la seconde.
                assert_eq!(*code, 3);
                assert!(details.contains("opération 2/2 : update"), "{details}");
            }
            autre => panic!("GnmiStatut attendue, obtenu {autre:?}"),
        }
        assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
        assert_eq!(b.sim.donnees("openconfig"), avant);
    }

    // exigence: gNMI-spec-3.4.3-MUST-1, gNMI-spec-2.5-MUST-1
    #[tokio::test]
    async fn s03c_effet_ecriture_par_code_grpc() {
        let b = banc().await;
        let plan = plan_simple();
        let mut essais: u64 = 0;
        for code in 1..=16 {
            b.sim.definir_pannes(vec![panne_set(EffetGnmi::Statut {
                code,
                message: "panne programmée".to_owned(),
            })]);
            let mut client = connecter(&b).await;
            let e = erreur(client.appliquer(&plan).await);
            essais += 1;
            match e.cause() {
                ErreurConnexion::GnmiStatut { code: recu, .. } => assert_eq!(*recu, code),
                autre => panic!("GnmiStatut {code} attendue, obtenu {autre:?}"),
            }
            let attendu = match code {
                3 | 5 | 6 | 7 | 9 | 10 | 11 | 12 | 16 => EffetEcriture::Inchange,
                _ => EffetEcriture::Incertain,
            };
            assert_eq!(e.effet_ecriture(), attendu, "code {code}");
            // UNKNOWN, DEADLINE_EXCEEDED, UNAVAILABLE : résultat incertain, session inutilisable.
            if matches!(code, 2 | 4 | 14) {
                assert!(!client.est_utilisable(), "code {code}");
                match e.cause() {
                    ErreurConnexion::GnmiStatut { details, .. } => {
                        assert!(details.contains("résultat incertain"), "{details}");
                    }
                    autre => panic!("GnmiStatut attendue, obtenu {autre:?}"),
                }
            }
            // Aucun nouvel essai, quel que soit le code.
            assert_eq!(b.sim.compteur_requetes(RpcGnmi::Set), essais, "code {code}");
        }
    }

    // exigence: gNMI-spec-3.4-MUST-1, gNMI-spec-3.4-MUST-3, BRIEF-SIG-1
    #[tokio::test]
    async fn s04_suppression_et_recreation_liste() {
        let b = banc().await;
        let mut client = connecter(&b).await;
        // Plan écrit à la main : mêmes chemins dans `delete` et `update`, ordre significatif.
        let plan = PlanSet {
            suppressions: vec![chemin_iface("eth0", None)],
            remplacements: vec![maj(oc(vec![el("systeme")]), r#"{"nom-hote":"pe9"}"#)],
            mises_a_jour: vec![
                maj(chemin_iface("eth0", None), r#"{"name":"eth0","mtu":1400}"#),
                maj(oc(vec![el("systeme"), el("nom-hote")]), "\"pe10\""),
            ],
            ..PlanSet::default()
        };
        let r = client.appliquer(&plan).await.expect("Set");
        let genres: Vec<GenreOperationSet> = r.operations.iter().map(|o| o.genre).collect();
        assert_eq!(
            genres,
            vec![
                GenreOperationSet::Suppression,
                GenreOperationSet::Remplacement,
                GenreOperationSet::MiseAJour,
                GenreOperationSet::MiseAJour
            ]
        );
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Set), 1);
        let donnees = b.sim.donnees("openconfig").expect("données");
        // `delete` avant `update` : eth0 recréée avec le seul MTU voulu, sans l'ancienne description.
        let liste = donnees["interfaces"]["interface"]
            .as_array()
            .expect("liste");
        assert_eq!(liste.len(), 2);
        let eth0 = liste
            .iter()
            .find(|i| i["name"] == "eth0")
            .expect("eth0 recréée");
        assert_eq!(*eth0, jv!(r#"{"name":"eth0","mtu":1400}"#));
        let eth1 = liste
            .iter()
            .find(|i| i["name"] == "eth1")
            .expect("eth1 intacte");
        assert_eq!(*eth1, jv!(r#"{"name":"eth1","mtu":9000}"#));
        // `replace` avant `update` : le remplacement a retiré les serveurs, la mise à jour a le dernier mot.
        assert_eq!(donnees["systeme"], jv!(r#"{"nom-hote":"pe10"}"#));
    }

    // exigence: BRIEF-SIG-1, gNMI-spec-3.4-MUST-1
    #[test]
    fn s05_plan_decrit_masque_secrets() {
        let secret = "s3cr3t-valeur-91";
        let plan = PlanSet {
            suppressions: vec![chemin_iface("eth1", None)],
            remplacements: vec![maj(oc(vec![el("vlan"), el("description")]), "\"visible\"")],
            mises_a_jour: vec![
                maj(oc(vec![el("systeme"), el("nom-hote")]), "\"pe1\""),
                maj(
                    oc(vec![el("systeme"), el("password")]),
                    &format!("\"{secret}\""),
                ),
                maj(
                    oc(vec![el("systeme"), el("snmp"), el("community")]),
                    &format!("\"{secret}\""),
                ),
            ],
            ..PlanSet::default()
        };
        let texte = plan.decrire(None, &MasqueValeurs::par_defaut());
        let lignes: Vec<&str> = texte.lines().collect();
        assert_eq!(lignes.len(), 5, "{texte}");
        // Une ligne par opération, dans l'ordre d'envoi.
        assert!(lignes[0].starts_with("delete "));
        assert!(lignes[1].starts_with("replace "));
        assert!(lignes[2..].iter().all(|l| l.starts_with("update ")));
        // Mots-clés par défaut : la valeur est masquée, le reste reste visible.
        assert!(!texte.contains(secret), "{texte}");
        assert!(lignes[3].contains("***") && lignes[4].contains("***"));
        assert!(texte.contains("pe1"));
        assert!(texte.contains("visible"));
        // Motifs de chemin du profil.
        let masque = MasqueValeurs::par_defaut().avec_motifs(&["/systeme/nom-hote".to_owned()]);
        let texte = plan.decrire(None, &masque);
        assert!(!texte.contains("pe1"), "{texte}");
        assert!(!texte.contains(secret));
        assert!(texte.contains("visible"));
        // Joker `*` dans un motif.
        let masque = MasqueValeurs::par_defaut().avec_motifs(&["/vlan/*".to_owned()]);
        assert!(!plan.decrire(None, &masque).contains("visible"));
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-3.4.3-MUST-1, BRIEF-SIG-1
    #[tokio::test]
    async fn s06_limites_et_refus_avant_envoi() {
        let b = banc().await;
        let mut client = connecter(&b).await;
        // Chemin à joker : refusé avant l'envoi.
        let joker = PlanSet {
            mises_a_jour: vec![maj(
                oc(vec![
                    el("interfaces"),
                    ek("interface", "name", "*"),
                    el("mtu"),
                ]),
                "1400",
            )],
            ..PlanSet::default()
        };
        let e = erreur(client.appliquer(&joker).await);
        assert!(
            matches!(
                e.cause(),
                ErreurConnexion::OperationRefusee { .. }
                    | ErreurConnexion::CheminGnmiInvalide { .. }
            ),
            "{e:?}"
        );
        assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
        // Plan plus gros que `message_envoye_max` : refusé avant l'envoi.
        let mut p = params(&b);
        p.limites.message_envoye_max = 300;
        let mut petit = ClientGnmi::connecter(p).await.expect("connexion");
        let gros = PlanSet {
            mises_a_jour: vec![maj(
                chemin_iface("eth1", Some("description")),
                &format!("\"{}\"", "x".repeat(1000)),
            )],
            ..PlanSet::default()
        };
        let e = erreur(petit.appliquer(&gros).await);
        assert!(
            !matches!(e.cause(), ErreurConnexion::GnmiStatut { .. }),
            "{e:?}"
        );
        assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
        // Aucun `Set` n'est parti.
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Set), 0);
    }
}
