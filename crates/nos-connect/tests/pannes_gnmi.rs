//! Scénarios de panne du client gNMI (WP510T) : équipement muet, coupure pendant un `Set`, délai,
//! résultat incertain, réponse de `Set` incohérente, absence de repli et de nouvel essai après une
//! écriture.
//!
//! Deux cibles : le simulateur gNMI du testkit (WP511, pannes programmées) et, pour les réponses que le
//! simulateur ne sait pas fabriquer (nombre de résultats faux, ordre faux, protobuf illisible, JSON
//! corrompu), un **faux serveur gNMI** écrit dans ce fichier avec `tonic` (codec brut, TLS de la
//! fixture du testkit) : il répond les octets que le test lui donne et note ce qu'il reçoit. Le
//! protobuf des réponses est écrit à la main (numéros de champ de `gnmi.proto`).
//!
//! Ces tests sont rouges tant que le client (WP510) et le simulateur (WP511) sont des squelettes.
//! Les marges de temps sont larges (machine chargée) ; les durées servent seulement à prouver qu'un
//! délai est respecté et que l'exécuteur n'est pas gelé.

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use nos_connect::erreurs::{EffetEcriture, ErreurConnexion};
    use nos_connect::gnmi::{
        CheminGnmi, ClientGnmi, ElementCheminGnmi, EncodageGnmi, MiseAJourGnmi, OrigineGnmi,
        ParametresGnmi, PlanSet, TypeDonneesGnmi, ValeurGnmi, VerificationTls,
    };
    use nos_connect::netconf_transport::{DelaisTransport, Secret};
    use nos_testkit::sim_comportements::Repetition;
    use nos_testkit::sim_gnmi::{
        AuthentificationGnmi, ConfigSimulateurGnmi, DeclencheurGnmi, EffetGnmi, FixtureTls,
        IdentifiantGnmi, OptionsFixtureTls, PanneGnmi, PoigneeSimulateurGnmi, RpcGnmi, SecretGnmi,
        SimulateurGnmi, ValeurControle,
    };
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
    use prost::bytes::{Buf, BufMut};
    use tonic::body::Body as CorpsTonic;
    use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
    use tonic::codegen::{BoxFuture, Context, Poll, Service, http};
    use tonic::server::{Grpc, NamedService, UnaryService};
    use tonic::transport::{Identity, Server, ServerTlsConfig};
    use tonic::{Request, Response, Status};

    const MDP: &str = "mdp-de-test-7f3a91";
    const YANG_RESEAU: &str = r#"
module t-reseau {
  yang-version 1.1; namespace "urn:nos:test:reseau"; prefix tr;
  container systeme {
    leaf nom-hote { type string; }
  }
  list vlan {
    key nom;
    leaf nom { type string; }
    leaf description { type string; }
  }
}
"#;

    macro_rules! jv {
        ($texte:expr) => {
            ValeurControle::JsonIetf($texte.as_bytes().to_vec())
                .vers_json()
                .expect("JSON de test valide")
        };
    }

    fn ctx() -> Arc<ContexteYang> {
        static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
        CTX.get_or_init(|| {
            let c = ConstructeurContexte::nouveau()
                .ajouter_module_texte(YANG_RESEAU, FormatSource::Yang)
                .expect("module t-reseau")
                .compiler()
                .expect("compilation");
            Arc::new(c)
        })
        .clone()
    }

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

    fn el(nom: &str) -> ElementCheminGnmi {
        ElementCheminGnmi::nouveau(nom)
    }

    fn oc(elements: Vec<ElementCheminGnmi>) -> CheminGnmi {
        CheminGnmi {
            origine: OrigineGnmi::Openconfig,
            elements,
        }
    }

    fn maj(chemin: CheminGnmi, json: &str) -> MiseAJourGnmi {
        MiseAJourGnmi {
            chemin,
            valeur: ValeurGnmi::JsonIetf(json.as_bytes().to_vec()),
        }
    }

    fn chemin_vlan(nom: &str) -> CheminGnmi {
        oc(vec![
            ElementCheminGnmi::nouveau("vlan").avec_cle("nom", nom),
        ])
    }

    /// Plan simple : une mise à jour.
    fn plan_simple() -> PlanSet {
        PlanSet {
            mises_a_jour: vec![maj(oc(vec![el("systeme"), el("nom-hote")]), "\"pe2\"")],
            ..PlanSet::default()
        }
    }

    /// Plan à deux opérations : une suppression puis une mise à jour.
    fn plan_deux() -> PlanSet {
        PlanSet {
            suppressions: vec![chemin_vlan("v21")],
            mises_a_jour: vec![maj(oc(vec![el("systeme"), el("nom-hote")]), "\"pe2\"")],
            ..PlanSet::default()
        }
    }

    struct Banc {
        sim: PoigneeSimulateurGnmi,
        tls: FixtureTls,
    }

    async fn banc() -> Banc {
        let tls = FixtureTls::generer(&OptionsFixtureTls::par_defaut()).expect("fixture TLS");
        let mut c = ConfigSimulateurGnmi::nouvelle("sim-test", tls.identite_serveur());
        c.authentification = AuthentificationGnmi::Identifiants(vec![IdentifiantGnmi {
            utilisateur: "admin".to_owned(),
            mot_de_passe: SecretGnmi::nouveau(MDP),
        }]);
        c.horodatage_fixe_ns = Some(1_700_000_000_000_000_000);
        c.donnees_initiales.insert(
            "openconfig".to_owned(),
            jv!(r#"{"systeme":{"nom-hote":"pe1"},"vlan":[{"nom":"v20"},{"nom":"v21"}]}"#),
        );
        let sim = SimulateurGnmi::demarrer(c).await.expect("simulateur");
        Banc { sim, tls }
    }

    fn params_port(tls: &FixtureTls, port: u16, delais: DelaisTransport) -> ParametresGnmi {
        ParametresGnmi::nouveau(
            "eos-test",
            "127.0.0.1",
            "localhost",
            VerificationTls::Autorite(tls.autorite_pem.clone()),
            "admin",
            Secret::nouveau(MDP.to_owned()),
        )
        .avec_port(port)
        .avec_delais(delais)
    }

    fn delais(connexion: u64, reponse: u64) -> DelaisTransport {
        DelaisTransport {
            connexion: Duration::from_secs(connexion),
            reponse: Duration::from_secs(reponse),
        }
    }

    fn params(b: &Banc, d: DelaisTransport) -> ParametresGnmi {
        params_port(&b.tls, b.sim.adresse().port(), d)
    }

    fn panne(rpc: RpcGnmi, effet: EffetGnmi, repetition: Repetition) -> PanneGnmi {
        PanneGnmi {
            declencheur: DeclencheurGnmi::Rpc(rpc),
            effet,
            repetition,
        }
    }

    // ------------------------------------------------------------------ faux serveur gNMI

    fn varint(mut v: u64) -> Vec<u8> {
        let mut sortie = Vec::new();
        loop {
            let octet = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                sortie.push(octet);
                return sortie;
            }
            sortie.push(octet | 0x80);
        }
    }

    fn champ_len(numero: u32, contenu: &[u8]) -> Vec<u8> {
        let mut sortie = varint(u64::from(numero) << 3 | 2);
        sortie.extend(varint(contenu.len() as u64));
        sortie.extend_from_slice(contenu);
        sortie
    }

    fn champ_var(numero: u32, valeur: u64) -> Vec<u8> {
        let mut sortie = varint(u64::from(numero) << 3);
        sortie.extend(varint(valeur));
        sortie
    }

    /// `Path` avec un seul élément `nom` (`elem` = champ 3, `PathElem.name` = champ 1).
    fn path(nom: &str) -> Vec<u8> {
        champ_len(3, &champ_len(1, nom.as_bytes()))
    }

    /// `SetResponse` avec un `UpdateResult` par opération (`op` : 1 delete, 2 replace, 3 update).
    fn reponse_set(operations: &[u64]) -> Vec<u8> {
        let mut sortie = Vec::new();
        for (i, op) in operations.iter().enumerate() {
            let mut resultat = champ_len(2, &path(&format!("n{i}")));
            resultat.extend(champ_var(4, *op));
            sortie.extend(champ_len(2, &resultat));
        }
        sortie.extend(champ_var(4, 1_700_000_000_000_000_000));
        sortie
    }

    /// `CapabilityResponse` : version 0.10.0, encodage `JSON_IETF` (4).
    fn reponse_capacites() -> Vec<u8> {
        let mut sortie = champ_len(3, b"0.10.0");
        sortie.extend(champ_len(2, &[4]));
        sortie
    }

    /// `GetResponse` d'une notification : `/systeme` en `json_ietf_val`.
    fn reponse_get(json: &[u8]) -> Vec<u8> {
        let mut prefixe = champ_len(2, b"openconfig");
        prefixe.extend(path("x")[..0].iter());
        let valeur_typee = champ_len(11, json);
        let mut mise_a_jour = champ_len(1, &path("systeme"));
        mise_a_jour.extend(champ_len(3, &valeur_typee));
        let mut notification = champ_var(1, 1_700_000_000_000_000_000);
        notification.extend(champ_len(2, &prefixe));
        notification.extend(champ_len(4, &mise_a_jour));
        champ_len(1, &notification)
    }

    struct CodecBrut;
    struct EncodeurBrut;
    struct DecodeurBrut;

    impl Codec for CodecBrut {
        type Encode = Vec<u8>;
        type Decode = Vec<u8>;
        type Encoder = EncodeurBrut;
        type Decoder = DecodeurBrut;

        fn encoder(&mut self) -> EncodeurBrut {
            EncodeurBrut
        }

        fn decoder(&mut self) -> DecodeurBrut {
            DecodeurBrut
        }
    }

    impl Encoder for EncodeurBrut {
        type Item = Vec<u8>;
        type Error = Status;

        fn encode(&mut self, item: Vec<u8>, dst: &mut EncodeBuf<'_>) -> Result<(), Status> {
            dst.put_slice(&item);
            Ok(())
        }
    }

    impl Decoder for DecodeurBrut {
        type Item = Vec<u8>;
        type Error = Status;

        fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Vec<u8>>, Status> {
            let mut octets = vec![0u8; src.remaining()];
            src.copy_to_slice(&mut octets);
            Ok(Some(octets))
        }
    }

    #[derive(Default)]
    struct EtatFaux {
        reponse_set: Mutex<Vec<u8>>,
        reponse_get: Mutex<Vec<u8>>,
        sets_recus: Mutex<Vec<Vec<u8>>>,
    }

    struct Repondeur {
        etat: Arc<EtatFaux>,
        methode: String,
    }

    impl UnaryService<Vec<u8>> for Repondeur {
        type Response = Vec<u8>;
        type Future =
            Pin<Box<dyn std::future::Future<Output = Result<Response<Vec<u8>>, Status>> + Send>>;

        fn call(&mut self, requete: Request<Vec<u8>>) -> Self::Future {
            let etat = self.etat.clone();
            let methode = self.methode.clone();
            let corps = requete.into_inner();
            Box::pin(async move {
                match methode.as_str() {
                    "Capabilities" => Ok(Response::new(reponse_capacites())),
                    "Set" => {
                        if let Ok(mut v) = etat.sets_recus.lock() {
                            v.push(corps);
                        }
                        let rep = etat
                            .reponse_set
                            .lock()
                            .map(|r| r.clone())
                            .unwrap_or_default();
                        Ok(Response::new(rep))
                    }
                    "Get" => {
                        let rep = etat
                            .reponse_get
                            .lock()
                            .map(|r| r.clone())
                            .unwrap_or_default();
                        Ok(Response::new(rep))
                    }
                    _ => Err(Status::unimplemented("non géré par le faux serveur")),
                }
            })
        }
    }

    #[derive(Clone)]
    struct FauxGnmi {
        etat: Arc<EtatFaux>,
    }

    impl NamedService for FauxGnmi {
        const NAME: &'static str = "gnmi.gNMI";
    }

    impl Service<http::Request<CorpsTonic>> for FauxGnmi {
        type Response = http::Response<CorpsTonic>;
        type Error = std::convert::Infallible;
        type Future = BoxFuture<Self::Response, Self::Error>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, requete: http::Request<CorpsTonic>) -> Self::Future {
            let etat = self.etat.clone();
            Box::pin(async move {
                let methode = requete
                    .uri()
                    .path()
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                let mut grpc = Grpc::new(CodecBrut);
                Ok(grpc.unary(Repondeur { etat, methode }, requete).await)
            })
        }
    }

    struct Faux {
        port: u16,
        tls: FixtureTls,
        etat: Arc<EtatFaux>,
        _arret: tokio::sync::oneshot::Sender<()>,
    }

    async fn faux_serveur() -> Faux {
        let tls = FixtureTls::generer(&OptionsFixtureTls::par_defaut()).expect("fixture TLS");
        let reserve = std::net::TcpListener::bind("127.0.0.1:0").expect("port libre");
        let port = reserve.local_addr().expect("adresse").port();
        drop(reserve);
        let etat = Arc::new(EtatFaux::default());
        let identite = Identity::from_pem(&tls.certificat_pem, tls.cle_privee_pem.valeur());
        let serveur = Server::builder()
            .tls_config(ServerTlsConfig::new().identity(identite))
            .expect("configuration TLS du faux serveur")
            .add_service(FauxGnmi { etat: etat.clone() });
        let (arret, attente) = tokio::sync::oneshot::channel::<()>();
        let adresse = SocketAddr::from(([127, 0, 0, 1], port));
        tokio::spawn(async move {
            let _ = serveur
                .serve_with_shutdown(adresse, async {
                    let _ = attente.await;
                })
                .await;
        });
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(adresse).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Faux {
            port,
            tls,
            etat,
            _arret: arret,
        }
    }

    async fn client_faux(f: &Faux) -> ClientGnmi {
        ClientGnmi::connecter(params_port(&f.tls, f.port, delais(10, 20)))
            .await
            .expect("connexion au faux serveur")
    }

    // ================================================================== simulateur

    // exigence: BRIEF-TEST-6, gNMI-spec-3.3-MUST-1
    #[tokio::test]
    async fn f01_panne_equipement_muet() {
        let b = banc().await;
        let mut client = ClientGnmi::connecter(params(&b, delais(10, 1)))
            .await
            .expect("connexion")
            .avec_schema(ctx());
        b.sim.definir_pannes(vec![panne(
            RpcGnmi::Get,
            EffetGnmi::Muet,
            Repetition::Toujours,
        )]);
        // Un battement tourne pendant l'attente : l'exécuteur n'est pas gelé.
        let battements = Arc::new(AtomicU64::new(0));
        let b2 = battements.clone();
        let tic = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(20)).await;
                b2.fetch_add(1, Ordering::SeqCst);
            }
        });
        let debut = Instant::now();
        let resultat = client
            .lire(&[oc(vec![el("systeme")])], TypeDonneesGnmi::Config)
            .await;
        let ecoule = debut.elapsed();
        tic.abort();
        let e = erreur(resultat);
        assert_eq!(operation(&e), "get", "{e:?}");
        match e.cause() {
            ErreurConnexion::DelaiDepasse { operation, .. } => assert_eq!(operation, "get"),
            autre => panic!("DelaiDepasse attendue, obtenu {autre:?}"),
        }
        // Le délai configuré (1 s) est respecté : ni tout de suite, ni jamais.
        assert!(ecoule >= Duration::from_millis(800), "{ecoule:?}");
        assert!(ecoule < Duration::from_secs(15), "{ecoule:?}");
        assert!(battements.load(Ordering::SeqCst) >= 10, "exécuteur gelé");
        // Une lecture n'écrit rien.
        assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
    }

    // exigence: BRIEF-TEST-6, gNMI-spec-3.2-MUST-1
    #[tokio::test]
    async fn f01b_equipement_muet_des_la_connexion() {
        let b = banc().await;
        b.sim.definir_pannes(vec![panne(
            RpcGnmi::Capabilities,
            EffetGnmi::Muet,
            Repetition::Toujours,
        )]);
        let debut = Instant::now();
        let e = erreur(ClientGnmi::connecter(params(&b, delais(1, 20))).await);
        let ecoule = debut.elapsed();
        assert_eq!(operation(&e), "connexion", "{e:?}");
        assert!(
            matches!(e.cause(), ErreurConnexion::DelaiDepasse { .. }),
            "{e:?}"
        );
        assert!(ecoule >= Duration::from_millis(800), "{ecoule:?}");
        assert!(ecoule < Duration::from_secs(15), "{ecoule:?}");
        assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
    }

    // exigence: BRIEF-TEST-6, gNMI-spec-3.4.3-MUST-1
    #[tokio::test]
    async fn f02_coupure_reseau_pendant_set() {
        let b = banc().await;
        let mut client = ClientGnmi::connecter(params(&b, delais(10, 20)))
            .await
            .expect("connexion");
        // Le simulateur applique la transaction, puis coupe avant la réponse.
        b.sim.definir_pannes(vec![panne(
            RpcGnmi::Set,
            EffetGnmi::CouperApresApplication,
            Repetition::UneFois,
        )]);
        let e = erreur(client.appliquer(&plan_simple()).await);
        assert_eq!(operation(&e), "set", "{e:?}");
        match e.cause() {
            ErreurConnexion::GnmiStatut { details, .. } => {
                assert!(details.contains("résultat incertain"), "{details}");
            }
            autre => panic!("GnmiStatut attendue, obtenu {autre:?}"),
        }
        assert_eq!(e.effet_ecriture(), EffetEcriture::Incertain);
        assert!(!client.est_utilisable());
        // Le changement a bel et bien eu lieu : le résultat était à relire, pas à rejouer.
        let donnees = b.sim.donnees("openconfig").expect("données");
        assert_eq!(donnees["systeme"]["nom-hote"], "pe2");
        // Aucun nouvel essai : un seul `Set`, et tout appel ultérieur est refusé sans rien envoyer.
        let suivant = erreur(client.appliquer(&plan_simple()).await);
        assert!(
            matches!(suivant.cause(), ErreurConnexion::SessionFermee),
            "{suivant:?}"
        );
        let lecture = erreur(
            client
                .lire(&[oc(vec![el("systeme")])], TypeDonneesGnmi::Config)
                .await,
        );
        assert!(
            matches!(lecture.cause(), ErreurConnexion::SessionFermee),
            "{lecture:?}"
        );
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Set), 1);
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Get), 0);
        // Une session inutilisable se ferme sans erreur.
        assert!(client.fermer().await.is_ok());
    }

    // exigence: BRIEF-TEST-6, gNMI-spec-3.4.3-MUST-1
    #[tokio::test]
    async fn f03_delai_pendant_set_est_incertain() {
        let b = banc().await;
        let mut client = ClientGnmi::connecter(params(&b, delais(10, 1)))
            .await
            .expect("connexion");
        b.sim.definir_pannes(vec![panne(
            RpcGnmi::Set,
            EffetGnmi::Muet,
            Repetition::Toujours,
        )]);
        let debut = Instant::now();
        let e = erreur(client.appliquer(&plan_simple()).await);
        let ecoule = debut.elapsed();
        assert_eq!(operation(&e), "set", "{e:?}");
        match e.cause() {
            ErreurConnexion::DelaiDepasse { operation, .. } => assert_eq!(operation, "set"),
            autre => panic!("DelaiDepasse attendue, obtenu {autre:?}"),
        }
        assert!(ecoule >= Duration::from_millis(800), "{ecoule:?}");
        assert!(ecoule < Duration::from_secs(15), "{ecoule:?}");
        // La requête est partie sans réponse : incertain, session inutilisable, aucun nouvel essai.
        assert_eq!(e.effet_ecriture(), EffetEcriture::Incertain);
        assert!(!client.est_utilisable());
        let suivant = erreur(client.appliquer(&plan_simple()).await);
        assert!(
            matches!(suivant.cause(), ErreurConnexion::SessionFermee),
            "{suivant:?}"
        );
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Set), 1);
    }

    // exigence: BRIEF-TEST-6, gNMI-spec-3.4.3-MUST-1
    #[tokio::test]
    async fn f04_refus_apres_application_ne_ment_pas_au_client() {
        let b = banc().await;
        let mut client = ClientGnmi::connecter(params(&b, delais(10, 20)))
            .await
            .expect("connexion");
        // Mensonge volontaire du simulateur : « INVALID_ARGUMENT » alors que tout est appliqué.
        b.sim.definir_pannes(vec![panne(
            RpcGnmi::Set,
            EffetGnmi::StatutApresApplication {
                code: 3,
                message: "refusé".to_owned(),
            },
            Repetition::UneFois,
        )]);
        let e = erreur(client.appliquer(&plan_simple()).await);
        // Le client rend le code reçu, tel quel ; la table du contrat dit « inchangé » pour le code 3.
        assert!(
            matches!(e.cause(), ErreurConnexion::GnmiStatut { code: 3, .. }),
            "{e:?}"
        );
        assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
        // C'est pourquoi M4 relit l'équipement : ici la configuration a changé malgré le refus.
        let donnees = b.sim.donnees("openconfig").expect("données");
        assert_eq!(donnees["systeme"]["nom-hote"], "pe2");
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Set), 1);
    }

    // exigence: BRIEF-TEST-6, gNMI-spec-2.5-MUST-1
    #[tokio::test]
    async fn f05_refus_definitif_garde_la_session() {
        let b = banc().await;
        let mut client = ClientGnmi::connecter(params(&b, delais(10, 20)))
            .await
            .expect("connexion");
        b.sim.definir_pannes(vec![panne(
            RpcGnmi::Set,
            EffetGnmi::Statut {
                code: 7,
                message: "interdit".to_owned(),
            },
            Repetition::UneFois,
        )]);
        let e = erreur(client.appliquer(&plan_simple()).await);
        assert!(
            matches!(e.cause(), ErreurConnexion::GnmiStatut { code: 7, .. }),
            "{e:?}"
        );
        assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
        assert!(client.est_utilisable());
        // La panne est épuisée : l'écriture suivante réussit sur la même session.
        assert!(client.appliquer(&plan_simple()).await.is_ok());
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Set), 2);
    }

    // exigence: BRIEF-TEST-6, BRIEF-SEC-1
    #[tokio::test]
    async fn f06_equipement_injoignable_et_connexion_refusee() {
        // Port fermé : le simulateur arrêté ne répond plus.
        let b = banc().await;
        let tls = b.tls.clone();
        let port = b.sim.adresse().port();
        b.sim.arreter().await;
        let e = erreur(ClientGnmi::connecter(params_port(&tls, port, delais(5, 5))).await);
        assert_eq!(operation(&e), "connexion", "{e:?}");
        assert!(matches!(e.cause(), ErreurConnexion::Reseau { .. }), "{e:?}");
        assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
        // Connexion TCP fermée avant la poignée de main TLS : erreur réseau, jamais un certificat refusé
        // ni une connexion en clair.
        let b = banc().await;
        b.sim.definir_pannes(vec![PanneGnmi {
            declencheur: DeclencheurGnmi::Toujours,
            effet: EffetGnmi::RefuserConnexion,
            repetition: Repetition::Toujours,
        }]);
        let e = erreur(ClientGnmi::connecter(params(&b, delais(5, 5))).await);
        assert!(
            matches!(
                e.cause(),
                ErreurConnexion::Reseau { .. } | ErreurConnexion::DelaiDepasse { .. }
            ),
            "{e:?}"
        );
    }

    // exigence: BRIEF-TEST-6, gNMI-spec-3.3-MUST-1
    #[tokio::test]
    async fn f07_coupure_pendant_get() {
        let b = banc().await;
        let mut client = ClientGnmi::connecter(params(&b, delais(10, 5)))
            .await
            .expect("connexion")
            .avec_schema(ctx());
        b.sim.definir_pannes(vec![panne(
            RpcGnmi::Get,
            EffetGnmi::CouperConnexion,
            Repetition::UneFois,
        )]);
        let e = erreur(
            client
                .lire(&[oc(vec![el("systeme")])], TypeDonneesGnmi::Config)
                .await,
        );
        assert_eq!(operation(&e), "get", "{e:?}");
        // Pas de repli en clair, pas de panique : une erreur typée, une lecture n'écrit rien.
        assert!(
            !matches!(e.cause(), ErreurConnexion::CertificatInvalide { .. }),
            "{e:?}"
        );
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Set), 0);
    }

    // exigence: BRIEF-TEST-6, gNMI-spec-3.4.3-MUST-1
    #[tokio::test]
    async fn f08_delai_de_reponse_de_set_court_mais_juste() {
        // Latence du simulateur (1,5 s) plus courte que le délai (20 s) : le `Set` réussit.
        let b = banc().await;
        b.sim.definir_pannes(vec![panne(
            RpcGnmi::Set,
            EffetGnmi::Delai(Duration::from_millis(1500)),
            Repetition::Toujours,
        )]);
        let mut client = ClientGnmi::connecter(params(&b, delais(10, 20)))
            .await
            .expect("connexion");
        let debut = Instant::now();
        let r = client.appliquer(&plan_simple()).await.expect("Set lent");
        assert!(debut.elapsed() >= Duration::from_millis(1400));
        assert_eq!(r.operations.len(), 1);
        assert!(client.est_utilisable());
        // Délai (1 s) plus court que la latence (3 s) : incertain.
        b.sim.definir_pannes(vec![panne(
            RpcGnmi::Set,
            EffetGnmi::Delai(Duration::from_secs(3)),
            Repetition::Toujours,
        )]);
        let mut presse = ClientGnmi::connecter(params(&b, delais(10, 1)))
            .await
            .expect("connexion");
        let e = erreur(presse.appliquer(&plan_simple()).await);
        assert!(
            matches!(e.cause(), ErreurConnexion::DelaiDepasse { .. }),
            "{e:?}"
        );
        assert_eq!(e.effet_ecriture(), EffetEcriture::Incertain);
    }

    // ================================================================== faux serveur

    // exigence: gNMI-spec-3.4-MUST-5, BRIEF-SIG-1
    #[tokio::test]
    async fn f10_faux_serveur_reponse_coherente_acceptee() {
        let f = faux_serveur().await;
        *f.etat.reponse_set.lock().expect("verrou") = reponse_set(&[1, 3]);
        let mut client = client_faux(&f).await;
        let r = client
            .appliquer(&plan_deux())
            .await
            .expect("réponse cohérente");
        assert_eq!(r.operations.len(), 2);
        // Le faux serveur a reçu exactement un `SetRequest`.
        assert_eq!(f.etat.sets_recus.lock().expect("verrou").len(), 1);
        assert!(client.est_utilisable());
    }

    // exigence: gNMI-spec-3.4-MUST-5, gNMI-spec-3.4.3-MUST-1, BRIEF-SIG-1
    #[tokio::test]
    async fn f11_reponse_set_incoherente_nombre_de_resultats() {
        // Plan de deux opérations : un seul résultat, ou trois, ou aucun.
        for operations in [vec![1u64], vec![1, 3, 3], vec![]] {
            let f = faux_serveur().await;
            *f.etat.reponse_set.lock().expect("verrou") = reponse_set(&operations);
            let mut client = client_faux(&f).await;
            let e = erreur(client.appliquer(&plan_deux()).await);
            assert_eq!(operation(&e), "set", "{e:?}");
            assert!(
                matches!(e.cause(), ErreurConnexion::ReponseSetInvalide { .. }),
                "{} résultat(s) : {e:?}",
                operations.len()
            );
            // La requête est partie : l'effet est incertain, la session est inutilisable, pas de rejeu.
            assert_eq!(e.effet_ecriture(), EffetEcriture::Incertain);
            assert!(!client.est_utilisable());
            assert_eq!(f.etat.sets_recus.lock().expect("verrou").len(), 1);
            let suivant = erreur(client.appliquer(&plan_deux()).await);
            assert!(
                matches!(suivant.cause(), ErreurConnexion::SessionFermee),
                "{suivant:?}"
            );
            assert_eq!(f.etat.sets_recus.lock().expect("verrou").len(), 1);
        }
    }

    // exigence: gNMI-spec-3.4-MUST-5, gNMI-spec-3.4-MUST-1
    #[tokio::test]
    async fn f12_reponse_set_incoherente_ordre_des_resultats() {
        // Le plan est `delete` puis `update` ; la réponse dit `update` puis `delete`.
        let f = faux_serveur().await;
        *f.etat.reponse_set.lock().expect("verrou") = reponse_set(&[3, 1]);
        let mut client = client_faux(&f).await;
        let e = erreur(client.appliquer(&plan_deux()).await);
        assert!(
            matches!(e.cause(), ErreurConnexion::ReponseSetInvalide { .. }),
            "{e:?}"
        );
        assert_eq!(e.effet_ecriture(), EffetEcriture::Incertain);
        assert!(!client.est_utilisable());
    }

    // exigence: gNMI-spec-3.4-MUST-5, BRIEF-TEST-7
    #[tokio::test]
    async fn f13_reponse_set_protobuf_illisible() {
        for octets in [
            vec![0x12u8, 0xff, 0xff, 0xff, 0xff, 0x0f],
            vec![0xffu8],
            vec![0x12u8, 0x05, 0x01],
        ] {
            let f = faux_serveur().await;
            *f.etat.reponse_set.lock().expect("verrou") = octets.clone();
            let mut client = client_faux(&f).await;
            let e = erreur(client.appliquer(&plan_deux()).await);
            // Après l'envoi, une réponse illisible est `ReponseSetInvalide` (jamais `ReponseGnmiInvalide`).
            assert!(
                matches!(e.cause(), ErreurConnexion::ReponseSetInvalide { .. }),
                "{octets:?} : {e:?}"
            );
            assert_eq!(e.effet_ecriture(), EffetEcriture::Incertain);
            assert!(!client.est_utilisable());
        }
    }

    // exigence: gNMI-spec-2.3.1-MUST-1, BRIEF-TEST-7, gNMI-spec-3.3-MUST-1
    #[tokio::test]
    async fn f14_get_json_corrompu_ou_protobuf_illisible() {
        let chemins = [oc(vec![el("systeme")])];
        // JSON corrompu dans une notification bien formée : `ReponseGnmiInvalide`.
        for json in [
            &b"{\"nom-hote\": "[..],
            &b"\xff\xfe"[..],
            &b"{\"inconnu\":1}"[..],
        ] {
            let f = faux_serveur().await;
            *f.etat.reponse_get.lock().expect("verrou") = reponse_get(json);
            let mut client = client_faux(&f).await.avec_schema(ctx());
            let e = erreur(client.lire(&chemins, TypeDonneesGnmi::Config).await);
            assert_eq!(operation(&e), "get", "{e:?}");
            assert!(
                matches!(e.cause(), ErreurConnexion::ReponseGnmiInvalide { .. }),
                "{json:?} : {e:?}"
            );
        }
        // Protobuf illisible.
        let f = faux_serveur().await;
        *f.etat.reponse_get.lock().expect("verrou") = vec![0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f];
        let mut client = client_faux(&f).await.avec_schema(ctx());
        let e = erreur(client.lire(&chemins, TypeDonneesGnmi::Config).await);
        assert!(
            matches!(e.cause(), ErreurConnexion::ReponseGnmiInvalide { .. }),
            "{e:?}"
        );
        // Réponse valide : la lecture passe, et l'encodage demandé est bien `JSON_IETF`.
        let f = faux_serveur().await;
        *f.etat.reponse_get.lock().expect("verrou") = reponse_get(b"{\"nom-hote\":\"pe1\"}");
        let mut client = client_faux(&f).await.avec_schema(ctx());
        let a = client
            .lire(&chemins, TypeDonneesGnmi::Config)
            .await
            .expect("réponse valide");
        assert!(a.taille() > 0);
        assert_eq!(
            client.capacites_negociees().encodages,
            vec![EncodageGnmi::JsonIetf]
        );
    }
}
