//! Tests d'acceptation verrouillés (WP511T) : simulateur gNMI du testkit et son client de contrôle.
//!
//! Écrits contre les signatures et les règles du contrat
//! `agentwork/propositions/contrats/WP502-contrat-j5-testkit.md` (section 2), sans aucune
//! dépendance vers `nos-connect` : le client est `ClientControleGnmi`, les certificats viennent de
//! `FixtureTls`. Les octets de protobuf du journal sont fabriqués à la main (petit encodeur écrit
//! ici), pour ne rien emprunter au code testé.
//!
//! Jeu de données : une origine `openconfig` synthétique (interfaces et système), schéma léger
//! inventé, aucune donnée de constructeur. Les identifiants sont des valeurs de test.
//!
//! Les tests de temps utilisent des marges larges (machine chargée) : seules des bornes basses
//! strictes sont posées sur les délais voulus, les bornes hautes sont de plusieurs secondes.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fmt::Debug;
    use std::sync::{Arc, OnceLock};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use nos_testkit::sim_comportements::{Latence, Repetition};
    use nos_testkit::sim_gnmi::{
        AbonnementControle, AuthentificationGnmi, CapacitesControle, CheminControle,
        ClientControleGnmi, ConfigSimulateurGnmi, DecisionSimulee, DeclencheurGnmi, DemandeGet,
        DemandeSet, DemandeSouscription, EffetGnmi, ElementControle, EncodageControle,
        ErreurTestkit, EvenementSouscription, FeuilleSimulee, FixtureTls, FluxSouscription,
        IdentifiantGnmi, IdentiteTlsServeur, ListeSimulee, MiseAJourControle, ModeDatastore,
        ModeFlux, ModeSouscription, ModeleControle, NotificationControle, OperationSetControle,
        OptionsFixtureTls, PanneGnmi, ParametresControleGnmi, PoigneeSimulateurGnmi,
        PrefixeControle, ReponseGetControle, RequeteCaptureeGnmi, ResultatOperationControle,
        RpcGnmi, SchemaGnmiLeger, SecretGnmi, SimulateurGnmi, TypeDonneesControle, TypeFeuille,
        ValeurControle, VerificationTlsControle, decoder_demande_set, encoder_demande_set,
    };
    use proptest::prelude::*;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    const T0: i64 = 1_700_000_000_123_456_789;
    const MDP: &str = "mdp-de-test-7f3a91c2";

    // ------------------------------------------------------------------------------------
    // Fabriques : certificats, schéma, données, configuration
    // ------------------------------------------------------------------------------------

    fn fixture() -> FixtureTls {
        static F: OnceLock<FixtureTls> = OnceLock::new();
        F.get_or_init(|| FixtureTls::generer(&OptionsFixtureTls::par_defaut()).unwrap())
            .clone()
    }

    fn feuille(chemin: &str, type_feuille: TypeFeuille, config: bool) -> FeuilleSimulee {
        FeuilleSimulee {
            chemin: chemin.to_string(),
            type_feuille,
            config,
        }
    }

    fn schema() -> SchemaGnmiLeger {
        let i = "/interfaces/interface";
        SchemaGnmiLeger {
            listes: vec![ListeSimulee {
                chemin: i.to_string(),
                cles: vec!["name".to_string()],
            }],
            feuilles: vec![
                feuille(
                    &format!("{i}/name"),
                    TypeFeuille::Chaine { longueur_max: None },
                    true,
                ),
                feuille(
                    &format!("{i}/config/name"),
                    TypeFeuille::Chaine { longueur_max: None },
                    true,
                ),
                feuille(
                    &format!("{i}/config/mtu"),
                    TypeFeuille::Entier { min: 68, max: 9216 },
                    true,
                ),
                feuille(
                    &format!("{i}/config/description"),
                    TypeFeuille::Chaine {
                        longueur_max: Some(64),
                    },
                    true,
                ),
                feuille(&format!("{i}/config/enabled"), TypeFeuille::Booleen, true),
                feuille(
                    &format!("{i}/config/type"),
                    TypeFeuille::Enumeration(vec![
                        "ethernetCsmacd".to_string(),
                        "softwareLoopback".to_string(),
                    ]),
                    true,
                ),
                feuille(
                    &format!("{i}/config/speed"),
                    TypeFeuille::Entier64 {
                        min: 0,
                        max: i64::MAX,
                    },
                    true,
                ),
                feuille(
                    &format!("{i}/state/oper-status"),
                    TypeFeuille::Enumeration(vec!["UP".to_string(), "DOWN".to_string()]),
                    false,
                ),
                feuille(
                    &format!("{i}/state/counters/in-octets"),
                    TypeFeuille::Entier64 {
                        min: 0,
                        max: i64::MAX,
                    },
                    false,
                ),
                feuille(
                    "/system/config/hostname",
                    TypeFeuille::Chaine {
                        longueur_max: Some(32),
                    },
                    true,
                ),
                feuille(
                    "/system/config/domain-name",
                    TypeFeuille::Chaine { longueur_max: None },
                    true,
                ),
            ],
        }
    }

    fn interface(nom: &str, mtu: i64, description: &str, statut: &str, octets: &str) -> Value {
        json!({
            "name": nom,
            "config": {"name": nom, "mtu": mtu, "description": description, "enabled": true},
            "state": {"oper-status": statut, "counters": {"in-octets": octets}}
        })
    }

    fn donnees() -> Value {
        json!({
            "interfaces": {"interface": [
                interface("eth0", 1500, "uplink", "UP", "12345"),
                interface("eth1", 9000, "lien-b", "DOWN", "0"),
            ]},
            "system": {"config": {"hostname": "sim-1", "domain-name": "lab.example"}}
        })
    }

    fn donnees_n(n: usize) -> Value {
        let liste: Vec<Value> = (0..n)
            .map(|k| {
                let nom = format!("eth{k}");
                interface(&nom, 1500, "x", "UP", "1")
            })
            .collect();
        json!({"interfaces": {"interface": liste}})
    }

    fn config_base(f: &FixtureTls) -> ConfigSimulateurGnmi {
        let mut c = ConfigSimulateurGnmi::nouvelle("sim-test", f.identite_serveur());
        c.origine_par_defaut = "openconfig".to_string();
        c.schemas.insert("openconfig".to_string(), schema());
        c.donnees_initiales
            .insert("openconfig".to_string(), donnees());
        c.horodatage_fixe_ns = Some(T0);
        c
    }

    fn identifiants() -> AuthentificationGnmi {
        AuthentificationGnmi::Identifiants(vec![IdentifiantGnmi {
            utilisateur: "alice".to_string(),
            mot_de_passe: SecretGnmi::nouveau(MDP),
        }])
    }

    fn params(sim: &PoigneeSimulateurGnmi, f: &FixtureTls) -> ParametresControleGnmi {
        ParametresControleGnmi::nouveau(
            sim.adresse(),
            "localhost",
            VerificationTlsControle::Autorite(f.autorite_pem.clone()),
        )
    }

    /// Simulateur démarré et client de contrôle connecté (sans identifiants).
    struct Banc {
        sim: PoigneeSimulateurGnmi,
        client: ClientControleGnmi,
        fixture: FixtureTls,
    }

    impl Banc {
        async fn nouveau(modif: impl FnOnce(&mut ConfigSimulateurGnmi)) -> Banc {
            let fixture = fixture();
            let mut config = config_base(&fixture);
            modif(&mut config);
            let sim = SimulateurGnmi::demarrer(config).await.unwrap();
            let client = ClientControleGnmi::connecter(params(&sim, &fixture))
                .await
                .unwrap();
            Banc {
                sim,
                client,
                fixture,
            }
        }

        async fn client_avec(
            &self,
            modif: impl FnOnce(ParametresControleGnmi) -> ParametresControleGnmi,
        ) -> Result<ClientControleGnmi, ErreurTestkit> {
            ClientControleGnmi::connecter(modif(params(&self.sim, &self.fixture))).await
        }

        async fn client_alice(&self) -> ClientControleGnmi {
            self.client_avec(|p| p.avec_identifiants("alice", SecretGnmi::nouveau(MDP)))
                .await
                .unwrap()
        }

        fn donnees(&self) -> Value {
            self.sim.donnees("openconfig").unwrap()
        }

        async fn fin(self) {
            self.client.fermer().await;
            self.sim.arreter().await;
        }
    }

    // ------------------------------------------------------------------------------------
    // Chemins, requêtes, lecture des réponses
    // ------------------------------------------------------------------------------------

    fn el(nom: &str, cles: &[(&str, &str)]) -> ElementControle {
        ElementControle {
            nom: nom.to_string(),
            cles: cles
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    /// Éléments d'un texte `a/b[k=v]/c` (sans échappement : les tests n'en ont pas besoin).
    fn elements(texte: &str) -> Vec<ElementControle> {
        texte
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|seg| match seg.find('[') {
                None => el(seg, &[]),
                Some(i) => {
                    let mut cles = BTreeMap::new();
                    for morceau in seg[i..].split(']').filter(|m| !m.is_empty()) {
                        if let Some((k, v)) = morceau.trim_start_matches('[').split_once('=') {
                            cles.insert(k.to_string(), v.to_string());
                        }
                    }
                    ElementControle {
                        nom: seg[..i].to_string(),
                        cles,
                    }
                }
            })
            .collect()
    }

    fn chemin(origine: Option<&str>, texte: &str) -> CheminControle {
        CheminControle {
            origine: origine.map(str::to_string),
            elements: elements(texte),
        }
    }

    fn ch(texte: &str) -> CheminControle {
        chemin(Some("openconfig"), texte)
    }

    fn prefixe_oc() -> PrefixeControle {
        PrefixeControle {
            origine: Some("openconfig".to_string()),
            cible: None,
            elements: vec![],
        }
    }

    fn jv(v: &Value) -> ValeurControle {
        ValeurControle::json_ietf(v)
    }

    fn maj(texte: &str, v: &Value) -> MiseAJourControle {
        MiseAJourControle {
            chemin: ch(texte),
            valeur: jv(v),
        }
    }

    fn set_maj(texte: &str, v: &Value) -> DemandeSet {
        DemandeSet {
            mises_a_jour: vec![maj(texte, v)],
            ..DemandeSet::default()
        }
    }

    fn get(chemins: &[&str]) -> DemandeGet {
        DemandeGet {
            prefixe: None,
            chemins: chemins.iter().map(|c| ch(c)).collect(),
            type_donnees: TypeDonneesControle::Tout,
            encodage: EncodageControle::JsonIetf,
        }
    }

    fn get_type(chemin: &str, type_donnees: TypeDonneesControle) -> DemandeGet {
        DemandeGet {
            type_donnees,
            ..get(&[chemin])
        }
    }

    fn segment(e: &ElementControle) -> String {
        let mut s = e.nom.clone();
        for (k, v) in &e.cles {
            s.push_str(&format!("[{k}={v}]"));
        }
        s
    }

    /// Segments du chemin absolu (préfixe puis chemin), sans l'origine.
    fn absolu(prefixe: &Option<PrefixeControle>, c: &CheminControle) -> Vec<String> {
        let mut v: Vec<String> = prefixe
            .iter()
            .flat_map(|p| p.elements.iter())
            .map(segment)
            .collect();
        v.extend(c.elements.iter().map(segment));
        v
    }

    fn aplatir_valeur(base: Vec<String>, v: &Value, sortie: &mut BTreeMap<String, Value>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    let mut b = base.clone();
                    b.push(k.clone());
                    aplatir_valeur(b, x, sortie);
                }
            }
            Value::Array(a) => {
                for x in a {
                    let mut b = base.clone();
                    let cle = ["name", "index"]
                        .iter()
                        .find_map(|n| x.get(*n).map(|c| (*n, c.clone())));
                    if let (Some((n, c)), Some(dernier)) = (cle, b.last_mut()) {
                        let texte = c.as_str().map_or_else(|| c.to_string(), str::to_string);
                        dernier.push_str(&format!("[{n}={texte}]"));
                    }
                    aplatir_valeur(b, x, sortie);
                }
            }
            autre => {
                sortie.insert(format!("/{}", base.join("/")), autre.clone());
            }
        }
    }

    /// Toutes les feuilles d'une notification, chemin absolu (sans origine) vers valeur JSON. Rend
    /// les tests indifférents au découpage en mises à jour (une feuille ou un sous-arbre).
    fn feuilles(n: &NotificationControle) -> BTreeMap<String, Value> {
        let mut sortie = BTreeMap::new();
        for u in &n.mises_a_jour {
            let base = absolu(&n.prefixe, &u.chemin);
            aplatir_valeur(base, &u.valeur.vers_json().unwrap(), &mut sortie);
        }
        sortie
    }

    fn feuilles_get(r: &ReponseGetControle) -> BTreeMap<String, Value> {
        r.notifications.iter().flat_map(feuilles).collect()
    }

    fn statut<T: Debug>(
        r: Result<T, ErreurTestkit>,
    ) -> (i32, String, Vec<ResultatOperationControle>) {
        match r {
            Err(ErreurTestkit::Statut {
                code,
                message,
                resultats_set,
            }) => (code, message, resultats_set),
            autre => (
                -1,
                format!("statut gRPC attendu, obtenu {autre:?}"),
                Vec::new(),
            ),
        }
    }

    fn est_delai<T: Debug>(r: &Result<T, ErreurTestkit>, operation: &str) -> bool {
        matches!(r, Err(ErreurTestkit::DelaiDepasse { operation: o }) if o == operation)
    }

    async fn attendre(mut condition: impl FnMut() -> bool, max: Duration) -> bool {
        let debut = Instant::now();
        while debut.elapsed() < max {
            if condition() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        condition()
    }

    fn maintenant_ns() -> i64 {
        let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        i64::try_from(d.as_nanos()).unwrap()
    }

    fn entrees_set(sim: &PoigneeSimulateurGnmi) -> Vec<RequeteCaptureeGnmi> {
        sim.journal_requetes()
            .into_iter()
            .filter(|r| r.rpc == RpcGnmi::Set)
            .collect()
    }

    // ------------------------------------------------------------------------------------
    // Subscribe : événements
    // ------------------------------------------------------------------------------------

    #[derive(Debug)]
    enum Evt {
        Notif(NotificationControle),
        Synchro,
        Fin,
        Delai,
        Erreur(ErreurTestkit),
    }

    async fn evt(flux: &mut FluxSouscription, ms: u64) -> Evt {
        match flux.suivant(Duration::from_millis(ms)).await {
            Ok(Some(EvenementSouscription::Notification(n))) => Evt::Notif(n),
            Ok(Some(EvenementSouscription::SynchroTerminee)) => Evt::Synchro,
            Ok(None) => Evt::Fin,
            Err(ErreurTestkit::DelaiDepasse { .. }) => Evt::Delai,
            Err(e) => Evt::Erreur(e),
        }
    }

    /// Lit les notifications jusqu'au premier événement qui n'en est pas une.
    async fn etat_initial(flux: &mut FluxSouscription) -> (Vec<NotificationControle>, Evt) {
        let mut notifs = Vec::new();
        for _ in 0..64 {
            match evt(flux, 5000).await {
                Evt::Notif(n) => notifs.push(n),
                autre => return (notifs, autre),
            }
        }
        (notifs, Evt::Delai)
    }

    /// Ouvre un flux et lit son premier événement ; une erreur à l'ouverture compte comme tel.
    async fn ouvrir(
        client: &ClientControleGnmi,
        demande: &DemandeSouscription,
    ) -> (Option<FluxSouscription>, Evt) {
        match client.souscrire(demande).await {
            Err(e) => (None, Evt::Erreur(e)),
            Ok(mut flux) => {
                let premier = evt(&mut flux, 5000).await;
                (Some(flux), premier)
            }
        }
    }

    fn abo(texte: &str, mode: ModeFlux) -> AbonnementControle {
        AbonnementControle {
            chemin: chemin(None, texte),
            mode,
            intervalle_ns: 0,
            supprimer_redondants: false,
            battement_ns: 0,
        }
    }

    fn liste(mode: ModeSouscription, abonnements: Vec<AbonnementControle>) -> DemandeSouscription {
        DemandeSouscription {
            prefixe: Some(prefixe_oc()),
            abonnements,
            mode,
            changements_seulement: false,
            encodage: EncodageControle::JsonIetf,
        }
    }

    fn code_evt(e: &Evt) -> i32 {
        match e {
            Evt::Erreur(ErreurTestkit::Statut { code, .. }) => *code,
            _ => -1,
        }
    }

    // ------------------------------------------------------------------------------------
    // Protobuf écrit à la main (indépendant du décodeur testé)
    // ------------------------------------------------------------------------------------

    fn pb_varint(mut n: u64) -> Vec<u8> {
        let mut v = Vec::new();
        loop {
            let b = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                v.push(b);
                return v;
            }
            v.push(b | 0x80);
        }
    }

    fn pb_len(numero: u32, contenu: &[u8]) -> Vec<u8> {
        let mut v = pb_varint((u64::from(numero) << 3) | 2);
        v.extend(pb_varint(contenu.len() as u64));
        v.extend_from_slice(contenu);
        v
    }

    /// `Path` : origine (champ 2) puis `PathElem` (champ 3, nom en champ 1).
    fn pb_chemin(origine: &str, noms: &[&str]) -> Vec<u8> {
        let mut v = pb_len(2, origine.as_bytes());
        for n in noms {
            v.extend(pb_len(3, &pb_len(1, n.as_bytes())));
        }
        v
    }

    /// `Update` : chemin (champ 1) et `TypedValue.json_ietf_val` (champ 11) dans `val` (champ 3).
    fn pb_update(chemin: &[u8], json: &str) -> Vec<u8> {
        let mut v = pb_len(1, chemin);
        v.extend(pb_len(3, &pb_len(11, json.as_bytes())));
        v
    }

    // ------------------------------------------------------------------------------------
    // Session et sécurité
    // ------------------------------------------------------------------------------------

    /// Envoie des octets en clair et dit si le serveur a refusé (fermeture, alerte TLS) au lieu de
    /// répondre en clair.
    async fn refuse_en_clair(adresse: std::net::SocketAddr, octets: &[u8]) -> (bool, Vec<u8>) {
        let mut tcp = TcpStream::connect(adresse).await.unwrap();
        let _ = tcp.write_all(octets).await;
        let mut tampon = [0u8; 256];
        let lu = tokio::time::timeout(Duration::from_secs(6), tcp.read(&mut tampon)).await;
        match lu {
            Ok(Ok(0)) | Ok(Err(_)) => (true, Vec::new()),
            Ok(Ok(n)) => (tampon[0] == 0x15, tampon[..n].to_vec()),
            Err(_) => (false, Vec::new()),
        }
    }

    // exigence: gNMI-spec-3.1-MUST-1, BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn g01_session_tls_obligatoire() {
        let b = Banc::nouveau(|_| {}).await;
        // Connexion TLS vérifiée : l'appel aboutit.
        let c = b.client.capacites().await.unwrap();
        assert!(!c.version_gnmi.is_empty());

        // HTTP/2 en clair (préface de gRPC sans TLS) : refusé, jamais de réponse en clair.
        let (refuse, recu) =
            refuse_en_clair(b.sim.adresse(), b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await;
        assert!(refuse, "le serveur a répondu en clair : {recu:?}");
        // HTTP/1.1 en clair : idem.
        let (refuse, recu) =
            refuse_en_clair(b.sim.adresse(), b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(refuse, "le serveur a répondu en clair : {recu:?}");
        assert!(!recu.starts_with(b"HTTP"));

        // Le simulateur reste utilisable après ces essais, et ne garde que la connexion TLS.
        assert!(b.client.capacites().await.is_ok());
        assert!(attendre(|| b.sim.connexions_ouvertes() == 1, Duration::from_secs(5)).await);
        b.fin().await;
    }

    // exigence: gNMI-spec-3.1-MUST-1, BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn g03_certificat_verifie_toujours() {
        let b = Banc::nouveau(|_| {}).await;
        // Autorité inconnue.
        let autre = FixtureTls::generer(&OptionsFixtureTls::par_defaut()).unwrap();
        let mauvaise_autorite = ClientControleGnmi::connecter(ParametresControleGnmi::nouveau(
            b.sim.adresse(),
            "localhost",
            VerificationTlsControle::Autorite(autre.autorite_pem.clone()),
        ))
        .await;
        assert!(matches!(mauvaise_autorite, Err(ErreurTestkit::Tls { .. })));
        // Nom qui ne figure pas dans le certificat.
        let mauvais_nom = ClientControleGnmi::connecter(ParametresControleGnmi::nouveau(
            b.sim.adresse(),
            "autre.example",
            VerificationTlsControle::Autorite(b.fixture.autorite_pem.clone()),
        ))
        .await;
        assert!(matches!(mauvais_nom, Err(ErreurTestkit::Tls { .. })));
        // Le nom `127.0.0.1` du certificat est accepté.
        let par_ip = ClientControleGnmi::connecter(ParametresControleGnmi::nouveau(
            b.sim.adresse(),
            "127.0.0.1",
            VerificationTlsControle::Autorite(b.fixture.autorite_pem.clone()),
        ))
        .await
        .unwrap();
        assert!(par_ip.capacites().await.is_ok());

        // Empreinte : la bonne passe (le nom n'est pas contrôlé), une autre est refusée.
        let bonne = ClientControleGnmi::connecter(ParametresControleGnmi::nouveau(
            b.sim.adresse(),
            "nom-sans-importance",
            VerificationTlsControle::Empreinte(b.fixture.empreinte_sha256.clone()),
        ))
        .await
        .unwrap();
        assert!(bonne.capacites().await.is_ok());
        let fausse = ClientControleGnmi::connecter(ParametresControleGnmi::nouveau(
            b.sim.adresse(),
            "localhost",
            VerificationTlsControle::Empreinte("0".repeat(64)),
        ))
        .await;
        assert!(matches!(fausse, Err(ErreurTestkit::Tls { .. })));

        // L'empreinte annoncée par la poignée est celle de la fixture : 64 chiffres minuscules.
        let empreinte = b.sim.empreinte_certificat();
        assert_eq!(empreinte, b.fixture.empreinte_sha256);
        assert_eq!(empreinte.len(), 64);
        assert!(
            empreinte
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        );
        b.fin().await;
    }

    // exigence: gNMI-spec-3.1-MUST-1, BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn g04_certificat_expire_ou_futur_refuse() {
        for options in [
            OptionsFixtureTls::expiree(),
            OptionsFixtureTls {
                jours_avant: -5,
                jours_apres: 30,
                ..OptionsFixtureTls::par_defaut()
            },
        ] {
            let f = FixtureTls::generer(&options).unwrap();
            let sim = SimulateurGnmi::demarrer(ConfigSimulateurGnmi::nouvelle(
                "sim-date",
                f.identite_serveur(),
            ))
            .await
            .unwrap();
            let par_autorite = ClientControleGnmi::connecter(ParametresControleGnmi::nouveau(
                sim.adresse(),
                "localhost",
                VerificationTlsControle::Autorite(f.autorite_pem.clone()),
            ))
            .await;
            assert!(matches!(par_autorite, Err(ErreurTestkit::Tls { .. })));
            // Les dates sont aussi contrôlées avec une empreinte exacte.
            let par_empreinte = ClientControleGnmi::connecter(ParametresControleGnmi::nouveau(
                sim.adresse(),
                "localhost",
                VerificationTlsControle::Empreinte(f.empreinte_sha256.clone()),
            ))
            .await;
            assert!(matches!(par_empreinte, Err(ErreurTestkit::Tls { .. })));
            sim.arreter().await;
        }
    }

    // exigence: gNMI-spec-3.1-MUST-1, BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn g05_tls_mutuel_exige_certificat_client() {
        let f = fixture();
        let identite = IdentiteTlsServeur {
            autorites_client_pem: Some(f.autorite_pem.clone()),
            client_exige: true,
            ..f.identite_serveur()
        };
        let sim = SimulateurGnmi::demarrer(ConfigSimulateurGnmi::nouvelle("sim-mtls", identite))
            .await
            .unwrap();
        // Le client de contrôle n'a pas de certificat : la connexion ou le premier appel échoue.
        let essai = match ClientControleGnmi::connecter(params(&sim, &f)).await {
            Err(e) => Err(e),
            Ok(c) => c.capacites().await.map(|_| ()),
        };
        assert!(essai.is_err());
        sim.arreter().await;
    }

    // exigence: gNMI-spec-3.1-MUST-1, BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn g06_poignee_tls_trop_lente_coupee() {
        let b = Banc::nouveau(|c| c.limites.delai_poignee_tls = Duration::from_millis(500)).await;
        // Une connexion TCP qui ne parle jamais est fermée par le serveur.
        let mut tcp = TcpStream::connect(b.sim.adresse()).await.unwrap();
        let mut tampon = [0u8; 16];
        let lu = tokio::time::timeout(Duration::from_secs(6), tcp.read(&mut tampon)).await;
        let ferme = matches!(lu, Ok(Ok(0)) | Ok(Err(_)));
        assert!(ferme, "la connexion muette n'a pas été fermée : {lu:?}");
        // Le service reste disponible.
        assert!(b.client.capacites().await.is_ok());
        b.fin().await;
    }

    // exigence: gNMI-spec-3.1-MUST-3, gNMI-spec-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn g02_authentification_metadonnees() {
        let b = Banc::nouveau(|c| c.authentification = identifiants()).await;
        // Identifiants conformes : acceptés.
        let bon = b.client_alice().await;
        assert!(bon.capacites().await.is_ok());
        assert!(bon.lire(&get(&["system/config/hostname"])).await.is_ok());

        // Absents.
        let (c1, m_absent, _) = statut(b.client.capacites().await);
        assert_eq!(c1, 16, "{m_absent}");
        let (c2, _, _) = statut(b.client.lire(&get(&["system/config/hostname"])).await);
        assert_eq!(c2, 16);
        let (c3, _, _) = statut(
            b.client
                .ecrire(&set_maj("system/config/domain-name", &json!("x.example")))
                .await,
        );
        assert_eq!(c3, 16);
        // Mauvais mot de passe, mauvais utilisateur : même code et même message (on ne dit pas
        // lequel des deux champs est faux).
        let mauvais_mdp = b
            .client_avec(|p| p.avec_identifiants("alice", SecretGnmi::nouveau("pas-le-bon-mdp")))
            .await
            .unwrap();
        let (c4, m_mdp, _) = statut(mauvais_mdp.capacites().await);
        let mauvais_nom = b
            .client_avec(|p| p.avec_identifiants("bob", SecretGnmi::nouveau(MDP)))
            .await
            .unwrap();
        let (c5, m_nom, _) = statut(mauvais_nom.capacites().await);
        assert_eq!((c4, c5), (16, 16));
        assert_eq!(m_mdp, m_nom);
        assert!(!m_mdp.contains(MDP) && !m_nom.contains(MDP));
        // Rien n'a été écrit par l'appel refusé.
        assert_eq!(b.donnees(), donnees());
        b.fin().await;
    }

    // exigence: gNMI-spec-3.1-MUST-3, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn g07_authentification_avant_les_pannes() {
        let b = Banc::nouveau(|c| {
            c.authentification = identifiants();
            c.comportements.pannes = vec![PanneGnmi {
                declencheur: DeclencheurGnmi::Toujours,
                effet: EffetGnmi::Delai(Duration::from_secs(4)),
                repetition: Repetition::Toujours,
            }];
        })
        .await;
        // Un client non authentifié n'attend pas : l'authentification passe avant la panne.
        let t = Instant::now();
        let (code, _, _) = statut(b.client.capacites().await);
        assert_eq!(code, 16);
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());

        // Il ne consomme pas non plus une panne « une fois ».
        b.sim.definir_pannes(vec![PanneGnmi {
            declencheur: DeclencheurGnmi::Toujours,
            effet: EffetGnmi::Statut {
                code: 14,
                message: "panne-unique".to_string(),
            },
            repetition: Repetition::UneFois,
        }]);
        let (code, _, _) = statut(b.client.capacites().await);
        assert_eq!(code, 16);
        let alice = b.client_alice().await;
        let (code, message, _) = statut(alice.capacites().await);
        assert_eq!(code, 14, "{message}");
        assert!(alice.capacites().await.is_ok());
        b.fin().await;
    }

    // ------------------------------------------------------------------------------------
    // Capabilities
    // ------------------------------------------------------------------------------------

    fn modele(nom: &str, organisation: &str, version: &str) -> ModeleControle {
        ModeleControle {
            nom: nom.to_string(),
            organisation: organisation.to_string(),
            version: version.to_string(),
        }
    }

    // exigence: gNMI-spec-3.2-MUST-1, gNMI-spec-3.2.2-MUST-1, gNMI-spec-2.3.1-MUST-2, gNMI-spec-2.3.1-MUST-4
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c01_capacites_conformes() {
        let modeles = vec![
            modele("test-interfaces", "Organisation de test A", "1.2.3"),
            modele("test-systeme", "Organisation de test B", "2024-01-15"),
        ];
        let b = Banc::nouveau(|c| c.modeles = modeles.clone()).await;
        let capacites: CapacitesControle = b.client.capacites().await.unwrap();
        assert_eq!(capacites.version_gnmi, "0.10.0");
        assert!(capacites.encodages.contains(&EncodageControle::JsonIetf));
        assert!(capacites.encodages.contains(&EncodageControle::Json));
        assert_eq!(capacites.modeles, modeles);
        b.fin().await;
        // Par défaut, aucun modèle n'est inventé.
        let b = Banc::nouveau(|_| {}).await;
        assert!(b.client.capacites().await.unwrap().modeles.is_empty());
        b.fin().await;
    }

    // exigence: BRIEF-BANC-2, gNMI-spec-3.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c02_capacites_dynamiques() {
        let modeles = vec![modele("marque-x-routage", "Fabricant imaginaire", "0.9.1")];
        let b = Banc::nouveau(|c| {
            c.modeles = modeles.clone();
            c.version_gnmi = "0.7.0".to_string();
            c.encodages = vec![EncodageControle::Json];
        })
        .await;
        let capacites = b.client.capacites().await.unwrap();
        assert_eq!(capacites.modeles, modeles);
        assert_eq!(capacites.version_gnmi, "0.7.0");
        assert_eq!(capacites.encodages, vec![EncodageControle::Json]);
        // `definir_pannes` à chaud ne change pas les capacités ; l'encodage retiré est refusé.
        let (code, message, _) = statut(b.client.lire(&get(&["system/config/hostname"])).await);
        assert_eq!(code, 12, "{message}");
        assert!(message.to_lowercase().contains("encodage"), "{message}");
        b.fin().await;
    }

    // ------------------------------------------------------------------------------------
    // Get
    // ------------------------------------------------------------------------------------

    // exigence: gNMI-spec-3.3-MUST-1, gNMI-spec-2.3.1-MUST-1, gNMI-spec-3.3.2-MUST-1, gNMI-spec-3.3.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r01_get_noeud_existant() {
        let b = Banc::nouveau(|_| {}).await;
        let reponse = b
            .client
            .lire(&get(&["system/config/hostname"]))
            .await
            .unwrap();
        assert_eq!(reponse.notifications.len(), 1);
        let n = &reponse.notifications[0];
        assert_eq!(n.horodatage_ns, T0);
        assert_eq!(n.mises_a_jour.len(), 1);
        let u = &n.mises_a_jour[0];
        assert!(u.chemin.equivalent(&ch("system/config/hostname")));
        // Une feuille est une valeur JSON nue, dans la forme `json_ietf_val`.
        assert!(
            matches!(&u.valeur, ValeurControle::JsonIetf(o) if serde_json::from_slice::<Value>(o).ok() == Some(json!("sim-1")))
        );
        // Un conteneur est un objet.
        let reponse = b
            .client
            .lire(&get(&["interfaces/interface[name=eth0]/config"]))
            .await
            .unwrap();
        let v = reponse.notifications[0].mises_a_jour[0]
            .valeur
            .vers_json()
            .unwrap();
        assert_eq!(
            v,
            json!({"name": "eth0", "mtu": 1500, "description": "uplink", "enabled": true})
        );
        b.fin().await;
    }

    // exigence: gNMI-spec-3.3.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r07_horodatage_horloge_systeme() {
        let b = Banc::nouveau(|c| c.horodatage_fixe_ns = None).await;
        let avant = maintenant_ns();
        let reponse = b
            .client
            .lire(&get(&["system/config/hostname"]))
            .await
            .unwrap();
        let apres = maintenant_ns();
        let t = reponse.notifications[0].horodatage_ns;
        let marge = 5_000_000_000;
        assert!(
            t >= avant - marge && t <= apres + marge,
            "{t} hors de {avant}..{apres}"
        );
        assert!(t > 1_000_000_000_000_000_000, "pas en nanosecondes : {t}");
        b.fin().await;
    }

    // exigence: gNMI-spec-2.2.2-MUST-1, gNMI-spec-3.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r02_get_chemin_avec_cles() {
        let b = Banc::nouveau(|_| {}).await;
        let reponse = b
            .client
            .lire(&get(&["interfaces/interface[name=eth1]"]))
            .await
            .unwrap();
        assert_eq!(reponse.notifications.len(), 1);
        let f = feuilles_get(&reponse);
        let e1 = "/interfaces/interface[name=eth1]";
        assert_eq!(f.get(&format!("{e1}/config/mtu")), Some(&json!(9000)));
        assert_eq!(
            f.get(&format!("{e1}/config/description")),
            Some(&json!("lien-b"))
        );
        assert_eq!(f.get(&format!("{e1}/name")), Some(&json!("eth1")));
        assert!(f.keys().all(|k| k.starts_with(e1)), "{f:?}");

        // Une feuille sous l'entrée, par sa clé.
        let reponse = b
            .client
            .lire(&get(&["interfaces/interface[name=eth1]/config/mtu"]))
            .await
            .unwrap();
        assert_eq!(reponse.notifications.len(), 1);
        let u = &reponse.notifications[0].mises_a_jour;
        assert_eq!(u.len(), 1);
        assert_eq!(u[0].valeur.vers_json().unwrap(), json!(9000));

        // Une liste entière est un tableau.
        let reponse = b
            .client
            .lire(&get(&["interfaces/interface"]))
            .await
            .unwrap();
        let v = reponse.notifications[0].mises_a_jour[0]
            .valeur
            .vers_json()
            .unwrap();
        assert_eq!(v.as_array().map(Vec::len), Some(2));
        b.fin().await;
    }

    // exigence: gNMI-spec-2.2.2-MUST-1, gNMI-spec-3.3.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r10_get_jokers_et_une_notification_par_chemin() {
        let b = Banc::nouveau(|_| {}).await;
        // Joker d'un niveau et joker de plusieurs niveaux désignent les deux MTU.
        for motif in [
            "interfaces/interface[name=*]/config/mtu",
            "interfaces/.../mtu",
        ] {
            let reponse = b.client.lire(&get(&[motif])).await.unwrap();
            let f = feuilles_get(&reponse);
            assert_eq!(f.len(), 2, "{motif} : {f:?}");
            assert_eq!(
                f.get("/interfaces/interface[name=eth0]/config/mtu"),
                Some(&json!(1500))
            );
            assert_eq!(
                f.get("/interfaces/interface[name=eth1]/config/mtu"),
                Some(&json!(9000))
            );
        }
        // Une notification par chemin demandé, dans l'ordre de la requête.
        let reponse = b
            .client
            .lire(&get(&[
                "system/config/hostname",
                "interfaces/interface[name=eth0]/config/mtu",
                "system/config/domain-name",
            ]))
            .await
            .unwrap();
        assert_eq!(reponse.notifications.len(), 3);
        let valeurs: Vec<Value> = reponse
            .notifications
            .iter()
            .map(|n| n.mises_a_jour[0].valeur.vers_json().unwrap())
            .collect();
        assert_eq!(
            valeurs,
            vec![json!("sim-1"), json!(1500), json!("lab.example")]
        );
        b.fin().await;
    }

    // exigence: gNMI-spec-2.4.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r03_get_avec_prefixe() {
        let b = Banc::nouveau(|_| {}).await;
        let prefixe = PrefixeControle {
            origine: Some("openconfig".to_string()),
            cible: None,
            elements: elements("interfaces/interface[name=eth1]"),
        };
        let demande = DemandeGet {
            prefixe: Some(prefixe.clone()),
            chemins: vec![chemin(None, "config/mtu")],
            type_donnees: TypeDonneesControle::Tout,
            encodage: EncodageControle::JsonIetf,
        };
        let reponse = b.client.lire(&demande).await.unwrap();
        assert_eq!(reponse.notifications.len(), 1);
        let n = &reponse.notifications[0];
        // Le préfixe revient tel que reçu, le chemin reste relatif.
        assert_eq!(n.prefixe, Some(prefixe));
        assert_eq!(n.mises_a_jour.len(), 1);
        assert!(
            n.mises_a_jour[0]
                .chemin
                .equivalent(&chemin(None, "config/mtu"))
        );
        assert_eq!(n.mises_a_jour[0].valeur.vers_json().unwrap(), json!(9000));
        // Même résultat que le chemin absolu.
        let absolue = b
            .client
            .lire(&get(&["interfaces/interface[name=eth1]/config/mtu"]))
            .await
            .unwrap();
        assert_eq!(feuilles_get(&absolue), feuilles_get(&reponse));
        b.fin().await;
    }

    // exigence: gNMI-spec-3.3-MUST-1, gNMI-spec-3.3.1-MUST-4, gNMI-spec-3.3.1-MUST-5
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r04_get_filtrage_type_donnees() {
        let b = Banc::nouveau(|_| {}).await;
        let e0 = "/interfaces/interface[name=eth0]";
        let entree = "interfaces/interface[name=eth0]";
        let config = b
            .client
            .lire(&get_type(entree, TypeDonneesControle::Config))
            .await
            .unwrap();
        let fc = feuilles_get(&config);
        assert_eq!(fc.get(&format!("{e0}/config/mtu")), Some(&json!(1500)));
        assert!(fc.keys().all(|k| !k.contains("/state/")), "{fc:?}");

        let etat = b
            .client
            .lire(&get_type(entree, TypeDonneesControle::Etat))
            .await
            .unwrap();
        let fe = feuilles_get(&etat);
        let attendu_etat: BTreeMap<String, Value> = BTreeMap::from([
            (format!("{e0}/state/oper-status"), json!("UP")),
            (format!("{e0}/state/counters/in-octets"), json!("12345")),
        ]);
        assert_eq!(fe, attendu_etat);

        // `Operationnel` se confond avec `Etat` (documenté dans le contrat).
        let oper = b
            .client
            .lire(&get_type(entree, TypeDonneesControle::Operationnel))
            .await
            .unwrap();
        assert_eq!(feuilles_get(&oper), attendu_etat);

        // Sans type : tout, c'est-à-dire l'union des deux.
        let tout = b.client.lire(&get(&[entree])).await.unwrap();
        let ft = feuilles_get(&tout);
        let mut union = fc.clone();
        union.extend(fe);
        assert_eq!(ft, union);
        assert_eq!(
            DemandeGet::default().type_donnees,
            TypeDonneesControle::Tout
        );
        b.fin().await;
    }

    // exigence: gNMI-spec-3.3-MUST-1, gNMI-spec-3.3.1-MUST-5
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r11_get_etat_reflete_la_configuration() {
        let b = Banc::nouveau(|c| c.mode_datastore = ModeDatastore::EtatReflete).await;
        b.client
            .ecrire(&set_maj(
                "interfaces/interface[name=eth0]/config/description",
                &json!("reflet"),
            ))
            .await
            .unwrap();
        let etat = b
            .client
            .lire(&get_type(
                "interfaces/interface[name=eth0]",
                TypeDonneesControle::Etat,
            ))
            .await
            .unwrap();
        let f = feuilles_get(&etat);
        assert_eq!(
            f.get("/interfaces/interface[name=eth0]/config/description"),
            Some(&json!("reflet")),
            "{f:?}"
        );
        b.fin().await;
    }

    // exigence: gNMI-spec-3.3.4-MUST-1, gNMI-spec-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r05_get_chemin_inconnu() {
        let b = Banc::nouveau(|_| {}).await;
        for inconnu in [
            "interfaces/interface[name=eth9]",
            "interfaces/interface[name=eth0]/config/inexistant",
            "inconnu/tout-court",
            "interfaces/*/inexistant",
        ] {
            let (code, message, _) = statut(b.client.lire(&get(&[inconnu])).await);
            assert_eq!(code, 5, "{inconnu} : {message}");
        }
        // Un seul chemin fautif fait échouer tout le Get : pas de réponse partielle.
        let (code, _, _) = statut(
            b.client
                .lire(&get(&[
                    "system/config/hostname",
                    "interfaces/interface[name=eth9]",
                ]))
                .await,
        );
        assert_eq!(code, 5);
        b.fin().await;
    }

    // exigence: gNMI-spec-3.3.4-MUST-1, gNMI-spec-2.7-MUST-2, gNMI-spec-2.2.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r06_get_syntaxe_invalide() {
        let b = Banc::nouveau(|c| c.limites.chemins_max = 4).await;
        let cas: Vec<(&str, DemandeGet)> = vec![
            (
                "élément sans nom",
                DemandeGet {
                    chemins: vec![CheminControle {
                        origine: Some("openconfig".to_string()),
                        elements: vec![el("interfaces", &[]), el("", &[])],
                    }],
                    ..DemandeGet::default()
                },
            ),
            (
                "clé sans nom",
                DemandeGet {
                    chemins: vec![CheminControle {
                        origine: Some("openconfig".to_string()),
                        elements: vec![el("interfaces", &[]), el("interface", &[("", "eth0")])],
                    }],
                    ..DemandeGet::default()
                },
            ),
            (
                "clé sans valeur",
                DemandeGet {
                    chemins: vec![CheminControle {
                        origine: Some("openconfig".to_string()),
                        elements: vec![el("interfaces", &[]), el("interface", &[("name", "")])],
                    }],
                    ..DemandeGet::default()
                },
            ),
            (
                "origine dans le préfixe et dans le chemin",
                DemandeGet {
                    prefixe: Some(prefixe_oc()),
                    chemins: vec![ch("system/config/hostname")],
                    ..DemandeGet::default()
                },
            ),
            (
                "cible dans un chemin qui n'est pas le préfixe",
                DemandeGet {
                    chemins: vec![ch("system/config/hostname")],
                    prefixe: Some(PrefixeControle {
                        origine: None,
                        cible: Some("la-cible".to_string()),
                        elements: vec![],
                    }),
                    ..DemandeGet::default()
                },
            ),
        ];
        for (nom, demande) in &cas[..3] {
            let (code, message, _) = statut(b.client.lire(demande).await);
            assert_eq!(code, 3, "{nom} : {message}");
        }
        let (code, message, _) = statut(b.client.lire(&cas[3].1).await);
        assert_eq!(code, 3, "{} : {message}", cas[3].0);
        // Une cible dans le préfixe est permise : la requête n'est pas rejetée pour cela.
        let reponse = b.client.lire(&cas[4].1).await;
        assert!(reponse.is_ok(), "{reponse:?}");
        // Plus de `chemins_max` chemins.
        let trop: Vec<&str> = vec!["system/config/hostname"; 5];
        let (code, _, _) = statut(b.client.lire(&get(&trop)).await);
        assert_eq!(code, 3);
        b.fin().await;
    }

    // exigence: gNMI-spec-2.3.1-MUST-2, gNMI-spec-2.3.1-MUST-3, gNMI-spec-3.3.1-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r09_get_encodages_sans_melange() {
        let b = Banc::nouveau(|_| {}).await;
        let chemin_h = "system/config/hostname";
        let ietf = b.client.lire(&get(&[chemin_h])).await.unwrap();
        let json_seul = b
            .client
            .lire(&DemandeGet {
                encodage: EncodageControle::Json,
                ..get(&[chemin_h])
            })
            .await
            .unwrap();
        let defaut = b
            .client
            .lire(&DemandeGet {
                chemins: vec![ch(chemin_h)],
                ..DemandeGet::default()
            })
            .await
            .unwrap();
        let v_ietf = &ietf.notifications[0].mises_a_jour[0].valeur;
        let v_json = &json_seul.notifications[0].mises_a_jour[0].valeur;
        let v_defaut = &defaut.notifications[0].mises_a_jour[0].valeur;
        assert!(matches!(v_ietf, ValeurControle::JsonIetf(_)));
        assert!(matches!(v_json, ValeurControle::Json(_)));
        // Sans encodage dans la requête : `JSON`.
        assert!(matches!(v_defaut, ValeurControle::Json(_)));
        assert_eq!(v_ietf.vers_json().unwrap(), v_json.vers_json().unwrap());
        // Un encodage qui n'est pas pris en charge : UNIMPLEMENTED.
        for encodage in [
            EncodageControle::Proto,
            EncodageControle::Ascii,
            EncodageControle::Octets,
        ] {
            let (code, message, _) = statut(
                b.client
                    .lire(&DemandeGet {
                        encodage,
                        ..get(&[chemin_h])
                    })
                    .await,
            );
            assert_eq!(code, 12, "{encodage:?} : {message}");
        }
        b.fin().await;
    }

    // ------------------------------------------------------------------------------------
    // Set
    // ------------------------------------------------------------------------------------

    // exigence: gNMI-spec-3.4-MUST-1, gNMI-spec-3.4.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s01_set_update_feuille() {
        let b = Banc::nouveau(|_| {}).await;
        let demande = set_maj("interfaces/interface[name=eth0]/config/mtu", &json!(1400));
        let reponse = b.client.ecrire(&demande).await.unwrap();
        assert_eq!(reponse.resultats.len(), 1);
        let r = &reponse.resultats[0];
        assert_eq!(r.operation, OperationSetControle::Update);
        assert_eq!(r.code, 0);
        assert!(
            r.chemin
                .equivalent(&ch("interfaces/interface[name=eth0]/config/mtu"))
        );
        assert_eq!(reponse.horodatage_ns, T0);
        // L'effet : lu par Get et dans le magasin, et seulement cette feuille a changé.
        let relu = b
            .client
            .lire(&get(&["interfaces/interface[name=eth0]/config/mtu"]))
            .await
            .unwrap();
        assert_eq!(
            relu.notifications[0].mises_a_jour[0]
                .valeur
                .vers_json()
                .unwrap(),
            json!(1400)
        );
        let mut attendu = donnees();
        attendu["interfaces"]["interface"][0]["config"]["mtu"] = json!(1400);
        assert_eq!(b.donnees(), attendu);
        b.fin().await;
    }

    // exigence: gNMI-spec-3.4-MUST-1, gNMI-spec-2.2.3-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s07_set_scalaires_sur_feuille() {
        let b = Banc::nouveau(|_| {}).await;
        let e0 = "interfaces/interface[name=eth0]";
        let demande = DemandeSet {
            mises_a_jour: vec![
                MiseAJourControle {
                    chemin: ch(&format!("{e0}/config/description")),
                    valeur: ValeurControle::Texte("scalaire".to_string()),
                },
                MiseAJourControle {
                    chemin: ch(&format!("{e0}/config/enabled")),
                    valeur: ValeurControle::Booleen(false),
                },
                MiseAJourControle {
                    chemin: ch(&format!("{e0}/config/speed")),
                    valeur: ValeurControle::Entier(1_000_000),
                },
            ],
            ..DemandeSet::default()
        };
        let reponse = b.client.ecrire(&demande).await.unwrap();
        assert_eq!(reponse.resultats.len(), 3);
        let cfg = b.donnees()["interfaces"]["interface"][0]["config"].clone();
        assert_eq!(cfg["description"], json!("scalaire"));
        assert_eq!(cfg["enabled"], json!(false));
        // Un entier de 64 bits est gardé en chaîne décimale (RFC 7951, 6.1).
        assert_eq!(cfg["speed"], json!("1000000"));

        // Un scalaire ne remplit pas un conteneur.
        let avant = b.donnees();
        let (code, message, _) = statut(
            b.client
                .ecrire(&DemandeSet {
                    mises_a_jour: vec![MiseAJourControle {
                        chemin: ch(&format!("{e0}/config")),
                        valeur: ValeurControle::Texte("pas un conteneur".to_string()),
                    }],
                    ..DemandeSet::default()
                })
                .await,
        );
        assert_eq!(code, 3, "{message}");
        assert_eq!(b.donnees(), avant);
        b.fin().await;
    }

    // exigence: gNMI-spec-3.4-MUST-1, gNMI-spec-3.4.4-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s02_set_replace_conteneur() {
        let b = Banc::nouveau(|_| {}).await;
        let demande = DemandeSet {
            remplacements: vec![maj(
                "interfaces/interface[name=eth0]/config",
                &json!({"name": "eth0", "mtu": 1280}),
            )],
            ..DemandeSet::default()
        };
        let reponse = b.client.ecrire(&demande).await.unwrap();
        assert_eq!(reponse.resultats.len(), 1);
        assert_eq!(
            reponse.resultats[0].operation,
            OperationSetControle::Replace
        );
        assert_eq!(reponse.resultats[0].code, 0);
        // Les feuilles non mentionnées ont disparu, l'état et l'autre interface sont intacts.
        let mut attendu = donnees();
        attendu["interfaces"]["interface"][0]["config"] = json!({"name": "eth0", "mtu": 1280});
        assert_eq!(b.donnees(), attendu);
        // Un `update` du même conteneur fusionne au contraire feuille par feuille.
        b.client
            .ecrire(&set_maj(
                "interfaces/interface[name=eth1]/config",
                &json!({"description": "fusion"}),
            ))
            .await
            .unwrap();
        let cfg = b.donnees()["interfaces"]["interface"][1]["config"].clone();
        assert_eq!(
            cfg,
            json!({"name": "eth1", "mtu": 9000, "description": "fusion", "enabled": true})
        );
        b.fin().await;
    }

    // exigence: gNMI-spec-3.4.6-MUST-3, gNMI-spec-3.4-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s03_set_delete_idempotent() {
        let b = Banc::nouveau(|_| {}).await;
        let avant = b.donnees();
        // Un chemin absent, puis un chemin hors schéma : réussis, rien ne change.
        for absent in ["interfaces/interface[name=eth9]", "inconnu/hors/schema"] {
            let demande = DemandeSet {
                suppressions: vec![ch(absent)],
                ..DemandeSet::default()
            };
            let reponse = b.client.ecrire(&demande).await.unwrap();
            assert_eq!(reponse.resultats.len(), 1, "{absent}");
            assert_eq!(reponse.resultats[0].operation, OperationSetControle::Delete);
            assert_eq!(reponse.resultats[0].code, 0);
            assert_eq!(b.donnees(), avant);
        }
        // Supprimer deux fois la même chose réussit deux fois.
        let demande = DemandeSet {
            suppressions: vec![ch("interfaces/interface[name=eth1]")],
            ..DemandeSet::default()
        };
        assert!(b.client.ecrire(&demande).await.is_ok());
        let apres_une = b.donnees();
        assert!(b.client.ecrire(&demande).await.is_ok());
        assert_eq!(b.donnees(), apres_une);
        b.fin().await;
    }

    // exigence: gNMI-spec-3.4.6-MUST-1, gNMI-spec-3.4.6-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s08_set_delete_recursif_et_jokers() {
        let b = Banc::nouveau(|_| {}).await;
        // Récursif : l'entrée disparaît avec tout ce qu'elle contient.
        let demande = DemandeSet {
            suppressions: vec![ch("interfaces/interface[name=eth0]")],
            ..DemandeSet::default()
        };
        b.client.ecrire(&demande).await.unwrap();
        let mut attendu = donnees();
        attendu["interfaces"]["interface"]
            .as_array_mut()
            .map(|a| a.remove(0));
        assert_eq!(b.donnees(), attendu);
        b.fin().await;

        // Les jokers d'un `delete` sont développés.
        let b = Banc::nouveau(|_| {}).await;
        let demande = DemandeSet {
            suppressions: vec![ch("interfaces/interface[name=*]/config/description")],
            ..DemandeSet::default()
        };
        b.client.ecrire(&demande).await.unwrap();
        let apres = b.donnees();
        for k in 0..2 {
            let cfg = &apres["interfaces"]["interface"][k]["config"];
            assert!(cfg.get("description").is_none(), "{cfg}");
            assert!(cfg.get("mtu").is_some());
        }
        b.fin().await;
    }

    // exigence: gNMI-spec-3.4-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s04_set_ordre_operations() {
        let b = Banc::nouveau(|_| {}).await;
        let e0 = "interfaces/interface[name=eth0]";
        // Ordre canonique : delete, puis replace, puis update. Le résultat n'est obtenu dans aucun
        // autre ordre : un delete tardif effacerait « final », un replace tardif aussi.
        let demande = DemandeSet {
            prefixe: None,
            suppressions: vec![ch(&format!("{e0}/config/description"))],
            remplacements: vec![maj(
                &format!("{e0}/config"),
                &json!({"name": "eth0", "mtu": 1400}),
            )],
            mises_a_jour: vec![maj(&format!("{e0}/config/description"), &json!("final"))],
        };
        let reponse = b.client.ecrire(&demande).await.unwrap();
        let operations: Vec<OperationSetControle> =
            reponse.resultats.iter().map(|r| r.operation).collect();
        assert_eq!(
            operations,
            vec![
                OperationSetControle::Delete,
                OperationSetControle::Replace,
                OperationSetControle::Update
            ]
        );
        let cfg = b.donnees()["interfaces"]["interface"][0]["config"].clone();
        assert_eq!(
            cfg,
            json!({"name": "eth0", "mtu": 1400, "description": "final"})
        );
        // Un seul `SetRequest` est parti, avec les trois listes dans cet ordre.
        let sets = entrees_set(&b.sim);
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].demande_set().unwrap(), Some(demande));
        b.fin().await;
    }

    // exigence: gNMI-spec-3.4-MUST-1, gNMI-spec-3.4.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s09_set_ordre_dans_chaque_liste() {
        let b = Banc::nouveau(|_| {}).await;
        let m = "interfaces/interface[name=eth0]/config/mtu";
        let demande = DemandeSet {
            mises_a_jour: vec![maj(m, &json!(1400)), maj(m, &json!(1450))],
            ..DemandeSet::default()
        };
        let reponse = b.client.ecrire(&demande).await.unwrap();
        // Un résultat par opération, dans l'ordre de la requête ; la dernière valeur l'emporte.
        assert_eq!(reponse.resultats.len(), 2);
        assert!(reponse.resultats.iter().all(|r| r.code == 0));
        assert_eq!(
            b.donnees()["interfaces"]["interface"][0]["config"]["mtu"],
            json!(1450)
        );
        // Requête sans opération : réponse vide, rien d'appliqué.
        let avant = b.donnees();
        let vide = b.client.ecrire(&DemandeSet::default()).await.unwrap();
        assert!(vide.resultats.is_empty());
        assert_eq!(b.donnees(), avant);
        b.fin().await;
    }

    // exigence: gNMI-spec-3.4-MUST-1, gNMI-spec-3.4.3-MUST-1, gNMI-spec-3.4.7-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s05_set_atomicite_rollback() {
        let b = Banc::nouveau(|_| {}).await;
        let avant = b.donnees();
        let octets_avant = serde_json::to_vec(&avant).unwrap();
        let e0 = "interfaces/interface[name=eth0]";
        let e1 = "interfaces/interface[name=eth1]";

        // Une modification invalide au milieu d'un lot : rejet global, code de l'opération fautive.
        let demande = DemandeSet {
            prefixe: None,
            suppressions: vec![ch(&format!("{e1}/config/description"))],
            remplacements: vec![maj(
                &format!("{e0}/config"),
                &json!({"name": "eth0", "mtu": 1300}),
            )],
            mises_a_jour: vec![
                maj(&format!("{e0}/config/description"), &json!("valide")),
                maj(&format!("{e1}/config/mtu"), &json!(99999)),
                maj(&format!("{e0}/config/enabled"), &json!(false)),
            ],
        };
        let (code, message, details) = statut(b.client.ecrire(&demande).await);
        assert_eq!(code, 3, "{message}");
        assert!(
            message.contains("mtu"),
            "le message nomme le chemin : {message}"
        );
        // Sans `details_set_precis`, aucun détail : le client ne doit pas inventer de rang.
        assert!(details.is_empty());
        assert!(!message.starts_with("opération"), "{message}");
        // Le magasin est identique à l'octet près.
        assert_eq!(b.donnees(), avant);
        assert_eq!(serde_json::to_vec(&b.donnees()).unwrap(), octets_avant);

        // Chemin d'écriture hors schéma : NOT_FOUND, et rien n'est appliqué.
        let demande = DemandeSet {
            mises_a_jour: vec![
                maj(&format!("{e0}/config/mtu"), &json!(1400)),
                maj(&format!("{e0}/config/inexistant"), &json!(1)),
            ],
            ..DemandeSet::default()
        };
        let (code, _, _) = statut(b.client.ecrire(&demande).await);
        assert_eq!(code, 5);
        assert_eq!(b.donnees(), avant);
        b.fin().await;
    }

    // exigence: gNMI-spec-3.4.7-MUST-2, gNMI-spec-3.4.7-MUST-3, gNMI-spec-3.4.7-SHOULD-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s10_set_details_precis_de_l_echec() {
        let b = Banc::nouveau(|c| c.particularites.details_set_precis = true).await;
        let avant = b.donnees();
        let e0 = "interfaces/interface[name=eth0]";
        let e1 = "interfaces/interface[name=eth1]";
        let suppression = ch(&format!("{e1}/config/description"));
        let remplacement = ch(&format!("{e0}/config"));
        let mise_a_jour = ch(&format!("{e1}/config/mtu"));

        // Opération fautive en 3e position (mise à jour).
        let demande = DemandeSet {
            prefixe: None,
            suppressions: vec![suppression.clone()],
            remplacements: vec![MiseAJourControle {
                chemin: remplacement.clone(),
                valeur: jv(&json!({"name": "eth0", "mtu": 1300})),
            }],
            mises_a_jour: vec![MiseAJourControle {
                chemin: mise_a_jour.clone(),
                valeur: jv(&json!(99999)),
            }],
        };
        let (code, message, details) = statut(b.client.ecrire(&demande).await);
        assert_eq!(code, 3, "{message}");
        assert!(message.starts_with("opération 3/3 : update "), "{message}");
        assert_eq!(details.len(), 3);
        let codes: Vec<i32> = details.iter().map(|d| d.code).collect();
        assert_eq!(codes, vec![10, 10, 3]);
        let operations: Vec<OperationSetControle> = details.iter().map(|d| d.operation).collect();
        assert_eq!(
            operations,
            vec![
                OperationSetControle::Delete,
                OperationSetControle::Replace,
                OperationSetControle::Update
            ]
        );
        assert!(details[0].chemin.equivalent(&suppression));
        assert!(details[1].chemin.equivalent(&remplacement));
        assert!(details[2].chemin.equivalent(&mise_a_jour));
        assert_eq!(b.donnees(), avant);

        // Deux opérations fautives : la première dans l'ordre d'application (le remplacement,
        // rang 2) porte son code, toutes les autres `ABORTED`.
        let demande = DemandeSet {
            prefixe: None,
            suppressions: vec![suppression],
            remplacements: vec![MiseAJourControle {
                chemin: remplacement,
                valeur: jv(&json!({"name": "eth0", "mtu": 5})),
            }],
            mises_a_jour: vec![MiseAJourControle {
                chemin: mise_a_jour,
                valeur: jv(&json!(99999)),
            }],
        };
        let (code, message, details) = statut(b.client.ecrire(&demande).await);
        assert_eq!(code, 3, "{message}");
        assert!(message.starts_with("opération 2/3 : replace "), "{message}");
        let codes: Vec<i32> = details.iter().map(|d| d.code).collect();
        assert_eq!(codes, vec![10, 3, 10]);
        assert_eq!(b.donnees(), avant);
        b.fin().await;
    }

    // exigence: gNMI-spec-2.3.1-MUST-1, gNMI-spec-3.4.7-MUST-3, gNMI-spec-3.4.5-MUST-1, gNMI-spec-3.4.5-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s06_set_valeur_invalide_rejetee() {
        let b = Banc::nouveau(|_| {}).await;
        let avant = b.donnees();
        let e1 = "interfaces/interface[name=eth1]";
        let longue = "x".repeat(65);
        let cas: Vec<(&str, MiseAJourControle)> = vec![
            (
                "mauvais genre JSON",
                maj(&format!("{e1}/config/mtu"), &json!("abc")),
            ),
            (
                "hors plage (trop bas)",
                maj(&format!("{e1}/config/mtu"), &json!(10)),
            ),
            (
                "hors plage (trop haut)",
                maj(&format!("{e1}/config/mtu"), &json!(99999)),
            ),
            (
                "chaîne trop longue",
                maj(&format!("{e1}/config/description"), &json!(longue)),
            ),
            (
                "énumération inconnue",
                maj(&format!("{e1}/config/type"), &json!("bogus")),
            ),
            (
                "booléen invalide",
                maj(&format!("{e1}/config/enabled"), &json!("oui")),
            ),
            (
                "entier 64 bits en nombre JSON",
                maj(&format!("{e1}/config/speed"), &json!(1000)),
            ),
            (
                "charge JSON corrompue",
                MiseAJourControle {
                    chemin: ch(&format!("{e1}/config/mtu")),
                    valeur: ValeurControle::JsonIetf(b"{pas du json".to_vec()),
                },
            ),
            (
                "feuille d'état en écriture",
                maj(&format!("{e1}/state/oper-status"), &json!("UP")),
            ),
            (
                "clés de liste absentes du chemin",
                maj("interfaces/interface/config/mtu", &json!(1400)),
            ),
            (
                "clé du chemin contredite par la valeur",
                maj(e1, &json!({"name": "eth2"})),
            ),
            (
                "joker dans un update",
                maj("interfaces/interface[name=*]/config/mtu", &json!(1400)),
            ),
            (
                "valeur invalide dans un conteneur",
                maj(&format!("{e1}/config"), &json!({"mtu": "abc"})),
            ),
        ];
        for (nom, mise_a_jour) in cas {
            let demande = DemandeSet {
                mises_a_jour: vec![mise_a_jour],
                ..DemandeSet::default()
            };
            let (code, message, _) = statut(b.client.ecrire(&demande).await);
            assert_eq!(code, 3, "{nom} : {message}");
            assert!(!message.is_empty(), "{nom}");
            assert_eq!(b.donnees(), avant, "{nom} : le magasin a changé");
        }
        // Les valeurs valides du même genre passent (le refus ci-dessus vient bien de la valeur).
        let ok = DemandeSet {
            mises_a_jour: vec![
                maj(&format!("{e1}/config/mtu"), &json!(9216)),
                maj(&format!("{e1}/config/type"), &json!("softwareLoopback")),
                maj(&format!("{e1}/config/speed"), &json!("40000000000")),
            ],
            ..DemandeSet::default()
        };
        assert!(b.client.ecrire(&ok).await.is_ok());
        assert_eq!(
            b.donnees()["interfaces"]["interface"][1]["config"]["speed"],
            json!("40000000000")
        );
        b.fin().await;
    }

    // exigence: gNMI-spec-2.5-MUST-1, gNMI-spec-3.4.7-MUST-3, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s11_set_codes_selon_le_mode_et_l_encodage() {
        // Équipement en lecture seule : PERMISSION_DENIED, Get toujours possible.
        let b = Banc::nouveau(|c| c.mode_datastore = ModeDatastore::LectureSeule).await;
        let avant = b.donnees();
        let (code, message, _) = statut(
            b.client
                .ecrire(&set_maj(
                    "system/config/domain-name",
                    &json!("autre.example"),
                ))
                .await,
        );
        assert_eq!(code, 7, "{message}");
        assert_eq!(b.donnees(), avant);
        assert!(
            b.client
                .lire(&get(&["system/config/hostname"]))
                .await
                .is_ok()
        );
        b.fin().await;

        // Encodage `JSON_IETF` non annoncé : UNIMPLEMENTED ; `JSON` accepté.
        let b = Banc::nouveau(|c| c.encodages = vec![EncodageControle::Json]).await;
        let avant = b.donnees();
        let (code, _, _) = statut(
            b.client
                .ecrire(&set_maj(
                    "system/config/domain-name",
                    &json!("autre.example"),
                ))
                .await,
        );
        assert_eq!(code, 12);
        assert_eq!(b.donnees(), avant);
        let demande = DemandeSet {
            mises_a_jour: vec![MiseAJourControle {
                chemin: ch("system/config/domain-name"),
                valeur: ValeurControle::Json(b"\"json.example\"".to_vec()),
            }],
            ..DemandeSet::default()
        };
        assert!(b.client.ecrire(&demande).await.is_ok());
        assert_eq!(
            b.donnees()["system"]["config"]["domain-name"],
            json!("json.example")
        );
        b.fin().await;
    }

    // exigence: gNMI-spec-3.4.3-MUST-1, gNMI-spec-3.4.3-MUST-3, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn s12_set_serialises_sans_mise_a_jour_perdue() {
        let b = Banc::nouveau(|_| {}).await;
        let Banc { sim, client, .. } = b;
        let sim = Arc::new(sim);
        let client = Arc::new(client);
        let mut taches = Vec::new();
        for k in 0..16 {
            let client = client.clone();
            taches.push(tokio::spawn(async move {
                let nom = format!("if{k}");
                let demande = set_maj(
                    &format!("interfaces/interface[name={nom}]/config"),
                    &json!({"name": nom, "mtu": 1500}),
                );
                client.ecrire(&demande).await.map(|_| ())
            }));
        }
        let mut hors_bande = Vec::new();
        for k in 0..16 {
            let sim = sim.clone();
            hors_bande.push(tokio::task::spawn_blocking(move || {
                let nom = format!("oob{k}");
                sim.ecrire_hors_bande(
                    &ch(&format!("interfaces/interface[name={nom}]/config")),
                    json!({"name": nom, "mtu": 1200}),
                )
            }));
        }
        for t in taches {
            assert!(t.await.unwrap().is_ok());
        }
        for t in hors_bande {
            assert!(t.await.unwrap().is_ok());
        }
        // Rien n'est perdu : les deux interfaces d'origine, 16 écritures de Set, 16 hors bande.
        let donnees = sim.donnees("openconfig").unwrap();
        let noms: Vec<String> = donnees["interfaces"]["interface"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(noms.len(), 2 + 16 + 16, "{noms:?}");
        for k in 0..16 {
            assert!(noms.contains(&format!("if{k}")) && noms.contains(&format!("oob{k}")));
        }
        assert_eq!(sim.compteur_requetes(RpcGnmi::Set), 16);
        if let Ok(client) = Arc::try_unwrap(client) {
            client.fermer().await;
        }
        if let Ok(sim) = Arc::try_unwrap(sim) {
            sim.arreter().await;
        }
    }

    // exigence: gNMI-spec-3.4-MUST-1, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s13_ecritures_hors_bande() {
        let b = Banc::nouveau(|_| {}).await;
        b.sim
            .ecrire_hors_bande(
                &ch("interfaces/interface[name=eth0]/config/mtu"),
                json!(1600),
            )
            .unwrap();
        assert_eq!(
            b.donnees()["interfaces"]["interface"][0]["config"]["mtu"],
            json!(1600)
        );
        // Le chemin est validé comme celui d'un `update`.
        let refus = b.sim.ecrire_hors_bande(
            &ch("interfaces/interface[name=eth0]/config/mtu"),
            json!("abc"),
        );
        assert!(refus.is_err());
        assert_eq!(
            b.donnees()["interfaces"]["interface"][0]["config"]["mtu"],
            json!(1600)
        );
        // Suppression hors bande : sans erreur si le chemin est absent.
        b.sim
            .supprimer_hors_bande(&ch("interfaces/interface[name=eth1]"))
            .unwrap();
        b.sim
            .supprimer_hors_bande(&ch("interfaces/interface[name=eth1]"))
            .unwrap();
        assert_eq!(
            b.donnees()["interfaces"]["interface"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );
        // Remplacement complet : l'origine inconnue donne `None`.
        b.sim
            .remplacer_donnees(
                "openconfig",
                json!({"system": {"config": {"hostname": "autre"}}}),
            )
            .unwrap();
        assert_eq!(
            b.donnees(),
            json!({"system": {"config": {"hostname": "autre"}}})
        );
        assert!(b.sim.donnees("origine-inconnue").is_none());
        // Rien de cela n'est passé par un `Set` : le journal est vide.
        assert!(b.sim.journal_requetes().is_empty());
        let relu = b
            .client
            .lire(&get(&["system/config/hostname"]))
            .await
            .unwrap();
        assert_eq!(
            relu.notifications[0].mises_a_jour[0]
                .valeur
                .vers_json()
                .unwrap(),
            json!("autre")
        );
        b.fin().await;
    }

    // ------------------------------------------------------------------------------------
    // Défauts volontaires
    // ------------------------------------------------------------------------------------

    fn set_lot_invalide() -> DemandeSet {
        DemandeSet {
            mises_a_jour: vec![
                maj("interfaces/interface[name=eth0]/config/mtu", &json!(1400)),
                maj("interfaces/interface[name=eth1]/config/mtu", &json!(99999)),
            ],
            ..DemandeSet::default()
        }
    }

    // exigence: gNMI-spec-3.4.3-MUST-1, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn d01_defaut_set_non_atomique() {
        // Avec le défaut : l'opération invalide est refusée, mais celle qui la précède reste.
        let b = Banc::nouveau(|c| c.defauts.set_non_atomique = true).await;
        let (code, _, _) = statut(b.client.ecrire(&set_lot_invalide()).await);
        assert_eq!(code, 3);
        let mut partiel = donnees();
        partiel["interfaces"]["interface"][0]["config"]["mtu"] = json!(1400);
        assert_eq!(b.donnees(), partiel);
        // Un lot valide reste normal, même avec le défaut.
        let ok = DemandeSet {
            mises_a_jour: vec![maj("system/config/domain-name", &json!("ok.example"))],
            ..DemandeSet::default()
        };
        assert!(b.client.ecrire(&ok).await.is_ok());
        b.fin().await;

        // Sans le défaut : rien n'est appliqué (le défaut ne casse que ce qu'il annonce).
        let b = Banc::nouveau(|_| {}).await;
        let (code, _, _) = statut(b.client.ecrire(&set_lot_invalide()).await);
        assert_eq!(code, 3);
        assert_eq!(b.donnees(), donnees());
        b.fin().await;
    }

    // exigence: gNMI-spec-3.4.6-MUST-1, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn d02_defaut_suppression_incomplete() {
        let suppression = DemandeSet {
            suppressions: vec![ch("interfaces/interface[name=eth1]")],
            ..DemandeSet::default()
        };
        let mut sans_entree = donnees();
        sans_entree["interfaces"]["interface"]
            .as_array_mut()
            .map(|a| a.remove(1));

        // Sans le défaut : l'entrée disparaît complètement.
        let b = Banc::nouveau(|_| {}).await;
        b.client.ecrire(&suppression).await.unwrap();
        assert_eq!(b.donnees(), sans_entree);
        b.fin().await;

        // Avec le défaut : le Set réussit mais il reste des morceaux de l'entrée.
        let b = Banc::nouveau(|c| c.defauts.suppression_incomplete = true).await;
        let reponse = b.client.ecrire(&suppression).await.unwrap();
        assert_eq!(reponse.resultats[0].code, 0);
        assert_ne!(b.donnees(), sans_entree);
        // La suppression d'une feuille n'est pas touchée par le défaut.
        let feuille = DemandeSet {
            suppressions: vec![ch("system/config/domain-name")],
            ..DemandeSet::default()
        };
        let avant = b.donnees();
        b.client.ecrire(&feuille).await.unwrap();
        let mut attendu = avant;
        attendu["system"]["config"]
            .as_object_mut()
            .map(|o| o.remove("domain-name"));
        assert_eq!(b.donnees(), attendu);
        b.fin().await;
    }

    async fn lire_six_fois(client: &ClientControleGnmi) -> Vec<Vec<String>> {
        let mut ordres = Vec::new();
        for _ in 0..6 {
            let r = client.lire(&get(&["interfaces/interface"])).await.unwrap();
            ordres.push(noms_de_la_liste(&r));
        }
        ordres
    }

    fn noms_de_la_liste(reponse: &ReponseGetControle) -> Vec<String> {
        reponse.notifications[0].mises_a_jour[0]
            .valeur
            .vers_json()
            .map(|v| {
                v.as_array()
                    .map(|a| {
                        a.iter()
                            .map(|e| e["name"].as_str().unwrap_or("?").to_string())
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .unwrap_or_default()
    }

    // exigence: gNMI-spec-3.3-MUST-1, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn d03_defaut_lecture_reordonnee() {
        let attendu: Vec<String> = (0..5).map(|k| format!("eth{k}")).collect();
        // Sans le défaut : toujours l'ordre du magasin.
        let b = Banc::nouveau(|c| {
            c.donnees_initiales
                .insert("openconfig".to_string(), donnees_n(5));
        })
        .await;
        let ordres = lire_six_fois(&b.client).await;
        assert!(ordres.iter().all(|o| *o == attendu), "{ordres:?}");
        b.fin().await;

        // Avec le défaut : mêmes entrées, mais pas toujours dans le même ordre.
        let b = Banc::nouveau(|c| {
            c.donnees_initiales
                .insert("openconfig".to_string(), donnees_n(5));
            c.defauts.lecture_reordonnee = true;
        })
        .await;
        let ordres = lire_six_fois(&b.client).await;
        for o in &ordres {
            let mut trie = o.clone();
            trie.sort();
            assert_eq!(
                trie, attendu,
                "les entrées ne doivent ni disparaître ni se répéter"
            );
        }
        let distincts: std::collections::BTreeSet<&Vec<String>> = ordres.iter().collect();
        assert!(
            distincts.len() >= 2,
            "l'ordre n'a jamais changé : {ordres:?}"
        );
        // Le magasin, lui, n'est pas réordonné.
        assert_eq!(b.donnees(), donnees_n(5));
        b.fin().await;
    }

    // ------------------------------------------------------------------------------------
    // Latence, mutisme, pannes, particularités
    // ------------------------------------------------------------------------------------

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b01_injection_latence() {
        let b = Banc::nouveau(|c| {
            c.comportements.latence = Latence {
                fixe: Duration::from_millis(200),
                ..Latence::default()
            };
        })
        .await;
        let t = Instant::now();
        let lecture = b.client.lire(&get(&["system/config/hostname"])).await;
        let ecoule = t.elapsed();
        assert!(lecture.is_ok());
        assert!(
            ecoule >= Duration::from_millis(190),
            "trop rapide : {ecoule:?}"
        );
        assert!(ecoule < Duration::from_secs(5), "trop lent : {ecoule:?}");
        // La latence s'ajoute à chaque RPC.
        let t = Instant::now();
        assert!(b.client.capacites().await.is_ok());
        assert!(t.elapsed() >= Duration::from_millis(190));
        let t = Instant::now();
        assert!(
            b.client
                .ecrire(&set_maj(
                    "system/config/domain-name",
                    &json!("lent.example")
                ))
                .await
                .is_ok()
        );
        assert!(t.elapsed() >= Duration::from_millis(190));
        b.fin().await;

        // Latence fixe plus gigue : jamais en dessous du délai fixe.
        let b = Banc::nouveau(|c| {
            c.comportements.latence = Latence {
                fixe: Duration::from_millis(100),
                gigue: Duration::from_millis(100),
                ..Latence::default()
            };
            c.comportements.graine = 7;
        })
        .await;
        for _ in 0..4 {
            let t = Instant::now();
            assert!(b.client.capacites().await.is_ok());
            assert!(t.elapsed() >= Duration::from_millis(95));
        }
        b.fin().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b02_injection_mutisme() {
        let b = Banc::nouveau(|c| {
            c.comportements.pannes = vec![PanneGnmi {
                declencheur: DeclencheurGnmi::Toujours,
                effet: EffetGnmi::Muet,
                repetition: Repetition::Toujours,
            }];
        })
        .await;
        let impatient = b
            .client_avec(|p| ParametresControleGnmi {
                delai: Duration::from_millis(700),
                ..p
            })
            .await
            .unwrap();
        let t = Instant::now();
        let lecture = impatient.lire(&get(&["system/config/hostname"])).await;
        assert!(est_delai(&lecture, "get"), "{lecture:?}");
        assert!(t.elapsed() >= Duration::from_millis(600));
        let capacites = impatient.capacites().await;
        assert!(est_delai(&capacites, "capabilities"), "{capacites:?}");
        let ecriture = impatient
            .ecrire(&set_maj(
                "system/config/domain-name",
                &json!("muet.example"),
            ))
            .await;
        assert!(est_delai(&ecriture, "set"), "{ecriture:?}");
        // La connexion reste ouverte et rien n'a été appliqué.
        assert!(b.sim.connexions_ouvertes() >= 1);
        assert_eq!(b.donnees(), donnees());
        let muettes = b
            .sim
            .journal_requetes()
            .into_iter()
            .filter(|r| r.decision == DecisionSimulee::Muette)
            .count();
        assert!(muettes >= 3, "{muettes}");

        // Le mutisme se lève à chaud.
        b.sim.definir_pannes(vec![]);
        let neuf = b.client_avec(|p| p).await.unwrap();
        assert!(neuf.lire(&get(&["system/config/hostname"])).await.is_ok());
        b.fin().await;
    }

    async fn lire_hostname(c: &ClientControleGnmi) -> Result<ReponseGetControle, ErreurTestkit> {
        c.lire(&get(&["system/config/hostname"])).await
    }

    fn panne(declencheur: DeclencheurGnmi, effet: EffetGnmi, repetition: Repetition) -> PanneGnmi {
        PanneGnmi {
            declencheur,
            effet,
            repetition,
        }
    }

    fn statut_effet(code: i32, message: &str) -> EffetGnmi {
        EffetGnmi::Statut {
            code,
            message: message.to_string(),
        }
    }

    // exigence: BRIEF-BANC-2, gNMI-spec-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b03_erreur_forcee_sur_chemin() {
        let b = Banc::nouveau(|c| {
            c.comportements.pannes = vec![panne(
                DeclencheurGnmi::Chemin {
                    rpc: Some(RpcGnmi::Get),
                    motif: "/interfaces/interface[name=eth1]/*".to_string(),
                },
                statut_effet(15, "panne-programmee"),
                Repetition::Toujours,
            )];
        })
        .await;
        // Le chemin visé reçoit le code programmé et le message.
        let (code, message, _) = statut(
            b.client
                .lire(&get(&["interfaces/interface[name=eth1]/config"]))
                .await,
        );
        assert_eq!(code, 15);
        assert!(message.contains("panne-programmee"), "{message}");
        // Un autre chemin, ou un autre RPC, n'est pas touché.
        assert!(
            b.client
                .lire(&get(&["interfaces/interface[name=eth0]/config"]))
                .await
                .is_ok()
        );
        assert!(
            b.client
                .ecrire(&set_maj(
                    "interfaces/interface[name=eth1]/config/mtu",
                    &json!(1400)
                ))
                .await
                .is_ok()
        );
        // `*` remplace aussi une valeur de clé entière.
        b.sim.definir_pannes(vec![panne(
            DeclencheurGnmi::Chemin {
                rpc: None,
                motif: "/interfaces/interface[name=*]/config/mtu".to_string(),
            },
            statut_effet(14, "tous-rpc"),
            Repetition::Toujours,
        )]);
        let avant = b.donnees();
        let (code, _, _) = statut(
            b.client
                .ecrire(&set_maj(
                    "interfaces/interface[name=eth0]/config/mtu",
                    &json!(1300),
                ))
                .await,
        );
        assert_eq!(code, 14);
        assert_eq!(b.donnees(), avant, "un statut forcé n'applique rien");
        let (code, _, _) = statut(
            b.client
                .lire(&get(&["interfaces/interface[name=eth0]/config/mtu"]))
                .await,
        );
        assert_eq!(code, 14);
        assert!(
            b.client
                .lire(&get(&["system/config/hostname"]))
                .await
                .is_ok()
        );
        b.fin().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b05_pannes_declencheurs_et_repetition() {
        let b = Banc::nouveau(|_| {}).await;
        let lire = || lire_hostname(&b.client);
        // Sur un type de RPC.
        b.sim.definir_pannes(vec![panne(
            DeclencheurGnmi::Rpc(RpcGnmi::Set),
            statut_effet(14, "sur-set"),
            Repetition::Toujours,
        )]);
        assert!(lire().await.is_ok());
        let (code, _, _) = statut(
            b.client
                .ecrire(&set_maj("system/config/domain-name", &json!("x.example")))
                .await,
        );
        assert_eq!(code, 14);

        // Après deux RPC normaux, une seule fois : le troisième échoue, le quatrième réussit.
        b.sim.definir_pannes(vec![panne(
            DeclencheurGnmi::ApresRequetes(2),
            statut_effet(14, "troisieme"),
            Repetition::UneFois,
        )]);
        assert!(lire().await.is_ok());
        assert!(lire().await.is_ok());
        let (code, message, _) = statut(lire().await);
        assert_eq!(code, 14, "{message}");
        assert!(lire().await.is_ok());
        assert!(lire().await.is_ok());

        // Toujours, avec deux pannes : la première de la liste l'emporte.
        b.sim.definir_pannes(vec![
            panne(
                DeclencheurGnmi::Toujours,
                statut_effet(14, "premiere"),
                Repetition::Toujours,
            ),
            panne(
                DeclencheurGnmi::Toujours,
                statut_effet(9, "seconde"),
                Repetition::Toujours,
            ),
        ]);
        for _ in 0..2 {
            let (code, _, _) = statut(lire().await);
            assert_eq!(code, 14);
        }
        // Une panne « une fois » s'épuise dès qu'elle se déclenche, puis la suivante prend le relais.
        b.sim.definir_pannes(vec![
            panne(
                DeclencheurGnmi::Toujours,
                statut_effet(14, "premiere"),
                Repetition::UneFois,
            ),
            panne(
                DeclencheurGnmi::Toujours,
                statut_effet(9, "seconde"),
                Repetition::Toujours,
            ),
        ]);
        let (c1, _, _) = statut(lire().await);
        let (c2, _, _) = statut(lire().await);
        assert_eq!((c1, c2), (14, 9));
        // Le journal garde le code rendu.
        let derniere = b.sim.journal_requetes().pop().unwrap();
        assert_eq!(
            derniere.decision,
            DecisionSimulee::Statut {
                code: 9,
                appliquee: false
            }
        );
        // `definir_pannes` remet à zéro : le compteur de `ApresRequetes` repart.
        b.sim.definir_pannes(vec![panne(
            DeclencheurGnmi::ApresRequetes(1),
            statut_effet(14, "deuxieme"),
            Repetition::UneFois,
        )]);
        assert!(lire().await.is_ok());
        let (code, _, _) = statut(lire().await);
        assert_eq!(code, 14);
        b.fin().await;
    }

    // exigence: BRIEF-BANC-2, gNMI-spec-3.4.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b06_pannes_apres_application() {
        let m = "interfaces/interface[name=eth0]/config/mtu";
        // Mensonge volontaire : refus définitif annoncé, changement appliqué.
        let b = Banc::nouveau(|c| {
            c.comportements.pannes = vec![panne(
                DeclencheurGnmi::Rpc(RpcGnmi::Set),
                EffetGnmi::StatutApresApplication {
                    code: 3,
                    message: "refuse-mais-applique".to_string(),
                },
                Repetition::UneFois,
            )];
        })
        .await;
        let (code, message, _) = statut(b.client.ecrire(&set_maj(m, &json!(1400))).await);
        assert_eq!(code, 3);
        assert!(message.contains("refuse-mais-applique"), "{message}");
        assert_eq!(
            b.donnees()["interfaces"]["interface"][0]["config"]["mtu"],
            json!(1400)
        );
        let entree = entrees_set(&b.sim).pop().unwrap();
        assert_eq!(
            entree.decision,
            DecisionSimulee::Statut {
                code: 3,
                appliquee: true
            }
        );
        b.fin().await;

        // Coupure après application : le client n'a pas de réponse, le magasin a changé.
        let b = Banc::nouveau(|c| {
            c.comportements.pannes = vec![panne(
                DeclencheurGnmi::Rpc(RpcGnmi::Set),
                EffetGnmi::CouperApresApplication,
                Repetition::UneFois,
            )];
        })
        .await;
        let resultat = b.client.ecrire(&set_maj(m, &json!(1400))).await;
        assert!(
            matches!(
                resultat,
                Err(ErreurTestkit::Transport { .. } | ErreurTestkit::Statut { .. })
            ),
            "{resultat:?}"
        );
        assert_eq!(
            b.donnees()["interfaces"]["interface"][0]["config"]["mtu"],
            json!(1400)
        );
        let entree = entrees_set(&b.sim).pop().unwrap();
        assert_eq!(entree.decision, DecisionSimulee::Coupee { appliquee: true });
        b.fin().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b07_pannes_coupure_et_connexion() {
        // Coupure avant tout traitement : rien n'est appliqué.
        let b = Banc::nouveau(|c| {
            c.comportements.pannes = vec![panne(
                DeclencheurGnmi::Rpc(RpcGnmi::Set),
                EffetGnmi::CouperConnexion,
                Repetition::UneFois,
            )];
        })
        .await;
        let resultat = b
            .client
            .ecrire(&set_maj(
                "interfaces/interface[name=eth0]/config/mtu",
                &json!(1400),
            ))
            .await;
        assert!(
            matches!(
                resultat,
                Err(ErreurTestkit::Transport { .. } | ErreurTestkit::Statut { .. })
            ),
            "{resultat:?}"
        );
        assert_eq!(b.donnees(), donnees());
        let entree = entrees_set(&b.sim).pop().unwrap();
        assert_eq!(
            entree.decision,
            DecisionSimulee::Coupee { appliquee: false }
        );
        b.fin().await;

        // Connexion refusée avant la poignée de main TLS, puis rétablie.
        let b = Banc::nouveau(|_| {}).await;
        b.sim.definir_pannes(vec![panne(
            DeclencheurGnmi::Toujours,
            EffetGnmi::RefuserConnexion,
            Repetition::Toujours,
        )]);
        assert!(b.client_avec(|p| p).await.is_err());
        b.sim.definir_pannes(vec![]);
        let c = b.client_avec(|p| p).await.unwrap();
        assert!(c.capacites().await.is_ok());
        b.fin().await;

        // Après `n` connexions : la `n+1`-ième est refusée.
        let b = Banc::nouveau(|_| {}).await;
        b.sim.definir_pannes(vec![panne(
            DeclencheurGnmi::ApresConnexions(2),
            EffetGnmi::RefuserConnexion,
            Repetition::UneFois,
        )]);
        let un = b.client_avec(|p| p).await.unwrap();
        assert!(un.capacites().await.is_ok());
        assert!(b.client_avec(|p| p).await.is_err());
        let autre = b.client_avec(|p| p).await.unwrap();
        assert!(autre.capacites().await.is_ok());
        b.fin().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b08_panne_delai_puis_traitement() {
        let b = Banc::nouveau(|c| {
            c.comportements.pannes = vec![panne(
                DeclencheurGnmi::Rpc(RpcGnmi::Get),
                EffetGnmi::Delai(Duration::from_millis(300)),
                Repetition::UneFois,
            )];
        })
        .await;
        let t = Instant::now();
        let r = b.client.lire(&get(&["system/config/hostname"])).await;
        assert!(
            t.elapsed() >= Duration::from_millis(280),
            "{:?}",
            t.elapsed()
        );
        // Après l'attente, la requête est traitée normalement.
        assert_eq!(
            r.unwrap().notifications[0].mises_a_jour[0]
                .valeur
                .vers_json()
                .unwrap(),
            json!("sim-1")
        );
        let t = Instant::now();
        assert!(
            b.client
                .lire(&get(&["system/config/hostname"]))
                .await
                .is_ok()
        );
        assert!(t.elapsed() < Duration::from_millis(280));
        b.fin().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b04_particularite_arista() {
        let b = Banc::nouveau(|c| c.particularites.origine_obligatoire = true).await;
        let sans_origine = DemandeGet {
            chemins: vec![chemin(None, "system/config/hostname")],
            ..get(&[])
        };
        let (code, message, _) = statut(b.client.lire(&sans_origine).await);
        assert_eq!(code, 3, "{message}");
        // Origine dans le chemin, ou dans le préfixe : acceptée.
        assert!(
            b.client
                .lire(&get(&["system/config/hostname"]))
                .await
                .is_ok()
        );
        let par_prefixe = DemandeGet {
            prefixe: Some(prefixe_oc()),
            chemins: vec![chemin(None, "system/config/hostname")],
            ..get(&[])
        };
        assert!(b.client.lire(&par_prefixe).await.is_ok());
        // Même règle pour Set : refusé sans origine, rien n'est appliqué.
        let demande = DemandeSet {
            mises_a_jour: vec![MiseAJourControle {
                chemin: chemin(None, "system/config/domain-name"),
                valeur: jv(&json!("sans-origine.example")),
            }],
            ..DemandeSet::default()
        };
        let (code, _, _) = statut(b.client.ecrire(&demande).await);
        assert_eq!(code, 3);
        assert_eq!(b.donnees(), donnees());
        b.fin().await;

        // Sans la particularité, l'origine par défaut s'applique.
        let b = Banc::nouveau(|_| {}).await;
        assert!(b.client.lire(&sans_origine).await.is_ok());
        b.fin().await;
    }

    // ------------------------------------------------------------------------------------
    // Subscribe
    // ------------------------------------------------------------------------------------

    // exigence: gNMI-spec-3.5.1.1-MUST-1, gNMI-spec-2.4.1-MUST-1, gNMI-spec-3.5.1.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u01_subscribe_once() {
        let b = Banc::nouveau(|_| {}).await;
        let demande = liste(
            ModeSouscription::Once,
            vec![
                abo("system/config/hostname", ModeFlux::ChoisiParCible),
                abo(
                    "interfaces/interface[name=eth1]/config",
                    ModeFlux::ChoisiParCible,
                ),
            ],
        );
        let mut flux = b.client.souscrire(&demande).await.unwrap();
        assert_eq!(flux.mode(), ModeSouscription::Once);
        let (notifs, fin) = etat_initial(&mut flux).await;
        assert!(matches!(fin, Evt::Synchro), "{fin:?}");
        // Une notification par abonnement, avec le préfixe de la requête.
        assert_eq!(notifs.len(), 2);
        assert!(notifs.iter().all(|n| n.prefixe == Some(prefixe_oc())));
        assert!(notifs.iter().all(|n| n.horodatage_ns == T0));
        assert_eq!(
            feuilles(&notifs[0]),
            BTreeMap::from([("/system/config/hostname".to_string(), json!("sim-1"))])
        );
        // Une mise à jour par feuille sous le chemin (pas un blob par sous-arbre).
        let n1 = &notifs[1];
        assert_eq!(n1.mises_a_jour.len(), 4);
        for u in &n1.mises_a_jour {
            let v = u.valeur.vers_json().unwrap();
            assert!(!v.is_object() && !v.is_array(), "{v}");
        }
        let e1 = "/interfaces/interface[name=eth1]/config";
        assert_eq!(
            feuilles(n1),
            BTreeMap::from([
                (format!("{e1}/name"), json!("eth1")),
                (format!("{e1}/mtu"), json!(9000)),
                (format!("{e1}/description"), json!("lien-b")),
                (format!("{e1}/enabled"), json!(true)),
            ])
        );
        // Puis le RPC se termine avec le statut OK.
        assert!(matches!(evt(&mut flux, 5000).await, Evt::Fin));
        // Chaque message du flux est une entrée du journal.
        let journal = b.sim.journal_requetes();
        assert_eq!(
            journal
                .iter()
                .filter(|r| r.rpc == RpcGnmi::Subscribe)
                .count(),
            1
        );
        b.fin().await;
    }

    // exigence: gNMI-spec-3.5.1.1-MUST-3, gNMI-spec-3.5.1.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u02_subscribe_poll() {
        let b = Banc::nouveau(|_| {}).await;
        let demande = liste(
            ModeSouscription::Poll,
            vec![abo("system/config/hostname", ModeFlux::ChoisiParCible)],
        );
        let mut flux = b.client.souscrire(&demande).await.unwrap();
        assert_eq!(flux.mode(), ModeSouscription::Poll);
        // Rien tant que le client n'interroge pas.
        assert!(matches!(evt(&mut flux, 500).await, Evt::Delai));
        flux.interroger().await.unwrap();
        let (notifs, fin) = etat_initial(&mut flux).await;
        assert!(matches!(fin, Evt::Synchro), "{fin:?}");
        assert_eq!(notifs.len(), 1);
        assert_eq!(
            feuilles(&notifs[0]).get("/system/config/hostname"),
            Some(&json!("sim-1"))
        );
        // Le flux reste ouvert ; un changement hors bande se lit au prochain `Poll`.
        assert!(matches!(evt(&mut flux, 300).await, Evt::Delai));
        b.sim
            .ecrire_hors_bande(&ch("system/config/hostname"), json!("sim-2"))
            .unwrap();
        flux.interroger().await.unwrap();
        let (notifs, fin) = etat_initial(&mut flux).await;
        assert!(matches!(fin, Evt::Synchro), "{fin:?}");
        assert_eq!(
            feuilles(&notifs[0]).get("/system/config/hostname"),
            Some(&json!("sim-2"))
        );
        // Chaque message (liste, deux `Poll`) est une entrée du journal.
        assert_eq!(
            b.sim
                .journal_requetes()
                .iter()
                .filter(|r| r.rpc == RpcGnmi::Subscribe)
                .count(),
            3
        );
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Subscribe), 3);
        flux.fermer().await;
        b.fin().await;
    }

    // exigence: gNMI-spec-3.5.1.1-MUST-2, gNMI-spec-3.5.1.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u03_stream_echantillon() {
        let b = Banc::nouveau(|_| {}).await;
        let chemin_etat = "interfaces/interface[name=eth0]/state/oper-status";
        let cle = "/interfaces/interface[name=eth0]/state/oper-status";
        let mut a = abo(chemin_etat, ModeFlux::Echantillon);
        a.intervalle_ns = 50_000_000;
        let demande = liste(ModeSouscription::Stream, vec![a.clone()]);
        let mut flux = b.client.souscrire(&demande).await.unwrap();
        assert_eq!(flux.mode(), ModeSouscription::Stream);
        // État courant, puis `sync_response`, puis des échantillons réguliers.
        let (notifs, fin) = etat_initial(&mut flux).await;
        assert!(matches!(fin, Evt::Synchro), "{fin:?}");
        assert_eq!(notifs.len(), 1);
        assert_eq!(feuilles(&notifs[0]).get(cle), Some(&json!("UP")));
        for _ in 0..3 {
            match evt(&mut flux, 5000).await {
                Evt::Notif(n) => assert_eq!(feuilles(&n).get(cle), Some(&json!("UP"))),
                autre => assert!(matches!(autre, Evt::Notif(_)), "{autre:?}"),
            }
        }
        flux.fermer().await;

        // `supprimer_redondants` : rien tant que rien ne change, puis le nouvel état.
        a.supprimer_redondants = true;
        let demande = liste(ModeSouscription::Stream, vec![a.clone()]);
        let mut flux = b.client.souscrire(&demande).await.unwrap();
        let (_, fin) = etat_initial(&mut flux).await;
        assert!(matches!(fin, Evt::Synchro), "{fin:?}");
        assert!(matches!(evt(&mut flux, 700).await, Evt::Delai));
        let mut nouveau = donnees();
        nouveau["interfaces"]["interface"][0]["state"]["oper-status"] = json!("DOWN");
        b.sim.remplacer_donnees("openconfig", nouveau).unwrap();
        match evt(&mut flux, 5000).await {
            Evt::Notif(n) => assert_eq!(feuilles(&n).get(cle), Some(&json!("DOWN"))),
            autre => assert!(matches!(autre, Evt::Notif(_)), "{autre:?}"),
        }
        flux.fermer().await;

        // Battement : même sans changement, une notification revient.
        a.battement_ns = 300_000_000;
        let demande = liste(ModeSouscription::Stream, vec![a]);
        let mut flux = b.client.souscrire(&demande).await.unwrap();
        let (_, fin) = etat_initial(&mut flux).await;
        assert!(matches!(fin, Evt::Synchro), "{fin:?}");
        let mut vu = false;
        for _ in 0..3 {
            if let Evt::Notif(_) = evt(&mut flux, 3000).await {
                vu = true;
                break;
            }
        }
        assert!(vu, "aucune notification de battement");
        flux.fermer().await;
        b.fin().await;
    }

    // exigence: gNMI-spec-3.5.1.2-MUST-2, gNMI-spec-3.4.3-MUST-2, gNMI-spec-3.5.1.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u04_stream_sur_changement() {
        let b = Banc::nouveau(|_| {}).await;
        let demande = liste(
            ModeSouscription::Stream,
            vec![
                abo(
                    "interfaces/interface[name=eth0]/config",
                    ModeFlux::SurChangement,
                ),
                abo(
                    "interfaces/interface[name=eth1]/config",
                    ModeFlux::SurChangement,
                ),
            ],
        );
        let mut flux = b.client.souscrire(&demande).await.unwrap();
        let (notifs, fin) = etat_initial(&mut flux).await;
        assert!(matches!(fin, Evt::Synchro), "{fin:?}");
        assert_eq!(notifs.len(), 2);
        let c0 = "/interfaces/interface[name=eth0]/config";
        let c1 = "/interfaces/interface[name=eth1]/config";

        // Un `Set` accepté : une notification pour l'abonnement touché, avec la feuille modifiée.
        b.client
            .ecrire(&set_maj(
                "interfaces/interface[name=eth0]/config/mtu",
                &json!(1400),
            ))
            .await
            .unwrap();
        match evt(&mut flux, 5000).await {
            Evt::Notif(n) => {
                assert_eq!(
                    feuilles(&n),
                    BTreeMap::from([(format!("{c0}/mtu"), json!(1400))])
                );
                assert!(n.suppressions.is_empty());
            }
            autre => assert!(matches!(autre, Evt::Notif(_)), "{autre:?}"),
        }
        // L'autre abonnement n'est pas touché : rien d'autre ne vient.
        assert!(matches!(evt(&mut flux, 500).await, Evt::Delai));

        // Un `Set` refusé ne produit aucune notification (`3.4.3-MUST-2`).
        let (code, _, _) = statut(b.client.ecrire(&set_lot_invalide()).await);
        assert_eq!(code, 3);
        assert!(matches!(evt(&mut flux, 500).await, Evt::Delai));

        // Une écriture hors bande notifie aussi.
        b.sim
            .ecrire_hors_bande(
                &ch("interfaces/interface[name=eth1]/config/description"),
                json!("hors-bande"),
            )
            .unwrap();
        match evt(&mut flux, 5000).await {
            Evt::Notif(n) => assert_eq!(
                feuilles(&n),
                BTreeMap::from([(format!("{c1}/description"), json!("hors-bande"))])
            ),
            autre => assert!(matches!(autre, Evt::Notif(_)), "{autre:?}"),
        }

        // Une transaction qui touche les deux abonnements : une notification par abonnement.
        let demande = DemandeSet {
            mises_a_jour: vec![
                maj("interfaces/interface[name=eth0]/config/mtu", &json!(1410)),
                maj("interfaces/interface[name=eth1]/config/mtu", &json!(9100)),
            ],
            ..DemandeSet::default()
        };
        b.client.ecrire(&demande).await.unwrap();
        let mut vues = BTreeMap::new();
        for _ in 0..2 {
            match evt(&mut flux, 5000).await {
                Evt::Notif(n) => vues.extend(feuilles(&n)),
                autre => assert!(matches!(autre, Evt::Notif(_)), "{autre:?}"),
            }
        }
        assert_eq!(
            vues,
            BTreeMap::from([
                (format!("{c0}/mtu"), json!(1410)),
                (format!("{c1}/mtu"), json!(9100)),
            ])
        );
        assert!(matches!(evt(&mut flux, 500).await, Evt::Delai));
        flux.fermer().await;
        b.fin().await;
    }

    // exigence: gNMI-spec-3.5.1.2-MUST-2, gNMI-spec-3.4.6-MUST-1, gNMI-spec-2.7-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u05_sur_changement_et_suppressions() {
        let b = Banc::nouveau(|_| {}).await;
        let demande = liste(
            ModeSouscription::Stream,
            vec![abo("interfaces", ModeFlux::SurChangement)],
        );
        let mut flux = b.client.souscrire(&demande).await.unwrap();
        let (_, fin) = etat_initial(&mut flux).await;
        assert!(matches!(fin, Evt::Synchro), "{fin:?}");

        // Suppression d'une feuille : un chemin dans `suppressions`, aucune mise à jour.
        let demande = DemandeSet {
            suppressions: vec![ch("interfaces/interface[name=eth1]/config/description")],
            ..DemandeSet::default()
        };
        b.client.ecrire(&demande).await.unwrap();
        match evt(&mut flux, 5000).await {
            Evt::Notif(n) => {
                assert!(n.mises_a_jour.is_empty(), "{n:?}");
                let chemins: Vec<Vec<String>> = n
                    .suppressions
                    .iter()
                    .map(|c| absolu(&n.prefixe, c))
                    .collect();
                assert_eq!(
                    chemins,
                    vec![vec![
                        "interfaces".to_string(),
                        "interface[name=eth1]".to_string(),
                        "config".to_string(),
                        "description".to_string()
                    ]]
                );
            }
            autre => assert!(matches!(autre, Evt::Notif(_)), "{autre:?}"),
        }

        // Suppression d'un nœud : seulement le plus haut chemin supprimé, pas chaque feuille.
        let demande = DemandeSet {
            suppressions: vec![ch("interfaces/interface[name=eth0]")],
            ..DemandeSet::default()
        };
        b.client.ecrire(&demande).await.unwrap();
        match evt(&mut flux, 5000).await {
            Evt::Notif(n) => {
                assert!(n.mises_a_jour.is_empty(), "{n:?}");
                let chemins: Vec<Vec<String>> = n
                    .suppressions
                    .iter()
                    .map(|c| absolu(&n.prefixe, c))
                    .collect();
                assert_eq!(
                    chemins,
                    vec![vec![
                        "interfaces".to_string(),
                        "interface[name=eth0]".to_string()
                    ]]
                );
            }
            autre => assert!(matches!(autre, Evt::Notif(_)), "{autre:?}"),
        }
        assert!(matches!(evt(&mut flux, 500).await, Evt::Delai));
        flux.fermer().await;
        b.fin().await;
    }

    // exigence: gNMI-spec-3.5.1.2-MUST-3, gNMI-spec-3.5.1.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u06_subscribe_changements_seulement() {
        let b = Banc::nouveau(|_| {}).await;
        // STREAM : pas d'état initial, seulement `sync_response`, puis les changements.
        let mut demande = liste(
            ModeSouscription::Stream,
            vec![abo("system/config", ModeFlux::SurChangement)],
        );
        demande.changements_seulement = true;
        let mut flux = b.client.souscrire(&demande).await.unwrap();
        assert!(matches!(evt(&mut flux, 5000).await, Evt::Synchro));
        assert!(matches!(evt(&mut flux, 400).await, Evt::Delai));
        b.client
            .ecrire(&set_maj(
                "system/config/domain-name",
                &json!("nouveau.example"),
            ))
            .await
            .unwrap();
        match evt(&mut flux, 5000).await {
            Evt::Notif(n) => assert_eq!(
                feuilles(&n),
                BTreeMap::from([(
                    "/system/config/domain-name".to_string(),
                    json!("nouveau.example")
                )])
            ),
            autre => assert!(matches!(autre, Evt::Notif(_)), "{autre:?}"),
        }
        flux.fermer().await;

        // ONCE : seulement `sync_response`, puis la fin.
        let mut demande = liste(
            ModeSouscription::Once,
            vec![abo("system/config", ModeFlux::ChoisiParCible)],
        );
        demande.changements_seulement = true;
        let mut flux = b.client.souscrire(&demande).await.unwrap();
        assert!(matches!(evt(&mut flux, 5000).await, Evt::Synchro));
        assert!(matches!(evt(&mut flux, 5000).await, Evt::Fin));
        b.fin().await;
    }

    // exigence: gNMI-spec-3.5.1.3-MUST-1, gNMI-spec-3.5.1.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u07_subscribe_chemin_inexistant_reste_ouvert() {
        let b = Banc::nouveau(|_| {}).await;
        let demande = liste(
            ModeSouscription::Stream,
            vec![abo(
                "interfaces/interface[name=eth5]",
                ModeFlux::SurChangement,
            )],
        );
        let mut flux = b.client.souscrire(&demande).await.unwrap();
        let (initiales, fin) = etat_initial(&mut flux).await;
        // Le RPC n'est pas fermé : la synchronisation arrive quand même, sans valeur.
        assert!(matches!(fin, Evt::Synchro), "{fin:?}");
        assert!(initiales.iter().all(|n| n.mises_a_jour.is_empty()));
        // Quand le chemin apparaît, la notification arrive.
        b.client
            .ecrire(&set_maj(
                "interfaces/interface[name=eth5]/config",
                &json!({"name": "eth5", "mtu": 1500}),
            ))
            .await
            .unwrap();
        match evt(&mut flux, 5000).await {
            Evt::Notif(n) => assert_eq!(
                feuilles(&n).get("/interfaces/interface[name=eth5]/config/mtu"),
                Some(&json!(1500))
            ),
            autre => assert!(matches!(autre, Evt::Notif(_)), "{autre:?}"),
        }
        flux.fermer().await;
        b.fin().await;
    }

    // exigence: gNMI-spec-3.5.1.1-MUST-3, gNMI-spec-3.5.1.1-MUST-4, gNMI-spec-3.5.1.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u08_subscribe_erreurs() {
        let b = Banc::nouveau(|c| c.subscribe.sur_changement = false).await;
        // Liste vide.
        let (_, premier) = ouvrir(&b.client, &liste(ModeSouscription::Stream, Vec::new())).await;
        assert_eq!(code_evt(&premier), 3, "{premier:?}");
        // Intervalle d'échantillonnage sous le minimum du simulateur (10 ms par défaut).
        let mut trop_court = abo("system/config/hostname", ModeFlux::Echantillon);
        trop_court.intervalle_ns = 1_000_000;
        let (_, premier) = ouvrir(
            &b.client,
            &liste(ModeSouscription::Stream, vec![trop_court]),
        )
        .await;
        assert_eq!(code_evt(&premier), 3, "{premier:?}");
        // `ON_CHANGE` non pris en charge.
        let (_, premier) = ouvrir(
            &b.client,
            &liste(
                ModeSouscription::Stream,
                vec![abo("system/config/hostname", ModeFlux::SurChangement)],
            ),
        )
        .await;
        assert_eq!(code_evt(&premier), 3, "{premier:?}");
        // `Poll` sur un flux qui n'est pas `POLL`.
        let mut demande = liste(
            ModeSouscription::Stream,
            vec![abo("system/config/hostname", ModeFlux::Echantillon)],
        );
        demande.changements_seulement = true;
        let (flux, premier) = ouvrir(&b.client, &demande).await;
        assert!(matches!(premier, Evt::Synchro), "{premier:?}");
        let mut flux = flux.unwrap();
        let resultat = match flux.interroger().await {
            Err(e) => Evt::Erreur(e),
            Ok(()) => evt(&mut flux, 5000).await,
        };
        assert_eq!(code_evt(&resultat), 3, "{resultat:?}");
        // Les autres RPC ne sont pas touchés par ces erreurs.
        assert!(b.client.capacites().await.is_ok());
        b.fin().await;
    }

    // exigence: BRIEF-TEST-7, gNMI-spec-3.5.1.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u09_flux_max_et_flux_ouverts() {
        let b = Banc::nouveau(|c| c.limites.flux_max = 2).await;
        let mut demande = liste(
            ModeSouscription::Stream,
            vec![abo("system/config/hostname", ModeFlux::SurChangement)],
        );
        demande.changements_seulement = true;
        let (f1, p1) = ouvrir(&b.client, &demande).await;
        let (f2, p2) = ouvrir(&b.client, &demande).await;
        assert!(
            matches!(p1, Evt::Synchro) && matches!(p2, Evt::Synchro),
            "{p1:?} {p2:?}"
        );
        assert!(attendre(|| b.sim.flux_ouverts() == 2, Duration::from_secs(5)).await);
        // Au-delà de `flux_max` par connexion : RESOURCE_EXHAUSTED.
        let (_, p3) = ouvrir(&b.client, &demande).await;
        assert_eq!(code_evt(&p3), 8, "{p3:?}");
        // Fermer un flux en libère un.
        if let Some(f) = f1 {
            f.fermer().await;
        }
        assert!(attendre(|| b.sim.flux_ouverts() == 1, Duration::from_secs(5)).await);
        let (f4, p4) = ouvrir(&b.client, &demande).await;
        assert!(matches!(p4, Evt::Synchro), "{p4:?}");
        if let Some(f) = f2 {
            f.fermer().await;
        }
        if let Some(f) = f4 {
            f.fermer().await;
        }
        assert!(attendre(|| b.sim.flux_ouverts() == 0, Duration::from_secs(5)).await);
        b.fin().await;
    }

    // exigence: BRIEF-BANC-2, gNMI-spec-3.5.1.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u10_panne_coupe_flux_apres_n_notifications() {
        let b = Banc::nouveau(|c| {
            c.comportements.pannes = vec![panne(
                DeclencheurGnmi::Rpc(RpcGnmi::Subscribe),
                EffetGnmi::CouperFluxApres(1),
                Repetition::Toujours,
            )];
        })
        .await;
        let demande = liste(
            ModeSouscription::Once,
            vec![
                abo("system/config/hostname", ModeFlux::ChoisiParCible),
                abo("system/config/domain-name", ModeFlux::ChoisiParCible),
                abo(
                    "interfaces/interface[name=eth0]/config",
                    ModeFlux::ChoisiParCible,
                ),
            ],
        );
        let mut flux = b.client.souscrire(&demande).await.unwrap();
        // Une notification passe, puis le flux est coupé : une erreur, ni `sync_response` ni fin OK.
        assert!(matches!(evt(&mut flux, 5000).await, Evt::Notif(_)));
        let suite = evt(&mut flux, 5000).await;
        assert!(matches!(suite, Evt::Erreur(_)), "{suite:?}");
        b.fin().await;
    }

    // exigence: BRIEF-TEST-7, gNMI-spec-3.5.1.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u11_flux_ferme_par_le_client() {
        let b = Banc::nouveau(|_| {}).await;
        let mut demande = liste(
            ModeSouscription::Stream,
            vec![abo("system/config/hostname", ModeFlux::SurChangement)],
        );
        demande.changements_seulement = true;
        let (flux, premier) = ouvrir(&b.client, &demande).await;
        assert!(matches!(premier, Evt::Synchro), "{premier:?}");
        assert!(attendre(|| b.sim.flux_ouverts() == 1, Duration::from_secs(5)).await);
        flux.unwrap().fermer().await;
        // L'annulation par le client met fin à l'abonnement côté serveur.
        assert!(attendre(|| b.sim.flux_ouverts() == 0, Duration::from_secs(5)).await);
        // Fermer le client ferme aussi ses flux.
        let c2 = b.client_avec(|p| p).await.unwrap();
        let (_f, premier) = ouvrir(&c2, &demande).await;
        assert!(matches!(premier, Evt::Synchro), "{premier:?}");
        assert!(attendre(|| b.sim.flux_ouverts() == 1, Duration::from_secs(5)).await);
        c2.fermer().await;
        assert!(attendre(|| b.sim.flux_ouverts() == 0, Duration::from_secs(5)).await);
        b.fin().await;
    }

    // exigence: BRIEF-TEST-7, gNMI-spec-3.5.1.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u12_file_du_flux_bornee_en_octets() {
        let b = Banc::nouveau(|c| c.limites.file_flux_octets_max = 64).await;
        // Les notifications de cet abonnement pèsent bien plus de 64 octets : le flux se termine
        // par RESOURCE_EXHAUSTED au lieu de grossir sans fin.
        let demande = liste(
            ModeSouscription::Once,
            vec![abo("interfaces", ModeFlux::ChoisiParCible)],
        );
        let (flux, premier) = ouvrir(&b.client, &demande).await;
        let mut dernier = premier;
        if let Some(mut f) = flux {
            for _ in 0..16 {
                if matches!(dernier, Evt::Erreur(_) | Evt::Fin | Evt::Delai) {
                    break;
                }
                dernier = evt(&mut f, 5000).await;
            }
        }
        assert_eq!(code_evt(&dernier), 8, "{dernier:?}");
        b.fin().await;
    }

    // ------------------------------------------------------------------------------------
    // Journal des requêtes
    // ------------------------------------------------------------------------------------

    // exigence: BRIEF-SIG-1, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn j01_journal_octets_exacts() {
        let b = Banc::nouveau(|_| {}).await;
        // Octets fabriqués à la main : `update` avant `delete` (ordre que personne ne ré-encode
        // ainsi) et un champ inconnu à la fin. Seul un codec brut les garde tels quels.
        let mut brut = pb_len(
            4,
            &pb_update(
                &pb_chemin("openconfig", &["system", "config", "hostname"]),
                "\"nouveau\"",
            ),
        );
        brut.extend(pb_len(
            2,
            &pb_chemin("openconfig", &["system", "config", "domain-name"]),
        ));
        brut.extend([0x78, 0x01]);
        let reponse = b.client.appeler_octets(RpcGnmi::Set, &brut).await.unwrap();
        assert!(!reponse.is_empty());

        let journal = b.sim.journal_requetes();
        assert_eq!(journal.len(), 1);
        let e = &journal[0];
        assert_eq!(e.octets, brut);
        assert_eq!(e.rpc, RpcGnmi::Set);
        assert_eq!(e.numero, 1);
        assert!(e.connexion >= 1);
        assert!(e.authentifiee);
        assert_eq!(e.utilisateur, None);
        assert_eq!(e.decision, DecisionSimulee::Traitee);
        assert!((e.recue_a_ns - maintenant_ns()).abs() < 60_000_000_000);

        // Le même décodeur est utilisé partout : ce que le journal relit est ce qui a été appliqué.
        let attendu = DemandeSet {
            prefixe: None,
            suppressions: vec![ch("system/config/domain-name")],
            remplacements: vec![],
            mises_a_jour: vec![MiseAJourControle {
                chemin: ch("system/config/hostname"),
                valeur: ValeurControle::JsonIetf(b"\"nouveau\"".to_vec()),
            }],
        };
        assert_eq!(e.demande_set().unwrap(), Some(attendu.clone()));
        assert_eq!(decoder_demande_set(&brut).unwrap(), attendu);
        assert_eq!(e.demande_get().unwrap(), None);
        let apres = b.donnees();
        assert_eq!(apres["system"]["config"]["hostname"], json!("nouveau"));
        assert!(apres["system"]["config"].get("domain-name").is_none());
        b.fin().await;
    }

    // exigence: BRIEF-SIG-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn j02_journal_plan_egal_requete() {
        let b = Banc::nouveau(|_| {}).await;
        let demande = DemandeSet {
            prefixe: Some(PrefixeControle {
                origine: Some("openconfig".to_string()),
                cible: None,
                elements: elements("interfaces"),
            }),
            suppressions: vec![chemin(None, "interface[name=eth1]/config/description")],
            remplacements: vec![MiseAJourControle {
                chemin: chemin(None, "interface[name=eth0]/config"),
                valeur: jv(&json!({"name": "eth0", "mtu": 1300})),
            }],
            mises_a_jour: vec![MiseAJourControle {
                chemin: chemin(None, "interface[name=eth0]/config/description"),
                valeur: jv(&json!("décrit")),
            }],
        };
        b.client.ecrire(&demande).await.unwrap();
        let entree = entrees_set(&b.sim).pop().unwrap();
        // La requête relue est celle qui a été envoyée, et le plan en dit autant.
        assert_eq!(entree.demande_set().unwrap(), Some(demande.clone()));
        let abs = |texte: &str| ch(&format!("interfaces/{texte}")).to_string();
        let plan = demande.decrire();
        let lignes: Vec<&str> = plan.lines().collect();
        assert_eq!(
            lignes,
            vec![
                format!("delete {}", abs("interface[name=eth1]/config/description")),
                format!(
                    "replace {} {{\"mtu\":1300,\"name\":\"eth0\"}}",
                    abs("interface[name=eth0]/config")
                ),
                format!(
                    "update {} \"décrit\"",
                    abs("interface[name=eth0]/config/description")
                ),
            ]
        );
        // Une valeur qui n'est pas du JSON est écrite `<octets N>`.
        let corrompue = DemandeSet {
            mises_a_jour: vec![MiseAJourControle {
                chemin: ch("system/config/hostname"),
                valeur: ValeurControle::JsonIetf(b"{pas du json".to_vec()),
            }],
            ..DemandeSet::default()
        };
        assert!(corrompue.decrire().contains("<octets 12>"));
        b.fin().await;
    }

    // exigence: BRIEF-SEC-5, BRIEF-SEC-1, gNMI-spec-3.1-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn j03_journal_sans_secret() {
        let b = Banc::nouveau(|c| c.authentification = identifiants()).await;
        let alice = b.client_alice().await;
        alice
            .ecrire(&set_maj(
                "system/config/domain-name",
                &json!("journal.example"),
            ))
            .await
            .unwrap();
        // Un appel refusé est journalisé comme tel.
        let (code, _, _) = statut(b.client.capacites().await);
        assert_eq!(code, 16);

        let journal = b.sim.journal_requetes();
        assert_eq!(journal.len(), 2);
        assert_eq!(journal[0].utilisateur.as_deref(), Some("alice"));
        assert!(journal[0].authentifiee);
        assert!(!journal[1].authentifiee);
        assert_eq!(
            journal[1].decision,
            DecisionSimulee::Statut {
                code: 16,
                appliquee: false
            }
        );
        // Aucun mot de passe nulle part : ni dans les octets, ni dans le `Debug`.
        for e in &journal {
            assert!(!format!("{e:?}").contains(MDP));
            assert!(!String::from_utf8_lossy(&e.octets).contains(MDP));
        }
        // `Debug` d'une entrée ne montre que la taille : pas la configuration envoyée.
        assert!(!format!("{:?}", journal[0]).contains("journal.example"));
        assert!(format!("{:?}", journal[0]).contains("octets"));
        b.fin().await;
    }

    // exigence: BRIEF-SIG-1, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn j04_journal_vider_et_compteurs() {
        let b = Banc::nouveau(|_| {}).await;
        for _ in 0..2 {
            b.client
                .lire(&get(&["system/config/hostname"]))
                .await
                .unwrap();
        }
        b.client
            .ecrire(&set_maj("system/config/domain-name", &json!("a.example")))
            .await
            .unwrap();
        let journal = b.sim.journal_requetes();
        let numeros: Vec<u64> = journal.iter().map(|e| e.numero).collect();
        assert_eq!(numeros, vec![1, 2, 3]);
        assert_eq!(journal[0].rpc, RpcGnmi::Get);
        assert_eq!(
            journal[0].demande_get().unwrap().map(|d| d.chemins.len()),
            Some(1)
        );
        assert_eq!(journal[0].demande_set().unwrap(), None);

        // Vider ne remet pas la numérotation à zéro ni les compteurs.
        b.sim.vider_journal();
        assert!(b.sim.journal_requetes().is_empty());
        b.client
            .lire(&get(&["system/config/hostname"]))
            .await
            .unwrap();
        let apres = b.sim.journal_requetes();
        assert_eq!(apres.len(), 1);
        assert_eq!(apres[0].numero, 4);
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Get), 3);
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Set), 1);
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Capabilities), 0);
        b.fin().await;

        // Journal désactivé : rien n'est gardé, les compteurs comptent quand même.
        let b = Banc::nouveau(|c| c.journaliser = false).await;
        b.client
            .lire(&get(&["system/config/hostname"]))
            .await
            .unwrap();
        assert!(b.sim.journal_requetes().is_empty());
        assert_eq!(b.sim.compteur_requetes(RpcGnmi::Get), 1);
        b.fin().await;
    }

    // exigence: BRIEF-SIG-1, BRIEF-TEST-7
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn j05_journal_borne_en_octets() {
        let b = Banc::nouveau(|c| c.limites.journal_octets_max = 4096).await;
        let longue = "d".repeat(500);
        for _ in 0..30 {
            b.client
                .ecrire(&set_maj("system/config/domain-name", &json!(longue)))
                .await
                .unwrap();
        }
        let journal = b.sim.journal_requetes();
        let total: usize = journal.iter().map(|e| e.octets.len()).sum();
        assert!(total <= 4096, "{total} octets gardés");
        // Les plus anciennes sont oubliées, les plus récentes gardées, dans l'ordre.
        assert!(journal.len() < 30);
        assert!(!journal.is_empty());
        assert_eq!(journal.last().map(|e| e.numero), Some(30));
        assert!(journal[0].numero > 1);
        assert!(journal.windows(2).all(|w| w[1].numero == w[0].numero + 1));
        b.fin().await;
    }

    // ------------------------------------------------------------------------------------
    // Limites et configuration
    // ------------------------------------------------------------------------------------

    // exigence: BRIEF-TEST-7, gNMI-spec-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn l01_limites_de_requete() {
        let b = Banc::nouveau(|c| {
            c.limites.message_max = 2048;
            c.limites.chemins_max = 3;
            c.limites.profondeur_json_max = 8;
        })
        .await;
        let avant = b.donnees();
        // Trop d'opérations dans un Set.
        let m = "interfaces/interface[name=eth0]/config/mtu";
        let demande = DemandeSet {
            mises_a_jour: vec![maj(m, &json!(1400)); 4],
            ..DemandeSet::default()
        };
        let (code, _, _) = statut(b.client.ecrire(&demande).await);
        assert_eq!(code, 3);
        assert_eq!(b.donnees(), avant);
        // Valeur JSON trop profonde.
        let mut profonde = json!(1);
        for _ in 0..20 {
            profonde = json!({"a": profonde});
        }
        let (code, _, _) = statut(
            b.client
                .ecrire(&set_maj(
                    "interfaces/interface[name=eth0]/config",
                    &profonde,
                ))
                .await,
        );
        assert!([3, 8].contains(&code), "{code}");
        assert_eq!(b.donnees(), avant);
        // Message plus gros que `message_max` : refusé avant décodage, sans effet.
        let gros = pb_len(
            4,
            &pb_update(
                &pb_chemin("openconfig", &["system", "config", "domain-name"]),
                &format!("\"{}\"", "g".repeat(5000)),
            ),
        );
        let (code, _, _) = statut(b.client.appeler_octets(RpcGnmi::Set, &gros).await);
        assert!([3, 8].contains(&code), "{code}");
        assert_eq!(b.donnees(), avant);
        // Un octet de moins que la limite ne gêne rien, le simulateur répond toujours.
        assert!(
            b.client
                .lire(&get(&["system/config/hostname"]))
                .await
                .is_ok()
        );
        b.fin().await;
    }

    // exigence: BRIEF-TEST-7, gNMI-spec-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn l02_octets_corrompus_ne_font_pas_tomber() {
        let b = Banc::nouveau(|_| {}).await;
        let corrompus: [&[u8]; 4] = [
            &[
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
            ],
            &[0x0a, 0x7f, 0x01],
            &[0x22, 0x05, 0x01],
            b"pas du protobuf du tout \x00\x01\x02",
        ];
        for octets in corrompus {
            for rpc in [RpcGnmi::Get, RpcGnmi::Set] {
                let r = b.client.appeler_octets(rpc, octets).await;
                // Soit une erreur d'argument, soit (champ inconnu) une réponse vide : jamais de panique.
                if let Err(e) = &r {
                    assert!(matches!(e, ErreurTestkit::Statut { .. }), "{rpc:?} {e:?}");
                }
            }
        }
        assert_eq!(b.donnees(), donnees());
        // Le simulateur répond toujours après ces essais.
        assert!(
            b.client
                .lire(&get(&["system/config/hostname"]))
                .await
                .is_ok()
        );
        b.fin().await;
    }

    // exigence: BRIEF-TEST-7, BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn l03_connexions_max_et_inactivite() {
        let b = Banc::nouveau(|c| c.limites.connexions_max = 2).await;
        // Le client du banc est la première connexion ; une deuxième passe, la troisième est fermée.
        let deux = b.client_avec(|p| p).await.unwrap();
        assert!(deux.capacites().await.is_ok());
        assert!(attendre(|| b.sim.connexions_ouvertes() == 2, Duration::from_secs(5)).await);
        let trois = b.client_avec(|p| p).await;
        let accepte = match trois {
            Err(_) => false,
            Ok(c) => c.capacites().await.is_ok(),
        };
        assert!(!accepte, "une 3e connexion a été acceptée");
        deux.fermer().await;
        assert!(attendre(|| b.sim.connexions_ouvertes() == 1, Duration::from_secs(5)).await);
        let apres = b.client_avec(|p| p).await.unwrap();
        assert!(apres.capacites().await.is_ok());
        b.fin().await;

        // Une connexion sans flux ouvert et sans activité est fermée.
        let b = Banc::nouveau(|c| c.limites.delai_inactivite = Duration::from_millis(500)).await;
        assert!(attendre(|| b.sim.connexions_ouvertes() == 0, Duration::from_secs(10)).await);
        b.fin().await;
    }

    fn config_k() -> ConfigSimulateurGnmi {
        config_base(&fixture())
    }

    // exigence: BRIEF-SEC-1, BRIEF-TEST-7
    #[test]
    fn k01_verifier_la_configuration() {
        assert!(config_k().verifier().is_ok());

        // Écoute hors loopback : refusée, sauf autorisation explicite.
        let mut c = config_k();
        c.ecoute = "192.0.2.10:0".parse().unwrap();
        assert!(matches!(
            c.verifier(),
            Err(ErreurTestkit::Configuration { .. })
        ));
        c.autoriser_ecoute_hors_loopback = true;
        assert!(c.verifier().is_ok());
        let mut c = config_k();
        c.ecoute = "[::1]:0".parse().unwrap();
        assert!(c.verifier().is_ok());

        // Incohérences.
        let mut c = config_k();
        c.encodages.clear();
        assert!(matches!(
            c.verifier(),
            Err(ErreurTestkit::Configuration { .. })
        ));
        let mut c = config_k();
        c.limites.message_max = 0;
        assert!(matches!(
            c.verifier(),
            Err(ErreurTestkit::Configuration { .. })
        ));
        let mut c = config_k();
        c.limites.delai_poignee_tls = Duration::ZERO;
        assert!(matches!(
            c.verifier(),
            Err(ErreurTestkit::Configuration { .. })
        ));
        let mut c = config_k();
        c.schemas.get_mut("openconfig").unwrap().listes[0]
            .cles
            .clear();
        assert!(matches!(
            c.verifier(),
            Err(ErreurTestkit::Configuration { .. })
        ));
        let mut c = config_k();
        c.comportements.pannes = vec![panne(
            DeclencheurGnmi::Chemin {
                rpc: None,
                motif: "/interfaces/interface[name=".to_string(),
            },
            statut_effet(14, "x"),
            Repetition::Toujours,
        )];
        assert!(matches!(
            c.verifier(),
            Err(ErreurTestkit::Configuration { .. })
        ));

        // Certificat ou clé illisible.
        let mut c = config_k();
        c.tls.chaine_pem = "ceci n'est pas un PEM".to_string();
        assert!(matches!(
            c.verifier(),
            Err(ErreurTestkit::Tls { .. } | ErreurTestkit::Configuration { .. })
        ));
        let mut c = config_k();
        c.tls.cle_privee_pem = SecretGnmi::nouveau("pas une clé");
        assert!(matches!(
            c.verifier(),
            Err(ErreurTestkit::Tls { .. } | ErreurTestkit::Configuration { .. })
        ));
    }

    // exigence: BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn k02_ecoute_loopback_par_defaut() {
        // Port choisi par le système, sur loopback.
        let b = Banc::nouveau(|_| {}).await;
        assert!(b.sim.adresse().ip().is_loopback());
        assert_ne!(b.sim.adresse().port(), 0);
        assert_eq!(b.sim.nom(), "sim-test");

        // Une adresse qui n'est pas du loopback ne démarre pas.
        let mut c = config_k();
        c.ecoute = "192.0.2.10:0".parse().unwrap();
        let refus = SimulateurGnmi::demarrer(c).await;
        assert!(matches!(refus, Err(ErreurTestkit::Configuration { .. })));

        // Port déjà pris : erreur d'écoute.
        let mut c = config_k();
        c.ecoute = b.sim.adresse();
        let pris = SimulateurGnmi::demarrer(c).await;
        assert!(matches!(pris, Err(ErreurTestkit::Ecoute { .. })));
        // Une configuration invalide n'ouvre rien.
        let mut c = config_k();
        c.encodages.clear();
        assert!(SimulateurGnmi::demarrer(c).await.is_err());
        b.fin().await;
    }

    // exigence: gNMI-spec-2.7-MUST-2, BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn k03_arret_ferme_ecoute_et_connexions() {
        let b = Banc::nouveau(|_| {}).await;
        let adresse = b.sim.adresse();
        let Banc { sim, client, .. } = b;
        assert!(client.capacites().await.is_ok());
        sim.arreter().await;
        // Plus d'écoute : la connexion TCP échoue, et le client existant n'obtient plus de réponse.
        let tcp = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(adresse)).await;
        assert!(matches!(tcp, Ok(Err(_))), "{tcp:?}");
        assert!(client.capacites().await.is_err());
    }

    // ------------------------------------------------------------------------------------
    // Chemins, valeurs et protobuf : fonctions publiques
    // ------------------------------------------------------------------------------------

    // exigence: gNMI-spec-2.2.2-MUST-1, BRIEF-TEST-7
    #[test]
    fn p01_chemin_analyser() {
        let c = CheminControle::analyser("/interfaces/interface[name=eth1]/config").unwrap();
        assert_eq!(c.origine, None);
        assert_eq!(
            c.elements,
            elements("interfaces/interface[name=eth1]/config")
        );
        let c = CheminControle::analyser("openconfig:/system/config").unwrap();
        assert_eq!(c.origine.as_deref(), Some("openconfig"));
        assert_eq!(c.elements.len(), 2);
        // La racine est une liste vide ; les jokers sont des éléments.
        assert!(CheminControle::analyser("/").unwrap().elements.is_empty());
        let c = CheminControle::analyser("/a/*/.../b").unwrap();
        let noms: Vec<&str> = c.elements.iter().map(|e| e.nom.as_str()).collect();
        assert_eq!(noms, vec!["a", "*", "...", "b"]);
        // Échappements dans une valeur de clé.
        let c = CheminControle::analyser("/a[k=x\\]y\\/z\\\\w]").unwrap();
        assert_eq!(
            c.elements[0].cles.get("k").map(String::as_str),
            Some("x]y/z\\w")
        );
        // Aller-retour avec `Display`.
        assert_eq!(CheminControle::analyser(&c.to_string()).unwrap(), c);
        // Textes non analysables : erreur typée, pas de panique.
        for mauvais in ["/a[b=c", "/a//b", "/a\\"] {
            let r = CheminControle::analyser(mauvais);
            assert!(
                matches!(r, Err(ErreurTestkit::Protocole { .. })),
                "{mauvais} : {r:?}"
            );
        }
    }

    // exigence: gNMI-spec-2.3.1-MUST-1, gNMI-spec-2.2.3-MUST-2
    #[test]
    fn p02_valeur_vers_json() {
        assert_eq!(
            jv(&json!({"a": [1, 2]})).vers_json().unwrap(),
            json!({"a": [1, 2]})
        );
        assert_eq!(
            ValeurControle::Json(b"[true]".to_vec())
                .vers_json()
                .unwrap(),
            json!([true])
        );
        assert_eq!(
            ValeurControle::Texte("t".to_string()).vers_json().unwrap(),
            json!("t")
        );
        assert_eq!(
            ValeurControle::Booleen(true).vers_json().unwrap(),
            json!(true)
        );
        // Les entiers de 64 bits sont des chaînes décimales (RFC 7951, 6.1).
        assert_eq!(ValeurControle::Entier(-5).vers_json().unwrap(), json!("-5"));
        assert_eq!(
            ValeurControle::EntierNonSigne(u64::MAX)
                .vers_json()
                .unwrap(),
            json!("18446744073709551615")
        );
        for corrompue in [
            ValeurControle::JsonIetf(b"{pas du json".to_vec()),
            ValeurControle::Json(Vec::new()),
        ] {
            assert!(matches!(
                corrompue.vers_json(),
                Err(ErreurTestkit::Protocole { .. })
            ));
        }
    }

    // exigence: BRIEF-TEST-7, BRIEF-SIG-1
    #[test]
    fn p03_decodeur_et_encodeur_set() {
        let brut = pb_len(
            4,
            &pb_update(
                &pb_chemin("openconfig", &["system", "config", "hostname"]),
                "\"x\"",
            ),
        );
        let d = decoder_demande_set(&brut).unwrap();
        assert_eq!(d.mises_a_jour.len(), 1);
        assert!(d.suppressions.is_empty() && d.remplacements.is_empty());
        assert_eq!(d.prefixe, None);
        assert!(!d.est_vide());
        // L'encodeur est l'inverse du décodeur.
        let octets = encoder_demande_set(&d).unwrap();
        assert_eq!(decoder_demande_set(&octets).unwrap(), d);
        // Entrée vide : requête vide ; entrée illisible : erreur typée.
        assert!(decoder_demande_set(&[]).unwrap().est_vide());
        for mauvais in [&[0x0a, 0x7f][..], &[0xff, 0xff, 0xff][..], b"\x22\x05\x01"] {
            assert!(matches!(
                decoder_demande_set(mauvais),
                Err(ErreurTestkit::Protocole { .. })
            ));
        }
    }

    fn nom_strategie() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9-]{0,7}"
    }

    fn element_strategie() -> impl Strategy<Value = ElementControle> {
        (
            nom_strategie(),
            proptest::collection::btree_map(
                nom_strategie(),
                "[a-zA-Z0-9 =/\\]\\[\\\\._:-]{1,8}",
                0..3,
            ),
        )
            .prop_map(|(nom, cles)| ElementControle { nom, cles })
    }

    fn chemin_strategie() -> impl Strategy<Value = CheminControle> {
        (
            proptest::option::of(Just("openconfig".to_string())),
            proptest::collection::vec(element_strategie(), 0..4),
        )
            .prop_map(|(origine, elements)| CheminControle { origine, elements })
    }

    fn valeur_strategie() -> impl Strategy<Value = ValeurControle> {
        prop_oneof![
            any::<i32>().prop_map(|n| ValeurControle::json_ietf(&json!(n))),
            "[a-z]{0,6}".prop_map(|t| ValeurControle::Json(
                serde_json::to_vec(&json!(t)).unwrap_or_default()
            )),
            "[a-z]{0,6}".prop_map(ValeurControle::Texte),
            any::<i64>().prop_map(ValeurControle::Entier),
            any::<u64>().prop_map(ValeurControle::EntierNonSigne),
            any::<bool>().prop_map(ValeurControle::Booleen),
        ]
    }

    fn maj_strategie() -> impl Strategy<Value = MiseAJourControle> {
        (chemin_strategie(), valeur_strategie())
            .prop_map(|(chemin, valeur)| MiseAJourControle { chemin, valeur })
    }

    fn demande_set_strategie() -> impl Strategy<Value = DemandeSet> {
        (
            proptest::option::of((
                proptest::option::of(Just("openconfig".to_string())),
                proptest::option::of("[a-z]{1,5}"),
                proptest::collection::vec(element_strategie(), 0..3),
            )),
            proptest::collection::vec(chemin_strategie(), 0..3),
            proptest::collection::vec(maj_strategie(), 0..3),
            proptest::collection::vec(maj_strategie(), 0..3),
        )
            .prop_map(
                |(prefixe, suppressions, remplacements, mises_a_jour)| DemandeSet {
                    prefixe: prefixe.map(|(origine, cible, elements)| PrefixeControle {
                        origine,
                        cible,
                        elements,
                    }),
                    suppressions,
                    remplacements,
                    mises_a_jour,
                },
            )
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        // exigence: BRIEF-TEST-7, gNMI-spec-2.2.2-MUST-1
        #[test]
        fn pp01_analyser_ne_panique_jamais(texte in ".*") {
            let r = CheminControle::analyser(&texte);
            let conforme = r.is_ok() || matches!(r, Err(ErreurTestkit::Protocole { .. }));
            prop_assert!(conforme);
        }

        // exigence: BRIEF-TEST-7, BRIEF-SIG-1
        #[test]
        fn pp02_decodeur_ne_panique_jamais(octets in proptest::collection::vec(any::<u8>(), 0..512)) {
            let r = decoder_demande_set(&octets);
            let conforme = r.is_ok() || matches!(r, Err(ErreurTestkit::Protocole { .. }));
            prop_assert!(conforme);
        }

        // exigence: gNMI-spec-2.2.2-MUST-1
        #[test]
        fn pp03_chemin_affiche_puis_analyse(c in chemin_strategie()) {
            let relu = CheminControle::analyser(&c.to_string());
            prop_assert_eq!(relu.ok(), Some(c));
        }

        // exigence: BRIEF-SIG-1, BRIEF-TEST-7
        #[test]
        fn pp04_set_encode_puis_decode(d in demande_set_strategie()) {
            let octets = encoder_demande_set(&d);
            prop_assert!(octets.is_ok());
            let relu = decoder_demande_set(&octets.unwrap_or_default());
            prop_assert_eq!(relu.ok(), Some(d));
        }

        // exigence: BRIEF-SIG-1, gNMI-spec-3.4-MUST-1
        #[test]
        fn pp05_decrire_une_ligne_par_operation(d in demande_set_strategie()) {
            let plan = d.decrire();
            let lignes: Vec<&str> = plan.lines().collect();
            prop_assert_eq!(
                lignes.len(),
                d.suppressions.len() + d.remplacements.len() + d.mises_a_jour.len()
            );
            // Ordre d'application : delete, puis replace, puis update.
            let genres: Vec<&str> = lignes
                .iter()
                .map(|l| l.split(' ').next().unwrap_or(""))
                .collect();
            let mut attendus = vec!["delete"; d.suppressions.len()];
            attendus.extend(vec!["replace"; d.remplacements.len()]);
            attendus.extend(vec!["update"; d.mises_a_jour.len()]);
            prop_assert_eq!(genres, attendus);
        }
    }
}
