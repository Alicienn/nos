//! Tests d'acceptation verrouillés (WP427T) : assemblage des portes d'entrée de `nos-north`
//! (routeur RESTCONF, serveur NETCONF, CLI interactive, démarrage et arrêt groupés).
//!
//! Écrits contre le contrat WP402 (§ 2 à § 6, point n° 15) et contre l'interface d'assemblage décrite
//! dans le rapport `agentwork/reports/wp427t.md` (le contrat ne fixe pas les noms de l'assemblage :
//! forme indicative `fn routeur(Arc<ContextePortes>) -> axum::Router`). Interface utilisée :
//!
//! - `restconf::routeur(Arc<ContextePortes>) -> axum::Router` ;
//! - `restconf::demarrer_https(SocketAddr, &ConfigTls, Arc<ContextePortes>) -> Result<ServeurHttps, ErreurNord>`,
//!   `ServeurHttps::{adresse_locale, arreter}` ;
//! - `netconf_serveur::demarrer(&ConfigSsh, Arc<ContextePortes>) -> Result<ServeurSsh, ErreurNord>` ;
//! - `cli_interactive::demarrer(&ConfigSsh, Arc<ContextePortes>) -> Result<ServeurSsh, ErreurNord>` ;
//! - `restconf::demarrer_portes(&ConfigPortes, Arc<ContextePortes>) -> Result<Portes, ErreurNord>`,
//!   `Portes::{adresse_https, adresse_netconf, adresse_cli, arreter}`.
//!
//! Banc : un faux cœur en mémoire (`FauxCoeur`, il note chaque appel), un `Authentificateur` de test
//! (un seul utilisateur), un certificat TLS et une clé d'hôte SSH générés pendant le test (`rcgen`,
//! `russh`), écrits dans un dossier temporaire supprimé par une garde `Drop`. Clients : HTTPS brut
//! (`tokio-rustls`), client NETCONF de `nos-testkit`, client SSH `russh` pour la CLI.
//!
//! Tant que l'assemblage (WP427) et les sous-modules (WP412 à WP419) ne sont pas codés, ces tests
//! échouent (`unimplemented!` du contrat) : c'est attendu.

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::net::{IpAddr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::time::Duration;

    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::CheminDonnees;
    use nos_data::codec_json::ArbreOperation;
    use nos_north::erreurs::ErreurNord;
    use nos_north::netconf_serveur::operations::capacites_annoncees;
    use nos_north::netconf_serveur::session::{CleHote, ConfigSsh};
    use nos_north::restconf::{
        ConfigPortes, Portes, ServeurHttps, demarrer_https, demarrer_portes,
    };
    use nos_north::tls::{
        Authentificateur, CibleNord, Coeur, ConfigTls, ContextePortes, Datastore,
        EtatConfirmationNord, FuturCoeur, Identite, LimitesPortes, Methode, ModificationNord,
        OptionsCommitNord, PlanNord, Porte, ResultatCommitNord, VerrouNord, VersionLue,
    };
    use nos_store::historique::ResumeCommit;
    use nos_store::moteur::IdEquipement;
    use nos_testkit::client_netconf::{
        ClientNetconf, ErreurClient, ParametresConnexion, PolitiqueCleHote, Secret, SessionNetconf,
    };
    use nos_testkit::sim_netconf::VersionBase;
    use nos_testkit::sim_store::Datastore as DatastoreClient;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
    use russh::client;
    use russh::keys::PublicKeyOrCertificate;
    use russh::{ChannelMsg, Disconnect};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    // ---------------------------------------------------------------------------------------
    // Constantes et petits outils
    // ---------------------------------------------------------------------------------------

    /// Utilisateur et mot de passe de test (valeurs de test, propres à ce fichier).
    const UTILISATEUR: &str = "alice";
    const MOT_DE_PASSE: &str = "mot-de-passe-de-test-427";
    /// Valeur de la feuille servie par le faux cœur.
    const NOM_HOTE: &str = "routeur-test-427";
    /// Délai maximal d'une attente de test.
    const DELAI: Duration = Duration::from_secs(20);

    const MODULE_EX: &str = r#"
module ex {
  yang-version 1.1;
  namespace "urn:nos:test:ex";
  prefix ex;
  container systeme {
    leaf nom-hote { type string; }
  }
  rpc reset { }
}
"#;

    /// Attend qu'une condition devienne vraie (au plus `DELAI`), sinon échoue avec `quoi`.
    async fn attendre(quoi: &str, mut condition: impl FnMut() -> bool) {
        let limite = tokio::time::Instant::now() + DELAI;
        while !condition() {
            assert!(
                tokio::time::Instant::now() < limite,
                "délai dépassé : {quoi}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Un port TCP libre de 127.0.0.1 (rendu aussitôt : il peut être repris par l'assemblage).
    fn port_libre() -> u16 {
        let ecoute = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("port libre");
        ecoute.local_addr().expect("adresse locale").port()
    }

    fn adresse(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn est_tls<T>(r: &Result<T, ErreurNord>) -> bool {
        matches!(r, Err(ErreurNord::Tls { .. }))
    }

    fn verrouiller<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn base64(octets: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut sortie = String::new();
        for bloc in octets.chunks(3) {
            let b = [
                bloc[0],
                *bloc.get(1).unwrap_or(&0),
                *bloc.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..4 {
                if i <= bloc.len() {
                    sortie.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    sortie.push('=');
                }
            }
        }
        sortie
    }

    /// Dossier temporaire unique, supprimé à la fin du test.
    struct Dossier(PathBuf);

    impl Dossier {
        fn nouveau() -> Dossier {
            static N: AtomicU64 = AtomicU64::new(0);
            let chemin = std::env::temp_dir().join(format!(
                "nos-wp427t-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&chemin).expect("dossier temporaire");
            Dossier(chemin)
        }

        fn fichier(&self, nom: &str) -> PathBuf {
            self.0.join(nom)
        }
    }

    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn ecrire_prive(chemin: &PathBuf, contenu: &[u8]) {
        std::fs::write(chemin, contenu).expect("écriture d'un fichier de test");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(chemin, std::fs::Permissions::from_mode(0o600))
                .expect("droits 0600");
        }
    }

    // ---------------------------------------------------------------------------------------
    // Faux cœur et faux authentificateur
    // ---------------------------------------------------------------------------------------

    /// Ce que le faux cœur a vu.
    #[derive(Default)]
    struct Etat {
        lectures_config: usize,
        derniere_lecture: Option<(Datastore, CibleNord, String, Porte, Option<u32>)>,
        plans: usize,
        operations: usize,
        derniere_operation: String,
        verrous: Vec<(u32, Datastore)>,
        terminees: Vec<u32>,
    }

    /// Faux cœur en mémoire : sert une feuille `/ex:systeme/nom-hote`, note chaque appel, tient les
    /// verrous des sessions et les libère à `session_terminee`. Les opérations hors sujet refusent.
    struct FauxCoeur {
        schema: Arc<ContexteYang>,
        etat: Mutex<Etat>,
    }

    impl FauxCoeur {
        fn nouveau() -> Arc<FauxCoeur> {
            let schema = ConstructeurContexte::nouveau()
                .ajouter_module_texte(MODULE_EX, FormatSource::Yang)
                .expect("module ex")
                .compiler()
                .expect("compilation du schéma de test");
            Arc::new(FauxCoeur {
                schema: Arc::new(schema),
                etat: Mutex::new(Etat::default()),
            })
        }

        fn lectures_config(&self) -> usize {
            verrouiller(&self.etat).lectures_config
        }

        fn plans(&self) -> usize {
            verrouiller(&self.etat).plans
        }

        fn operations(&self) -> usize {
            verrouiller(&self.etat).operations
        }

        fn verrous(&self) -> Vec<(u32, Datastore)> {
            verrouiller(&self.etat).verrous.clone()
        }

        fn terminees(&self) -> Vec<u32> {
            verrouiller(&self.etat).terminees.clone()
        }

        fn arbre(&self) -> Result<ArbreDonnees, ErreurNord> {
            let mut arbre = ArbreDonnees::nouveau(self.schema.clone());
            let chemin = CheminDonnees::analyser("/ex:systeme/nom-hote").map_err(non_prevu_de)?;
            arbre
                .definir_texte(&chemin, NOM_HOTE)
                .map_err(non_prevu_de)?;
            Ok(arbre)
        }
    }

    fn non_prevu_de<E: std::fmt::Debug>(e: E) -> ErreurNord {
        ErreurNord::Usage {
            message: format!("faux cœur : {e:?}"),
        }
    }

    fn refus<T: Send + 'static>(quoi: &'static str) -> FuturCoeur<'static, T> {
        Box::pin(async move {
            Err(ErreurNord::Usage {
                message: format!("faux cœur : {quoi} non prévu"),
            })
        })
    }

    impl Coeur for FauxCoeur {
        fn schema_serveur(&self) -> Arc<ContexteYang> {
            self.schema.clone()
        }

        fn schema_equipement(&self, _id: &IdEquipement) -> FuturCoeur<'_, Arc<ContexteYang>> {
            refus("schema_equipement")
        }

        fn lister_equipements(&self) -> FuturCoeur<'_, Vec<IdEquipement>> {
            Box::pin(async move { Ok(Vec::new()) })
        }

        fn lire_config(
            &self,
            identite: &Identite,
            datastore: Datastore,
            cible: &CibleNord,
            _version: VersionLue,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            let vue = (
                datastore,
                cible.clone(),
                identite.nom.clone(),
                identite.porte,
                identite.session,
            );
            Box::pin(async move {
                {
                    let mut etat = verrouiller(&self.etat);
                    etat.lectures_config += 1;
                    etat.derniere_lecture = Some(vue);
                }
                self.arbre().map(Some)
            })
        }

        fn lire_etat(
            &self,
            _identite: &Identite,
            _cible: &CibleNord,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            Box::pin(async move { Ok(None) })
        }

        fn preparer_plan(
            &self,
            _identite: &Identite,
            _modifications: Vec<ModificationNord>,
        ) -> FuturCoeur<'_, PlanNord> {
            Box::pin(async move {
                verrouiller(&self.etat).plans += 1;
                Err(ErreurNord::Usage {
                    message: "faux cœur : écriture non prévue".to_owned(),
                })
            })
        }

        fn preparer_plan_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, PlanNord> {
            Box::pin(async move {
                verrouiller(&self.etat).plans += 1;
                Err(ErreurNord::Usage {
                    message: "faux cœur : écriture non prévue".to_owned(),
                })
            })
        }

        fn appliquer_plan(
            &self,
            _identite: &Identite,
            _plan: &PlanNord,
            _options: &OptionsCommitNord,
        ) -> FuturCoeur<'_, ResultatCommitNord> {
            refus("appliquer_plan")
        }

        fn modifier_candidate(
            &self,
            _identite: &Identite,
            _modifications: Vec<ModificationNord>,
        ) -> FuturCoeur<'_, ()> {
            refus("modifier_candidate")
        }

        fn valider(&self, _identite: &Identite, _datastore: Datastore) -> FuturCoeur<'_, ()> {
            Box::pin(async move { Ok(()) })
        }

        fn annuler_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, ()> {
            Box::pin(async move { Ok(()) })
        }

        fn poser_verrou(&self, identite: &Identite, datastore: Datastore) -> FuturCoeur<'_, ()> {
            let session = identite.session;
            Box::pin(async move {
                let Some(session) = session else {
                    return Err(ErreurNord::Usage {
                        message: "faux cœur : verrou sans session".to_owned(),
                    });
                };
                verrouiller(&self.etat).verrous.push((session, datastore));
                Ok(())
            })
        }

        fn liberer_verrou(&self, identite: &Identite, datastore: Datastore) -> FuturCoeur<'_, ()> {
            let session = identite.session;
            Box::pin(async move {
                verrouiller(&self.etat)
                    .verrous
                    .retain(|(s, d)| !(Some(*s) == session && *d == datastore));
                Ok(())
            })
        }

        fn session_terminee(&self, session: u32) -> FuturCoeur<'_, ()> {
            Box::pin(async move {
                let mut etat = verrouiller(&self.etat);
                etat.verrous.retain(|(s, _)| *s != session);
                if !etat.terminees.contains(&session) {
                    etat.terminees.push(session);
                }
                Ok(())
            })
        }

        fn tenant_verrou(&self, datastore: Datastore) -> FuturCoeur<'_, Option<VerrouNord>> {
            Box::pin(async move {
                let etat = verrouiller(&self.etat);
                Ok(etat
                    .verrous
                    .iter()
                    .find(|(_, d)| *d == datastore)
                    .map(|(session, d)| VerrouNord {
                        datastore: *d,
                        session: *session,
                        utilisateur: UTILISATEUR.to_owned(),
                    }))
            })
        }

        fn etat_confirmation(&self) -> FuturCoeur<'_, Option<EtatConfirmationNord>> {
            Box::pin(async move { Ok(None) })
        }

        fn confirmer(&self, _identite: &Identite, _persist_id: Option<&str>) -> FuturCoeur<'_, ()> {
            refus("confirmer")
        }

        fn annuler_confirmation(
            &self,
            _identite: &Identite,
            _persist_id: Option<&str>,
        ) -> FuturCoeur<'_, ()> {
            refus("annuler_confirmation")
        }

        fn executer_operation(
            &self,
            _identite: &Identite,
            _equipement: Option<&IdEquipement>,
            entree: ArbreOperation,
        ) -> FuturCoeur<'_, Option<ArbreOperation>> {
            let chemin = format!("{:?}", entree.operation);
            Box::pin(async move {
                let mut etat = verrouiller(&self.etat);
                etat.operations += 1;
                etat.derniere_operation = chemin;
                Ok(None)
            })
        }

        fn source_module(&self, _nom: &str, _revision: Option<&str>) -> FuturCoeur<'_, String> {
            Box::pin(async move { Ok(MODULE_EX.to_owned()) })
        }

        fn historique(
            &self,
            _identite: &Identite,
            _limite: usize,
        ) -> FuturCoeur<'_, Vec<ResumeCommit>> {
            Box::pin(async move { Ok(Vec::new()) })
        }
    }

    /// Un seul utilisateur, par mot de passe seulement.
    struct FauxAuth;

    impl Authentificateur for FauxAuth {
        fn verifier_mot_de_passe(
            &self,
            nom: &str,
            mot_de_passe: &str,
            adresse: IpAddr,
            porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            if nom == UTILISATEUR && mot_de_passe == MOT_DE_PASSE {
                Ok(Identite::nouvelle(nom, Methode::MotDePasse, adresse, porte))
            } else {
                Err(ErreurNord::Authentification {
                    raison: "refusé".to_owned(),
                })
            }
        }

        fn verifier_cle_publique(
            &self,
            _nom: &str,
            _cle_openssh: &str,
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Authentification {
                raison: "refusé".to_owned(),
            })
        }

        fn identite_depuis_certificat(
            &self,
            _der: &[u8],
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Authentification {
                raison: "refusé".to_owned(),
            })
        }
    }

    // ---------------------------------------------------------------------------------------
    // Banc : matériel de chiffrement, contexte, démarrages
    // ---------------------------------------------------------------------------------------

    struct Banc {
        dossier: Dossier,
        coeur: Arc<FauxCoeur>,
        contexte: Arc<ContextePortes>,
        tls: ConfigTls,
        der: Vec<u8>,
        cle_hote: CleHote,
    }

    impl Banc {
        fn config_ssh(&self, port: u16) -> ConfigSsh {
            ConfigSsh::nouvelle(adresse(port), vec![self.cle_hote.clone()])
        }

        fn config_portes(&self, https: u16, netconf: u16, cli: u16) -> ConfigPortes {
            ConfigPortes {
                adresse_https: adresse(https),
                tls: self.tls.clone(),
                netconf: self.config_ssh(netconf),
                cli: self.config_ssh(cli),
            }
        }
    }

    fn banc() -> Banc {
        banc_avec_limites(LimitesPortes::default())
    }

    fn banc_avec_limites(limites: LimitesPortes) -> Banc {
        let dossier = Dossier::nouveau();
        // Certificat TLS du serveur (auto-signé, valable pour « localhost »).
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("certificat de test");
        let chemin_cert = dossier.fichier("serveur.pem");
        let chemin_cle = dossier.fichier("serveur.cle");
        ecrire_prive(&chemin_cert, ck.cert.pem().as_bytes());
        ecrire_prive(&chemin_cle, ck.signing_key.serialize_pem().as_bytes());
        let der = ck.cert.der().to_vec();
        // Clé d'hôte SSH Ed25519, au format OpenSSH.
        let paire = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("clé d'hôte");
        let cle = russh::keys::decode_secret_key(&paire.serialize_pem(), None)
            .expect("lecture de la clé d'hôte");
        let openssh = cle
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .expect("clé d'hôte au format OpenSSH");
        let chemin_hote = dossier.fichier("hote_ed25519");
        ecrire_prive(&chemin_hote, openssh.as_bytes());

        let coeur = FauxCoeur::nouveau();
        let contexte = Arc::new(ContextePortes::nouveau(
            coeur.clone(),
            Arc::new(FauxAuth),
            limites,
        ));
        Banc {
            tls: ConfigTls::nouvelle(chemin_cert, chemin_cle),
            der,
            cle_hote: CleHote {
                algorithme: "ssh-ed25519".to_owned(),
                chemin: chemin_hote,
            },
            coeur,
            contexte,
            dossier,
        }
    }

    async fn https(b: &Banc) -> ServeurHttps {
        demarrer_https(adresse(0), &b.tls, b.contexte.clone())
            .await
            .expect("démarrage de la porte HTTPS")
    }

    async fn netconf_demarre(b: &Banc) -> nos_north::netconf_serveur::session::ServeurSsh {
        nos_north::netconf_serveur::demarrer(&b.config_ssh(0), b.contexte.clone())
            .await
            .expect("démarrage de la porte NETCONF")
    }

    async fn cli_demarree(b: &Banc) -> nos_north::netconf_serveur::session::ServeurSsh {
        nos_north::cli_interactive::demarrer(&b.config_ssh(0), b.contexte.clone())
            .await
            .expect("démarrage de la porte CLI")
    }

    // ---------------------------------------------------------------------------------------
    // Client HTTPS brut
    // ---------------------------------------------------------------------------------------

    struct ReponseHttp {
        statut: u16,
        en_tetes: Vec<(String, String)>,
        corps: String,
    }

    impl ReponseHttp {
        fn en_tete(&self, nom: &str) -> Option<&str> {
            self.en_tetes
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(nom))
                .map(|(_, v)| v.as_str())
        }
    }

    fn decoder_morceaux(brut: &[u8]) -> Vec<u8> {
        let mut sortie = Vec::new();
        let mut reste = brut;
        while let Some(fin) = reste.windows(2).position(|f| {
            f == b"
"
        }) {
            let taille = usize::from_str_radix(
                String::from_utf8_lossy(&reste[..fin])
                    .split(';')
                    .next()
                    .unwrap_or("0")
                    .trim(),
                16,
            )
            .unwrap_or(0);
            if taille == 0 || reste.len() < fin + 2 + taille {
                break;
            }
            sortie.extend_from_slice(&reste[fin + 2..fin + 2 + taille]);
            reste = reste.get(fin + 2 + taille + 2..).unwrap_or(&[]);
        }
        sortie
    }

    fn analyser_reponse(brut: &[u8]) -> ReponseHttp {
        let coupe = brut
            .windows(4)
            .position(|f| f == b"\r\n\r\n")
            .unwrap_or(brut.len());
        let tete = String::from_utf8_lossy(&brut[..coupe]).into_owned();
        let corps_brut = brut.get(coupe + 4..).unwrap_or(&[]);
        let mut lignes = tete.split("\r\n");
        let statut = lignes
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let en_tetes: Vec<(String, String)> = lignes
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
            .collect();
        let decoupe = en_tetes
            .iter()
            .any(|(n, v)| n.eq_ignore_ascii_case("transfer-encoding") && v.contains("chunked"));
        let corps = if decoupe {
            decoder_morceaux(corps_brut)
        } else {
            corps_brut.to_vec()
        };
        ReponseHttp {
            statut,
            en_tetes,
            corps: String::from_utf8_lossy(&corps).into_owned(),
        }
    }

    /// Une requête HTTPS (TLS vérifié contre le certificat du banc) ; les erreurs d'écriture ou de
    /// lecture tardives sont ignorées (le serveur peut répondre puis couper).
    async fn requete(
        b: &Banc,
        port: u16,
        methode: &str,
        chemin: &str,
        auth: Option<(&str, &str)>,
        en_tetes: &[(&str, &str)],
        corps: &[u8],
    ) -> ReponseHttp {
        let mut racines = rustls::RootCertStore::empty();
        racines
            .add(rustls::pki_types::CertificateDer::from(b.der.clone()))
            .expect("certificat racine du client");
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(racines)
            .with_no_client_auth();
        let connecteur = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connexion TCP à la porte HTTPS");
        let nom = rustls::pki_types::ServerName::try_from("localhost").expect("nom du serveur");
        let mut flux = connecteur
            .connect(nom, tcp)
            .await
            .expect("poignée de main TLS");
        let mut texte =
            format!("{methode} {chemin} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
        if let Some((n, m)) = auth {
            texte.push_str(&format!(
                "Authorization: Basic {}\r\n",
                base64(format!("{n}:{m}").as_bytes())
            ));
        }
        for (n, v) in en_tetes {
            texte.push_str(&format!("{n}: {v}\r\n"));
        }
        if !corps.is_empty() {
            texte.push_str(&format!("Content-Length: {}\r\n", corps.len()));
        }
        texte.push_str("\r\n");
        let mut octets = texte.into_bytes();
        octets.extend_from_slice(corps);
        let _ = flux.write_all(&octets).await;
        let _ = flux.flush().await;
        let mut recu = Vec::new();
        let _ = tokio::time::timeout(DELAI, flux.read_to_end(&mut recu)).await;
        analyser_reponse(&recu)
    }

    const ACCEPTE_JSON: (&str, &str) = ("Accept", "application/yang-data+json");

    fn identifiants() -> Option<(&'static str, &'static str)> {
        Some((UTILISATEUR, MOT_DE_PASSE))
    }

    fn est_erreur_restconf(r: &ReponseHttp) -> bool {
        r.corps.contains("ietf-restconf:errors")
            && r.en_tete("content-type")
                .is_some_and(|t| t.starts_with("application/yang-data"))
    }

    // ---------------------------------------------------------------------------------------
    // Clients SSH
    // ---------------------------------------------------------------------------------------

    struct AccepteTout;

    impl client::Handler for AccepteTout {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _cle: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// Connexion SSH authentifiée par mot de passe ; `Err(raison)` si elle échoue.
    async fn connexion_ssh(
        port: u16,
        nom: &str,
        mot_de_passe: &str,
    ) -> Result<client::Handle<AccepteTout>, String> {
        let config = Arc::new(client::Config::default());
        let mut poignee = tokio::time::timeout(
            DELAI,
            client::connect(config, ("127.0.0.1", port), AccepteTout),
        )
        .await
        .map_err(|_| "délai de connexion dépassé".to_owned())?
        .map_err(|e| e.to_string())?;
        let resultat = tokio::time::timeout(
            DELAI,
            poignee.authenticate_password(nom.to_owned(), mot_de_passe.to_owned()),
        )
        .await
        .map_err(|_| "délai d'authentification dépassé".to_owned())?
        .map_err(|e| e.to_string())?;
        if resultat.success() {
            Ok(poignee)
        } else {
            Err("authentification refusée".to_owned())
        }
    }

    /// Terminal de la CLI : canal `shell` avec `pty`.
    struct Terminal {
        poignee: client::Handle<AccepteTout>,
        canal: russh::Channel<client::Msg>,
        recu: String,
    }

    async fn terminal(port: u16) -> Result<Terminal, String> {
        let poignee = connexion_ssh(port, UTILISATEUR, MOT_DE_PASSE).await?;
        let canal = poignee
            .channel_open_session()
            .await
            .map_err(|e| e.to_string())?;
        canal
            .request_pty(false, "xterm", 80, 24, 0, 0, &[])
            .await
            .map_err(|e| e.to_string())?;
        canal
            .request_shell(false)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Terminal {
            poignee,
            canal,
            recu: String::new(),
        })
    }

    impl Terminal {
        /// Lit jusqu'à ce que le texte reçu contienne `motif` ; `Err(texte reçu)` sinon.
        async fn lire_jusqu_a(&mut self, motif: &str) -> Result<(), String> {
            let limite = tokio::time::Instant::now() + DELAI;
            while !self.recu.contains(motif) {
                let reste = limite.saturating_duration_since(tokio::time::Instant::now());
                match tokio::time::timeout(reste, self.canal.wait()).await {
                    Ok(Some(ChannelMsg::Data { data })) => {
                        self.recu.push_str(&String::from_utf8_lossy(&data));
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => return Err(self.recu.clone()),
                }
            }
            Ok(())
        }

        async fn envoyer(&mut self, texte: &str) {
            self.recu.clear();
            self.canal
                .data(texte.as_bytes())
                .await
                .expect("envoi d'une ligne à la CLI");
        }

        /// `true` si le canal est fermé (fin ou fermeture) avant le délai.
        async fn attendre_fin(&mut self) -> bool {
            let limite = tokio::time::Instant::now() + DELAI;
            loop {
                let reste = limite.saturating_duration_since(tokio::time::Instant::now());
                match tokio::time::timeout(reste, self.canal.wait()).await {
                    Ok(Some(ChannelMsg::Eof | ChannelMsg::Close)) | Ok(None) => return true,
                    Ok(Some(_)) => {}
                    Err(_) => return false,
                }
            }
        }

        async fn fermer(self) {
            let _ = self
                .poignee
                .disconnect(Disconnect::ByApplication, "fin du test", "fr")
                .await;
        }
    }

    /// `true` si le serveur refuse la demande déjà envoyée sur ce canal (échec, fermeture), `false`
    /// s'il l'accepte (succès) ou ne répond pas.
    async fn demande_refusee(canal: &mut russh::Channel<client::Msg>) -> bool {
        let limite = tokio::time::Instant::now() + DELAI;
        loop {
            let reste = limite.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(reste, canal.wait()).await {
                Ok(Some(ChannelMsg::Success)) => return false,
                Ok(Some(ChannelMsg::Failure | ChannelMsg::Eof | ChannelMsg::Close)) | Ok(None) => {
                    return true;
                }
                Ok(Some(_)) => {}
                Err(_) => return false,
            }
        }
    }

    async fn netconf(
        port: u16,
        nom: &str,
        mot_de_passe: &str,
    ) -> Result<SessionNetconf, ErreurClient> {
        ClientNetconf::connecter(ParametresConnexion {
            hote: "127.0.0.1".to_owned(),
            port,
            utilisateur: nom.to_owned(),
            secret: Secret::MotDePasse(mot_de_passe.to_owned()),
            cle_hote: PolitiqueCleHote::AccepterTout,
            delai: Duration::from_secs(10),
            versions: vec![VersionBase::V1_0, VersionBase::V1_1],
        })
        .await
    }

    async fn netconf_ok(port: u16) -> SessionNetconf {
        netconf(port, UTILISATEUR, MOT_DE_PASSE)
            .await
            .expect("session NETCONF")
    }

    /// Exécute un futur avec le délai général.
    async fn borne<T>(quoi: &str, futur: impl Future<Output = T>) -> T {
        match tokio::time::timeout(DELAI, futur).await {
            Ok(v) => v,
            Err(_) => panic!("délai dépassé : {quoi}"),
        }
    }

    // ---------------------------------------------------------------------------------------
    // RESTCONF
    // ---------------------------------------------------------------------------------------

    // A-01 : `host-meta` ne porte qu'un lien `restconf`, vers la racine, et se lit sans authentification.
    // exigence: RFC8040-3.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_host_meta_vers_la_racine() {
        let b = banc();
        let serveur = https(&b).await;
        let port = serveur.adresse_locale().port();
        let r = requete(&b, port, "GET", "/.well-known/host-meta", None, &[], &[]).await;
        assert_eq!(
            r.statut, 200,
            "host-meta sans authentification : {}",
            r.corps
        );
        let liens =
            r.corps.matches("rel='restconf'").count() + r.corps.matches("rel=\"restconf\"").count();
        assert_eq!(liens, 1, "un seul lien restconf : {}", r.corps);
        assert!(
            r.corps.contains("href='/restconf'") || r.corps.contains("href=\"/restconf\""),
            "le lien vise la racine : {}",
            r.corps
        );
        assert_eq!(
            b.coeur.lectures_config(),
            0,
            "host-meta ne touche pas le cœur"
        );
        serveur.arreter().await;
    }

    // A-02 : `GET <racine>/data` est relayé à `donnees::traiter` : la donnée du faux cœur est servie.
    // exigence: RFC8040-4.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_data_relaye_a_donnees() {
        let b = banc();
        let serveur = https(&b).await;
        let port = serveur.adresse_locale().port();
        let r = requete(
            &b,
            port,
            "GET",
            "/restconf/data",
            identifiants(),
            &[ACCEPTE_JSON],
            &[],
        )
        .await;
        assert_eq!(r.statut, 200, "GET data : {}", r.corps);
        assert!(
            r.corps.contains(NOM_HOTE),
            "la donnée du faux cœur est servie : {}",
            r.corps
        );
        assert!(
            r.en_tete("content-type")
                .is_some_and(|t| t.starts_with("application/yang-data+json")),
            "type de contenu des données"
        );
        assert_eq!(b.coeur.lectures_config(), 1, "une seule lecture du cœur");
        let vue = verrouiller(&b.coeur.etat).derniere_lecture.clone();
        let (datastore, cible, nom, porte, session) = vue.expect("une lecture notée");
        assert_eq!(datastore, Datastore::Running);
        assert!(cible.equipement().is_none() && cible.chemin().est_racine());
        assert_eq!(
            nom, UTILISATEUR,
            "l'identité authentifiée accompagne l'appel"
        );
        assert_eq!(porte, Porte::Restconf);
        assert_eq!(session, None, "RESTCONF n'a pas de session");
        serveur.arreter().await;
    }

    // A-03 : `POST <racine>/operations/ex:reset` est relayé à `operations::traiter`, et la liste
    // de `/operations` annonce la RPC du module.
    // exigence: RFC8040-3.3.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_operations_relaye() {
        let b = banc();
        let serveur = https(&b).await;
        let port = serveur.adresse_locale().port();
        let liste = requete(
            &b,
            port,
            "GET",
            "/restconf/operations",
            identifiants(),
            &[ACCEPTE_JSON],
            &[],
        )
        .await;
        assert_eq!(liste.statut, 200, "GET operations : {}", liste.corps);
        assert!(
            liste.corps.contains("ex:reset"),
            "la RPC figure sous /operations : {}",
            liste.corps
        );
        assert_eq!(b.coeur.operations(), 0, "lister n'exécute rien");
        let r = requete(
            &b,
            port,
            "POST",
            "/restconf/operations/ex:reset",
            identifiants(),
            &[ACCEPTE_JSON],
            &[],
        )
        .await;
        assert!(
            r.statut == 200 || r.statut == 204,
            "POST reset : {} {}",
            r.statut,
            r.corps
        );
        assert_eq!(b.coeur.operations(), 1, "le faux cœur compte l'appel");
        assert!(
            verrouiller(&b.coeur.etat)
                .derniere_operation
                .contains("reset"),
            "l'opération relayée est reset"
        );
        serveur.arreter().await;
    }

    // A-04 : un chemin inconnu rend `404` avec un corps `ietf-restconf:errors` au type `yang-data`.
    // exigence: RFC8040-7.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_chemin_inconnu_404_corps_d_erreur() {
        let b = banc();
        let serveur = https(&b).await;
        let port = serveur.adresse_locale().port();
        for chemin in [
            "/inconnu",
            "/restconf/inconnu",
            "/restconf/operations/ex:absente",
        ] {
            let r = requete(
                &b,
                port,
                "GET",
                chemin,
                identifiants(),
                &[ACCEPTE_JSON],
                &[],
            )
            .await;
            let r = if chemin.ends_with("absente") {
                requete(
                    &b,
                    port,
                    "POST",
                    chemin,
                    identifiants(),
                    &[ACCEPTE_JSON],
                    &[],
                )
                .await
            } else {
                r
            };
            assert_eq!(r.statut, 404, "{chemin} : {}", r.corps);
            assert!(
                est_erreur_restconf(&r),
                "corps d'erreur RESTCONF pour {chemin} : {}",
                r.corps
            );
        }
        assert_eq!(b.coeur.operations(), 0, "rien n'est exécuté");
        serveur.arreter().await;
    }

    // A-05 : une méthode non permise rend `405`, `Allow` et le corps d'erreur RESTCONF.
    // exigence: RFC8040-7.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_methode_non_permise_405() {
        let b = banc();
        let serveur = https(&b).await;
        let port = serveur.adresse_locale().port();
        let patch = requete(
            &b,
            port,
            "PATCH",
            "/restconf/operations/ex:reset",
            identifiants(),
            &[ACCEPTE_JSON],
            &[],
        )
        .await;
        assert_eq!(patch.statut, 405, "PATCH sur /operations : {}", patch.corps);
        let permis = patch.en_tete("allow").expect("en-tête Allow sur un 405");
        assert!(
            permis.contains("POST") && !permis.contains("PATCH"),
            "Allow : {permis}"
        );
        assert!(
            est_erreur_restconf(&patch),
            "corps d'erreur RESTCONF : {}",
            patch.corps
        );
        let trace = requete(
            &b,
            port,
            "TRACE",
            "/restconf/data",
            identifiants(),
            &[ACCEPTE_JSON],
            &[],
        )
        .await;
        assert_eq!(trace.statut, 405, "TRACE : {}", trace.corps);
        let permis = trace.en_tete("allow").expect("en-tête Allow sur un 405");
        assert!(
            permis.contains("GET") && !permis.contains("TRACE"),
            "Allow : {permis}"
        );
        assert!(
            est_erreur_restconf(&trace),
            "corps d'erreur RESTCONF : {}",
            trace.corps
        );
        assert_eq!(b.coeur.operations(), 0, "rien n'est exécuté");
        serveur.arreter().await;
    }

    // A-06 : sans authentification `401` (avec `WWW-Authenticate`) pour data, operations et
    // restconf-state ; `host-meta` reste accessible ; le cœur n'est jamais appelé.
    // exigence: RFC8040-2.5-MUST-1, RFC8040-12-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_authentification_sauf_host_meta() {
        let b = banc();
        let serveur = https(&b).await;
        let port = serveur.adresse_locale().port();
        let protegees = [
            ("GET", "/restconf/data"),
            ("GET", "/restconf/operations"),
            ("POST", "/restconf/operations/ex:reset"),
            (
                "GET",
                "/restconf/data/ietf-restconf-monitoring:restconf-state",
            ),
        ];
        for (methode, chemin) in protegees {
            let r = requete(&b, port, methode, chemin, None, &[ACCEPTE_JSON], &[]).await;
            assert_eq!(
                r.statut, 401,
                "{methode} {chemin} sans authentification : {}",
                r.corps
            );
            assert!(
                r.en_tete("www-authenticate")
                    .is_some_and(|v| v.to_lowercase().contains("basic")),
                "{chemin} : WWW-Authenticate"
            );
            let faux = requete(
                &b,
                port,
                methode,
                chemin,
                Some((UTILISATEUR, "mauvais")),
                &[ACCEPTE_JSON],
                &[],
            )
            .await;
            assert_eq!(
                faux.statut, 401,
                "{methode} {chemin} avec un mauvais mot de passe"
            );
            let inconnu = requete(
                &b,
                port,
                methode,
                chemin,
                Some(("inconnu", MOT_DE_PASSE)),
                &[ACCEPTE_JSON],
                &[],
            )
            .await;
            assert_eq!(
                inconnu.statut, 401,
                "{methode} {chemin} avec un utilisateur inconnu"
            );
        }
        assert_eq!(
            b.coeur.lectures_config(),
            0,
            "aucune lecture sans authentification"
        );
        assert_eq!(
            b.coeur.operations(),
            0,
            "aucune opération sans authentification"
        );
        let ouvert = requete(&b, port, "GET", "/.well-known/host-meta", None, &[], &[]).await;
        assert_eq!(ouvert.statut, 200, "host-meta sans authentification");
        let bon = requete(
            &b,
            port,
            "GET",
            "/restconf/data",
            identifiants(),
            &[ACCEPTE_JSON],
            &[],
        )
        .await;
        assert_eq!(bon.statut, 200, "avec authentification : {}", bon.corps);
        serveur.arreter().await;
    }

    // A-07 : des octets HTTP en clair envoyés au port HTTPS ne ramènent aucune donnée.
    // exigence: RFC8040-2.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_http_en_clair_refuse() {
        let b = banc();
        let serveur = https(&b).await;
        let port = serveur.adresse_locale().port();
        let mut flux = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connexion TCP");
        let demande = "GET /.well-known/host-meta HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n\
                       GET /restconf/data HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic YWxpY2U6eA==\r\n\r\n";
        let _ = flux.write_all(demande.as_bytes()).await;
        let mut recu = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), flux.read_to_end(&mut recu)).await;
        let texte = String::from_utf8_lossy(&recu).to_lowercase();
        for interdit in ["http/1", "xrd", "restconf", "link", NOM_HOTE] {
            assert!(
                !texte.contains(interdit),
                "aucune donnée en clair ne revient ({interdit}) : {texte}"
            );
        }
        assert_eq!(b.coeur.lectures_config(), 0, "le cœur n'est pas appelé");
        // La porte continue de servir en TLS.
        let r = requete(&b, port, "GET", "/.well-known/host-meta", None, &[], &[]).await;
        assert_eq!(r.statut, 200, "la porte HTTPS reste en service");
        serveur.arreter().await;
    }

    // A-08 : un paramètre inconnu rend `400` (décision de `requete::analyser`), sans lecture du cœur.
    // exigence: RFC8040-4.8-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_parametre_inconnu_400() {
        let b = banc();
        let serveur = https(&b).await;
        let port = serveur.adresse_locale().port();
        let r = requete(
            &b,
            port,
            "GET",
            "/restconf/data?foo=1",
            identifiants(),
            &[ACCEPTE_JSON],
            &[],
        )
        .await;
        assert_eq!(r.statut, 400, "paramètre inconnu : {}", r.corps);
        assert!(
            est_erreur_restconf(&r),
            "corps d'erreur RESTCONF : {}",
            r.corps
        );
        assert_eq!(
            b.coeur.lectures_config(),
            0,
            "la requête n'est pas relayée au cœur"
        );
        let bonne = requete(
            &b,
            port,
            "GET",
            "/restconf/data?depth=1",
            identifiants(),
            &[ACCEPTE_JSON],
            &[],
        )
        .await;
        assert_eq!(bonne.statut, 200, "paramètre connu : {}", bonne.corps);
        serveur.arreter().await;
    }

    // A-09 : la racine, `yang-library-version` et `restconf-state` sont relayés à `decouverte::traiter`
    // (le cœur ne lit aucune donnée pour eux).
    // exigence: RFC8040-3.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_decouverte_relayee() {
        let b = banc();
        let serveur = https(&b).await;
        let port = serveur.adresse_locale().port();
        let racine = requete(
            &b,
            port,
            "GET",
            "/restconf",
            identifiants(),
            &[ACCEPTE_JSON],
            &[],
        )
        .await;
        assert_eq!(racine.statut, 200, "GET racine : {}", racine.corps);
        for attendu in [
            "ietf-restconf:restconf",
            "data",
            "operations",
            "yang-library-version",
        ] {
            assert!(
                racine.corps.contains(attendu),
                "la racine annonce {attendu} : {}",
                racine.corps
            );
        }
        let version = requete(
            &b,
            port,
            "GET",
            "/restconf/yang-library-version",
            identifiants(),
            &[ACCEPTE_JSON],
            &[],
        )
        .await;
        assert_eq!(
            version.statut, 200,
            "yang-library-version : {}",
            version.corps
        );
        assert!(
            version.corps.contains("2019-01-04"),
            "version de la YANG library : {}",
            version.corps
        );
        let etat = requete(
            &b,
            port,
            "GET",
            "/restconf/data/ietf-restconf-monitoring:restconf-state",
            identifiants(),
            &[ACCEPTE_JSON],
            &[],
        )
        .await;
        assert_eq!(etat.statut, 200, "restconf-state : {}", etat.corps);
        assert!(
            etat.corps
                .contains("urn:ietf:params:restconf:capability:depth:1.0"),
            "capacités annoncées : {}",
            etat.corps
        );
        assert_eq!(
            b.coeur.lectures_config(),
            0,
            "la découverte ne passe pas par donnees"
        );
        serveur.arreter().await;
    }

    // A-10 : un corps plus grand que la limite rend `413` et rien n'est relayé ; la porte reste en service.
    // La limite est abaissée à 4 Kio pour ne pas envoyer 16 Mio (valeur par défaut du contrat).
    // exigence: BRIEF-TEST-7
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restconf_corps_trop_gros_413() {
        let limites = LimitesPortes {
            taille_message_max: 4096,
            ..LimitesPortes::default()
        };
        let b = banc_avec_limites(limites);
        let serveur = https(&b).await;
        let port = serveur.adresse_locale().port();
        let gros = format!(
            "{{\"ex:systeme\":{{\"nom-hote\":\"{}\"}}}}",
            "x".repeat(8000)
        );
        let types = [("Content-Type", "application/yang-data+json"), ACCEPTE_JSON];
        let ecriture = requete(
            &b,
            port,
            "PUT",
            "/restconf/data/ex:systeme",
            identifiants(),
            &types,
            gros.as_bytes(),
        )
        .await;
        assert_eq!(
            ecriture.statut, 413,
            "corps trop gros sur data : {}",
            ecriture.corps
        );
        let operation = requete(
            &b,
            port,
            "POST",
            "/restconf/operations/ex:reset",
            identifiants(),
            &types,
            gros.as_bytes(),
        )
        .await;
        assert_eq!(
            operation.statut, 413,
            "corps trop gros sur operations : {}",
            operation.corps
        );
        assert_eq!(b.coeur.plans(), 0, "aucune écriture relayée");
        assert_eq!(b.coeur.operations(), 0, "aucune opération relayée");
        let apres = requete(
            &b,
            port,
            "GET",
            "/restconf/data",
            identifiants(),
            &[ACCEPTE_JSON],
            &[],
        )
        .await;
        assert_eq!(
            apres.statut, 200,
            "la porte reste en service : {}",
            apres.corps
        );
        serveur.arreter().await;
    }

    // ---------------------------------------------------------------------------------------
    // Serveur NETCONF
    // ---------------------------------------------------------------------------------------

    // N-01 : une session SSH sur le sous-système `netconf` : `hello`, puis `get-config` relayé aux
    // opérations (le faux cœur est lu avec l'identité et le numéro de session).
    // exigence: RFC6241-2.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn netconf_get_config_relaye() {
        let b = banc();
        let serveur = netconf_demarre(&b).await;
        let port = serveur.adresse_locale().port();
        let mut session = netconf_ok(port).await;
        assert_ne!(session.id_session(), 0, "le serveur donne un session-id");
        let r = session
            .get_config(DatastoreClient::Running, None)
            .await
            .expect("get-config");
        assert!(r.ok, "get-config réussit : {}", r.brut);
        assert!(
            r.brut.contains(NOM_HOTE),
            "la donnée du faux cœur est servie : {}",
            r.brut
        );
        assert!(b.coeur.lectures_config() >= 1, "le faux cœur est appelé");
        let vue = verrouiller(&b.coeur.etat).derniere_lecture.clone();
        let (datastore, _cible, nom, porte, id) = vue.expect("une lecture notée");
        assert_eq!(datastore, Datastore::Running);
        assert_eq!((nom.as_str(), porte), (UTILISATEUR, Porte::Netconf));
        assert_eq!(
            id,
            Some(session.id_session()),
            "l'identité porte le numéro de session"
        );
        let _ = session.close_session().await;
        serveur.arreter().await;
    }

    // N-02 : le `hello` annonce `base:1.1`, `:candidate` et `:confirmed-commit:1.1` (écart voulu,
    // décision J4-netconf-capacites) et toute la liste du contrat, sans `:url` ni `:startup`.
    // exigence: RFC6241-8.1-MUST-2, NSO-NB-NCCAPA-02
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn netconf_hello_candidate_et_confirmed_commit() {
        let b = banc();
        let serveur = netconf_demarre(&b).await;
        let port = serveur.adresse_locale().port();
        let session = netconf_ok(port).await;
        let annoncees = session.capacites_serveur().to_vec();
        for attendue in [
            "urn:ietf:params:netconf:base:1.1",
            "urn:ietf:params:netconf:capability:candidate:1.0",
            "urn:ietf:params:netconf:capability:confirmed-commit:1.1",
        ] {
            assert!(
                annoncees.iter().any(|c| c == attendue),
                "{attendue} annoncée : {annoncees:?}"
            );
        }
        for contrat in capacites_annoncees("0") {
            if contrat.contains("yang-library") {
                continue;
            }
            assert!(
                annoncees.contains(&contrat),
                "capacité du contrat absente : {contrat}"
            );
        }
        assert!(
            annoncees.iter().any(|c| c.starts_with(
                "urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-04&content-id="
            )),
            "YANG library annoncée : {annoncees:?}"
        );
        assert_eq!(
            session.version_base(),
            VersionBase::V1_1,
            "base 1.1 négociée"
        );
        for interdite in [":url", ":startup", ":notification", ":interleave"] {
            assert!(
                !annoncees
                    .iter()
                    .any(|c| c.contains(&format!("capability{interdite}"))),
                "{interdite} n'est pas annoncée en J4 : {annoncees:?}"
            );
        }
        assert_eq!(
            annoncees.len(),
            capacites_annoncees("0").len(),
            "ni ajout ni retrait : {annoncees:?}"
        );
        let _ = session.close_session().await;
        serveur.arreter().await;
    }

    // N-03 : un utilisateur inconnu est refusé par SSH, sans aucun échange NETCONF ni session ouverte.
    // exigence: RFC6242-6-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn netconf_utilisateur_inconnu_refuse() {
        let b = banc();
        let serveur = netconf_demarre(&b).await;
        let port = serveur.adresse_locale().port();
        let inconnu = netconf(port, "inconnu", MOT_DE_PASSE).await;
        assert!(
            matches!(inconnu, Err(ErreurClient::Authentification { .. })),
            "utilisateur inconnu refusé à l'authentification"
        );
        let faux = netconf(port, UTILISATEUR, "mauvais").await;
        assert!(
            matches!(faux, Err(ErreurClient::Authentification { .. })),
            "mauvais mot de passe refusé à l'authentification"
        );
        assert_eq!(
            b.contexte.sessions.nombre(),
            0,
            "aucune session n'est ouverte"
        );
        assert_eq!(b.coeur.lectures_config(), 0, "aucun échange avec le cœur");
        // Le serveur sert toujours un utilisateur connu.
        let session = netconf_ok(port).await;
        let _ = session.close_session().await;
        serveur.arreter().await;
    }

    // N-04 : `shell` et `exec` sont refusés sur le port NETCONF.
    // exigence: BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn netconf_shell_et_exec_refuses() {
        let b = banc();
        let serveur = netconf_demarre(&b).await;
        let port = serveur.adresse_locale().port();
        let poignee = connexion_ssh(port, UTILISATEUR, MOT_DE_PASSE)
            .await
            .expect("connexion SSH authentifiée");
        let mut canal = poignee
            .channel_open_session()
            .await
            .expect("canal de session");
        canal.request_shell(true).await.expect("demande de shell");
        assert!(
            demande_refusee(&mut canal).await,
            "shell refusé sur le port NETCONF"
        );
        let mut canal = poignee
            .channel_open_session()
            .await
            .expect("canal de session");
        canal
            .exec(true, "show version")
            .await
            .expect("demande d'exec");
        assert!(
            demande_refusee(&mut canal).await,
            "exec refusé sur le port NETCONF"
        );
        assert_eq!(b.coeur.operations(), 0, "rien n'a été exécuté");
        let _ = poignee
            .disconnect(Disconnect::ByApplication, "fin du test", "fr")
            .await;
        serveur.arreter().await;
    }

    // N-05 : à la fin d'une session (close-session, puis coupure brutale) les verrous du faux cœur
    // sont libérés et la session sort du registre.
    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn netconf_fin_de_session_libere_les_ressources() {
        let b = banc();
        let serveur = netconf_demarre(&b).await;
        let port = serveur.adresse_locale().port();

        let mut session = netconf_ok(port).await;
        let id = session.id_session();
        let verrou = session.lock(DatastoreClient::Running).await.expect("lock");
        assert!(verrou.ok, "lock accepté : {}", verrou.brut);
        assert_eq!(
            b.coeur.verrous(),
            vec![(id, Datastore::Running)],
            "le verrou est tenu par la session"
        );
        let fin = session.close_session().await.expect("close-session");
        assert!(fin.ok, "close-session accepté : {}", fin.brut);
        attendre("verrou libéré après close-session", || {
            b.coeur.verrous().is_empty()
        })
        .await;
        attendre("session_terminee après close-session", || {
            b.coeur.terminees().contains(&id)
        })
        .await;
        attendre("registre vide après close-session", || {
            b.contexte.sessions.nombre() == 0
        })
        .await;

        // Coupure sans close-session : la connexion est simplement abandonnée.
        let mut coupee = netconf_ok(port).await;
        let id2 = coupee.id_session();
        assert_ne!(id, id2, "numéro de session jamais réutilisé tant qu'il vit");
        let verrou = coupee.lock(DatastoreClient::Running).await.expect("lock");
        assert!(verrou.ok, "lock accepté : {}", verrou.brut);
        assert_eq!(b.coeur.verrous(), vec![(id2, Datastore::Running)]);
        drop(coupee);
        attendre("verrou libéré après coupure", || {
            b.coeur.verrous().is_empty()
        })
        .await;
        attendre("session_terminee après coupure", || {
            b.coeur.terminees().contains(&id2)
        })
        .await;
        attendre("registre vide après coupure", || {
            b.contexte.sessions.nombre() == 0
        })
        .await;
        serveur.arreter().await;
    }

    // ---------------------------------------------------------------------------------------
    // CLI interactive
    // ---------------------------------------------------------------------------------------

    // L-01 : l'invite du mode opérationnel s'affiche ; `show configuration` est relayé au faux cœur.
    // La grammaire du contrat (§ 6) dit `show configuration` : c'est elle qui est employée.
    // exigence: NSO-CLI-MODE-02
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_invite_et_show_relayes() {
        let b = banc();
        let serveur = cli_demarree(&b).await;
        let port = serveur.adresse_locale().port();
        let mut t = terminal(port).await.expect("session CLI");
        t.lire_jusqu_a("nos# ")
            .await
            .expect("invite du mode opérationnel");
        assert!(
            !t.recu.contains("nos(config)#"),
            "la CLI démarre en mode opérationnel : {}",
            t.recu
        );
        t.envoyer("show configuration\r").await;
        t.lire_jusqu_a(NOM_HOTE)
            .await
            .expect("la donnée du faux cœur est affichée");
        assert!(b.coeur.lectures_config() >= 1, "le faux cœur est appelé");
        let vue = verrouiller(&b.coeur.etat).derniere_lecture.clone();
        let (datastore, _cible, nom, porte, session) = vue.expect("une lecture notée");
        assert_eq!(datastore, Datastore::Running);
        assert_eq!((nom.as_str(), porte), (UTILISATEUR, Porte::Cli));
        assert!(
            session.is_some_and(|s| s != 0),
            "la CLI a un numéro de session"
        );
        t.fermer().await;
        serveur.arreter().await;
    }

    // L-02 : un utilisateur inconnu est refusé par SSH, sans invite ni session.
    // exigence: BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_utilisateur_inconnu_refuse() {
        let b = banc();
        let serveur = cli_demarree(&b).await;
        let port = serveur.adresse_locale().port();
        let refus = connexion_ssh(port, "inconnu", MOT_DE_PASSE).await;
        assert!(refus.is_err(), "utilisateur inconnu refusé");
        let refus = connexion_ssh(port, UTILISATEUR, "mauvais").await;
        assert!(refus.is_err(), "mauvais mot de passe refusé");
        assert_eq!(b.contexte.sessions.nombre(), 0, "aucune session ouverte");
        assert_eq!(b.coeur.lectures_config(), 0, "aucun appel du cœur");
        let mut t = terminal(port)
            .await
            .expect("un utilisateur connu est servi");
        t.lire_jusqu_a("nos# ")
            .await
            .expect("invite pour un utilisateur connu");
        t.fermer().await;
        serveur.arreter().await;
    }

    // L-03 : `exit` ferme la session proprement : le client voit la fin du canal, le registre et le
    // faux cœur sont avertis.
    // exigence: NSO-CLI-MODE-08
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_exit_ferme_proprement() {
        let b = banc();
        let serveur = cli_demarree(&b).await;
        let port = serveur.adresse_locale().port();
        let mut t = terminal(port).await.expect("session CLI");
        t.lire_jusqu_a("nos# ").await.expect("invite");
        let ouvertes = b.contexte.sessions.lister();
        assert_eq!(ouvertes.len(), 1, "une session ouverte");
        let id = ouvertes[0].id;
        t.envoyer("exit\r").await;
        assert!(t.attendre_fin().await, "le canal est fermé après exit");
        attendre("session_terminee après exit", || {
            b.coeur.terminees().contains(&id)
        })
        .await;
        attendre("registre vide après exit", || {
            b.contexte.sessions.nombre() == 0
        })
        .await;
        t.fermer().await;
        serveur.arreter().await;
    }

    // L-04 : NETCONF et CLI démarrés ensemble avec la même configuration SSH (même clé d'hôte, mêmes
    // algorithmes), une session de chacun en même temps, sans interférence.
    // exigence: BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn netconf_et_cli_meme_configuration_ssh() {
        let b = banc();
        let modele = b.config_ssh(0);
        let serveur_netconf = nos_north::netconf_serveur::demarrer(&modele, b.contexte.clone())
            .await
            .expect("porte NETCONF");
        let serveur_cli = nos_north::cli_interactive::demarrer(&modele, b.contexte.clone())
            .await
            .expect("porte CLI");
        let (port_netconf, port_cli) = (
            serveur_netconf.adresse_locale().port(),
            serveur_cli.adresse_locale().port(),
        );
        assert_ne!(port_netconf, port_cli, "deux ports distincts");

        let mut netconf = netconf_ok(port_netconf).await;
        let mut t = terminal(port_cli).await.expect("session CLI");
        t.lire_jusqu_a("nos# ").await.expect("invite");
        assert_eq!(
            b.contexte.sessions.nombre(),
            2,
            "deux sessions en même temps"
        );
        let ids: Vec<u32> = b.contexte.sessions.lister().iter().map(|i| i.id).collect();
        assert_ne!(
            ids[0], ids[1],
            "numéros de session distincts (registre partagé)"
        );

        let r = netconf
            .get_config(DatastoreClient::Running, None)
            .await
            .expect("get-config");
        assert!(
            r.ok && r.brut.contains(NOM_HOTE),
            "NETCONF répond : {}",
            r.brut
        );
        t.envoyer("show configuration\r").await;
        t.lire_jusqu_a(NOM_HOTE)
            .await
            .expect("la CLI répond en même temps");

        // Fermer l'une ne touche pas l'autre.
        let _ = netconf.close_session().await;
        attendre("session NETCONF retirée", || {
            b.contexte.sessions.nombre() == 1
        })
        .await;
        t.envoyer("show configuration\r").await;
        t.lire_jusqu_a(NOM_HOTE)
            .await
            .expect("la CLI répond encore");
        t.fermer().await;
        serveur_netconf.arreter().await;
        serveur_cli.arreter().await;
    }

    // ---------------------------------------------------------------------------------------
    // Cycle de vie commun
    // ---------------------------------------------------------------------------------------

    // S-01 : à l'arrêt, les sessions des trois portes sont fermées (verrous libérés), les écouteurs
    // rendus, plus aucune connexion acceptée.
    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn arret_propre_de_toutes_les_portes() {
        let b = banc();
        let portes: Portes = borne(
            "démarrage des portes",
            demarrer_portes(&b.config_portes(0, 0, 0), b.contexte.clone()),
        )
        .await
        .expect("démarrage des trois portes");
        let (https_a, netconf_a, cli_a) = (
            portes.adresse_https(),
            portes.adresse_netconf(),
            portes.adresse_cli(),
        );
        let ouvert = requete(
            &b,
            https_a.port(),
            "GET",
            "/.well-known/host-meta",
            None,
            &[],
            &[],
        )
        .await;
        assert_eq!(ouvert.statut, 200, "la porte HTTPS sert avant l'arrêt");
        let mut session = netconf_ok(netconf_a.port()).await;
        let id_netconf = session.id_session();
        let verrou = session.lock(DatastoreClient::Running).await.expect("lock");
        assert!(verrou.ok, "lock accepté : {}", verrou.brut);
        let mut t = terminal(cli_a.port()).await.expect("session CLI");
        t.lire_jusqu_a("nos# ").await.expect("invite");
        assert_eq!(b.contexte.sessions.nombre(), 2);
        let id_cli = b
            .contexte
            .sessions
            .lister()
            .iter()
            .map(|i| i.id)
            .find(|i| *i != id_netconf)
            .expect("session de la CLI");

        borne("arrêt des portes", portes.arreter()).await;

        for (nom, a) in [("HTTPS", https_a), ("NETCONF", netconf_a), ("CLI", cli_a)] {
            assert!(
                TcpStream::connect(a).await.is_err(),
                "plus aucune connexion acceptée sur la porte {nom}"
            );
            assert!(
                std::net::TcpListener::bind(a).is_ok(),
                "l'écouteur de la porte {nom} est rendu"
            );
        }
        assert!(
            session
                .get_config(DatastoreClient::Running, None)
                .await
                .is_err(),
            "la session NETCONF est fermée"
        );
        assert!(t.attendre_fin().await, "la session CLI est fermée");
        attendre("sessions terminées", || {
            let fin = b.coeur.terminees();
            fin.contains(&id_netconf) && fin.contains(&id_cli)
        })
        .await;
        assert!(b.coeur.verrous().is_empty(), "les verrous sont libérés");
        attendre("registre vide", || b.contexte.sessions.nombre() == 0).await;
    }

    // S-02 : une porte sans son matériel de chiffrement (certificat, clé privée ou clé d'hôte absents)
    // refuse de démarrer avec une erreur typée, sans jamais écouter en clair.
    // exigence: BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn porte_sans_materiel_de_chiffrement_refusee() {
        let b = banc();
        let absent = b.dossier.fichier("absent");

        // HTTPS : certificat absent, puis clé privée absente.
        let mut sans_certificat = b.tls.clone();
        sans_certificat.certificat = absent.clone();
        let mut sans_cle = b.tls.clone();
        sans_cle.cle_privee = absent.clone();
        for (quoi, tls) in [("certificat", sans_certificat), ("clé privée", sans_cle)] {
            let port = port_libre();
            let r = demarrer_https(adresse(port), &tls, b.contexte.clone()).await;
            assert!(est_tls(&r), "HTTPS sans {quoi} : erreur Tls attendue");
            assert!(
                TcpStream::connect(adresse(port)).await.is_err(),
                "aucun repli en clair sur HTTPS sans {quoi}"
            );
        }

        // SSH : aucune clé d'hôte, puis clé d'hôte illisible, pour NETCONF et pour la CLI.
        let sans_cle_hote = ConfigSsh::nouvelle(adresse(port_libre()), Vec::new());
        let cle_absente = ConfigSsh::nouvelle(
            adresse(port_libre()),
            vec![CleHote {
                algorithme: "ssh-ed25519".to_owned(),
                chemin: absent.clone(),
            }],
        );
        for (quoi, config) in [
            ("aucune clé d'hôte", sans_cle_hote),
            ("clé d'hôte absente", cle_absente),
        ] {
            let r = nos_north::netconf_serveur::demarrer(&config, b.contexte.clone()).await;
            assert!(est_tls(&r), "NETCONF avec {quoi} : erreur Tls attendue");
            assert!(
                TcpStream::connect(config.adresse).await.is_err(),
                "aucune écoute sur NETCONF avec {quoi}"
            );
            let r = nos_north::cli_interactive::demarrer(&config, b.contexte.clone()).await;
            assert!(est_tls(&r), "CLI avec {quoi} : erreur Tls attendue");
            assert!(
                TcpStream::connect(config.adresse).await.is_err(),
                "aucune écoute sur la CLI avec {quoi}"
            );
        }

        // Démarrage groupé : la clé d'hôte de la CLI manque ; les portes déjà ouvertes sont arrêtées.
        let (p_https, p_netconf, p_cli) = (port_libre(), port_libre(), port_libre());
        let mut config = b.config_portes(p_https, p_netconf, p_cli);
        config.cli = ConfigSsh::nouvelle(adresse(p_cli), Vec::new());
        let r = demarrer_portes(&config, b.contexte.clone()).await;
        assert!(
            est_tls(&r),
            "démarrage groupé sans clé d'hôte de la CLI : erreur Tls attendue"
        );
        for (nom, p) in [("HTTPS", p_https), ("NETCONF", p_netconf), ("CLI", p_cli)] {
            assert!(
                TcpStream::connect(adresse(p)).await.is_err(),
                "la porte {nom} n'écoute pas après l'échec du démarrage groupé"
            );
        }
    }

    // S-03 : un port déjà pris rend une erreur typée qui nomme la porte, et les portes déjà démarrées
    // sont arrêtées (leurs ports sont libres).
    // exigence: BRIEF-TEST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn port_deja_pris_arrete_les_autres() {
        let b = banc();

        // La CLI est la dernière porte démarrée : HTTPS et NETCONF doivent être arrêtées.
        let occupe = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("port occupé");
        let p_cli = occupe.local_addr().expect("adresse du port occupé").port();
        let (p_https, p_netconf) = (port_libre(), port_libre());
        let r = demarrer_portes(
            &b.config_portes(p_https, p_netconf, p_cli),
            b.contexte.clone(),
        )
        .await;
        match r {
            Err(ErreurNord::Tls { raison }) => assert!(
                raison.to_lowercase().contains("cli"),
                "l'erreur nomme la porte CLI : {raison}"
            ),
            Err(autre) => panic!("erreur Tls attendue pour un port pris : {autre}"),
            Ok(_) => panic!("le démarrage sur un port pris doit échouer"),
        }
        for (nom, p) in [("HTTPS", p_https), ("NETCONF", p_netconf)] {
            assert!(
                TcpStream::connect(adresse(p)).await.is_err(),
                "la porte {nom} déjà démarrée est arrêtée"
            );
            assert!(
                std::net::TcpListener::bind(adresse(p)).is_ok(),
                "le port de la porte {nom} est rendu"
            );
        }
        drop(occupe);

        // NETCONF pris : HTTPS, démarrée avant, est arrêtée ; la CLI n'est pas démarrée.
        let occupe = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("port occupé");
        let p_netconf = occupe.local_addr().expect("adresse du port occupé").port();
        let (p_https, p_cli) = (port_libre(), port_libre());
        let r = demarrer_portes(
            &b.config_portes(p_https, p_netconf, p_cli),
            b.contexte.clone(),
        )
        .await;
        match r {
            Err(ErreurNord::Tls { raison }) => assert!(
                raison.to_lowercase().contains("netconf"),
                "l'erreur nomme la porte NETCONF : {raison}"
            ),
            Err(autre) => panic!("erreur Tls attendue pour un port pris : {autre}"),
            Ok(_) => panic!("le démarrage sur un port pris doit échouer"),
        }
        for (nom, p) in [("HTTPS", p_https), ("CLI", p_cli)] {
            assert!(
                TcpStream::connect(adresse(p)).await.is_err(),
                "la porte {nom} n'écoute pas après l'échec"
            );
        }
        drop(occupe);
    }

    // S-04 : au-delà de la limite de sessions SSH, la connexion en trop est refusée proprement et les
    // sessions existantes continuent ; une place libérée peut être reprise.
    // exigence: BRIEF-TEST-7
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn limite_de_sessions_ssh() {
        let limites = LimitesPortes {
            sessions_max: 2,
            ..LimitesPortes::default()
        };
        let b = banc_avec_limites(limites);
        let serveur = netconf_demarre(&b).await;
        let port = serveur.adresse_locale().port();

        let mut premiere = netconf_ok(port).await;
        let seconde = netconf_ok(port).await;
        assert_eq!(b.contexte.sessions.nombre(), 2, "deux sessions ouvertes");
        let en_trop = netconf(port, UTILISATEUR, MOT_DE_PASSE).await;
        assert!(en_trop.is_err(), "la troisième session est refusée");
        assert_eq!(
            b.contexte.sessions.nombre(),
            2,
            "la session en trop n'est pas comptée"
        );
        let r = premiere
            .get_config(DatastoreClient::Running, None)
            .await
            .expect("les sessions existantes continuent");
        assert!(r.ok, "get-config sur une session existante : {}", r.brut);

        let _ = seconde.close_session().await;
        attendre("place libérée", || b.contexte.sessions.nombre() == 1).await;
        let reprise = netconf_ok(port).await;
        assert_eq!(
            b.contexte.sessions.nombre(),
            2,
            "la place libérée est reprise"
        );
        let _ = reprise.close_session().await;
        let _ = premiere.close_session().await;
        serveur.arreter().await;
    }
}
