//! Tests d'acceptation verrouillés (WP411T) : socle TLS (`rustls`) et authentification des portes
//! HTTPS de `nos-north` (`tls.rs`).
//!
//! Écrits contre le CONTRAT FINAL WP402 (§ 2 « Socle commun », § 10) : `config_serveur`,
//! `nom_depuis_certificat`, `ConfigTls`, `Identite`, `Authentificateur`, `AuthentificateurLocal`.
//!
//! # Montage
//!
//! - Certificats et clés **générés pendant le test** par `rcgen` (autorité, certificat serveur,
//!   certificats clients), écrits dans un dossier temporaire unique supprimé par une garde `Drop`
//!   (clé privée en `0600`). Aucun secret dans le dépôt ; mots de passe tirés au hasard.
//! - Un petit serveur HTTPS de test (`tokio-rustls`, HTTP/1.1 minimal écrit ici) est monté avec
//!   `config_serveur` : il lit l'en-tête `Authorization` (Basic) ou le certificat client, appelle
//!   un `Authentificateur`, et répond `200` ou `401` (`WWW-Authenticate: Basic`). Il rend à un
//!   « gestionnaire » (la liste `identites`) chaque `Identite` obtenue. Tous les tests qui le
//!   montent passent par `config_serveur` : ils sont rouges tant que WP411 n'est pas écrit.
//! - Le client est `tokio-rustls` (TLS 1.2 ou 1.3 au choix) ; TLS 1.0 et 1.1, que `rustls` ne sait
//!   pas parler, sont testés avec un `ClientHello` écrit à la main.
//!
//! # Écarts et choix (voir aussi le rapport `agentwork/reports/wp411t.md`)
//!
//! - Les tests HTTP utilisent un **authentificateur de test** (`AuthTest`, en mémoire) : le corps de
//!   `AuthentificateurLocal` est écrit par WP425, qui vient **après** WP411. Le nom tiré du
//!   certificat passe, lui, par le vrai `nom_depuis_certificat`.
//! - `auth_cache_identite_invalidation` et `auth_cache_sans_secret_en_clair` ne peuvent porter que
//!   sur `AuthentificateurLocal` (le cache y vit, contrat § 2 et § 7) : ils ne seront verts qu'une
//!   fois WP425 écrit. Pas d'horloge injectable dans le contrat : le temps est réel (durée de cache
//!   de 1 s) et la preuve qu'`argon2` est refait ou non est `nombre_verifications_argon2`.
//! - Pas d'accès de test à la table du cache dans le contrat : T-23 vérifie le comportement (la clé
//!   dépend du nom et du mot de passe) et que le `Debug` ne montre rien.

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{IpAddr, SocketAddr};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_north::erreurs::ErreurNord;
    use nos_north::tls::{
        Authentificateur, ConfigTls, GenreSan, Identite, Methode, Porte, RegleNomCertificat,
        config_serveur, nom_depuis_certificat,
    };
    use nos_north::utilisateurs::{
        AuthentificateurLocal, BaseUtilisateurs, nombre_verifications_argon2,
    };
    use proptest::prelude::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, date_time_ymd,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, ProtocolVersion, RootCertStore, SupportedProtocolVersion};
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    // ------------------------------------------------------------------------------------------
    // Outils généraux
    // ------------------------------------------------------------------------------------------

    static COMPTEUR: AtomicU64 = AtomicU64::new(0);

    /// Verrou commun des tests qui lisent `nombre_verifications_argon2` (compteur global du
    /// processus) : un autre test qui calcule en même temps fausserait le compte.
    static ARGON2: Mutex<()> = Mutex::new(());

    fn verrou_argon2() -> MutexGuard<'static, ()> {
        ARGON2.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Dossier temporaire unique, supprimé à la fin du test.
    struct Dossier(PathBuf);

    impl Dossier {
        fn nouveau() -> Dossier {
            let n = COMPTEUR.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let chemin =
                std::env::temp_dir().join(format!("nos-tls-{}-{n}-{nanos}", std::process::id()));
            std::fs::create_dir_all(&chemin).unwrap();
            Dossier(chemin)
        }

        fn ecrire(&self, nom: &str, contenu: &[u8], mode: u32) -> PathBuf {
            let chemin = self.0.join(nom);
            std::fs::write(&chemin, contenu).unwrap();
            std::fs::set_permissions(&chemin, std::fs::Permissions::from_mode(mode)).unwrap();
            chemin
        }
    }

    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Texte hexadécimal « aléatoire » (horloge, processus, compteur) : mots de passe et marques
    /// de test, jamais écrits dans le dépôt.
    fn alea_hex(octets: usize) -> String {
        let mut etat = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1)
            ^ (u64::from(std::process::id()) << 32)
            ^ COMPTEUR
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut sortie = String::new();
        for _ in 0..octets {
            etat ^= etat << 13;
            etat ^= etat >> 7;
            etat ^= etat << 17;
            sortie.push_str(&format!("{:02x}", (etat >> 24) as u8));
        }
        sortie
    }

    fn empreinte_hex(der: &[u8]) -> String {
        Sha256::digest(der)
            .iter()
            .map(|o| format!("{o:02x}"))
            .collect()
    }

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    fn base64_encoder(octets: &[u8]) -> String {
        let mut sortie = String::new();
        for bloc in octets.chunks(3) {
            let b = [
                bloc[0],
                bloc.get(1).copied().unwrap_or(0),
                bloc.get(2).copied().unwrap_or(0),
            ];
            let v = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            sortie.push(ALPHABET[(v >> 18) as usize & 63] as char);
            sortie.push(ALPHABET[(v >> 12) as usize & 63] as char);
            sortie.push(if bloc.len() > 1 {
                ALPHABET[(v >> 6) as usize & 63] as char
            } else {
                '='
            });
            sortie.push(if bloc.len() > 2 {
                ALPHABET[v as usize & 63] as char
            } else {
                '='
            });
        }
        sortie
    }

    /// Décodage strict (sans espace) ; `None` si invalide.
    fn base64_decoder(texte: &str) -> Option<Vec<u8>> {
        let octets = texte.as_bytes();
        if octets.is_empty() || !octets.len().is_multiple_of(4) {
            return None;
        }
        let mut sortie = Vec::new();
        for bloc in octets.chunks(4) {
            let mut v = 0u32;
            let mut rembourrage = 0;
            for &c in bloc {
                let x = if c == b'=' {
                    rembourrage += 1;
                    0
                } else {
                    if rembourrage > 0 {
                        return None;
                    }
                    ALPHABET.iter().position(|&a| a == c)? as u32
                };
                v = (v << 6) | x;
            }
            sortie.push((v >> 16) as u8);
            if rembourrage < 2 {
                sortie.push((v >> 8) as u8);
            }
            if rembourrage < 1 {
                sortie.push(v as u8);
            }
        }
        Some(sortie)
    }

    // ------------------------------------------------------------------------------------------
    // Certificats de test (rcgen)
    // ------------------------------------------------------------------------------------------

    struct Autorite {
        cert: rcgen::Certificate,
        emetteur: Issuer<'static, KeyPair>,
    }

    fn nouvelle_autorite(cn: &str) -> Autorite {
        let cle = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, cn);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&cle).unwrap();
        Autorite {
            cert,
            emetteur: Issuer::new(params, cle),
        }
    }

    type Date = (i32, u8, u8);
    type Periode = (Date, Date);

    /// Un certificat feuille et sa clé privée (PKCS#8, DER).
    struct Feuille {
        pem: String,
        der: Vec<u8>,
        cle_pem: String,
        cle_der: Vec<u8>,
    }

    fn feuille(
        ca: &Autorite,
        cn: Option<&str>,
        sans: Vec<SanType>,
        client: bool,
        validite: Option<Periode>,
    ) -> Feuille {
        let cle = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = DistinguishedName::new();
        match cn {
            Some(cn) => params.distinguished_name.push(DnType::CommonName, cn),
            None => params
                .distinguished_name
                .push(DnType::OrganizationName, "Essai sans nom commun"),
        }
        params.subject_alt_names = sans;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![if client {
            ExtendedKeyUsagePurpose::ClientAuth
        } else {
            ExtendedKeyUsagePurpose::ServerAuth
        }];
        if let Some((debut, fin)) = validite {
            params.not_before = date_time_ymd(debut.0, debut.1, debut.2);
            params.not_after = date_time_ymd(fin.0, fin.1, fin.2);
        }
        let cert = params.signed_by(&cle, &ca.emetteur).unwrap();
        Feuille {
            pem: cert.pem(),
            der: cert.der().as_ref().to_vec(),
            cle_pem: cle.serialize_pem(),
            cle_der: cle.serialize_der(),
        }
    }

    fn san_dns(nom: &str) -> SanType {
        SanType::DnsName(nom.try_into().unwrap())
    }

    fn san_mail(nom: &str) -> SanType {
        SanType::Rfc822Name(nom.try_into().unwrap())
    }

    /// Environnement d'un serveur : fichiers de config et ce qu'il faut au client.
    struct Env {
        _dossier: Dossier,
        config: ConfigTls,
        racine: CertificateDer<'static>,
        cert_serveur_der: Vec<u8>,
        clients: Option<Autorite>,
    }

    fn env_serveur() -> Env {
        let dossier = Dossier::nouveau();
        let ca = nouvelle_autorite("Autorite des essais");
        let serveur = feuille(
            &ca,
            Some("localhost"),
            vec![san_dns("localhost")],
            false,
            None,
        );
        let certificat = dossier.ecrire("serveur.pem", serveur.pem.as_bytes(), 0o644);
        let cle = dossier.ecrire("serveur.cle", serveur.cle_pem.as_bytes(), 0o600);
        Env {
            config: ConfigTls::nouvelle(certificat, cle),
            racine: ca.cert.der().clone(),
            cert_serveur_der: serveur.der,
            clients: None,
            _dossier: dossier,
        }
    }

    /// Serveur qui accepte des certificats clients signés par une autorité propre à ce test.
    fn env_avec_clients(regles: Vec<RegleNomCertificat>, exiger: bool) -> Env {
        let mut env = env_serveur();
        let ca_clients = nouvelle_autorite("Autorite des clients");
        let chemin = env
            ._dossier
            .ecrire("clients.pem", ca_clients.cert.pem().as_bytes(), 0o644);
        env.config.autorites_clients = Some(chemin);
        env.config.regles_nom = regles;
        env.config.exiger_certificat_client = exiger;
        env.clients = Some(ca_clients);
        env
    }

    fn client_tls(
        racines: &[CertificateDer<'static>],
        versions: &[&'static SupportedProtocolVersion],
        certificat: Option<&Feuille>,
    ) -> Arc<ClientConfig> {
        let fournisseur = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut magasin = RootCertStore::empty();
        for racine in racines {
            magasin.add(racine.clone()).unwrap();
        }
        let constructeur = ClientConfig::builder_with_provider(fournisseur)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(magasin);
        let config = match certificat {
            Some(f) => constructeur
                .with_client_auth_cert(
                    vec![CertificateDer::from(f.der.clone())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(f.cle_der.clone())),
                )
                .unwrap(),
            None => constructeur.with_no_client_auth(),
        };
        Arc::new(config)
    }

    fn tous_les_clients(env: &Env, certificat: Option<&Feuille>) -> Arc<ClientConfig> {
        client_tls(
            std::slice::from_ref(&env.racine),
            rustls::ALL_VERSIONS,
            certificat,
        )
    }

    // ------------------------------------------------------------------------------------------
    // Authentificateur de test (en mémoire) et serveur HTTPS de test
    // ------------------------------------------------------------------------------------------

    /// Authentificateur en mémoire : mots de passe en clair (valeurs de test), nom de certificat tiré
    /// par le vrai `nom_depuis_certificat`.
    struct AuthTest {
        utilisateurs: Vec<(String, String)>,
        regles: Vec<RegleNomCertificat>,
    }

    fn refus() -> ErreurNord {
        ErreurNord::Authentification {
            raison: "refusé".to_owned(),
        }
    }

    impl Authentificateur for AuthTest {
        fn verifier_mot_de_passe(
            &self,
            nom: &str,
            mot_de_passe: &str,
            adresse: IpAddr,
            porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            if self
                .utilisateurs
                .iter()
                .any(|(n, m)| n == nom && m == mot_de_passe)
            {
                Ok(Identite::nouvelle(nom, Methode::MotDePasse, adresse, porte))
            } else {
                Err(refus())
            }
        }

        fn verifier_cle_publique(
            &self,
            _nom: &str,
            _cle_openssh: &str,
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(refus())
        }

        fn identite_depuis_certificat(
            &self,
            der: &[u8],
            adresse: IpAddr,
            porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            let nom = nom_depuis_certificat(der, &self.regles).ok_or_else(refus)?;
            if self.utilisateurs.iter().any(|(n, _)| *n == nom) {
                Ok(Identite::nouvelle(
                    &nom,
                    Methode::Certificat,
                    adresse,
                    porte,
                ))
            } else {
                Err(refus())
            }
        }
    }

    fn auth_test(
        utilisateurs: &[(&str, &str)],
        regles: &[RegleNomCertificat],
    ) -> Arc<dyn Authentificateur> {
        Arc::new(AuthTest {
            utilisateurs: utilisateurs
                .iter()
                .map(|(n, m)| ((*n).to_owned(), (*m).to_owned()))
                .collect(),
            regles: regles.to_vec(),
        })
    }

    struct Serveur {
        adresse: SocketAddr,
        identites: Arc<Mutex<Vec<Identite>>>,
        tache: JoinHandle<()>,
    }

    impl Drop for Serveur {
        fn drop(&mut self) {
            self.tache.abort();
        }
    }

    impl Serveur {
        fn identites(&self) -> Vec<Identite> {
            self.identites.lock().unwrap().clone()
        }
    }

    /// Monte le serveur avec `config_serveur(&env.config)` : `None` pour `auth` donne une route
    /// ouverte (écouteur de métriques), `Some` une route protégée.
    async fn servir(env: &Env, auth: Option<Arc<dyn Authentificateur>>) -> Serveur {
        let config = config_serveur(&env.config).unwrap();
        servir_config(config, auth).await
    }

    async fn servir_config(
        config: Arc<rustls::ServerConfig>,
        auth: Option<Arc<dyn Authentificateur>>,
    ) -> Serveur {
        let ecouteur = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let adresse = ecouteur.local_addr().unwrap();
        let identites = Arc::new(Mutex::new(Vec::new()));
        let acceptant = TlsAcceptor::from(config);
        let ids = identites.clone();
        let tache = tokio::spawn(async move {
            loop {
                let Ok((tcp, pair)) = ecouteur.accept().await else {
                    break;
                };
                let acceptant = acceptant.clone();
                let auth = auth.clone();
                let ids = ids.clone();
                tokio::spawn(async move {
                    let Ok(flux) = acceptant.accept(tcp).await else {
                        return;
                    };
                    traiter(flux, pair.ip(), auth, ids).await;
                });
            }
        });
        Serveur {
            adresse,
            identites,
            tache,
        }
    }

    fn trouver(botte: &[u8], aiguille: &[u8]) -> Option<usize> {
        botte.windows(aiguille.len()).position(|f| f == aiguille)
    }

    /// Valeur (octets) de l'en-tête `nom` (en minuscules) de la requête, s'il existe.
    fn valeur_entete<'a>(tete: &'a [u8], nom: &str) -> Option<&'a [u8]> {
        let mut lignes = tete.split(|&o| o == b'\n');
        lignes.next()?;
        for ligne in lignes {
            let ligne = ligne.strip_suffix(b"\r").unwrap_or(ligne);
            let Some(deux_points) = ligne.iter().position(|&o| o == b':') else {
                continue;
            };
            if ligne[..deux_points].eq_ignore_ascii_case(nom.as_bytes()) {
                let valeur = &ligne[deux_points + 1..];
                let debut = valeur
                    .iter()
                    .position(|&o| o != b' ' && o != b'\t')
                    .unwrap_or(valeur.len());
                return Some(&valeur[debut..]);
            }
        }
        None
    }

    async fn authentifier(
        auth: &Arc<dyn Authentificateur>,
        autorisation: Option<&[u8]>,
        certificat: Option<Vec<u8>>,
        ip: IpAddr,
    ) -> Option<Identite> {
        if let Some(valeur) = autorisation {
            let valeur = std::str::from_utf8(valeur).ok()?;
            let (schema, reste) = valeur.split_once(' ')?;
            if !schema.eq_ignore_ascii_case("basic") {
                return None;
            }
            let decode = base64_decoder(reste.trim())?;
            let texte = String::from_utf8(decode).ok()?;
            let (nom, mot_de_passe) = texte.split_once(':')?;
            let (nom, mot_de_passe) = (nom.to_owned(), mot_de_passe.to_owned());
            let auth = auth.clone();
            // Un plantage du code testé doit faire échouer le test, pas passer pour un refus.
            return tokio::task::spawn_blocking(move || {
                auth.verifier_mot_de_passe(&nom, &mot_de_passe, ip, Porte::Restconf)
                    .ok()
            })
            .await
            .unwrap();
        }
        let der = certificat?;
        let auth = auth.clone();
        tokio::task::spawn_blocking(move || {
            auth.identite_depuis_certificat(&der, ip, Porte::Restconf)
                .ok()
        })
        .await
        .unwrap()
    }

    async fn traiter(
        mut flux: tokio_rustls::server::TlsStream<TcpStream>,
        ip: IpAddr,
        auth: Option<Arc<dyn Authentificateur>>,
        identites: Arc<Mutex<Vec<Identite>>>,
    ) {
        let certificat = flux
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|d| d.as_ref().to_vec());
        let mut tete = Vec::new();
        let mut tampon = vec![0u8; 16 * 1024];
        loop {
            if let Some(pos) = trouver(&tete, b"\r\n\r\n") {
                tete.truncate(pos);
                break;
            }
            if tete.len() > 8 * 1024 * 1024 {
                return;
            }
            match flux.read(&mut tampon).await {
                Ok(0) | Err(_) => return,
                Ok(n) => tete.extend_from_slice(&tampon[..n]),
            }
        }
        let (statut, supplement, corps) = match auth {
            None => (200, "", "metriques".to_owned()),
            Some(a) => {
                let autorisation = valeur_entete(&tete, "authorization");
                match authentifier(&a, autorisation, certificat, ip).await {
                    Some(identite) => {
                        let corps = format!("nom={}", identite.nom);
                        identites.lock().unwrap().push(identite);
                        (200, "", corps)
                    }
                    None => (
                        401,
                        "WWW-Authenticate: Basic realm=\"nos\"\r\n",
                        "authentification requise".to_owned(),
                    ),
                }
            }
        };
        let reponse = format!(
            "HTTP/1.1 {statut} X\r\n{supplement}Content-Length: {}\r\nConnection: close\r\n\r\n{corps}",
            corps.len()
        );
        let _ = flux.write_all(reponse.as_bytes()).await;
        let _ = flux.flush().await;
        let _ = flux.shutdown().await;
    }

    // ------------------------------------------------------------------------------------------
    // Client de test
    // ------------------------------------------------------------------------------------------

    struct Reponse {
        octets: Vec<u8>,
        version: Option<ProtocolVersion>,
        certificats_serveur: Vec<Vec<u8>>,
    }

    impl Reponse {
        fn statut(&self) -> Option<u16> {
            let texte = std::str::from_utf8(self.octets.get(..12)?).ok()?;
            texte.strip_prefix("HTTP/1.1 ")?.get(..3)?.parse().ok()
        }

        fn entete(&self, nom: &str) -> Option<String> {
            let fin = trouver(&self.octets, b"\r\n\r\n").unwrap_or(self.octets.len());
            let tete = String::from_utf8_lossy(&self.octets[..fin]).into_owned();
            tete.lines().skip(1).find_map(|l| {
                let (n, v) = l.split_once(':')?;
                n.eq_ignore_ascii_case(nom).then(|| v.trim().to_owned())
            })
        }

        fn corps(&self) -> String {
            let debut = trouver(&self.octets, b"\r\n\r\n").map_or(self.octets.len(), |p| p + 4);
            String::from_utf8_lossy(&self.octets[debut..]).into_owned()
        }
    }

    /// Connexion TLS, envoi de `requete`, lecture jusqu'à la fin. `Err` : poignée de main refusée.
    /// Une erreur de lecture après coup (alerte reçue après une poignée de main TLS 1.3) laisse
    /// simplement `octets` vide.
    async fn echanger(
        adresse: SocketAddr,
        client: Arc<ClientConfig>,
        requete: &[u8],
    ) -> io::Result<Reponse> {
        timeout(Duration::from_secs(30), async {
            let tcp = TcpStream::connect(adresse).await?;
            let connecteur = TlsConnector::from(client);
            let nom = ServerName::try_from("localhost").unwrap();
            let mut flux = connecteur.connect(nom, tcp).await?;
            let version = flux.get_ref().1.protocol_version();
            let certificats_serveur = flux
                .get_ref()
                .1
                .peer_certificates()
                .map(|c| c.iter().map(|d| d.as_ref().to_vec()).collect())
                .unwrap_or_default();
            let _ = flux.write_all(requete).await;
            let _ = flux.flush().await;
            let mut octets = Vec::new();
            let mut tampon = vec![0u8; 16 * 1024];
            loop {
                match flux.read(&mut tampon).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => octets.extend_from_slice(&tampon[..n]),
                }
            }
            Ok(Reponse {
                octets,
                version,
                certificats_serveur,
            })
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "délai dépassé"))?
    }

    fn get(autorisation: Option<&[u8]>) -> Vec<u8> {
        let mut requete = b"GET /restconf/ HTTP/1.1\r\nHost: localhost\r\n".to_vec();
        if let Some(valeur) = autorisation {
            requete.extend_from_slice(b"Authorization: ");
            requete.extend_from_slice(valeur);
            requete.extend_from_slice(b"\r\n");
        }
        requete.extend_from_slice(b"Connection: close\r\n\r\n");
        requete
    }

    fn basic(nom: &str, mot_de_passe: &str) -> Vec<u8> {
        format!(
            "Basic {}",
            base64_encoder(format!("{nom}:{mot_de_passe}").as_bytes())
        )
        .into_bytes()
    }

    /// `true` si la connexion a été refusée : poignée de main en erreur, ou aucune donnée HTTP.
    fn refusee(resultat: &io::Result<Reponse>) -> bool {
        match resultat {
            Err(_) => true,
            Ok(r) => r.octets.is_empty(),
        }
    }

    const LOCAL: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    // ------------------------------------------------------------------------------------------
    // Chiffrement
    // ------------------------------------------------------------------------------------------

    // exigence: RFC8040-2.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_poignee_tls13() {
        let env = env_serveur();
        let serveur = servir(&env, None).await;
        let client = client_tls(
            std::slice::from_ref(&env.racine),
            &[&rustls::version::TLS13],
            None,
        );
        let reponse = echanger(serveur.adresse, client, &get(None)).await.unwrap();
        assert_eq!(reponse.version, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(reponse.statut(), Some(200));
    }

    // exigence: RFC8040-2.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_poignee_tls12() {
        let env = env_serveur();
        let serveur = servir(&env, None).await;
        let client = client_tls(
            std::slice::from_ref(&env.racine),
            &[&rustls::version::TLS12],
            None,
        );
        let reponse = echanger(serveur.adresse, client, &get(None)).await.unwrap();
        assert_eq!(reponse.version, Some(ProtocolVersion::TLSv1_2));
        assert_eq!(reponse.statut(), Some(200));
    }

    /// `ClientHello` écrit à la main : `version` est la version annoncée par le client (TLS 1.0 :
    /// `0x0301`, TLS 1.1 : `0x0302`), sans extension `supported_versions`.
    fn client_hello(version: u16) -> Vec<u8> {
        let mut corps = Vec::new();
        corps.extend_from_slice(&version.to_be_bytes());
        corps.extend_from_slice(&[0x42; 32]);
        corps.push(0);
        let suites: [u16; 6] = [0xc013, 0xc014, 0x002f, 0x0035, 0xc02f, 0xc030];
        corps.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
        for s in suites {
            corps.extend_from_slice(&s.to_be_bytes());
        }
        corps.extend_from_slice(&[1, 0]);
        let mut extensions = Vec::new();
        let mut ext = |type_ext: u16, donnees: &[u8]| {
            extensions.extend_from_slice(&type_ext.to_be_bytes());
            extensions.extend_from_slice(&(donnees.len() as u16).to_be_bytes());
            extensions.extend_from_slice(donnees);
        };
        let nom = b"localhost";
        let mut sni = vec![0u8];
        sni.extend_from_slice(&(nom.len() as u16).to_be_bytes());
        sni.extend_from_slice(nom);
        let mut liste_sni = (sni.len() as u16).to_be_bytes().to_vec();
        liste_sni.extend_from_slice(&sni);
        ext(0x0000, &liste_sni);
        ext(0x000a, &[0, 2, 0, 0x17]);
        ext(0x000b, &[1, 0]);
        ext(0x000d, &[0, 6, 4, 1, 4, 3, 8, 4]);
        corps.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        corps.extend_from_slice(&extensions);
        let mut poignee = vec![0x01];
        poignee.extend_from_slice(&(corps.len() as u32).to_be_bytes()[1..]);
        poignee.extend_from_slice(&corps);
        let mut enregistrement = vec![0x16, 0x03, 0x01];
        enregistrement.extend_from_slice(&(poignee.len() as u16).to_be_bytes());
        enregistrement.extend_from_slice(&poignee);
        enregistrement
    }

    // exigence: RFC8040-2.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_refuse_tls10_et_tls11() {
        let env = env_serveur();
        let serveur = servir(&env, None).await;
        for (version, nom) in [(0x0301u16, "TLS 1.0"), (0x0302, "TLS 1.1")] {
            let mut tcp = TcpStream::connect(serveur.adresse).await.unwrap();
            tcp.write_all(&client_hello(version)).await.unwrap();
            let mut recu = Vec::new();
            let mut tampon = [0u8; 1024];
            let lecture = timeout(Duration::from_secs(10), async {
                while recu.len() < 7 {
                    match tcp.read(&mut tampon).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => recu.extend_from_slice(&tampon[..n]),
                    }
                }
            })
            .await;
            assert!(lecture.is_ok(), "{nom} : pas de réponse dans les 10 s");
            assert!(recu.len() >= 7, "{nom} : alerte attendue, reçu {recu:?}");
            assert_eq!(
                recu[0], 0x15,
                "{nom} : un enregistrement d'alerte est attendu"
            );
            assert_eq!(recu[5], 2, "{nom} : l'alerte doit être fatale");
            assert_eq!(recu[6], 70, "{nom} : alerte protocol_version (70) attendue");
        }
    }

    // exigence: RFC8040-2.1-MUST-2
    // exigence: BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_refuse_http_en_clair() {
        let env = env_serveur();
        let serveur = servir(&env, Some(auth_test(&[("alice", "x")], &[]))).await;
        let mut tcp = TcpStream::connect(serveur.adresse).await.unwrap();
        tcp.write_all(b"GET /restconf/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut recu = Vec::new();
        let mut tampon = [0u8; 4096];
        let lecture = timeout(Duration::from_secs(10), async {
            loop {
                match tcp.read(&mut tampon).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => recu.extend_from_slice(&tampon[..n]),
                }
            }
        })
        .await;
        assert!(
            lecture.is_ok(),
            "la connexion doit être fermée par le serveur"
        );
        assert!(
            !recu.starts_with(b"HTTP/"),
            "aucune réponse HTTP en clair : {recu:?}"
        );
        assert!(trouver(&recu, b"200").is_none() || !recu.starts_with(b"HTTP"));
        assert!(trouver(&recu, b"metriques").is_none());
        assert!(trouver(&recu, b"nom=").is_none());
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn tls_refuse_demarrage_sans_materiel() {
        // Ni certificat ni clé : fichiers absents.
        let dossier = Dossier::nouveau();
        let config =
            ConfigTls::nouvelle(dossier.0.join("absent.pem"), dossier.0.join("absent.cle"));
        assert!(matches!(
            config_serveur(&config).err(),
            Some(ErreurNord::Tls { .. })
        ));

        // Fichiers présents mais vides : pas de repli.
        let vide_cert = dossier.ecrire("vide.pem", b"", 0o644);
        let vide_cle = dossier.ecrire("vide.cle", b"", 0o600);
        let config = ConfigTls::nouvelle(vide_cert, vide_cle);
        assert!(matches!(
            config_serveur(&config).err(),
            Some(ErreurNord::Tls { .. })
        ));

        // Certificat sans clé, et clé sans certificat.
        let env = env_serveur();
        let mut sans_cle = env.config.clone();
        sans_cle.cle_privee = dossier.0.join("absente.cle");
        assert!(matches!(
            config_serveur(&sans_cle).err(),
            Some(ErreurNord::Tls { .. })
        ));
        let mut sans_cert = env.config.clone();
        sans_cert.certificat = dossier.0.join("absent.pem");
        assert!(matches!(
            config_serveur(&sans_cert).err(),
            Some(ErreurNord::Tls { .. })
        ));

        // Config contradictoire (`ConfigTls::verifier` est appelée d'abord) : refus typé.
        let mut contradictoire = env.config.clone();
        contradictoire.exiger_certificat_client = true;
        assert!(matches!(
            config_serveur(&contradictoire).err(),
            Some(ErreurNord::Tls { .. })
        ));

        // Le matériel valide, lui, est accepté.
        assert!(config_serveur(&env.config).is_ok());
    }

    // exigence: RFC8040-2.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_certificat_x509_v3() {
        let env = env_serveur();
        let serveur = servir(&env, None).await;
        let client = tous_les_clients(&env, None);
        let reponse = echanger(serveur.adresse, client, &get(None)).await.unwrap();
        let presente = reponse
            .certificats_serveur
            .first()
            .expect("le serveur présente un certificat");
        assert!(
            *presente == env.cert_serveur_der,
            "le certificat présenté doit être celui de la config"
        );
        let (_, analyse) = x509_parser::parse_x509_certificate(presente).unwrap();
        assert_eq!(analyse.version(), x509_parser::x509::X509Version::V3);
    }

    // exigence: RFC8040-2.2-MUST-2
    #[test]
    fn tls_certificat_expire_refuse() {
        let dossier = Dossier::nouveau();
        let ca = nouvelle_autorite("Autorite des essais");
        let expire = feuille(
            &ca,
            Some("localhost"),
            vec![san_dns("localhost")],
            false,
            Some(((2019, 1, 1), (2020, 1, 1))),
        );
        let certificat = dossier.ecrire("expire.pem", expire.pem.as_bytes(), 0o644);
        let cle = dossier.ecrire("expire.cle", expire.cle_pem.as_bytes(), 0o600);
        let config = ConfigTls::nouvelle(certificat, cle);
        match config_serveur(&config).err() {
            Some(ErreurNord::Tls { raison }) => assert!(
                raison.to_lowercase().contains("expir"),
                "le message doit dire « expiré » : {raison}"
            ),
            autre => panic!("ErreurNord::Tls attendue, reçu {autre:?}"),
        }
    }

    // exigence: RFC8040-2.2-MUST-2
    #[test]
    fn tls_cle_privee_discordante() {
        let dossier = Dossier::nouveau();
        let ca = nouvelle_autorite("Autorite des essais");
        let serveur = feuille(
            &ca,
            Some("localhost"),
            vec![san_dns("localhost")],
            false,
            None,
        );
        let autre = feuille(
            &ca,
            Some("localhost"),
            vec![san_dns("localhost")],
            false,
            None,
        );
        let certificat = dossier.ecrire("serveur.pem", serveur.pem.as_bytes(), 0o644);
        let cle_autre = dossier.ecrire("autre.cle", autre.cle_pem.as_bytes(), 0o600);
        let config = ConfigTls::nouvelle(certificat.clone(), cle_autre);
        assert!(matches!(
            config_serveur(&config).err(),
            Some(ErreurNord::Tls { .. })
        ));
        // Contrôle : avec la bonne clé, le même certificat est accepté.
        let bonne = dossier.ecrire("bonne.cle", serveur.cle_pem.as_bytes(), 0o600);
        assert!(config_serveur(&ConfigTls::nouvelle(certificat, bonne)).is_ok());
    }

    // ------------------------------------------------------------------------------------------
    // Authentification du client
    // ------------------------------------------------------------------------------------------

    // exigence: RFC8040-2.5-MUST-1
    // exigence: RFC8040-12-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_sans_en_tete_401() {
        let env = env_serveur();
        let serveur = servir(&env, Some(auth_test(&[("alice", "x")], &[]))).await;
        let client = tous_les_clients(&env, None);
        let reponse = echanger(serveur.adresse, client, &get(None)).await.unwrap();
        assert_eq!(reponse.statut(), Some(401));
        let defi = reponse.entete("www-authenticate");
        assert!(defi.is_some(), "WWW-Authenticate est exigé avec un 401");
        assert!(defi.unwrap_or_default().to_lowercase().starts_with("basic"));
        assert!(serveur.identites().is_empty());
    }

    // exigence: RFC8040-2.5-MUST-2
    // exigence: RFC8040-2.5-MUST-4
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_basic_ok_identite() {
        let mot_de_passe = format!("mdp-{}", alea_hex(8));
        let env = env_serveur();
        let serveur = servir(&env, Some(auth_test(&[("alice", &mot_de_passe)], &[]))).await;
        let client = tous_les_clients(&env, None);
        let reponse = echanger(
            serveur.adresse,
            client,
            &get(Some(&basic("alice", &mot_de_passe))),
        )
        .await
        .unwrap();
        assert_eq!(reponse.statut(), Some(200));
        assert_eq!(reponse.corps(), "nom=alice");
        let identites = serveur.identites();
        assert_eq!(identites.len(), 1);
        assert_eq!(identites[0].nom, "alice");
    }

    // exigence: RFC8040-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_basic_mauvais_mot_de_passe() {
        let mot_de_passe = format!("mdp-{}", alea_hex(8));
        let env = env_serveur();
        let serveur = servir(&env, Some(auth_test(&[("alice", &mot_de_passe)], &[]))).await;
        let client = tous_les_clients(&env, None);
        let faux = format!("faux-{}", alea_hex(8));
        let mauvais_mdp = echanger(
            serveur.adresse,
            client.clone(),
            &get(Some(&basic("alice", &faux))),
        )
        .await
        .unwrap();
        let nom_inconnu = echanger(
            serveur.adresse,
            client.clone(),
            &get(Some(&basic("inconnu", &mot_de_passe))),
        )
        .await
        .unwrap();
        assert_eq!(mauvais_mdp.statut(), Some(401));
        assert_eq!(nom_inconnu.statut(), Some(401));
        assert!(mauvais_mdp.entete("www-authenticate").is_some());
        // Rien ne distingue « nom inconnu » de « mot de passe faux ».
        assert_eq!(mauvais_mdp.corps(), nom_inconnu.corps());
        assert_eq!(
            mauvais_mdp.entete("www-authenticate"),
            nom_inconnu.entete("www-authenticate")
        );
        // Et l'erreur de l'authentificateur est la même dans les deux cas.
        let auth = auth_test(&[("alice", &mot_de_passe)], &[]);
        let e1 = auth.verifier_mot_de_passe("alice", &faux, LOCAL, Porte::Restconf);
        let e2 = auth.verifier_mot_de_passe("inconnu", &mot_de_passe, LOCAL, Porte::Restconf);
        match (e1, e2) {
            (Err(a), Err(b)) => assert_eq!(a.to_string(), b.to_string()),
            _ => panic!("les deux vérifications doivent échouer"),
        }
        assert!(serveur.identites().is_empty());
    }

    // exigence: RFC8040-2.5-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_schema_inconnu() {
        let mot_de_passe = format!("mdp-{}", alea_hex(8));
        let env = env_serveur();
        let serveur = servir(&env, Some(auth_test(&[("alice", &mot_de_passe)], &[]))).await;
        let client = tous_les_clients(&env, None);
        let identifiants = base64_encoder(format!("alice:{mot_de_passe}").as_bytes());
        for valeur in [
            "Foo xyz".to_owned(),
            format!("Foo {identifiants}"),
            format!("Bearer {identifiants}"),
            format!("Digest {identifiants}"),
        ] {
            let reponse = echanger(
                serveur.adresse,
                client.clone(),
                &get(Some(valeur.as_bytes())),
            )
            .await
            .unwrap();
            assert_eq!(reponse.statut(), Some(401), "schéma refusé : {valeur:.12}");
            assert!(reponse.entete("www-authenticate").is_some());
        }
        assert!(serveur.identites().is_empty());
    }

    // exigence: RFC8040-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_basic_mal_forme() {
        let mot_de_passe = format!("mdp-{}", alea_hex(8));
        let env = env_serveur();
        let serveur = servir(&env, Some(auth_test(&[("alice", &mot_de_passe)], &[]))).await;
        let client = tous_les_clients(&env, None);
        let sans_deux_points = base64_encoder(b"alicesansdeuxpoints");
        for valeur in [
            "Basic !!!pas-du-base64!!!".to_owned(),
            format!("Basic {sans_deux_points}"),
            "Basic".to_owned(),
            "Basic ".to_owned(),
            "Basic =".to_owned(),
            String::new(),
        ] {
            let reponse = echanger(
                serveur.adresse,
                client.clone(),
                &get(Some(valeur.as_bytes())),
            )
            .await
            .unwrap();
            assert_eq!(
                reponse.statut(),
                Some(401),
                "en-tête mal formé : {valeur:?}"
            );
        }
        // Pas de plantage : une requête correcte réussit ensuite.
        let reponse = echanger(
            serveur.adresse,
            client,
            &get(Some(&basic("alice", &mot_de_passe))),
        )
        .await
        .unwrap();
        assert_eq!(reponse.statut(), Some(200));
    }

    // exigence: RFC8040-2.5-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_certificat_client_associe() {
        // Règle « nom commun » : le certificat de CN `alice` donne l'utilisateur `alice`.
        let env = env_avec_clients(vec![RegleNomCertificat::NomCommun], false);
        let ca = env.clients.as_ref().unwrap();
        let alice = feuille(ca, Some("alice"), vec![], true, None);
        let auth = auth_test(&[("alice", "x")], &env.config.regles_nom);
        let serveur = servir(&env, Some(auth)).await;
        let client = tous_les_clients(&env, Some(&alice));
        let reponse = echanger(serveur.adresse, client, &get(None)).await.unwrap();
        assert_eq!(reponse.statut(), Some(200));
        let identites = serveur.identites();
        assert_eq!(identites.len(), 1);
        assert_eq!(identites[0].nom, "alice");
        assert_eq!(identites[0].methode, Methode::Certificat);

        // Règle « empreinte » : le nom vient de la config, pas du certificat.
        let autre = feuille(ca, Some("zzz"), vec![], true, None);
        let mut env2 = env_avec_clients(
            vec![RegleNomCertificat::Empreinte {
                empreinte_hex: empreinte_hex(&autre.der),
                nom: "alice".to_owned(),
            }],
            false,
        );
        // Le certificat client doit être signé par l'autorité de CE serveur.
        let autre = feuille(
            env2.clients.as_ref().unwrap(),
            Some("zzz"),
            vec![],
            true,
            None,
        );
        env2.config.regles_nom = vec![RegleNomCertificat::Empreinte {
            empreinte_hex: empreinte_hex(&autre.der),
            nom: "alice".to_owned(),
        }];
        let auth2 = auth_test(&[("alice", "x")], &env2.config.regles_nom);
        let serveur2 = servir(&env2, Some(auth2)).await;
        let client2 = tous_les_clients(&env2, Some(&autre));
        let reponse2 = echanger(serveur2.adresse, client2, &get(None))
            .await
            .unwrap();
        assert_eq!(reponse2.statut(), Some(200));
        assert_eq!(serveur2.identites()[0].nom, "alice");
    }

    // exigence: RFC8040-2.5-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_certificat_autorite_inconnue() {
        for exiger in [false, true] {
            let env = env_avec_clients(vec![RegleNomCertificat::NomCommun], exiger);
            let inconnue = nouvelle_autorite("Autorite inconnue du serveur");
            let intrus = feuille(&inconnue, Some("alice"), vec![], true, None);
            let serveur = servir(
                &env,
                Some(auth_test(&[("alice", "x")], &env.config.regles_nom)),
            )
            .await;
            let client = tous_les_clients(&env, Some(&intrus));
            let resultat = echanger(serveur.adresse, client, &get(None)).await;
            assert!(
                refusee(&resultat),
                "certificat d'une autorité inconnue accepté"
            );
            assert!(serveur.identites().is_empty());
        }
    }

    // exigence: RFC8040-2.5-MUST-3
    // exigence: RFC8040-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_certificat_sans_regle() {
        // Aucune règle ne correspond (empreinte d'un autre certificat) : pas d'identité, `401`.
        let env = env_avec_clients(
            vec![RegleNomCertificat::Empreinte {
                empreinte_hex: "00".repeat(32),
                nom: "zoe".to_owned(),
            }],
            false,
        );
        let ca = env.clients.as_ref().unwrap();
        let alice = feuille(ca, Some("alice"), vec![], true, None);
        let auth = auth_test(&[("alice", "x"), ("zoe", "x")], &env.config.regles_nom);
        let serveur = servir(&env, Some(auth)).await;
        let client = tous_les_clients(&env, Some(&alice));
        let reponse = echanger(serveur.adresse, client, &get(None)).await.unwrap();
        assert_eq!(reponse.statut(), Some(401));
        assert!(reponse.entete("www-authenticate").is_some());
        assert!(serveur.identites().is_empty());

        // Règle « nom commun » qui donne un nom que le serveur ne connaît pas : `401` aussi.
        let env = env_avec_clients(vec![RegleNomCertificat::NomCommun], false);
        let ca = env.clients.as_ref().unwrap();
        let mallory = feuille(ca, Some("mallory"), vec![], true, None);
        let auth = auth_test(&[("alice", "x")], &env.config.regles_nom);
        let serveur = servir(&env, Some(auth)).await;
        let client = tous_les_clients(&env, Some(&mallory));
        let reponse = echanger(serveur.adresse, client, &get(None)).await.unwrap();
        assert_eq!(reponse.statut(), Some(401));
        assert!(serveur.identites().is_empty());
    }

    // exigence: RFC8040-2.5-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_certificat_exige_sans_certificat() {
        let env = env_avec_clients(vec![RegleNomCertificat::NomCommun], true);
        let serveur = servir(
            &env,
            Some(auth_test(&[("alice", "x")], &env.config.regles_nom)),
        )
        .await;
        let sans_certificat = tous_les_clients(&env, None);
        let resultat = echanger(
            serveur.adresse,
            sans_certificat,
            &get(Some(&basic("alice", "x"))),
        )
        .await;
        assert!(
            refusee(&resultat),
            "un client sans certificat doit être refusé"
        );
        assert!(serveur.identites().is_empty());

        // Contrôle : avec un certificat valide, le même serveur répond.
        let ca = env.clients.as_ref().unwrap();
        let alice = feuille(ca, Some("alice"), vec![], true, None);
        let avec = tous_les_clients(&env, Some(&alice));
        let reponse = echanger(serveur.adresse, avec, &get(None)).await.unwrap();
        assert_eq!(reponse.statut(), Some(200));
    }

    /// Certificat d'essai : CN, SAN dans l'ordre donné.
    fn certificat_pour_noms(cn: Option<&str>, sans: Vec<SanType>) -> Vec<u8> {
        let ca = nouvelle_autorite("Autorite des noms");
        feuille(&ca, cn, sans, true, None).der
    }

    // exigence: RFC8040-2.5-MUST-3
    #[test]
    fn auth_regle_empreinte_ordre() {
        let der = certificat_pour_noms(Some("alice"), vec![san_mail("alice@example.org")]);
        let bonne = empreinte_hex(&der);
        let autre = "ab".repeat(32);
        let empreinte = |hex: &str, nom: &str| RegleNomCertificat::Empreinte {
            empreinte_hex: hex.to_owned(),
            nom: nom.to_owned(),
        };

        // Règle « empreinte » : le nom de la config.
        assert_eq!(
            nom_depuis_certificat(&der, &[empreinte(&bonne, "compte-ops")]),
            Some("compte-ops".to_owned())
        );
        // Une empreinte qui ne correspond pas : aucune identité.
        assert_eq!(
            nom_depuis_certificat(&der, &[empreinte(&autre, "intrus")]),
            None
        );
        // Aucune règle : aucune identité.
        assert_eq!(nom_depuis_certificat(&der, &[]), None);
        // La première règle qui correspond gagne.
        assert_eq!(
            nom_depuis_certificat(
                &der,
                &[empreinte(&bonne, "premiere"), empreinte(&bonne, "seconde")]
            ),
            Some("premiere".to_owned())
        );
        assert_eq!(
            nom_depuis_certificat(
                &der,
                &[empreinte(&bonne, "premiere"), RegleNomCertificat::NomCommun]
            ),
            Some("premiere".to_owned())
        );
        assert_eq!(
            nom_depuis_certificat(
                &der,
                &[RegleNomCertificat::NomCommun, empreinte(&bonne, "premiere")]
            ),
            Some("alice".to_owned())
        );
        // Une règle qui ne correspond pas est sautée : la suivante donne le nom.
        assert_eq!(
            nom_depuis_certificat(
                &der,
                &[empreinte(&autre, "intrus"), empreinte(&bonne, "ops")]
            ),
            Some("ops".to_owned())
        );
        assert_eq!(
            nom_depuis_certificat(
                &der,
                &[empreinte(&autre, "intrus"), RegleNomCertificat::NomCommun]
            ),
            Some("alice".to_owned())
        );
    }

    // exigence: RFC8040-2.5-MUST-3
    #[test]
    fn auth_regle_nom_commun() {
        let alice = certificat_pour_noms(Some("alice"), vec![]);
        assert_eq!(
            nom_depuis_certificat(&alice, &[RegleNomCertificat::NomCommun]),
            Some("alice".to_owned())
        );
        // Un nom commun différent donne un autre nom, jamais `alice`.
        let bob = certificat_pour_noms(Some("bob"), vec![]);
        let nom = nom_depuis_certificat(&bob, &[RegleNomCertificat::NomCommun]);
        assert_eq!(nom, Some("bob".to_owned()));
        assert!(nom != Some("alice".to_owned()));
        // Pas de nom commun : aucune identité.
        let sans_cn = certificat_pour_noms(None, vec![san_dns("alice")]);
        assert_eq!(
            nom_depuis_certificat(&sans_cn, &[RegleNomCertificat::NomCommun]),
            None
        );
    }

    // exigence: RFC8040-2.5-MUST-3
    #[test]
    fn auth_regle_san() {
        let der = certificat_pour_noms(
            Some("cn-ignore"),
            vec![
                san_dns("hote.example.org"),
                san_mail("alice@example.org"),
                san_mail("second@example.org"),
                SanType::IpAddress(IpAddr::from([192, 0, 2, 7])),
            ],
        );
        let san = |g| RegleNomCertificat::PremierSan(g);
        // Le premier SAN du genre demandé.
        assert_eq!(
            nom_depuis_certificat(&der, &[san(GenreSan::Rfc822)]),
            Some("alice@example.org".to_owned())
        );
        assert_eq!(
            nom_depuis_certificat(&der, &[san(GenreSan::Dns)]),
            Some("hote.example.org".to_owned())
        );
        assert_eq!(
            nom_depuis_certificat(&der, &[san(GenreSan::Ip)]),
            Some("192.0.2.7".to_owned())
        );
        // Le premier SAN, quel qu'en soit le genre : dans l'ordre du certificat.
        assert_eq!(
            nom_depuis_certificat(&der, &[RegleNomCertificat::NomAlternatif]),
            Some("hote.example.org".to_owned())
        );

        // Aucun SAN du genre : la règle suivante s'applique.
        let sans_courrier = certificat_pour_noms(Some("alice"), vec![san_dns("hote.example.org")]);
        assert_eq!(
            nom_depuis_certificat(&sans_courrier, &[san(GenreSan::Rfc822)]),
            None
        );
        assert_eq!(
            nom_depuis_certificat(
                &sans_courrier,
                &[san(GenreSan::Rfc822), RegleNomCertificat::NomCommun]
            ),
            Some("alice".to_owned())
        );
        assert_eq!(
            nom_depuis_certificat(&sans_courrier, &[san(GenreSan::Rfc822), san(GenreSan::Dns)]),
            Some("hote.example.org".to_owned())
        );
        // Aucun SAN du tout.
        let nu = certificat_pour_noms(Some("alice"), vec![]);
        assert_eq!(
            nom_depuis_certificat(&nu, &[RegleNomCertificat::NomAlternatif]),
            None
        );
    }

    // exigence: RFC6241-2.2-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn identite_fournie_au_gestionnaire() {
        let mot_de_passe = format!("mdp-{}", alea_hex(8));
        let env = env_avec_clients(vec![RegleNomCertificat::NomCommun], false);
        let ca = env.clients.as_ref().unwrap();
        let bob = feuille(ca, Some("bob"), vec![], true, None);
        let auth = auth_test(
            &[("alice", &mot_de_passe), ("bob", "inutile")],
            &env.config.regles_nom,
        );
        let serveur = servir(&env, Some(auth)).await;

        let sans_certificat = tous_les_clients(&env, None);
        let r1 = echanger(
            serveur.adresse,
            sans_certificat,
            &get(Some(&basic("alice", &mot_de_passe))),
        )
        .await
        .unwrap();
        assert_eq!(r1.statut(), Some(200));
        let avec_certificat = tous_les_clients(&env, Some(&bob));
        let r2 = echanger(serveur.adresse, avec_certificat, &get(None))
            .await
            .unwrap();
        assert_eq!(r2.statut(), Some(200));

        let identites = serveur.identites();
        assert_eq!(identites.len(), 2);
        let attendue_mdp = Identite::nouvelle("alice", Methode::MotDePasse, LOCAL, Porte::Restconf);
        assert!(
            identites[0] == attendue_mdp,
            "identité reçue : {:?}",
            identites[0]
        );
        let attendue_cert = Identite::nouvelle("bob", Methode::Certificat, LOCAL, Porte::Restconf);
        assert!(
            identites[1] == attendue_cert,
            "identité reçue : {:?}",
            identites[1]
        );
        // RESTCONF n'a pas de session.
        assert_eq!(identites[0].session, None);
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn identite_et_config_debug_masques() {
        let marque = format!("CLE-SECRETE-{}", alea_hex(6));
        let secret = format!("mdp-{}", alea_hex(8));
        let mut config = ConfigTls::nouvelle(
            PathBuf::from("/etc/nos/serveur.pem"),
            PathBuf::from(format!("/etc/nos/{marque}/serveur.cle")),
        );
        config.autorites_clients = Some(PathBuf::from("/etc/nos/clients.pem"));
        config.regles_nom = vec![RegleNomCertificat::Empreinte {
            empreinte_hex: "ab".repeat(32),
            nom: "alice".to_owned(),
        }];
        let affichage = format!("{config:?}");
        assert!(affichage.contains("ConfigTls"), "type absent : {affichage}");
        assert!(
            !affichage.contains(&marque),
            "le chemin de la clé privée ne doit pas apparaître : {affichage}"
        );
        assert!(!affichage.contains("serveur.cle"));
        assert!(!affichage.to_lowercase().contains("begin private key"));
        let copie = config.clone();
        assert!(copie == config);

        let identite = Identite::nouvelle("alice", Methode::MotDePasse, LOCAL, Porte::Restconf)
            .avec_session(7);
        let affichage = format!("{identite:?}");
        assert!(affichage.contains("alice"));
        assert!(!affichage.contains(&secret));
        for interdit in ["passw", "mot_de_passe", "secret", "token", "jeton"] {
            assert!(
                !affichage.to_lowercase().contains(interdit),
                "champ suspect « {interdit} » dans {affichage}"
            );
        }
        let autre = Identite::nouvelle("alice", Methode::MotDePasse, LOCAL, Porte::Restconf)
            .avec_session(7);
        assert!(identite == autre);
    }

    fn local_avec_cache(
        mot_de_passe: &str,
        duree: Duration,
    ) -> (Arc<RwLock<BaseUtilisateurs>>, AuthentificateurLocal) {
        let base = Arc::new(RwLock::new(BaseUtilisateurs::vide()));
        base.write().unwrap().creer("alice", mot_de_passe).unwrap();
        let auth = AuthentificateurLocal::nouveau(base.clone(), Vec::new(), duree, 4);
        (base, auth)
    }

    // exigence: RFC8040-2.5-MUST-1
    #[test]
    fn auth_cache_identite_invalidation() {
        let _verrou = verrou_argon2();
        let pw1 = format!("mdp1-{}", alea_hex(8));
        let pw2 = format!("mdp2-{}", alea_hex(8));
        let verifier = |a: &AuthentificateurLocal, mdp: &str| {
            a.verifier_mot_de_passe("alice", mdp, LOCAL, Porte::Cli)
        };

        // Un mot de passe vérifié est mémorisé : la seconde vérification ne refait pas `argon2`.
        let (base, auth) = local_avec_cache(&pw1, Duration::from_secs(60));
        let n0 = nombre_verifications_argon2();
        let identite = verifier(&auth, &pw1).unwrap();
        assert_eq!(identite.nom, "alice");
        let n1 = nombre_verifications_argon2();
        assert!(n1 > n0, "la première vérification calcule argon2");
        assert!(verifier(&auth, &pw1).is_ok());
        assert_eq!(
            nombre_verifications_argon2(),
            n1,
            "cache : pas de nouveau calcul"
        );
        // Un mauvais mot de passe n'est jamais servi par le cache.
        assert!(verifier(&auth, &format!("{pw1}x")).is_err());
        assert!(nombre_verifications_argon2() > n1);

        // Changement de mot de passe : l'ancien est refusé tout de suite, le nouveau accepté.
        base.write()
            .unwrap()
            .changer_mot_de_passe("alice", &pw2)
            .unwrap();
        assert!(
            verifier(&auth, &pw1).is_err(),
            "ancien mot de passe encore accepté"
        );
        assert!(verifier(&auth, &pw2).is_ok());
        assert!(verifier(&auth, &pw2).is_ok());

        // Suppression de l'utilisateur : refus immédiat, même avec une entrée de cache.
        base.write().unwrap().supprimer("alice").unwrap();
        assert!(
            verifier(&auth, &pw2).is_err(),
            "utilisateur supprimé encore accepté"
        );

        // Après l'échéance, `argon2` est refait.
        let (_base, court) = local_avec_cache(&pw1, Duration::from_secs(1));
        assert!(verifier(&court, &pw1).is_ok());
        std::thread::sleep(Duration::from_millis(1_600));
        let avant = nombre_verifications_argon2();
        assert!(verifier(&court, &pw1).is_ok());
        assert!(
            nombre_verifications_argon2() > avant,
            "après l'échéance, argon2 doit être refait"
        );

        // `duree_cache` = 0 : jamais de cache.
        let (_base, sans_cache) = local_avec_cache(&pw1, Duration::ZERO);
        assert!(verifier(&sans_cache, &pw1).is_ok());
        let avant = nombre_verifications_argon2();
        assert!(verifier(&sans_cache, &pw1).is_ok());
        assert!(verifier(&sans_cache, &pw1).is_ok());
        assert_eq!(nombre_verifications_argon2(), avant + 2);
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn auth_cache_sans_secret_en_clair() {
        let _verrou = verrou_argon2();
        let pw = format!("mdp-{}", alea_hex(8));
        let (base, auth) = local_avec_cache(&pw, Duration::from_secs(60));
        assert!(
            auth.verifier_mot_de_passe("alice", &pw, LOCAL, Porte::Cli)
                .is_ok()
        );

        // Le `Debug` de l'authentificateur (cache plein) ne montre ni le mot de passe ni l'empreinte.
        let empreinte = base.read().unwrap().empreinte("alice").unwrap();
        let affichage = format!("{auth:?}");
        assert!(!affichage.contains(&pw), "mot de passe dans le Debug");
        assert!(
            !affichage.contains(&empreinte),
            "empreinte argon2 dans le Debug"
        );
        assert!(!affichage.contains("$argon2"));
        let base_affichee = format!("{:?}", base.read().unwrap());
        assert!(!base_affichee.contains(&empreinte) && !base_affichee.contains(&pw));

        // La clé du cache dépend du nom ET du mot de passe : l'entrée de `alice` ne sert ni à un
        // autre mot de passe, ni à un autre utilisateur, ni à un mot de passe qui n'en diffère que
        // par la fin (collision de concaténation).
        let avant = nombre_verifications_argon2();
        assert!(
            auth.verifier_mot_de_passe("alice", &format!("{pw}\0"), LOCAL, Porte::Cli)
                .is_err()
        );
        assert!(
            auth.verifier_mot_de_passe("alice", &pw[..pw.len() - 1], LOCAL, Porte::Cli)
                .is_err()
        );
        assert!(
            auth.verifier_mot_de_passe("bob", &pw, LOCAL, Porte::Cli)
                .is_err()
        );
        assert!(
            nombre_verifications_argon2() >= avant + 3,
            "chaque tentative qui n'est pas dans le cache calcule argon2"
        );
        // Le mot de passe juste reste servi par le cache (aucun nouveau calcul).
        let apres = nombre_verifications_argon2();
        assert!(
            auth.verifier_mot_de_passe("alice", &pw, LOCAL, Porte::Cli)
                .is_ok()
        );
        assert_eq!(nombre_verifications_argon2(), apres);
    }

    // ------------------------------------------------------------------------------------------
    // Robustesse
    // ------------------------------------------------------------------------------------------

    struct Banc {
        rt: tokio::runtime::Runtime,
        adresse: SocketAddr,
        client: Arc<ClientConfig>,
        _serveur: Serveur,
        _env: Env,
    }

    static BANC: OnceLock<Banc> = OnceLock::new();

    /// Un serveur et un client partagés par tous les cas des propriétés.
    fn banc() -> &'static Banc {
        BANC.get_or_init(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            let env = env_serveur();
            let serveur = rt.block_on(servir(&env, Some(auth_test(&[("alice", "x")], &[]))));
            let client = tous_les_clients(&env, None);
            Banc {
                rt,
                adresse: serveur.adresse,
                client,
                _serveur: serveur,
                _env: env,
            }
        })
    }

    static CERTIFICAT_PROP: OnceLock<Vec<u8>> = OnceLock::new();

    fn certificat_prop() -> &'static Vec<u8> {
        CERTIFICAT_PROP
            .get_or_init(|| certificat_pour_noms(Some("alice"), vec![san_mail("a@example.org")]))
    }

    fn regles_toutes() -> Vec<RegleNomCertificat> {
        vec![
            RegleNomCertificat::Empreinte {
                empreinte_hex: "00".repeat(32),
                nom: "x".to_owned(),
            },
            RegleNomCertificat::NomCommun,
            RegleNomCertificat::NomAlternatif,
            RegleNomCertificat::PremierSan(GenreSan::Dns),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 24,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        // exigence: BRIEF-TEST-7
        #[test]
        fn auth_en_tetes_aleatoires(
            octets in prop_oneof![
                proptest::collection::vec(any::<u8>(), 0..512),
                proptest::collection::vec(any::<u8>(), 8_000..70_000),
            ]
        ) {
            // CR et LF couperaient l'en-tête : le reste est quelconque.
            let valeur: Vec<u8> = octets
                .into_iter()
                .map(|o| if o == b'\r' || o == b'\n' { b' ' } else { o })
                .collect();
            let banc = banc();
            let reponse = banc
                .rt
                .block_on(echanger(banc.adresse, banc.client.clone(), &get(Some(&valeur))));
            let reponse = reponse.map_err(|e| TestCaseError::fail(format!("échange : {e}")))?;
            let statut = reponse.statut();
            prop_assert!(statut == Some(401) || statut == Some(400), "statut {statut:?}");
        }

        // exigence: BRIEF-TEST-7
        #[test]
        fn nom_certificat_octets_quelconques(der in proptest::collection::vec(any::<u8>(), 0..4096)) {
            prop_assert_eq!(nom_depuis_certificat(&der, &regles_toutes()), None);
        }

        // exigence: BRIEF-TEST-7
        #[test]
        fn nom_certificat_tronque(coupe in 0usize..2048) {
            let der = certificat_prop();
            let coupe = coupe % der.len();
            prop_assert_eq!(nom_depuis_certificat(&der[..coupe], &regles_toutes()), None);
        }
    }

    // exigence: BRIEF-TEST-7
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_nom_de_1_mio_borne() {
        let env = env_serveur();
        let serveur = servir(&env, Some(auth_test(&[("alice", "x")], &[]))).await;
        let client = tous_les_clients(&env, None);
        let mio = 1024 * 1024;
        let long_nom = "a".repeat(mio);
        let debut = std::time::Instant::now();
        let reponse = echanger(
            serveur.adresse,
            client.clone(),
            &get(Some(&basic(&long_nom, "x"))),
        )
        .await
        .unwrap();
        let statut = reponse.statut();
        assert!(
            statut == Some(400) || statut == Some(401),
            "statut {statut:?}"
        );
        assert!(reponse.octets.len() < 4096, "réponse bornée");
        // Même chose pour un mot de passe de 1 Mio.
        let long_mdp = "b".repeat(mio);
        let reponse = echanger(
            serveur.adresse,
            client.clone(),
            &get(Some(&basic("alice", &long_mdp))),
        )
        .await
        .unwrap();
        let statut = reponse.statut();
        assert!(
            statut == Some(400) || statut == Some(401),
            "statut {statut:?}"
        );
        assert!(debut.elapsed() < Duration::from_secs(25), "refus trop lent");
        assert!(serveur.identites().is_empty());
        // Le serveur répond toujours ensuite.
        let ok = echanger(serveur.adresse, client, &get(Some(&basic("alice", "x"))))
            .await
            .unwrap();
        assert_eq!(ok.statut(), Some(200));
    }

    // exigence: BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_metriques_refuse_clair_accepte_tls() {
        // Écouteur de métriques monté avec la même config TLS, sans authentification.
        let env = env_serveur();
        let serveur = servir(&env, None).await;

        // En clair : aucune donnée HTTP, connexion fermée.
        let mut tcp = TcpStream::connect(serveur.adresse).await.unwrap();
        tcp.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut recu = Vec::new();
        let mut tampon = [0u8; 4096];
        let lecture = timeout(Duration::from_secs(10), async {
            loop {
                match tcp.read(&mut tampon).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => recu.extend_from_slice(&tampon[..n]),
                }
            }
        })
        .await;
        assert!(lecture.is_ok(), "connexion en clair non fermée");
        assert!(
            !recu.starts_with(b"HTTP/"),
            "réponse HTTP en clair : {recu:?}"
        );
        assert!(trouver(&recu, b"metriques").is_none());

        // En TLS avec le certificat de test : accepté.
        let client = tous_les_clients(&env, None);
        let reponse = echanger(serveur.adresse, client, &get(None)).await.unwrap();
        assert_eq!(reponse.statut(), Some(200));
        assert_eq!(reponse.corps(), "metriques");
        assert!(
            reponse.version == Some(ProtocolVersion::TLSv1_2)
                || reponse.version == Some(ProtocolVersion::TLSv1_3)
        );
    }
}
