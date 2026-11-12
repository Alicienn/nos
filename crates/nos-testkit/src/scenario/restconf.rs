use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::{Action, Branche, Cible, CorpsHttp, Echec, Etape, Moteur, attente, execution};

const MAX_REPONSE: usize = 4 * 1024 * 1024;
type Travail<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), Echec>> + 'a>>;
const DELAI_HTTP_PAR_DEFAUT_S: u64 = 30;

pub(super) struct ReponseHttp {
    pub(super) statut: u16,
    pub(super) entetes: Vec<(String, String)>,
    pub(super) corps: Vec<u8>,
}

#[derive(Debug)]
struct VerificateurEmpreinte {
    attendue: String,
}

impl ServerCertVerifier for VerificateurEmpreinte {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _chain: &[CertificateDer<'_>],
        _nom: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let empreinte = empreinte(cert.as_ref());
        if empreinte_correspond(&empreinte, &self.attendue) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "empreinte de certificat incorrecte".into(),
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let provider = rustls::crypto::CryptoProvider::get_default()
            .ok_or_else(|| rustls::Error::General("fournisseur cryptographique absent".into()))?;
        rustls::crypto::verify_tls12_signature(
            msg,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let provider = rustls::crypto::CryptoProvider::get_default()
            .ok_or_else(|| rustls::Error::General("fournisseur cryptographique absent".into()))?;
        rustls::crypto::verify_tls13_signature(
            msg,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms.supported_schemes())
            .unwrap_or_default()
    }
}

fn empreinte_correspond(observee: &str, attendue: &str) -> bool {
    observee == attendue
}

fn empreinte(bytes: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let hash = Sha256::digest(bytes);
    let mut out = String::from("SHA256:");
    for chunk in hash.chunks(3) {
        let a = u32::from(chunk[0]);
        let b = u32::from(*chunk.get(1).unwrap_or(&0));
        let c = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (a << 16) | (b << 8) | c;
        out.push(char::from(B64[((n >> 18) & 63) as usize]));
        out.push(char::from(B64[((n >> 12) & 63) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(B64[((n >> 6) & 63) as usize]));
        }
        if chunk.len() > 2 {
            out.push(char::from(B64[(n & 63) as usize]));
        }
    }
    out
}

fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() {
                char::from(T[((n >> (18 - i * 6)) & 63) as usize])
            } else {
                '='
            });
        }
    }
    out
}

fn connector(
    cible: &super::CibleHttp,
    moteur: &Moteur<'_>,
    etape: &Etape,
) -> Result<TlsConnector, Echec> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(path) = &cible.autorite {
        let path = moteur.resoudre(path, etape)?;
        let fichier = moteur.lire_du_scenario(&path, etape)?;
        let mut ajoutes = 0usize;
        for cert in CertificateDer::pem_slice_iter(fichier.as_bytes()) {
            let cert =
                cert.map_err(|e| execution(etape, format!("autorité TLS invalide : {e}")))?;
            roots
                .add(cert)
                .map_err(|e| execution(etape, format!("autorité TLS invalide : {e}")))?;
            ajoutes += 1;
        }
        if ajoutes == 0 {
            return Err(execution(
                etape,
                "le fichier d'autorité TLS ne contient aucun certificat",
            ));
        }
    }
    let config = if let Some(pin) = &cible.empreinte {
        if cible.autorite.is_some() {
            return Err(execution(
                etape,
                "autorité TLS et empreinte ne peuvent pas être combinées",
            ));
        }
        let pin = moteur.resoudre(pin, etape)?;
        let verifier = Arc::new(VerificateurEmpreinte { attendue: pin });
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    Ok(TlsConnector::from(Arc::new(config)))
}

pub(super) async fn requete(
    moteur: &Moteur<'_>,
    etape: &Etape,
    chemin: &str,
    methode: &str,
    mut entetes: Vec<(String, String)>,
    corps: &[u8],
) -> Result<ReponseHttp, Echec> {
    if !requete_sans_injection(methode, chemin, &entetes) {
        return Err(execution(
            etape,
            "injection CR/LF interdite dans la requête HTTP",
        ));
    }
    dedoubler_entetes_speciaux(&mut entetes);
    if let Some((_, v)) = entetes
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        && v.parse::<usize>().ok() != Some(corps.len())
    {
        return Err(execution(
            etape,
            "Content-Length fourni ne correspond pas au corps",
        ));
    }
    let delai = match etape.delai_s.as_ref() {
        Some(v) => Duration::from_secs(moteur.nombre_u64(v, etape)?),
        None => Duration::from_secs(delai_http_par_defaut()),
    };
    if tokio::time::Instant::now().checked_add(delai).is_none() {
        return Err(execution(etape, "délai HTTP trop grand pour l'horloge"));
    }
    tokio::time::timeout(
        delai,
        requete_interne(moteur, etape, chemin, methode, entetes, corps),
    )
    .await
    .map_err(|_| {
        execution(
            etape,
            format!("délai de requête HTTP de {} s dépassé", delai.as_secs()),
        )
    })?
}

fn delai_http_par_defaut() -> u64 {
    DELAI_HTTP_PAR_DEFAUT_S
}

async fn requete_interne(
    moteur: &Moteur<'_>,
    etape: &Etape,
    chemin: &str,
    methode: &str,
    mut entetes: Vec<(String, String)>,
    corps: &[u8],
) -> Result<ReponseHttp, Echec> {
    let nom_cible = etape
        .cible
        .as_deref()
        .ok_or_else(|| execution(etape, "cible HTTP absente"))?;
    let cible = match moteur.scenario.cibles.get(nom_cible) {
        Some(Cible::Http(c)) => c,
        Some(_) => {
            return Err(execution(
                etape,
                format!("cible « {nom_cible} » : une cible HTTP est requise"),
            ));
        }
        None => return Err(execution(etape, format!("cible « {nom_cible} » inconnue"))),
    };
    let hote = moteur.resoudre(&cible.hote, etape)?;
    let port = moteur.nombre_u16(&cible.port, etape)?;
    let utilisateur = moteur.resoudre(&cible.utilisateur, etape)?;
    let mot_de_passe = moteur.resoudre(&cible.mot_de_passe, etape)?;
    let connecteur = connector(cible, moteur, etape)?;
    let mut stream = tokio::time::timeout(Duration::from_secs(10), async {
        let tcp = TcpStream::connect((hote.as_str(), port))
            .await
            .map_err(|e| e.to_string())?;
        let nom = ServerName::try_from(hote.clone()).map_err(|e| e.to_string())?;
        connecteur
            .connect(nom, tcp)
            .await
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| execution(etape, "délai de connexion HTTPS dépassé"))?
    .map_err(|e| execution(etape, format!("connexion TLS impossible : {e}")))?;
    let auth = format!(
        "Basic {}",
        base64(format!("{utilisateur}:{mot_de_passe}").as_bytes())
    );
    entetes.push(("Authorization".into(), auth));
    if !entetes.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        entetes.push(("Host".into(), format!("{hote}:{port}")));
    }
    entetes.push(("Connection".into(), "close".into()));
    if !entetes
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        entetes.push(("Content-Length".into(), corps.len().to_string()));
    }
    if !requete_sans_injection(methode, chemin, &entetes) {
        return Err(execution(
            etape,
            "injection CR/LF interdite dans la requête HTTP",
        ));
    }
    let mut requete = format!("{methode} {chemin} HTTP/1.1\r\n");
    for (k, v) in entetes {
        requete.push_str(&format!("{k}: {v}\r\n"));
    }
    requete.push_str("\r\n");
    stream
        .write_all(requete.as_bytes())
        .await
        .map_err(|e| execution(etape, format!("envoi HTTP impossible : {e}")))?;
    stream
        .write_all(corps)
        .await
        .map_err(|e| execution(etape, format!("envoi du corps HTTP impossible : {e}")))?;
    let mut raw = Vec::new();
    let mut bloc = [0u8; 8192];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut bloc))
            .await
            .map_err(|_| execution(etape, "délai de réponse HTTPS dépassé"))?
            .map_err(|e| execution(etape, format!("lecture HTTP impossible : {e}")))?;
        if n == 0 {
            break;
        }
        if raw.len().saturating_add(n) > MAX_REPONSE {
            return Err(execution(etape, "réponse HTTP au-delà de 4 Mio"));
        }
        raw.extend_from_slice(&bloc[..n]);
    }
    parser_reponse(&raw)
        .ok_or_else(|| execution(etape, "réponse HTTP/1.1 mal formée ou sans statut"))
}

fn requete_sans_injection(methode: &str, chemin: &str, entetes: &[(String, String)]) -> bool {
    !methode.contains(['\r', '\n'])
        && !chemin.contains(['\r', '\n'])
        && entetes
            .iter()
            .all(|(k, v)| !k.contains(['\r', '\n']) && !v.contains(['\r', '\n']))
}

fn dedoubler_entetes_speciaux(entetes: &mut Vec<(String, String)>) {
    let mut host = false;
    let mut content_length = false;
    let mut content_type = false;
    entetes.retain(|(k, _)| {
        if k.eq_ignore_ascii_case("host") {
            let garder = !host;
            host = true;
            garder
        } else if k.eq_ignore_ascii_case("content-length") {
            let garder = !content_length;
            content_length = true;
            garder
        } else if k.eq_ignore_ascii_case("content-type") {
            let garder = !content_type;
            content_type = true;
            garder
        } else {
            true
        }
    });
}

fn parser_reponse(raw: &[u8]) -> Option<ReponseHttp> {
    let mut restant = raw;
    loop {
        let fin = restant.windows(4).position(|w| w == b"\r\n\r\n")?;
        let entete = std::str::from_utf8(&restant[..fin]).ok()?;
        let ligne = entete.split("\r\n").next()?;
        if lire_statut(ligne)? != 100 {
            return parser_reponse_finale(restant);
        }
        restant = restant.get(fin + 4..)?;
    }
}

fn parser_reponse_finale(raw: &[u8]) -> Option<ReponseHttp> {
    let fin = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let header = std::str::from_utf8(&raw[..fin]).ok()?;
    let mut lignes = header.split("\r\n");
    let status_line = lignes.next()?;
    let statut = lire_statut(status_line)?;
    let entetes: Vec<_> = lignes
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect();
    let mut corps = raw.get(fin + 4..)?.to_vec();
    if entetes
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked"))
    {
        corps = decode_chunked(&corps)?;
    }
    if !entetes.iter().any(|(k, _)| k == "transfer-encoding")
        && let Some((_, length)) = entetes.iter().find(|(k, _)| k == "content-length")
        && corps.len() != length.parse::<usize>().ok()?
    {
        return None;
    }
    Some(ReponseHttp {
        statut,
        entetes,
        corps,
    })
}

fn lire_statut(ligne: &str) -> Option<u16> {
    let mut parties = ligne.split_whitespace();
    if !matches!(parties.next()?, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    let code = parties.next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse().ok()
}

fn decode_chunked(mut bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let fin = bytes.windows(2).position(|w| w == b"\r\n")?;
        let n = usize::from_str_radix(
            std::str::from_utf8(&bytes[..fin]).ok()?.split(';').next()?,
            16,
        )
        .ok()?;
        bytes = bytes.get(fin + 2..)?;
        if n == 0 {
            return Some(out);
        }
        if out.len().checked_add(n)? > MAX_REPONSE {
            return None;
        }
        out.extend_from_slice(bytes.get(..n)?);
        bytes = bytes.get(n + 2..)?;
    }
}

pub(super) async fn executer(moteur: &mut Moteur<'_>, etape: &Etape) -> Result<(), Echec> {
    let Action::Restconf {
        methode,
        chemin,
        parametres,
        en_tetes,
        corps,
    } = &etape.action
    else {
        return Err(execution(etape, "action RESTCONF incohérente"));
    };
    let mut uri = moteur.resoudre(chemin, etape)?;
    if !uri.starts_with('/') {
        return Err(execution(etape, "chemin RESTCONF doit commencer par /"));
    }
    if !parametres.is_empty() {
        uri.push(if uri.contains('?') { '&' } else { '?' });
        uri.push_str(
            &parametres
                .iter()
                .map(|(k, v)| format!("{}={}", encoder(k), encoder(v)))
                .collect::<Vec<_>>()
                .join("&"),
        );
    }
    let mut headers: Vec<_> = en_tetes
        .iter()
        .map(|(k, v)| Ok((k.clone(), moteur.resoudre(v, etape)?)))
        .collect::<Result<_, Echec>>()?;
    let body = match corps {
        Some(CorpsHttp::Json(v)) => {
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                headers.push(("Content-Type".into(), "application/yang-data+json".into()));
            }
            serde_json::to_vec(v)
                .map_err(|e| execution(etape, format!("corps JSON invalide : {e}")))?
        }
        Some(CorpsHttp::Xml(s)) => {
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                headers.push(("Content-Type".into(), "application/yang-data+xml".into()));
            }
            moteur.resoudre(s, etape)?.into_bytes()
        }
        Some(CorpsHttp::Fichier(p)) => {
            let (s, _) = moteur.lire_fichier(p, etape)?;
            s.into_bytes()
        }
        None => Vec::new(),
    };
    if !body.is_empty()
        && !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        return Err(execution(
            etape,
            "Content-Type obligatoire pour un corps RESTCONF",
        ));
    }
    let rep = requete(moteur, etape, &uri, methode, headers, &body).await?;
    verifier(moteur, etape, &rep)?;
    if let Some(path) = &etape.capturer_sous {
        moteur.ecrire_capture(
            etape,
            path,
            &moteur.masquer(&String::from_utf8_lossy(&rep.corps)),
        )?;
    }
    Ok(())
}

pub(super) async fn executer_parallele(
    moteur: &mut Moteur<'_>,
    etape: &Etape,
    repetitions: u32,
    branches: &[Branche],
) -> Result<(), Echec> {
    if repetitions == 0 || repetitions > 1000 || branches.is_empty() || branches.len() > 16 {
        return Err(execution(etape, "limites de l'étape parallele invalides"));
    }
    let moteur_ref: &Moteur<'_> = moteur;
    for repetition in 1..=repetitions {
        let mut travaux: Vec<Travail<'_>> = Vec::with_capacity(branches.len());
        for (index, branche) in branches.iter().enumerate() {
            travaux.push(Box::pin(async move {
                let branche_etape = Etape {
                    nom: format!(
                        "{} branche {} répétition {}",
                        etape.nom,
                        index + 1,
                        repetition
                    ),
                    cible: Some(branche.cible.clone()),
                    session: branche.session.clone(),
                    action: *branche.action.clone(),
                    attendu: branche.attendu.clone(),
                    capturer_sous: None,
                    delai_s: etape.delai_s.clone(),
                    retenir: Default::default(),
                };
                if matches!(branche_etape.action, Action::CliSsh { .. }) {
                    return super::cli_ssh::executer_parallele(moteur_ref, &branche_etape).await;
                }
                let Action::Restconf {
                    methode,
                    chemin,
                    parametres,
                    en_tetes,
                    corps,
                } = &branche_etape.action
                else {
                    return Err(attente(format!(
                        "branche {} : action parallèle non prise en charge",
                        index + 1
                    )));
                };
                let mut uri = moteur_ref
                    .resoudre(chemin, &branche_etape)
                    .map_err(|_| attente("variable de chemin parallèle absente"))?;
                if !uri.starts_with('/') {
                    return Err(attente(format!(
                        "branche {} : chemin HTTP invalide",
                        index + 1
                    )));
                }
                if !parametres.is_empty() {
                    uri.push(if uri.contains('?') { '&' } else { '?' });
                    uri.push_str(
                        &parametres
                            .iter()
                            .map(|(k, v)| format!("{}={}", encoder(k), encoder(v)))
                            .collect::<Vec<_>>()
                            .join("&"),
                    );
                }
                let mut headers: Vec<_> = en_tetes
                    .iter()
                    .map(|(k, v)| {
                        Ok::<_, Echec>((k.clone(), moteur_ref.resoudre(v, &branche_etape)?))
                    })
                    .collect::<Result<_, Echec>>()?;
                let body = match corps {
                    Some(CorpsHttp::Json(v)) => {
                        if !headers
                            .iter()
                            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        {
                            headers
                                .push(("Content-Type".into(), "application/yang-data+json".into()));
                        }
                        serde_json::to_vec(v)
                            .map_err(|_| attente("corps JSON de branche invalide"))?
                    }
                    Some(CorpsHttp::Xml(v)) => {
                        if !headers
                            .iter()
                            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        {
                            headers
                                .push(("Content-Type".into(), "application/yang-data+xml".into()));
                        }
                        moteur_ref.resoudre(v, &branche_etape)?.into_bytes()
                    }
                    Some(CorpsHttp::Fichier(p)) => moteur_ref
                        .lire_fichier(p, &branche_etape)
                        .map(|(s, _)| s.into_bytes())
                        .map_err(|_| attente("fichier de corps de branche absent"))?,
                    None => Vec::new(),
                };
                let rep =
                    requete(moteur_ref, &branche_etape, &uri, methode, headers, &body).await?;
                verifier(moteur_ref, &branche_etape, &rep)
            }));
        }
        for (i, resultat) in joindre_tous(travaux).await.into_iter().enumerate() {
            if let Err(e) = resultat {
                return Err(attente(format!(
                    "branche {}, repetition {repetition} : {}",
                    i + 1,
                    raison_echec(e)
                )));
            }
        }
    }
    Ok(())
}

async fn joindre_tous(travaux: Vec<Travail<'_>>) -> Vec<Result<(), Echec>> {
    let mut travaux = travaux;
    let mut restantes = travaux.len();
    let mut resultats: Vec<Option<Result<(), Echec>>> = (0..travaux.len()).map(|_| None).collect();
    std::future::poll_fn(|cx| {
        for (i, travail) in travaux.iter_mut().enumerate() {
            if resultats[i].is_none()
                && let Poll::Ready(r) = travail.as_mut().poll(cx)
            {
                resultats[i] = Some(r);
                restantes -= 1;
            }
        }
        if restantes == 0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    resultats
        .into_iter()
        .map(|r| r.unwrap_or_else(|| Err(attente("branche parallèle non terminée"))))
        .collect()
}

fn raison_echec(e: Echec) -> String {
    match e {
        Echec::Attente(s) => s,
        Echec::Fatale(err) => err.to_string(),
    }
}

fn encoder(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            o.push(char::from(b));
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn json_contient(observe: &serde_json::Value, attendu: &serde_json::Value) -> bool {
    match (observe, attendu) {
        (serde_json::Value::Object(o), serde_json::Value::Object(a)) => a
            .iter()
            .all(|(k, v)| o.get(k).is_some_and(|x| json_contient(x, v))),
        (serde_json::Value::Array(o), serde_json::Value::Array(a)) => apparier(o, a),
        _ => observe == attendu,
    }
}

fn apparier(observe: &[serde_json::Value], attendu: &[serde_json::Value]) -> bool {
    if observe
        .iter()
        .chain(attendu)
        .all(|v| !v.is_array() && !v.is_object())
    {
        let mut compte = std::collections::HashMap::<String, usize>::new();
        for valeur in observe {
            *compte.entry(valeur.to_string()).or_default() += 1;
        }
        return attendu.iter().all(|valeur| {
            let Some(n) = compte.get_mut(&valeur.to_string()) else {
                return false;
            };
            if *n == 0 {
                false
            } else {
                *n -= 1;
                true
            }
        });
    }
    let mut index = std::collections::HashMap::<String, Vec<usize>>::new();
    for (i, valeur) in observe.iter().enumerate() {
        index.entry(valeur.to_string()).or_default().push(i);
    }
    let mut observe_utilise = vec![false; observe.len()];
    let mut attente_restante = Vec::new();
    for valeur in attendu {
        if let Some(i) = index.get_mut(&valeur.to_string()).and_then(Vec::pop) {
            observe_utilise[i] = true;
        } else {
            attente_restante.push(valeur);
        }
    }
    if attente_restante.is_empty() {
        return true;
    }
    let observe_restant: Vec<_> = observe
        .iter()
        .enumerate()
        .filter_map(|(i, v)| (!observe_utilise[i]).then_some(v))
        .collect();
    let mut associe_observe: Vec<Option<usize>> = vec![None; observe_restant.len()];
    let mut associe_attendu: Vec<Option<usize>> = vec![None; attente_restante.len()];
    for depart in 0..attente_restante.len() {
        let mut attente = std::collections::VecDeque::from([depart]);
        let mut visites_attendu = vec![false; attendu.len()];
        visites_attendu[depart] = true;
        let mut parent_observe = vec![None; observe_restant.len()];
        let mut libre = None;
        'recherche: while let Some(i) = attente.pop_front() {
            for (j, item) in observe_restant.iter().enumerate() {
                if parent_observe[j].is_none() && json_contient(item, attente_restante[i]) {
                    parent_observe[j] = Some(i);
                    if let Some(ancien) = associe_observe[j] {
                        if !visites_attendu[ancien] {
                            visites_attendu[ancien] = true;
                            attente.push_back(ancien);
                        }
                    } else {
                        libre = Some(j);
                        break 'recherche;
                    }
                }
            }
        }
        let Some(mut j) = libre else {
            return false;
        };
        loop {
            let Some(i) = parent_observe[j] else {
                return false;
            };
            let ancien = associe_attendu[i];
            associe_attendu[i] = Some(j);
            associe_observe[j] = Some(i);
            if let Some(ancien) = ancien {
                j = ancien;
            } else {
                break;
            }
        }
    }
    true
}

pub(super) fn verifier(moteur: &Moteur<'_>, etape: &Etape, rep: &ReponseHttp) -> Result<(), Echec> {
    if !statut_valide(etape.attendu.as_ref(), rep.statut) {
        return Err(attente(format!("statut HTTP en échec : {}", rep.statut)));
    }
    let Some(a) = &etape.attendu else {
        return Ok(());
    };
    if let Some(s) = a.statut
        && rep.statut != s
    {
        return Err(attente(format!(
            "attendu statut HTTP {s}, obtenu {}",
            rep.statut
        )));
    }
    if !a.statut_parmi.is_empty() && !a.statut_parmi.contains(&rep.statut) {
        return Err(attente(format!(
            "statut HTTP {} absent de statut_parmi",
            rep.statut
        )));
    }
    for (k, v) in &a.en_tetes_contiennent {
        if !rep
            .entetes
            .iter()
            .any(|(n, x)| n.eq_ignore_ascii_case(k) && x.contains(v))
        {
            return Err(attente(format!("en-tête HTTP {k} absent ou différent")));
        }
    }
    if a.corps_vide && !rep.corps.is_empty() {
        return Err(attente(
            "corps HTTP non vide alors que corps_vide est attendu",
        ));
    }
    if let Some(exp) = &a.corps_json_contient {
        let obs: serde_json::Value =
            serde_json::from_slice(&rep.corps).map_err(|_| attente("corps HTTP non JSON"))?;
        if !json_contient(&obs, exp) {
            return Err(attente("corps JSON ne contient pas la structure attendue"));
        }
    }
    if let Some(path) = &a.corps_json_egal {
        let (txt, _) = moteur.lire_fichier(path, etape)?;
        let exp: serde_json::Value = serde_json::from_str(&txt)
            .map_err(|e| execution(etape, format!("fichier JSON attendu invalide : {e}")))?;
        let obs: serde_json::Value =
            serde_json::from_slice(&rep.corps).map_err(|_| attente("corps HTTP non JSON"))?;
        if obs != exp {
            return Err(attente("corps JSON différent du fichier attendu"));
        }
    }
    if let Some(source) = &a.egal_xml {
        let (expected, _) = moteur.charger_xml(source, etape)?;
        let observed = String::from_utf8_lossy(&rep.corps);
        let x = crate::sim_store::NoeudXml::analyser(&expected)
            .map_err(|e| execution(etape, format!("XML attendu invalide : {e}")))?;
        let y = crate::sim_store::NoeudXml::analyser(&observed)
            .map_err(|e| attente(format!("corps HTTP non XML : {e}")))?;
        if x.serialiser() != y.serialiser() {
            return Err(attente("corps XML différent de l'attendu"));
        }
    }
    Ok(())
}

fn statut_valide(attendu: Option<&super::Attendu>, statut: u16) -> bool {
    match attendu {
        None => (200..300).contains(&statut),
        Some(a) if a.statut.is_some() || !a.statut_parmi.is_empty() => true,
        Some(_) => (200..300).contains(&statut),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;
    // exigence: RFC8040-5.2-MUST-2
    #[test]
    fn encode_pourcent_reserve_les_separateurs() {
        assert_eq!(super::encoder("a b"), "a%20b");
    }
    // exigence: BRIEF-TEST-7
    #[test]
    fn parse_reponse_http_reconnait_statut() {
        let r = super::parser_reponse(b"HTTP/1.1 204 No Content\r\n\r\n");
        assert_eq!(r.map(|x| x.statut), Some(204));
    }
    // exigence: BRIEF-TEST-7
    #[test]
    fn sous_arbre_json_ignore_les_cles_absentes_de_l_attendu() {
        let a = serde_json::json!({"a":1,"b":2});
        let b = serde_json::json!({"a":1});
        assert!(super::json_contient(&a, &b));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn json_tableaux_respectent_multiplicite_et_inclusion() {
        assert!(!super::json_contient(
            &serde_json::json!([1]),
            &serde_json::json!([1, 1])
        ));
        assert!(super::json_contient(
            &serde_json::json!([]),
            &serde_json::json!([])
        ));
        assert!(super::json_contient(
            &serde_json::json!({"a":1,"b":2}),
            &serde_json::json!({"a":1})
        ));
        assert!(super::json_contient(
            &serde_json::json!([{"a":1,"b":2},{"a":1}]),
            &serde_json::json!([{"a":1},{"a":1,"b":2}])
        ));
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn empreinte_tls_est_comparee_exactement() {
        assert!(super::empreinte_correspond("SHA256:AbC", "SHA256:AbC"));
        assert!(!super::empreinte_correspond("SHA256:AbC", "SHA256:aBc"));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn statut_http_et_longueur_sont_controles() {
        assert!(!super::statut_valide(None, 404));
        assert!(super::statut_valide(None, 204));
        assert!(super::parser_reponse(b"HTTP/2 200 OK\r\n\r\n").is_none());
        assert!(super::parser_reponse(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na").is_none());
        assert_eq!(
            super::parser_reponse(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 Done\r\n\r\n")
                .map(|r| r.statut),
            Some(204)
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn requete_http_refuse_crlf_et_dedouble_entetes_speciaux() {
        assert!(!super::requete_sans_injection("GET\r\nBAD", "/", &[]));
        assert!(!super::requete_sans_injection("GET", "/\nX: y", &[]));
        assert!(!super::requete_sans_injection(
            "GET",
            "/",
            &[("X".into(), "a\rb".into())]
        ));
        let mut entetes = vec![
            ("Host".into(), "a".into()),
            ("host".into(), "b".into()),
            ("Content-Length".into(), "0".into()),
            ("content-length".into(), "0".into()),
        ];
        super::dedoubler_entetes_speciaux(&mut entetes);
        assert_eq!(
            entetes
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
                .count(),
            1
        );
        assert_eq!(
            entetes
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .count(),
            1
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn requete_http_a_un_delai_par_defaut_borne() {
        assert_eq!(super::delai_http_par_defaut(), 30);
        assert!(
            tokio::time::Instant::now()
                .checked_add(Duration::from_secs(super::delai_http_par_defaut()))
                .is_some()
        );
    }

    // exigence: BRIEF-PERF-3
    #[tokio::test]
    async fn toutes_les_branches_sont_sondees_ensemble() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let actives = std::sync::Arc::new(AtomicUsize::new(0));
        let maximum = std::sync::Arc::new(AtomicUsize::new(0));
        let travaux: Vec<super::Travail<'_>> = (0..4)
            .map(|_| {
                let actives = actives.clone();
                let maximum = maximum.clone();
                Box::pin(async move {
                    let n = actives.fetch_add(1, Ordering::SeqCst) + 1;
                    maximum.fetch_max(n, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    actives.fetch_sub(1, Ordering::SeqCst);
                    Ok(())
                }) as super::Travail<'_>
            })
            .collect();
        let resultats = super::joindre_tous(travaux).await;
        assert!(resultats.iter().all(Result::is_ok));
        assert_eq!(maximum.load(Ordering::SeqCst), 4);
    }

    // exigence: BRIEF-PERF-3
    #[test]
    fn comparaison_grand_tableau_json() {
        let observe = serde_json::Value::Array(vec![serde_json::json!(1); 2_097_151]);
        let attendu = serde_json::Value::Array(vec![serde_json::json!(1); 2_097_151]);
        let debut = std::time::Instant::now();
        assert!(super::json_contient(&observe, &attendu));
        println!(
            "comparaison 2 097 151 scalaires (~4 Mio JSON par tableau): {:?}",
            debut.elapsed()
        );
    }
}
