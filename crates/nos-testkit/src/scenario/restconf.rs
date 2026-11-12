use std::sync::Arc;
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
        if empreinte.eq_ignore_ascii_case(&self.attendue) {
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
    entetes.push(("Host".into(), format!("{hote}:{port}")));
    entetes.push(("Connection".into(), "close".into()));
    entetes.push(("Content-Length".into(), corps.len().to_string()));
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

fn parser_reponse(raw: &[u8]) -> Option<ReponseHttp> {
    let fin = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let header = std::str::from_utf8(&raw[..fin]).ok()?;
    let mut lignes = header.split("\r\n");
    let statut = lignes.next()?.split_whitespace().nth(1)?.parse().ok()?;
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
    Some(ReponseHttp {
        statut,
        entetes,
        corps,
    })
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
        moteur.ecrire_capture(etape, path, &String::from_utf8_lossy(&rep.corps))?;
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
                let Action::Restconf {
                    methode,
                    chemin,
                    parametres,
                    en_tetes,
                    corps,
                } = &branche_etape.action
                else {
                    return Err(attente(format!(
                        "action parallèle de la branche {} non prise en charge",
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
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                let body = match corps {
                    Some(CorpsHttp::Json(v)) => {
                        headers.push(("Content-Type".into(), "application/yang-data+json".into()));
                        serde_json::to_vec(v)
                            .map_err(|_| attente("corps JSON de branche invalide"))?
                    }
                    Some(CorpsHttp::Xml(v)) => v.as_bytes().to_vec(),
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
        let mut index = 0;
        while index + 1 < travaux.len() {
            let (gauche, droite) = travaux.split_at_mut(index + 1);
            let (a, b) = tokio::join!(gauche[index].as_mut(), droite[0].as_mut());
            for (branche, r) in [(index + 1, a), (index + 2, b)] {
                if let Err(e) = r {
                    return Err(attente(format!(
                        "branche {branche}, repetition {repetition} : {}",
                        raison_echec(e)
                    )));
                }
            }
            index += 2;
        }
        if index < travaux.len()
            && let Err(e) = travaux[index].as_mut().await
        {
            return Err(attente(format!(
                "branche {}, repetition {repetition} : {}",
                index + 1,
                raison_echec(e)
            )));
        }
    }
    Ok(())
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
        (serde_json::Value::Array(o), serde_json::Value::Array(a)) => {
            a.iter().all(|v| o.iter().any(|x| json_contient(x, v)))
        }
        _ => observe == attendu,
    }
}

pub(super) fn verifier(moteur: &Moteur<'_>, etape: &Etape, rep: &ReponseHttp) -> Result<(), Echec> {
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

#[cfg(test)]
mod tests {
    #[test]
    fn encode_pourcent_reserve_les_separateurs() {
        assert_eq!(super::encoder("a b"), "a%20b");
    }
    #[test]
    fn parse_reponse_http_reconnait_statut() {
        let r = super::parser_reponse(b"HTTP/1.1 204 No Content\r\n\r\n");
        assert_eq!(r.map(|x| x.statut), Some(204));
    }
    #[test]
    fn sous_arbre_json_ignore_les_cles_absentes_de_l_attendu() {
        let a = serde_json::json!({"a":1,"b":2});
        let b = serde_json::json!({"a":1});
        assert!(super::json_contient(&a, &b));
    }
}
