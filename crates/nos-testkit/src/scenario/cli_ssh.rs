use std::sync::Arc;
use std::time::Duration;

use russh::ChannelMsg;
use russh::client::{self, Handler};
use russh::keys::{HashAlg, PublicKeyOrCertificate};

use super::{Action, Cible, Echec, Etape, Moteur, attente, execution};

struct VerifHote {
    empreinte: String,
}

impl Handler for VerifHote {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        cle: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let recue = match cle {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            PublicKeyOrCertificate::Certificate(c) => {
                c.public_key().fingerprint(HashAlg::Sha256).to_string()
            }
        };
        Ok(self.empreinte.trim_end_matches('=') == recue.trim_end_matches('='))
    }
}

pub(super) struct SessionCli {
    handle: client::Handle<VerifHote>,
    canal: russh::Channel<client::Msg>,
    sortie: String,
}

impl SessionCli {
    pub(super) async fn fermer(self) {
        let _ = self.canal.eof().await;
        let _ = self.canal.close().await;
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "fin du scénario", "")
            .await;
    }
}

pub(super) async fn executer(moteur: &mut Moteur<'_>, etape: &Etape) -> Result<(), Echec> {
    let Action::CliSsh { lignes, delai_s } = &etape.action else {
        return Err(execution(etape, "action CLI SSH incohérente"));
    };
    let delai = if let Some(s) = delai_s {
        Duration::from_secs(*s)
    } else if let Some(s) = etape.delai_s.as_ref() {
        Duration::from_secs(moteur.nombre_u64(s, etape)?)
    } else {
        Duration::from_secs(30)
    };
    verifier_delai(etape, delai)?;
    let cle = (
        etape.cible.clone().unwrap_or_default(),
        etape.session.clone(),
    );
    if !moteur.sessions_ssh.contains_key(&cle) {
        connecter(moteur, etape, &cle, delai).await?;
    }
    let mut sortie_etape = String::new();
    for ligne in lignes {
        let ligne = moteur.resoudre(ligne, etape)?;
        let invite_exacte = etape
            .attendu
            .as_ref()
            .and_then(|a| a.invite_finale.as_ref())
            .map(|i| moteur.resoudre(i, etape))
            .transpose()?;
        let canal = {
            let session = moteur
                .sessions_ssh
                .get_mut(&cle)
                .ok_or_else(|| execution(etape, "session CLI disparue"))?;
            tokio::time::timeout(
                delai,
                session.canal.data_bytes(format!("{ligne}\r").into_bytes()),
            )
            .await
            .map_err(|_| execution(etape, "délai d'envoi SSH dépassé"))?
            .map_err(|_| execution(etape, "envoi de commande SSH impossible"))?;
            &mut session.canal
        };
        let rep = lire_jusqua_invite(canal, delai, invite_exacte.as_deref())
            .await
            .map_err(|_| {
                attente(format!(
                    "étape « {} » : invite CLI non reçue dans le délai",
                    etape.nom
                ))
            })?;
        let rep = retirer_ansi(&rep);
        let nettoyee = retirer_echo(&rep, &ligne);
        let sure = moteur.masquer(&nettoyee);
        sortie_etape.push_str(&sure);
        if let Some(session) = moteur.sessions_ssh.get_mut(&cle) {
            session.sortie.push_str(&sure);
        }
    }
    let normalisee = retirer_ansi(&sortie_etape);
    if let Some(attendu) = &etape.attendu {
        let mut position = 0;
        for fragment in &attendu.sortie_contient {
            let fragment = moteur.resoudre(fragment, etape)?;
            if let Some(i) = normalisee[position..].find(&fragment) {
                position += i + fragment.len();
            } else {
                return Err(attente(format!(
                    "sortie CLI attendue absente ou dans le mauvais ordre : {}",
                    moteur.masquer(&fragment)
                )));
            }
        }
        if let Some(invite) = &attendu.invite_finale {
            let invite = moteur.resoudre(invite, etape)?;
            if !normalisee
                .lines()
                .last()
                .is_some_and(|l| normaliser_invite(l) == normaliser_invite(&invite))
            {
                return Err(attente(format!(
                    "invite finale attendue « {} », obtenue « {} »",
                    moteur.masquer(&invite),
                    normalisee
                        .trim_end()
                        .chars()
                        .rev()
                        .take(100)
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect::<String>()
                )));
            }
        }
    }
    if let Some(path) = &etape.capturer_sous {
        moteur.ecrire_capture(etape, path, &moteur.masquer(&normalisee))?;
    }
    Ok(())
}

pub(super) async fn executer_parallele(moteur: &Moteur<'_>, etape: &Etape) -> Result<(), Echec> {
    let Action::CliSsh { lignes, delai_s } = &etape.action else {
        return Err(execution(etape, "action CLI SSH parallèle incohérente"));
    };
    let delai = if let Some(s) = delai_s {
        Duration::from_secs(*s)
    } else if let Some(s) = etape.delai_s.as_ref() {
        Duration::from_secs(moteur.nombre_u64(s, etape)?)
    } else {
        Duration::from_secs(30)
    };
    verifier_delai(etape, delai)?;
    let nom = etape
        .cible
        .as_deref()
        .ok_or_else(|| execution(etape, "cible SSH absente"))?;
    let cible = match moteur.scenario.cibles.get(nom) {
        Some(Cible::Ssh(c)) => c,
        _ => {
            return Err(execution(
                etape,
                "cible SSH parallèle absente ou incompatible",
            ));
        }
    };
    let hote = moteur.resoudre(&cible.hote, etape)?;
    let utilisateur = moteur.resoudre(&cible.utilisateur, etape)?;
    let mot_de_passe = moteur.resoudre(&cible.mot_de_passe, etape)?;
    let pin = cible
        .empreinte
        .as_deref()
        .ok_or_else(|| execution(etape, "empreinte SSH absente"))?;
    let pin = moteur.resoudre(pin, etape)?;
    let port = moteur.nombre_u16(&cible.port, etape)?;
    let config = Arc::new(client::Config::default());
    let mut handle = tokio::time::timeout(
        delai,
        client::connect(config, (hote.as_str(), port), VerifHote { empreinte: pin }),
    )
    .await
    .map_err(|_| execution(etape, "délai de connexion SSH dépassé"))?
    .map_err(|_| execution(etape, "connexion SSH ou vérification de clé d'hôte refusée"))?;
    let auth = tokio::time::timeout(
        delai,
        handle.authenticate_password(utilisateur, mot_de_passe),
    )
    .await
    .map_err(|_| execution(etape, "délai d'authentification SSH dépassé"))?
    .map_err(|_| execution(etape, "authentification SSH impossible"))?;
    if !auth.success() {
        return Err(execution(etape, "authentification SSH refusée"));
    }
    let canal = tokio::time::timeout(delai, handle.channel_open_session())
        .await
        .map_err(|_| execution(etape, "délai d'ouverture du canal SSH dépassé"))?
        .map_err(|_| execution(etape, "ouverture du canal SSH impossible"))?;
    tokio::time::timeout(delai, canal.request_pty(true, "xterm", 80, 24, 0, 0, &[]))
        .await
        .map_err(|_| execution(etape, "délai de demande de terminal SSH dépassé"))?
        .map_err(|_| execution(etape, "demande de terminal SSH refusée"))?;
    tokio::time::timeout(delai, canal.request_shell(true))
        .await
        .map_err(|_| execution(etape, "délai d'ouverture du shell SSH dépassé"))?
        .map_err(|_| execution(etape, "ouverture du shell SSH refusée"))?;
    let mut session = SessionCli {
        handle,
        canal,
        sortie: String::new(),
    };
    let accueil = lire_jusqua_invite(&mut session.canal, delai, None)
        .await
        .map_err(|_| attente(format!("étape « {} » : invite SSH absente", etape.nom)))?;
    let mut sortie = String::new();
    sortie.push_str(&moteur.masquer(&retirer_ansi(&accueil)));
    let invite = etape
        .attendu
        .as_ref()
        .and_then(|a| a.invite_finale.as_ref())
        .map(|v| moteur.resoudre(v, etape))
        .transpose()?;
    for ligne in lignes {
        let ligne = moteur.resoudre(ligne, etape)?;
        tokio::time::timeout(
            delai,
            session.canal.data_bytes(format!("{ligne}\r").into_bytes()),
        )
        .await
        .map_err(|_| execution(etape, "délai d'envoi SSH dépassé"))?
        .map_err(|_| execution(etape, "envoi de commande SSH impossible"))?;
        let reponse = lire_jusqua_invite(&mut session.canal, delai, invite.as_deref())
            .await
            .map_err(|_| {
                attente(format!(
                    "étape « {} » : invite CLI non reçue dans le délai",
                    etape.nom
                ))
            })?;
        sortie.push_str(&moteur.masquer(&retirer_echo(&retirer_ansi(&reponse), &ligne)));
    }
    if let Some(attendu) = &etape.attendu {
        let mut pos = 0;
        for fragment in &attendu.sortie_contient {
            let fragment = moteur.resoudre(fragment, etape)?;
            if let Some(i) = sortie[pos..].find(&fragment) {
                pos += i + fragment.len();
            } else {
                return Err(attente(format!(
                    "sortie CLI attendue absente : {}",
                    moteur.masquer(&fragment)
                )));
            }
        }
        if let Some(invite) = invite {
            let last = sortie.lines().last().unwrap_or("").trim();
            if normaliser_invite(last) != normaliser_invite(&invite) {
                return Err(attente(format!(
                    "invite finale attendue « {} »",
                    moteur.masquer(&invite)
                )));
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), session.fermer()).await;
    Ok(())
}

fn verifier_delai(etape: &Etape, delai: Duration) -> Result<(), Echec> {
    if tokio::time::Instant::now().checked_add(delai).is_none() {
        Err(execution(etape, "délai SSH trop grand pour l'horloge"))
    } else {
        Ok(())
    }
}

async fn connecter(
    moteur: &mut Moteur<'_>,
    etape: &Etape,
    cle: &(String, String),
    delai: Duration,
) -> Result<(), Echec> {
    let cible = match moteur.scenario.cibles.get(&cle.0) {
        Some(Cible::Ssh(c)) => c,
        Some(_) => {
            return Err(execution(
                etape,
                format!("cible « {} » : une cible SSH est requise", cle.0),
            ));
        }
        None => return Err(execution(etape, format!("cible « {} » inconnue", cle.0))),
    };
    let hote = moteur.resoudre(&cible.hote, etape)?;
    let utilisateur = moteur.resoudre(&cible.utilisateur, etape)?;
    let mot_de_passe = moteur.resoudre(&cible.mot_de_passe, etape)?;
    let empreinte = cible
        .empreinte
        .as_deref()
        .ok_or_else(|| execution(etape, "empreinte SSH absente"))?;
    let empreinte = moteur.resoudre(empreinte, etape)?;
    let port = moteur.nombre_u16(&cible.port, etape)?;
    let config = Arc::new(client::Config::default());
    let mut handle = tokio::time::timeout(
        Duration::from_secs(10),
        client::connect(config, (hote.as_str(), port), VerifHote { empreinte }),
    )
    .await
    .map_err(|_| execution(etape, "délai de connexion SSH dépassé"))?
    .map_err(|_| execution(etape, "connexion SSH ou vérification de clé d'hôte refusée"))?;
    let auth = tokio::time::timeout(
        Duration::from_secs(10),
        handle.authenticate_password(utilisateur, mot_de_passe),
    )
    .await
    .map_err(|_| execution(etape, "délai d'authentification SSH dépassé"))?
    .map_err(|_| execution(etape, "authentification SSH impossible"))?;
    if !auth.success() {
        return Err(execution(etape, "authentification SSH refusée"));
    }
    let canal = tokio::time::timeout(delai, handle.channel_open_session())
        .await
        .map_err(|_| execution(etape, "délai d'ouverture du canal SSH dépassé"))?
        .map_err(|_| execution(etape, "ouverture du canal SSH impossible"))?;
    tokio::time::timeout(delai, canal.request_pty(true, "xterm", 80, 24, 0, 0, &[]))
        .await
        .map_err(|_| execution(etape, "délai de demande de terminal SSH dépassé"))?
        .map_err(|_| execution(etape, "demande de terminal SSH refusée"))?;
    tokio::time::timeout(delai, canal.request_shell(true))
        .await
        .map_err(|_| execution(etape, "délai d'ouverture du shell SSH dépassé"))?
        .map_err(|_| execution(etape, "ouverture du shell SSH refusée"))?;
    let mut session = SessionCli {
        handle,
        canal,
        sortie: String::new(),
    };
    let accueil = lire_jusqua_invite(&mut session.canal, delai, None)
        .await
        .map_err(|_| attente(format!("étape « {} » : invite SSH absente", etape.nom)))?;
    session.sortie.push_str(&retirer_ansi(&accueil));
    moteur.sessions_ssh.insert(cle.clone(), session);
    Ok(())
}

async fn lire_jusqua_invite(
    canal: &mut russh::Channel<client::Msg>,
    delai: Duration,
    invite_exacte: Option<&str>,
) -> Result<String, ()> {
    tokio::time::timeout(delai, async {
        let mut octets_recus = 0usize;
        let mut reste_utf8 = Vec::new();
        let mut texte = String::new();
        loop {
            match canal.wait().await {
                Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                    if octets_recus.saturating_add(data.len()) > 1024 * 1024 {
                        return Err(());
                    }
                    octets_recus += data.len();
                    reste_utf8.extend_from_slice(&data);
                    decoder_utf8_incremental(&mut reste_utf8, &mut texte);
                    let (propre, complet) = retirer_ansi_incremental(&texte);
                    if !complet {
                        continue;
                    }
                    let derniere = propre.lines().last().unwrap_or("").trim();
                    if invite_reconnue(derniere, invite_exacte) {
                        if !reste_utf8.is_empty() {
                            texte.push('\u{fffd}');
                        }
                        return Ok(texte);
                    }
                }
                Some(ChannelMsg::Close | ChannelMsg::Eof) | None => return Err(()),
                Some(_) => {}
            }
        }
    })
    .await
    .map_err(|_| ())?
}

fn invite_reconnue(derniere: &str, exacte: Option<&str>) -> bool {
    let ligne = derniere.trim();
    if let Some(invite) = exacte {
        return normaliser_invite(ligne) == normaliser_invite(invite);
    }
    ligne == "Password:"
        || (ligne.ends_with('#') && !ligne.contains(['<', '>']))
        || (ligne.ends_with('>') && !ligne.contains('<'))
}

fn normaliser_invite(invite: &str) -> &str {
    let invite = invite.trim();
    invite
        .find('(')
        .filter(|i| *i > 0)
        .and_then(|i| {
            let suffixe = &invite[i..];
            (suffixe.ends_with('#') || suffixe.ends_with('>')).then_some(suffixe)
        })
        .unwrap_or(invite)
}

fn retirer_echo(sortie: &str, commande: &str) -> String {
    let Some((premiere, reste)) = sortie.split_once('\n') else {
        return if sortie.trim_end_matches('\r').trim() == commande {
            String::new()
        } else {
            sortie.to_owned()
        };
    };
    if premiere.trim_end_matches('\r').trim() == commande {
        reste.to_owned()
    } else {
        sortie.to_owned()
    }
}

fn decoder_utf8_incremental(reste: &mut Vec<u8>, texte: &mut String) {
    loop {
        match std::str::from_utf8(reste) {
            Ok(valide) => {
                texte.push_str(valide);
                reste.clear();
                return;
            }
            Err(erreur) => {
                let valide = erreur.valid_up_to();
                if valide > 0 {
                    if let Ok(prefixe) = std::str::from_utf8(&reste[..valide]) {
                        texte.push_str(prefixe);
                    }
                    reste.drain(..valide);
                }
                if let Some(longueur) = erreur.error_len() {
                    texte.push('\u{fffd}');
                    reste.drain(..longueur.min(reste.len()));
                } else {
                    return;
                }
            }
        }
    }
}

fn retirer_ansi(s: &str) -> String {
    retirer_ansi_incremental(s).0
}

fn retirer_ansi_incremental(s: &str) -> (String, bool) {
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == 0x1b {
            i += 1;
            if i < b.len() && b[i] == b'[' {
                i += 1;
                while i < b.len() && !(0x40..=0x7e).contains(&b[i]) {
                    i += 1;
                }
                if i == b.len() {
                    return (out, false);
                }
                i += 1;
            } else if i < b.len() && b[i] == b']' {
                i += 1;
                while i < b.len() && b[i] != 0x07 && !(b[i] == 0x1b && b.get(i + 1) == Some(&b'\\'))
                {
                    i += 1;
                }
                if i == b.len() {
                    return (out, false);
                }
                if b.get(i) == Some(&b'\x1b') {
                    i += 2;
                } else {
                    i += 1;
                }
            } else if i == b.len() {
                return (out, false);
            }
        } else {
            let start = i;
            while i < b.len() && b[i] != 0x1b {
                i += 1;
            }
            out.push_str(&String::from_utf8_lossy(&b[start..i]));
        }
    }
    (out, true)
}

#[cfg(test)]
mod tests {
    // exigence: BRIEF-TEST-4
    #[test]
    fn echo_de_commande_ne_compte_pas_comme_sortie() {
        assert_eq!(super::retirer_echo("show version\n", "show version"), "");
        assert_eq!(
            super::retirer_echo("show version\nVersion 1\n", "show version"),
            "Version 1\n"
        );
    }
    // exigence: BRIEF-TEST-4
    #[test]
    fn echo_avec_ansi_est_retire_apres_normalisation() {
        let reponse = "\u{1b}[32mshow version\u{1b}[0m\nVersion 1\n";
        assert_eq!(
            super::retirer_echo(&super::retirer_ansi(reponse), "show version"),
            "Version 1\n"
        );
    }
    // exigence: BRIEF-TEST-4
    #[test]
    fn invite_exacte_n_accepte_pas_le_repli_generique() {
        assert!(!super::invite_reconnue("R1#", Some("(config)#")));
        assert!(super::invite_reconnue("(config)#", Some("(config)#")));
    }
    // exigence: BRIEF-TEST-4
    #[test]
    fn invite_finale_compare_exactement_le_mode_attendu() {
        assert!(super::invite_reconnue("nos(config)#", Some("(config)#")));
        assert!(super::invite_reconnue("nos(config)#", Some("nos(config)#")));
        assert!(!super::invite_reconnue("nos(config)#", Some("(oper)#")));
        assert!(!super::invite_reconnue("nos#", Some("(config)#")));
    }
    // exigence: BRIEF-TEST-7
    #[test]
    fn utf8_coupe_est_conserve_dans_le_tampon() {
        let mut tampon = vec![0xC3];
        let mut texte = String::new();
        super::decoder_utf8_incremental(&mut tampon, &mut texte);
        assert_eq!(texte, "");
        tampon.push(0xA9);
        super::decoder_utf8_incremental(&mut tampon, &mut texte);
        assert_eq!(texte, "é");
        assert!(tampon.is_empty());
    }
    // exigence: BRIEF-TEST-7
    #[test]
    fn ansi_partiel_disparait_quand_le_buffer_est_complet() {
        let mut tampon = "\x1b[31".to_string();
        assert!(!super::retirer_ansi_incremental(&tampon).1);
        tampon.push_str("mrouge\x1b[0m");
        assert_eq!(
            super::retirer_ansi_incremental(&tampon),
            ("rouge".into(), true)
        );
    }
    // exigence: BRIEF-TEST-7
    #[test]
    fn retire_les_sequences_de_couleur() {
        assert_eq!(super::retirer_ansi("\x1b[31mrouge\x1b[0m"), "rouge");
    }
    // exigence: BRIEF-TEST-7
    #[test]
    fn garde_texte_sans_sequence() {
        assert_eq!(super::retirer_ansi("invite#"), "invite#");
    }
    // exigence: BRIEF-TEST-7
    #[test]
    fn seule_la_derniere_ligne_peut_etre_une_invite() {
        assert!(!super::invite_reconnue("<xml>", None));
        assert!(!super::invite_reconnue("router#\n<xml>", None));
        assert!(super::invite_reconnue("router#", None));
        assert!(super::invite_reconnue(
            "target-prompt",
            Some("target-prompt")
        ));
    }
}
