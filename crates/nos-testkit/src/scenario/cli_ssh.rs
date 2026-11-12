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
    let cle = (
        etape.cible.clone().unwrap_or_default(),
        etape.session.clone(),
    );
    if !moteur.sessions_ssh.contains_key(&cle) {
        connecter(moteur, etape, &cle).await?;
    }
    let delai = Duration::from_secs(delai_s.unwrap_or(30));
    let mut sortie_etape = String::new();
    for ligne in lignes {
        let ligne = moteur.resoudre(ligne, etape)?;
        let canal = {
            let session = moteur
                .sessions_ssh
                .get_mut(&cle)
                .ok_or_else(|| execution(etape, "session CLI disparue"))?;
            session
                .canal
                .data_bytes(format!("{ligne}\r").into_bytes())
                .await
                .map_err(|_| execution(etape, "envoi de commande SSH impossible"))?;
            &mut session.canal
        };
        let rep = lire_jusqua_invite(canal, delai).await.map_err(|_| {
            attente(format!(
                "étape « {} » : invite CLI non reçue dans le délai",
                etape.nom
            ))
        })?;
        let nettoyee = retirer_ansi(&rep);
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
            if !normalisee.trim_end().ends_with(&invite) {
                return Err(attente(format!(
                    "invite finale attendue « {invite} », obtenue « {} »",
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

async fn connecter(
    moteur: &mut Moteur<'_>,
    etape: &Etape,
    cle: &(String, String),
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
    let canal = handle
        .channel_open_session()
        .await
        .map_err(|_| execution(etape, "ouverture du canal SSH impossible"))?;
    canal
        .request_pty(true, "xterm", 80, 24, 0, 0, &[])
        .await
        .map_err(|_| execution(etape, "demande de terminal SSH refusée"))?;
    canal
        .request_shell(true)
        .await
        .map_err(|_| execution(etape, "ouverture du shell SSH refusée"))?;
    let mut session = SessionCli {
        handle,
        canal,
        sortie: String::new(),
    };
    let accueil = lire_jusqua_invite(&mut session.canal, Duration::from_secs(10))
        .await
        .map_err(|_| attente(format!("étape « {} » : invite SSH absente", etape.nom)))?;
    session.sortie.push_str(&retirer_ansi(&accueil));
    moteur.sessions_ssh.insert(cle.clone(), session);
    Ok(())
}

async fn lire_jusqua_invite(
    canal: &mut russh::Channel<client::Msg>,
    delai: Duration,
) -> Result<String, ()> {
    tokio::time::timeout(delai, async {
        let mut out = String::new();
        loop {
            match canal.wait().await {
                Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                    if out.len().saturating_add(data.len()) > 1024 * 1024 {
                        return Err(());
                    }
                    out.push_str(&String::from_utf8_lossy(&data));
                    let propre = retirer_ansi(&out);
                    let trim = propre.trim_end();
                    if trim.ends_with("Password:") || trim.ends_with("#") || trim.ends_with(">") {
                        return Ok(out);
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

fn retirer_ansi(s: &str) -> String {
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
                i = i.saturating_add(1);
            } else if i < b.len() && b[i] == b']' {
                i += 1;
                while i < b.len() && b[i] != 0x07 && !(b[i] == 0x1b && b.get(i + 1) == Some(&b'\\'))
                {
                    i += 1;
                }
                if b.get(i) == Some(&b'\x1b') {
                    i += 2;
                } else {
                    i = i.saturating_add(1);
                }
            }
        } else {
            let start = i;
            while i < b.len() && b[i] != 0x1b {
                i += 1;
            }
            out.push_str(&String::from_utf8_lossy(&b[start..i]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn retire_les_sequences_de_couleur() {
        assert_eq!(super::retirer_ansi("\x1b[31mrouge\x1b[0m"), "rouge");
    }
    #[test]
    fn garde_texte_sans_sequence() {
        assert_eq!(super::retirer_ansi("invite#"), "invite#");
    }
}
