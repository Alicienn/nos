use std::sync::Arc;
use std::time::Duration;

use russh::ChannelMsg;
use russh::client::{self, Handler};
use russh::keys::{HashAlg, PublicKeyOrCertificate};

use super::{Action, Engine, Failure, Step, Target, execution, waiting};

struct HostVerify {
    fingerprint: String,
}

impl Handler for HostVerify {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let received_entry = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            PublicKeyOrCertificate::Certificate(c) => {
                c.public_key().fingerprint(HashAlg::Sha256).to_string()
            }
        };
        Ok(self.fingerprint.trim_end_matches('=') == received_entry.trim_end_matches('='))
    }
}

pub(super) struct SessionCli {
    handle: client::Handle<HostVerify>,
    channel: russh::Channel<client::Msg>,
    output: String,
}

impl SessionCli {
    pub(super) async fn close(self) {
        let _ = self.channel.eof().await;
        let _ = self.channel.close().await;
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "fin du scénario", "")
            .await;
    }
}

pub(super) async fn execute(engine: &mut Engine<'_>, step: &Step) -> Result<(), Failure> {
    let Action::CliSsh { lines, timeout_s } = &step.action else {
        return Err(execution(step, "action CLI SSH incohérente"));
    };
    let timeout = if let Some(s) = timeout_s {
        Duration::from_secs(*s)
    } else if let Some(s) = step.timeout_s.as_ref() {
        Duration::from_secs(engine.count_u64(s, step)?)
    } else {
        Duration::from_secs(30)
    };
    verify_timeout(step, timeout)?;
    let key = (
        step.target.clone().unwrap_or_default(),
        step.session.clone(),
    );
    if !engine.sessions_ssh.contains_key(&key) {
        connect(engine, step, &key, timeout).await?;
    }
    let mut step_output = String::new();
    for line in lines {
        let line = engine.resolve(line, step)?;
        let prompt_exact = step
            .expected
            .as_ref()
            .and_then(|a| a.prompt_final.as_ref())
            .map(|i| engine.resolve(i, step))
            .transpose()?;
        let channel = {
            let session = engine
                .sessions_ssh
                .get_mut(&key)
                .ok_or_else(|| execution(step, "session CLI disparue"))?;
            tokio::time::timeout(
                timeout,
                session.channel.data_bytes(format!("{line}\r").into_bytes()),
            )
            .await
            .map_err(|_| execution(step, "délai d'envoi SSH dépassé"))?
            .map_err(|_| execution(step, "envoi de commande SSH impossible"))?;
            &mut session.channel
        };
        let rep = read_up_to_prompt(channel, timeout, prompt_exact.as_deref())
            .await
            .map_err(|_| {
                waiting(format!(
                    "étape « {} » : invite CLI non reçue dans le délai",
                    step.name
                ))
            })?;
        let rep = remove_ansi(&rep);
        let cleaned_up = remove_echo(&rep, &line);
        let sure = engine.mask(&cleaned_up);
        step_output.push_str(&sure);
        if let Some(session) = engine.sessions_ssh.get_mut(&key) {
            session.output.push_str(&sure);
        }
    }
    let normalized_value = remove_ansi(&step_output);
    if let Some(expected) = &step.expected {
        let mut position = 0;
        for fragment in &expected.output_contains {
            let fragment = engine.resolve(fragment, step)?;
            if let Some(i) = normalized_value[position..].find(&fragment) {
                position += i + fragment.len();
            } else {
                return Err(waiting(format!(
                    "sortie CLI attendue absente ou dans le mauvais ordre : {}",
                    engine.mask(&fragment)
                )));
            }
        }
        if let Some(prompt) = &expected.prompt_final {
            let prompt = engine.resolve(prompt, step)?;
            if !normalized_value
                .lines()
                .last()
                .is_some_and(|l| normalize_prompt(l) == normalize_prompt(&prompt))
            {
                return Err(waiting(format!(
                    "invite finale attendue « {} », obtenue « {} »",
                    engine.mask(&prompt),
                    normalized_value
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
    if let Some(path) = &step.capture_sub {
        engine.write_capture(step, path, &engine.mask(&normalized_value))?;
    }
    Ok(())
}

pub(super) async fn execute_parallel(engine: &Engine<'_>, step: &Step) -> Result<(), Failure> {
    let Action::CliSsh { lines, timeout_s } = &step.action else {
        return Err(execution(step, "action CLI SSH parallèle incohérente"));
    };
    let timeout = if let Some(s) = timeout_s {
        Duration::from_secs(*s)
    } else if let Some(s) = step.timeout_s.as_ref() {
        Duration::from_secs(engine.count_u64(s, step)?)
    } else {
        Duration::from_secs(30)
    };
    verify_timeout(step, timeout)?;
    let name = step
        .target
        .as_deref()
        .ok_or_else(|| execution(step, "cible SSH absente"))?;
    let target = match engine.scenario.targets.get(name) {
        Some(Target::Ssh(c)) => c,
        _ => {
            return Err(execution(
                step,
                "cible SSH parallèle absente ou incompatible",
            ));
        }
    };
    let host = engine.resolve(&target.host, step)?;
    let user = engine.resolve(&target.user, step)?;
    let password = engine.resolve(&target.password, step)?;
    let pin = target
        .fingerprint
        .as_deref()
        .ok_or_else(|| execution(step, "empreinte SSH absente"))?;
    let pin = engine.resolve(pin, step)?;
    let port = engine.count_u16(&target.port, step)?;
    let config = Arc::new(client::Config::default());
    let mut handle = tokio::time::timeout(
        timeout,
        client::connect(
            config,
            (host.as_str(), port),
            HostVerify { fingerprint: pin },
        ),
    )
    .await
    .map_err(|_| execution(step, "délai de connexion SSH dépassé"))?
    .map_err(|_| execution(step, "connexion SSH ou vérification de clé d'hôte refusée"))?;
    let auth = tokio::time::timeout(timeout, handle.authenticate_password(user, password))
        .await
        .map_err(|_| execution(step, "délai d'authentification SSH dépassé"))?
        .map_err(|_| execution(step, "authentification SSH impossible"))?;
    if !auth.success() {
        return Err(execution(step, "authentification SSH refusée"));
    }
    let channel = tokio::time::timeout(timeout, handle.channel_open_session())
        .await
        .map_err(|_| execution(step, "délai d'ouverture du canal SSH dépassé"))?
        .map_err(|_| execution(step, "ouverture du canal SSH impossible"))?;
    tokio::time::timeout(
        timeout,
        channel.request_pty(true, "xterm", 80, 24, 0, 0, &[]),
    )
    .await
    .map_err(|_| execution(step, "délai de demande de terminal SSH dépassé"))?
    .map_err(|_| execution(step, "demande de terminal SSH refusée"))?;
    tokio::time::timeout(timeout, channel.request_shell(true))
        .await
        .map_err(|_| execution(step, "délai d'ouverture du shell SSH dépassé"))?
        .map_err(|_| execution(step, "ouverture du shell SSH refusée"))?;
    let mut session = SessionCli {
        handle,
        channel,
        output: String::new(),
    };
    let welcome = read_up_to_prompt(&mut session.channel, timeout, None)
        .await
        .map_err(|_| waiting(format!("étape « {} » : invite SSH absente", step.name)))?;
    let mut output = String::new();
    output.push_str(&engine.mask(&remove_ansi(&welcome)));
    let prompt = step
        .expected
        .as_ref()
        .and_then(|a| a.prompt_final.as_ref())
        .map(|v| engine.resolve(v, step))
        .transpose()?;
    for line in lines {
        let line = engine.resolve(line, step)?;
        tokio::time::timeout(
            timeout,
            session.channel.data_bytes(format!("{line}\r").into_bytes()),
        )
        .await
        .map_err(|_| execution(step, "délai d'envoi SSH dépassé"))?
        .map_err(|_| execution(step, "envoi de commande SSH impossible"))?;
        let response = read_up_to_prompt(&mut session.channel, timeout, prompt.as_deref())
            .await
            .map_err(|_| {
                waiting(format!(
                    "étape « {} » : invite CLI non reçue dans le délai",
                    step.name
                ))
            })?;
        output.push_str(&engine.mask(&remove_echo(&remove_ansi(&response), &line)));
    }
    if let Some(expected) = &step.expected {
        let mut pos = 0;
        for fragment in &expected.output_contains {
            let fragment = engine.resolve(fragment, step)?;
            if let Some(i) = output[pos..].find(&fragment) {
                pos += i + fragment.len();
            } else {
                return Err(waiting(format!(
                    "sortie CLI attendue absente : {}",
                    engine.mask(&fragment)
                )));
            }
        }
        if let Some(prompt) = prompt {
            let last = output.lines().last().unwrap_or("").trim();
            if normalize_prompt(last) != normalize_prompt(&prompt) {
                return Err(waiting(format!(
                    "invite finale attendue « {} »",
                    engine.mask(&prompt)
                )));
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), session.close()).await;
    Ok(())
}

fn verify_timeout(step: &Step, timeout: Duration) -> Result<(), Failure> {
    if tokio::time::Instant::now().checked_add(timeout).is_none() {
        Err(execution(step, "délai SSH trop grand pour l'horloge"))
    } else {
        Ok(())
    }
}

async fn connect(
    engine: &mut Engine<'_>,
    step: &Step,
    key: &(String, String),
    timeout: Duration,
) -> Result<(), Failure> {
    let target = match engine.scenario.targets.get(&key.0) {
        Some(Target::Ssh(c)) => c,
        Some(_) => {
            return Err(execution(
                step,
                format!("cible « {} » : une cible SSH est requise", key.0),
            ));
        }
        None => return Err(execution(step, format!("cible « {} » inconnue", key.0))),
    };
    let host = engine.resolve(&target.host, step)?;
    let user = engine.resolve(&target.user, step)?;
    let password = engine.resolve(&target.password, step)?;
    let fingerprint = target
        .fingerprint
        .as_deref()
        .ok_or_else(|| execution(step, "empreinte SSH absente"))?;
    let fingerprint = engine.resolve(fingerprint, step)?;
    let port = engine.count_u16(&target.port, step)?;
    let config = Arc::new(client::Config::default());
    let mut handle = tokio::time::timeout(
        Duration::from_secs(10),
        client::connect(config, (host.as_str(), port), HostVerify { fingerprint }),
    )
    .await
    .map_err(|_| execution(step, "délai de connexion SSH dépassé"))?
    .map_err(|_| execution(step, "connexion SSH ou vérification de clé d'hôte refusée"))?;
    let auth = tokio::time::timeout(
        Duration::from_secs(10),
        handle.authenticate_password(user, password),
    )
    .await
    .map_err(|_| execution(step, "délai d'authentification SSH dépassé"))?
    .map_err(|_| execution(step, "authentification SSH impossible"))?;
    if !auth.success() {
        return Err(execution(step, "authentification SSH refusée"));
    }
    let channel = tokio::time::timeout(timeout, handle.channel_open_session())
        .await
        .map_err(|_| execution(step, "délai d'ouverture du canal SSH dépassé"))?
        .map_err(|_| execution(step, "ouverture du canal SSH impossible"))?;
    tokio::time::timeout(
        timeout,
        channel.request_pty(true, "xterm", 80, 24, 0, 0, &[]),
    )
    .await
    .map_err(|_| execution(step, "délai de demande de terminal SSH dépassé"))?
    .map_err(|_| execution(step, "demande de terminal SSH refusée"))?;
    tokio::time::timeout(timeout, channel.request_shell(true))
        .await
        .map_err(|_| execution(step, "délai d'ouverture du shell SSH dépassé"))?
        .map_err(|_| execution(step, "ouverture du shell SSH refusée"))?;
    let mut session = SessionCli {
        handle,
        channel,
        output: String::new(),
    };
    let welcome = read_up_to_prompt(&mut session.channel, timeout, None)
        .await
        .map_err(|_| waiting(format!("étape « {} » : invite SSH absente", step.name)))?;
    session.output.push_str(&remove_ansi(&welcome));
    engine.sessions_ssh.insert(key.clone(), session);
    Ok(())
}

async fn read_up_to_prompt(
    channel: &mut russh::Channel<client::Msg>,
    timeout: Duration,
    prompt_exact: Option<&str>,
) -> Result<String, ()> {
    tokio::time::timeout(timeout, async {
        let mut received_bytes = 0usize;
        let mut remaining_utf8 = Vec::new();
        let mut text = String::new();
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                    if received_bytes.saturating_add(data.len()) > 1024 * 1024 {
                        return Err(());
                    }
                    received_bytes += data.len();
                    remaining_utf8.extend_from_slice(&data);
                    decoder_utf8_incremental(&mut remaining_utf8, &mut text);
                    let (own, complete) = remove_ansi_incremental(&text);
                    if !complete {
                        continue;
                    }
                    let latest = own.lines().last().unwrap_or("").trim();
                    if prompt_recognized(latest, prompt_exact) {
                        if !remaining_utf8.is_empty() {
                            text.push('\u{fffd}');
                        }
                        return Ok(text);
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

fn prompt_recognized(latest: &str, exact: Option<&str>) -> bool {
    let line = latest.trim();
    if let Some(prompt) = exact {
        return normalize_prompt(line) == normalize_prompt(prompt);
    }
    line == "Password:"
        || (line.ends_with('#') && !line.contains(['<', '>']))
        || (line.ends_with('>') && !line.contains('<'))
}

fn normalize_prompt(prompt: &str) -> &str {
    let prompt = prompt.trim();
    prompt
        .find('(')
        .filter(|i| *i > 0)
        .and_then(|i| {
            let suffix = &prompt[i..];
            (suffix.ends_with('#') || suffix.ends_with('>')).then_some(suffix)
        })
        .unwrap_or(prompt)
}

fn remove_echo(output: &str, command: &str) -> String {
    let Some((first_one, remains)) = output.split_once('\n') else {
        return if output.trim_end_matches('\r').trim() == command {
            String::new()
        } else {
            output.to_owned()
        };
    };
    if first_one.trim_end_matches('\r').trim() == command {
        remains.to_owned()
    } else {
        output.to_owned()
    }
}

fn decoder_utf8_incremental(remains: &mut Vec<u8>, text: &mut String) {
    loop {
        match std::str::from_utf8(remains) {
            Ok(valid) => {
                text.push_str(valid);
                remains.clear();
                return;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                if valid > 0 {
                    if let Ok(path_prefix) = std::str::from_utf8(&remains[..valid]) {
                        text.push_str(path_prefix);
                    }
                    remains.drain(..valid);
                }
                if let Some(length) = error.error_len() {
                    text.push('\u{fffd}');
                    remains.drain(..length.min(remains.len()));
                } else {
                    return;
                }
            }
        }
    }
}

fn remove_ansi(s: &str) -> String {
    remove_ansi_incremental(s).0
}

fn remove_ansi_incremental(s: &str) -> (String, bool) {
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
    fn echo_command_does_not_count_as_output() {
        assert_eq!(super::remove_echo("show version\n", "show version"), "");
        assert_eq!(
            super::remove_echo("show version\nVersion 1\n", "show version"),
            "Version 1\n"
        );
    }
    // exigence: BRIEF-TEST-4
    #[test]
    fn echo_with_ansi_is_removed_after_normalization() {
        let response = "\u{1b}[32mshow version\u{1b}[0m\nVersion 1\n";
        assert_eq!(
            super::remove_echo(&super::remove_ansi(response), "show version"),
            "Version 1\n"
        );
    }
    // exigence: BRIEF-TEST-4
    #[test]
    fn prompt_exact_rejects_generic_fallback() {
        assert!(!super::prompt_recognized("R1#", Some("(config)#")));
        assert!(super::prompt_recognized("(config)#", Some("(config)#")));
    }
    // exigence: BRIEF-TEST-4
    #[test]
    fn prompt_final_compares_exactly_expected_mode() {
        assert!(super::prompt_recognized("nos(config)#", Some("(config)#")));
        assert!(super::prompt_recognized(
            "nos(config)#",
            Some("nos(config)#")
        ));
        assert!(!super::prompt_recognized("nos(config)#", Some("(oper)#")));
        assert!(!super::prompt_recognized("nos#", Some("(config)#")));
    }
    // exigence: BRIEF-TEST-7
    #[test]
    fn utf8_cut_is_preserved_in_buffer() {
        let mut buffer = vec![0xC3];
        let mut text = String::new();
        super::decoder_utf8_incremental(&mut buffer, &mut text);
        assert_eq!(text, "");
        buffer.push(0xA9);
        super::decoder_utf8_incremental(&mut buffer, &mut text);
        assert_eq!(text, "é");
        assert!(buffer.is_empty());
    }
    // exigence: BRIEF-TEST-7
    #[test]
    fn ansi_partial_disappears_when_buffer_is_complete() {
        let mut buffer = "\x1b[31".to_string();
        assert!(!super::remove_ansi_incremental(&buffer).1);
        buffer.push_str("mrouge\x1b[0m");
        assert_eq!(
            super::remove_ansi_incremental(&buffer),
            ("rouge".into(), true)
        );
    }
    // exigence: BRIEF-TEST-7
    #[test]
    fn remove_color_sequences() {
        assert_eq!(super::remove_ansi("\x1b[31mrouge\x1b[0m"), "rouge");
    }
    // exigence: BRIEF-TEST-7
    #[test]
    fn guard_text_without_sequence() {
        assert_eq!(super::remove_ansi("invite#"), "invite#");
    }
    // exigence: BRIEF-TEST-7
    #[test]
    fn sole_last_line_may_be_prompt() {
        assert!(!super::prompt_recognized("<xml>", None));
        assert!(!super::prompt_recognized("router#\n<xml>", None));
        assert!(super::prompt_recognized("router#", None));
        assert!(super::prompt_recognized(
            "target-prompt",
            Some("target-prompt")
        ));
    }
}
