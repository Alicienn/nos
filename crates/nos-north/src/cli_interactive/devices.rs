//! Lignes de la CLI qui gèrent les équipements : `devices device <id> address|port|profile|identifiers`,
//! `no devices device <id>`, `devices device <id> ssh fetch-host-keys|sync-from|check-sync|compare-config`.
//!
//! Analyse pure, sans réseau : [`parse`] rend `None` si la ligne n'est pas de cette famille (elle suit
//! alors le chemin habituel de la session, par exemple `devices device r1 config ...`).
//!
//! Les identifiants sont des **noms** de variables d'environnement ; une valeur qui n'a pas la forme d'un
//! nom de variable est refusée **sans être répétée** (BRIEF-SEC-1) et la ligne n'entre pas dans
//! l'historique ([`line_sensitive`]).

use super::analysis::{ProposalKind, ModeCli, Proposal};
use crate::tls::{DeviceRequest, NorthDeviceRecord};
use nos_store::engine::DeviceId;

/// Une ligne reconnue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceLine {
    /// Un champ à mettre en attente jusqu'au `commit`.
    Field {
        /// Équipement.
        id: DeviceId,
        /// Le champ.
        field: DeviceField,
    },
    /// `no devices device <id>` : retrait en attente jusqu'au `commit`.
    Removal(DeviceId),
    /// Une action immédiate (clés d'hôte, sync-from, check-sync, compare-config).
    Action(DeviceRequest),
}

/// Un champ de la fiche.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceField {
    /// `address`.
    Address(String),
    /// `port`.
    Port(u16),
    /// `profile`.
    Profile(String),
    /// `identifiers <variable user> <variable word de password>`.
    Credentials(String, String),
}

/// Vrai si `name` est un nom de variable d'environnement : `[A-Za-z_][A-Za-z0-9_]*`, 64 caractères au plus.
pub fn valid_variable_name(name: &str) -> bool {
    let mut it = name.chars();
    matches!(it.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && it.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && name.len() <= 64
}

fn words(line: &str) -> Vec<&str> {
    line.split_whitespace().collect()
}

/// Propose les équipements, champs et actions de la famille `devices device`.
/// `None` signifie que la ligne doit être traitée par le compléteur habituel.
pub fn completer_equipements(
    line_before_cursor: &str,
    mode: ModeCli,
    names: &[DeviceId],
    permitted_writing: bool,
) -> Option<Vec<Proposal>> {
    let tokens = words(line_before_cursor);
    let start = usize::from(
        tokens
            .first()
            .is_some_and(|word| word.eq_ignore_ascii_case("no")),
    );
    if tokens.len() < start + 2
        || !tokens[start].eq_ignore_ascii_case("devices")
        || !tokens[start + 1].eq_ignore_ascii_case("device")
    {
        return None;
    }
    if start == 1 && mode != ModeCli::Configuration {
        return Some(Vec::new());
    }
    let termine_espace = line_before_cursor
        .chars()
        .last()
        .is_some_and(char::is_whitespace);
    let remains = &tokens[start + 2..];
    let complete = |words: &[&str], path_prefix: &str, kind| {
        words.iter()
            .filter(|word| word.starts_with(path_prefix))
            .map(|word| Proposal {
                text: (*word).to_owned(),
                help: None,
                kind,
            })
            .collect::<Vec<_>>()
    };
    if remains.is_empty() || (remains.len() == 1 && !termine_espace) {
        let path_prefix = if termine_espace {
            ""
        } else {
            remains.first().copied().unwrap_or("")
        };
        return Some(
            names.iter()
                .map(ToString::to_string)
                .filter(|name| name.starts_with(path_prefix))
                .map(|text| Proposal {
                    text,
                    help: None,
                    kind: ProposalKind::Node,
                })
                .collect(),
        );
    }
    let sequence = &remains[1..];
    if sequence.is_empty() || (sequence.len() == 1 && !termine_espace) {
        let path_prefix = if termine_espace {
            ""
        } else {
            sequence.first().copied().unwrap_or("")
        };
        let mut proposals = Vec::new();
        if mode == ModeCli::Configuration {
            if permitted_writing {
                proposals.extend(complete(
                    &["address", "port", "profil", "identifiants"],
                    path_prefix,
                    ProposalKind::Node,
                ));
            }
            proposals.extend(complete(&["config"], path_prefix, ProposalKind::Command));
        }
        let mut actions = vec!["check-sync", "compare-config"];
        if permitted_writing {
            actions.extend(["ssh", "sync-from"]);
        }
        proposals.extend(complete(&actions, path_prefix, ProposalKind::Command));
        return Some(proposals);
    }
    if sequence[0].eq_ignore_ascii_case("config") {
        return None;
    }
    if sequence[0].eq_ignore_ascii_case("ssh") {
        let path_prefix = sequence.get(1).copied().unwrap_or("");
        return Some(if permitted_writing {
            complete(&["fetch-host-keys"], path_prefix, ProposalKind::Command)
        } else {
            Vec::new()
        });
    }
    let reste_actions = sequence.len() == 1 && !termine_espace;
    if reste_actions {
        return Some(Vec::new());
    }
    Some(Vec::new())
}

/// Vrai pour une ligne `... identifiers ...` dont un argument n'a pas la forme d'un nom de variable :
/// elle peut contenir un secret et ne doit entrer ni dans l'historique ni dans une réponse.
pub fn line_sensitive(line: &str) -> bool {
    let m = words(line);
    let start = if m.first().is_some_and(|x| x.eq_ignore_ascii_case("no")) {
        1
    } else {
        0
    };
    m.len() > start + 3
        && m[start].eq_ignore_ascii_case("devices")
        && m[start + 1].eq_ignore_ascii_case("device")
        && m[start + 3].eq_ignore_ascii_case("identifiants")
        && m[start + 4..].iter().any(|a| !valid_variable_name(a))
}

fn id(text: &str) -> Result<DeviceId, String> {
    DeviceId::new(text).map_err(|_| {
        "nom d'équipement invalide (lettres, chiffres, « . », « _ » et « - » seulement)".to_owned()
    })
}

/// Analyse une ligne. `None` : pas une ligne de gestion d'équipement. `Some(Err(message))` : usage
/// incorrect ; le message ne répète jamais un argument d'`identifiers`.
///
/// ```
/// use nos_north::cli_interactive::devices::{parse, DeviceLine};
///
/// assert!(parse("devices device r1 config ex top").is_none());
/// assert!(matches!(parse("devices device r1 sync-from"), Some(Ok(DeviceLine::Action(_)))));
/// ```
pub fn parse(line: &str) -> Option<Result<DeviceLine, String>> {
    let m = words(line);
    let (removal, m) = match m.split_first() {
        Some((first, remains)) if first.eq_ignore_ascii_case("no") => (true, remains.to_vec()),
        _ => (false, m),
    };
    if m.len() < 3 || !m[0].eq_ignore_ascii_case("devices") || !m[1].eq_ignore_ascii_case("device")
    {
        return None;
    }
    let sequence = &m[3..];
    let word = sequence.first().map(|s| s.to_ascii_lowercase());
    if removal {
        if !sequence.is_empty() {
            // `no devices device r1 config ...` : chemin habituel.
            return None;
        }
        return Some(id(m[2]).map(DeviceLine::Removal));
    }
    let word = word?;
    let kind = match word.as_str() {
        "address" | "port" | "profil" | "identifiants" | "ssh" | "sync-from" | "check-sync"
        | "compare-config" => word.as_str(),
        _ => return None,
    };
    Some(parse_family(m[2], kind, &sequence[1..]))
}

fn parse_family(name: &str, kind: &str, args: &[&str]) -> Result<DeviceLine, String> {
    let ident = id(name)?;
    let usage = |form: &str| format!("usage : {form}");
    let field = |c| {
        Ok(DeviceLine::Field {
            id: ident.clone(),
            field: c,
        })
    };
    match kind {
        "address" => match args {
            [value] if !value.chars().any(|c| c.is_control() || c == '/') && value.len() <= 255 => {
                field(DeviceField::Address((*value).to_owned()))
            }
            _ => Err(usage("devices device <nom> address <adresse>")),
        },
        "port" => match args {
            [value] => match value.parse::<u16>() {
                Ok(p) if p != 0 => field(DeviceField::Port(p)),
                _ => Err("port invalide (1 à 65535)".to_owned()),
            },
            _ => Err(usage("devices device <nom> port <1-65535>")),
        },
        "profil" => match args {
            [value] if !value.is_empty() && value.len() <= 64 => {
                field(DeviceField::Profile((*value).to_owned()))
            }
            _ => Err(usage("devices device <nom> profil <profil>")),
        },
        "identifiants" => match args {
            [u, p] if valid_variable_name(u) && valid_variable_name(p) => {
                field(DeviceField::Credentials((*u).to_owned(), (*p).to_owned()))
            }
            [_, _] => Err(
                "identifiants : un nom de variable d'environnement est attendu (lettres, chiffres et « _ ») ; jamais le secret lui-même"
                    .to_owned(),
            ),
            _ => Err(usage(
                "devices device <nom> identifiants <VARIABLE_UTILISATEUR> <VARIABLE_MOT_DE_PASSE>",
            )),
        },
        "ssh" => match args {
            [a] if a.eq_ignore_ascii_case("fetch-host-keys") => Ok(DeviceLine::Action(
                DeviceRequest::RecoverHostKeys(ident),
            )),
            _ => Err(usage("devices device <nom> ssh fetch-host-keys")),
        },
        "sync-from" | "check-sync" | "compare-config" if !args.is_empty() => {
            Err(usage(&format!("devices device <nom> {kind}")))
        }
        "sync-from" => Ok(DeviceLine::Action(DeviceRequest::SyncFrom(ident))),
        "check-sync" => Ok(DeviceLine::Action(DeviceRequest::CheckSync(ident))),
        _ => Ok(DeviceLine::Action(DeviceRequest::CompareConfig(
            ident,
        ))),
    }
}

/// Changements en attente d'un `commit`, par équipement, dans l'ordre d'arrivée.
#[derive(Debug, Default, Clone)]
pub struct Waiting {
    elements: Vec<(DeviceId, Element)>,
}

#[derive(Debug, Clone)]
enum Element {
    Record(NorthDeviceRecord),
    Removal,
}

impl Waiting {
    /// Rien en attente.
    pub fn is_empty(&self) -> bool {
        self.elements.is_empty()
    }

    /// Abandonne tout.
    pub fn clear(&mut self) {
        self.elements.clear();
    }

    fn position(&self, id: &DeviceId) -> Option<usize> {
        self.elements.iter().position(|(i, _)| i == id)
    }

    /// Note un champ ; un retrait en attente pour le même équipement est remplacé.
    pub fn field(&mut self, id: DeviceId, field: DeviceField) {
        let pos = match self.position(&id) {
            Some(p) => p,
            None => {
                self.elements.push((
                    id.clone(),
                    Element::Record(NorthDeviceRecord {
                        id: id.clone(),
                        address: None,
                        port: None,
                        profile: None,
                        identifiers: None,
                    }),
                ));
                self.elements.len() - 1
            }
        };
        if matches!(self.elements[pos].1, Element::Removal) {
            self.elements[pos].1 = Element::Record(NorthDeviceRecord {
                id,
                address: None,
                port: None,
                profile: None,
                identifiers: None,
            });
        }
        if let Element::Record(f) = &mut self.elements[pos].1 {
            match field {
                DeviceField::Address(a) => f.address = Some(a),
                DeviceField::Port(p) => f.port = Some(p),
                DeviceField::Profile(p) => f.profile = Some(p),
                DeviceField::Credentials(u, m) => f.identifiers = Some((u, m)),
            }
        }
    }

    /// Note un retrait (remplace les champs en attente du même équipement).
    pub fn removal(&mut self, id: DeviceId) {
        match self.position(&id) {
            Some(p) => self.elements[p].1 = Element::Removal,
            None => self.elements.push((id, Element::Removal)),
        }
    }

    /// Les demandes dans l'ordre d'arrivée.
    pub fn requests(&self) -> Vec<DeviceRequest> {
        self.elements
            .iter()
            .map(|(id, e)| match e {
                Element::Record(f) => DeviceRequest::Declare(f.clone()),
                Element::Removal => DeviceRequest::Remove(id.clone()),
            })
            .collect()
    }

    /// Retire de l'attente les équipements dont la demande a réussi.
    pub fn remove_facts(&mut self, done: &[DeviceId]) {
        self.elements.retain(|(i, _)| !done.contains(i));
    }

    /// Texte de `commit dry-run` : une ligne par équipement, sans aucune valeur d'identifiant.
    pub fn preview(&self) -> String {
        let mut s = String::new();
        for (id, e) in &self.elements {
            match e {
                Element::Removal => s.push_str(&format!("devices device {id} : retrait\r\n")),
                Element::Record(f) => {
                    let mut parts = Vec::new();
                    if let Some(a) = &f.address {
                        parts.push(format!("address {a}"));
                    }
                    if let Some(p) = f.port {
                        parts.push(format!("port {p}"));
                    }
                    if let Some(p) = &f.profile {
                        parts.push(format!("profil {p}"));
                    }
                    if let Some((u, m)) = &f.identifiers {
                        parts.push(format!("identifiants {u} {m}"));
                    }
                    s.push_str(&format!("devices device {id} : {}\r\n", parts.join(", ")));
                }
            }
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equipment_completion_filters_names_and_hides_writes() {
        let Ok(id) = DeviceId::new("sros1") else {
            return;
        };
        let names = vec![id];
        let Some(proposals) =
            completer_equipements("devices device sr", ModeCli::Operational, &names, false)
        else {
            panic!("famille d'équipement reconnue");
        };
        assert_eq!(proposals[0].text, "sros1");
        let Some(proposals) = completer_equipements(
            "devices device sros1 ",
            ModeCli::Configuration,
            &names,
            false,
        ) else {
            panic!("famille d'équipement reconnue");
        };
        let texts = proposals
            .iter()
            .map(|p| p.text.as_str())
            .collect::<Vec<_>>();
        assert!(texts.contains(&"check-sync"));
        assert!(!texts.contains(&"sync-from"));
    }

    #[test]
    fn config_path_uses_the_regular_completer() {
        let Ok(id) = DeviceId::new("sros1") else {
            return;
        };
        assert!(
            completer_equipements(
                "devices device sros1 config ex",
                ModeCli::Configuration,
                &[id],
                true,
            )
            .is_none()
        );
    }

    #[test]
    fn parse_fields_and_actions() {
        assert!(matches!(
            parse("devices device r1 address 10.0.0.1"),
            Some(Ok(DeviceLine::Field { .. }))
        ));
        assert!(parse("show devices device r1 config").is_none());
        assert!(parse("no devices device r1 config ex").is_none());
        assert!(matches!(
            parse("no devices device r1"),
            Some(Ok(DeviceLine::Removal(_)))
        ));
        assert!(matches!(parse("devices device r1 port 0"), Some(Err(_))));
    }

    #[test]
    fn line_sensitive_only_if_argument_invalid() {
        assert!(line_sensitive("devices device r1 identifiants U hunter2!"));
        assert!(!line_sensitive("devices device r1 identifiants U P"));
        assert!(!line_sensitive("devices device r1 address x"));
    }

    #[test]
    fn waiting_merges_fields() {
        let Ok(r1) = DeviceId::new("r1") else {
            return;
        };
        let mut a = Waiting::default();
        a.field(r1.clone(), DeviceField::Port(830));
        a.field(r1.clone(), DeviceField::Address("h".into()));
        assert_eq!(a.requests().len(), 1);
        a.removal(r1);
        assert!(matches!(a.requests()[0], DeviceRequest::Remove(_)));
    }
}
