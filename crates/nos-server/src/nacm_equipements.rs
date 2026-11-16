//! Contrôle NACM des commandes de gestion des équipements.

use std::collections::BTreeMap;

use nos_north::errors::{NorthError, ErrorLabel, ErrorType};
use nos_north::nacm::{
    DecisionNacm, NacmRequest, NacmRuleList, NacmEngine, NacmRule, RulesInForce,
    SessionNacm, AccessType, NacmRuleType,
};
use nos_north::tls::{DeviceRequest, Identity};

/// Politique NACM appliquée aux commandes de gestion des équipements.
#[derive(Debug)]
pub struct NacmEquipements {
    engine: NacmEngine,
    groupes_utilisateur: BTreeMap<String, Vec<String>>,
}

impl NacmEquipements {
    /// Lit et valide la section `nacm:` de la configuration du serveur.
    pub fn from_yaml(value: &yaml_serde::Value) -> Result<NacmEquipements, NorthError> {
        let root = as_mapping(value, "nacm")?;
        validate_keys(
            root,
            &[
                "enable_nacm",
                "cmd_read_default",
                "cmd_exec_default",
                "groups",
                "rules",
            ],
        )?;
        let active = parse_bool(root.get("enable_nacm"), "enable_nacm", true)?;
        let reading_default = parse_decision(
            root.get("cmd_read_default"),
            "cmd_read_default",
            DecisionNacm::Permitted,
        )?;
        let exec_default = parse_decision(
            root.get("cmd_exec_default"),
            "cmd_exec_default",
            DecisionNacm::Permitted,
        )?;
        let mut groupes_utilisateur = BTreeMap::<String, Vec<String>>::new();
        if let Some(groups) = root.get("groups") {
            let groups = as_mapping(groups, "groups")?;
            for (key, users) in groups {
                let Some(nom_groupe) = key.as_str() else {
                    return Err(yaml_error("groups"));
                };
                let users = string_sequence(users, "groups")?;
                for user in users {
                    groupes_utilisateur
                        .entry(user)
                        .or_default()
                        .push(nom_groupe.to_owned());
                }
            }
        }
        let mut rules = Vec::new();
        if let Some(valeur_regles) = root.get("rules") {
            let Some(list) = valeur_regles.as_sequence() else {
                return Err(yaml_error("rules"));
            };
            for (index, valeur_regle) in list.iter().enumerate() {
                rules.push(parse_rule(valeur_regle, index)?);
            }
        }
        let mut groups = root
            .get("groups")
            .and_then(yaml_serde::Value::as_mapping)
            .map(|map| {
                map.keys()
                    .filter_map(yaml_serde::Value::as_str)
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if groups.iter().any(|group| group == "admins") {
            rules.push(NacmRule {
                name: "admins-all-equipment-commands".to_owned(),
                module: "nos-north".to_owned(),
                path: None,
                rpc: None,
                access: Vec::new(),
                all_access: true,
                groups: vec!["admins".to_owned()],
                command: Some(vec![
                    "devices".to_owned(),
                    "device".to_owned(),
                    "*".to_owned(),
                    "*".to_owned(),
                ]),
                decision: DecisionNacm::Permitted,
                rule_type: Some(NacmRuleType::ProtocolOperation),
            });
        }
        // Ce groupe rend aussi évaluables les règles sans `groups`, y compris sans groupe déclaré.
        groups.push("__nacm_all_users__".to_owned());
        let engine = NacmEngine::do_load(
            RulesInForce {
                generation: 1,
                active,
                operational_configuration: true,
                active_external_groups: false,
                exec_default,
                reading_default,
                default_write: DecisionNacm::Permitted,
                lists: vec![NacmRuleList {
                    groups,
                    rules,
                    users: Vec::new(),
                    external_groups: Vec::new(),
                }],
            },
            None,
        )
        .map_err(|_| yaml_error("rules"))?;
        Ok(NacmEquipements {
            engine,
            groupes_utilisateur,
        })
    }

    /// Renvoie les quatre jetons normalisés d'une commande d'équipement.
    pub fn tokens(request: &DeviceRequest) -> Vec<String> {
        let verbe = match request {
            DeviceRequest::Declare(_) => "declare",
            DeviceRequest::Remove(_) => "remove",
            DeviceRequest::RecoverHostKeys(_) => "fetch-host-keys",
            DeviceRequest::SyncFrom(_) => "sync-from",
            DeviceRequest::CheckSync(_) => "check-sync",
            DeviceRequest::CompareConfig(_) => "compare-config",
        };
        vec![
            "devices".to_owned(),
            "device".to_owned(),
            request.device().to_string(),
            verbe.to_owned(),
        ]
    }

    /// Autorise ou refuse l'opération avec un refus générique qui ne révèle aucune identité.
    pub fn authorize(
        &self,
        identity: &Identity,
        request: &DeviceRequest,
    ) -> Result<(), NorthError> {
        let tokens = Self::tokens(request);
        let groups = self
            .groupes_utilisateur
            .get(&identity.name)
            .cloned()
            .unwrap_or_default();
        let mut groupes_session = groups;
        groupes_session.push("__nacm_all_users__".to_owned());
        let session = SessionNacm::authenticated(identity.name.clone(), groupes_session);
        let access = match request.action() {
            nos_north::tls::AccessAction::Read => AccessType::Read,
            nos_north::tls::AccessAction::Write => AccessType::Exec,
            nos_north::tls::AccessAction::Execution => AccessType::Exec,
        };
        let request = NacmRequest {
            module: "nos-north".to_owned(),
            path_or_operation: tokens.join(" "),
            access,
            default_deny_all: false,
            command_tokenized: Some(tokens),
            rule_type: Some(NacmRuleType::ProtocolOperation),
            default_deny_write: false,
            close_session: false,
            protected_operation: false,
            module_announcement: true,
        };
        match self.engine.authorize_operation(&session, &request) {
            Ok(DecisionNacm::Permitted) => Ok(()),
            Ok(DecisionNacm::Refused) => Err(denied()),
            Err(_) => Err(denied()),
        }
    }
}

fn yaml_error(key: &str) -> NorthError {
    NorthError::Usage {
        message: format!("configuration NACM invalide près de la clé `{key}`"),
    }
}

fn as_mapping<'a>(
    value: &'a yaml_serde::Value,
    key: &str,
) -> Result<&'a yaml_serde::Mapping, NorthError> {
    value.as_mapping().ok_or_else(|| yaml_error(key))
}

fn validate_keys(mapping: &yaml_serde::Mapping, autorisees: &[&str]) -> Result<(), NorthError> {
    for key in mapping.keys() {
        let Some(name) = key.as_str() else {
            return Err(yaml_error("<clé non textuelle>"));
        };
        if !autorisees.contains(&name) {
            return Err(yaml_error(name));
        }
    }
    Ok(())
}

fn parse_bool(
    value: Option<&yaml_serde::Value>,
    key: &str,
    default_value: bool,
) -> Result<bool, NorthError> {
    match value {
        None => Ok(default_value),
        Some(value) => value.as_bool().ok_or_else(|| yaml_error(key)),
    }
}

fn parse_decision(
    value: Option<&yaml_serde::Value>,
    key: &str,
    default_value: DecisionNacm,
) -> Result<DecisionNacm, NorthError> {
    match value.and_then(yaml_serde::Value::as_str) {
        None if value.is_none() => Ok(default_value),
        Some("permit") => Ok(DecisionNacm::Permitted),
        Some("deny") => Ok(DecisionNacm::Refused),
        _ => Err(yaml_error(key)),
    }
}

fn string_sequence(value: &yaml_serde::Value, key: &str) -> Result<Vec<String>, NorthError> {
    let Some(sequence) = value.as_sequence() else {
        return Err(yaml_error(key));
    };
    sequence
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or_else(|| yaml_error(key)))
        .collect()
}

fn parse_rule(value: &yaml_serde::Value, index: usize) -> Result<NacmRule, NorthError> {
    let context_key = format!("rules[{index}]");
    let mapping = as_mapping(value, &context_key)?;
    validate_keys(mapping, &["name", "groups", "command", "access", "action"])?;
    let name = mapping
        .get("name")
        .and_then(yaml_serde::Value::as_str)
        .ok_or_else(|| yaml_error("name"))?
        .to_owned();
    let groups = match mapping.get("groups") {
        Some(v) => string_sequence(v, "groups")?,
        None => Vec::new(),
    };
    let command = string_sequence(
        mapping
            .get("command")
            .ok_or_else(|| yaml_error("command"))?,
        "command",
    )?;
    if command.is_empty() {
        return Err(yaml_error("command"));
    }
    let (access, all_access) = match mapping.get("access").and_then(yaml_serde::Value::as_str) {
        Some("read") => (vec![AccessType::Read], false),
        Some("exec") => (vec![AccessType::Exec], false),
        Some("*") => (Vec::new(), true),
        _ => return Err(yaml_error("access")),
    };
    let decision = match mapping.get("action").and_then(yaml_serde::Value::as_str) {
        Some("permit") => DecisionNacm::Permitted,
        Some("deny") => DecisionNacm::Refused,
        _ => return Err(yaml_error("action")),
    };
    Ok(NacmRule {
        name,
        module: "nos-north".to_owned(),
        path: None,
        rpc: None,
        access,
        all_access,
        groups,
        command: Some(command),
        decision,
        rule_type: Some(NacmRuleType::ProtocolOperation),
    })
}

fn denied() -> NorthError {
    NorthError::Protocol {
        error_type: ErrorType::Application,
        label: ErrorLabel::AccessDenied,
        path: None,
        message: "accès refusé".to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_north::tls::{Method, Listener};

    fn yaml(source: &str) -> yaml_serde::Value {
        yaml_serde::from_str(source).expect("valid test YAML")
    }

    fn identity(name: &str) -> Identity {
        Identity::new_value(
            name,
            Method::Password,
            std::net::IpAddr::from([127, 0, 0, 1]),
            Listener::Cli,
        )
    }

    fn sync_request(name: &str) -> DeviceRequest {
        DeviceRequest::SyncFrom(
            nos_store::engine::DeviceId::new(name).expect("valid id"),
        )
    }

    #[test]
    fn parses_and_applies_a_group_deny_rule() {
        let value = yaml(
            "enable_nacm: true\ncmd_exec_default: permit\ngroups: {lecteurs: [bob]}\nrules: [{name: bloque, groups: [lecteurs], command: [devices, device, '*', sync-from], access: exec, action: deny}]\n",
        );
        let Ok(nacm) = NacmEquipements::from_yaml(&value) else {
            panic!("politique valide");
        };
        assert!(
            nacm.authorize(&identity("bob"), &sync_request("r1"))
                .is_err()
        );
        assert!(
            nacm.authorize(&identity("alice"), &sync_request("r1"))
                .is_ok()
        );
    }

    #[test]
    fn rejects_unknown_key_without_copying_its_value() {
        let value = yaml("cmd_exec_default: permit\nsecret-config: valeur-confidentielle\n");
        let Err(error) = NacmEquipements::from_yaml(&value) else {
            panic!("clé inconnue acceptée");
        };
        let text = error.to_string();
        assert!(text.contains("secret-config"));
        assert!(!text.contains("valeur-confidentielle"));
    }

    #[test]
    fn maps_public_command_tokens() {
        let request = sync_request("sros1");
        assert_eq!(
            NacmEquipements::tokens(&request),
            ["devices", "device", "sros1", "sync-from"].map(str::to_owned)
        );
    }
}
