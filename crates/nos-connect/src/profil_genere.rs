//! Generation of a first draft declarative profile from the NETCONF capabilities
//! and schemas announced by a device (WP834T skeleton, WP834 implementation).

use crate::errors::ConnectionError;
use crate::netconf_client::{Capabilities, DeviceSession};
use crate::schemas::{RemoteSchema, list_schemas};

/// Options provided to propose a device profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsGeneration {
    /// Profile name (`[a-z0-9][a-z0-9-]*`, 63 characters at most).
    pub name: String,
    /// Imposed vendor, or `None` to try to infer it from the capabilities.
    pub brand: Option<String>,
    /// Imposed model, or `None` (`a-complete_now`).
    pub model: Option<String>,
    /// Imposed family, or `None` (`a-complete_now`).
    pub family: Option<String>,
}

/// Generated YAML profile proposal and warnings for the profile's author.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilPropose {
    /// YAML content of the proposed profile, ready to be reviewed and completed.
    pub yaml: String,
    /// Warnings flagging fields to verify or complete.
    pub warnings: Vec<String>,
}

/// Maximum number of recognition patterns written into a proposal.
const MAX_RECOGNITION: usize = 3;

/// Placeholder written for the metadata the device cannot tell (`model`, `family`).
const TO_COMPLETE: &str = "a-completer";

/// Brand written when it cannot be deduced from the capabilities.
const UNKNOWN_BRAND: &str = "inconnue";

/// Value of `confirmed_commit.timeout_s` proposed when the device announces `:confirmed-commit`.
const CONFIRMED_TIMEOUT_S: u64 = 120;

fn invalid_profile(name: &str, field: &str, reason: impl Into<String>) -> ConnectionError {
    ConnectionError::InvalidProfile {
        path_or_name: name.to_owned(),
        line: None,
        field: Some(field.to_owned()),
        reason: reason.into(),
    }
}

/// Checks a profile name: `[a-z0-9][a-z0-9-]*`, 63 characters at most.
///
/// # Errors
///
/// Returns [`ConnectionError::InvalidProfile`] for any other name.
pub fn validate_profile_name(name: &str) -> Result<(), ConnectionError> {
    let bytes = name.as_bytes();
    let first_ok = bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let rest_ok = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
    if first_ok && rest_ok && bytes.len() <= 63 {
        Ok(())
    } else {
        Err(invalid_profile(
            "(profile name)",
            "name",
            "profile name must match [a-z0-9][a-z0-9-]* and hold 63 characters at most",
        ))
    }
}

/// Quotes a text as a YAML double-quoted scalar.
fn yaml_quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Escapes a text for an XML attribute value delimited by double quotes.
fn xml_attr_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

/// A module the device announces: its name (parameter `module=`) and its namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AnnouncedModule {
    name: String,
    namespace: String,
}

/// Recognition rule of a family of models, by namespace prefix and module-name prefix.
///
/// Only names and namespaces are written here: no text of any manufacturer.
struct FamilyRule {
    /// Brand written in the profile.
    brand: &'static str,
    /// A module belongs to the family when its namespace starts with this prefix...
    namespace_prefix: &'static str,
    /// ... or when its name starts with this prefix.
    module_prefix: &'static str,
    /// Module that carries the configuration of the whole device, when the family has one: the
    /// recognition and the departure modules then reduce to it.
    configuration_module: Option<&'static str>,
    /// Root container of the configuration of `configuration_module`, used for the read filter.
    configuration_root: Option<&'static str>,
    /// Family (`family:`) usually used with these models, only suggested in a warning.
    probable_family: Option<&'static str>,
}

/// Native models of a manufacturer: preferred over everything else.
const NATIVE_RULES: &[FamilyRule] = &[FamilyRule {
    brand: "nokia",
    namespace_prefix: "urn:nokia.com:sros:ns:yang:sr:",
    module_prefix: "nokia-",
    configuration_module: Some("nokia-conf"),
    configuration_root: Some("configure"),
    probable_family: Some("sros"),
}];

/// Neutral models: used only when the device announces no native or unknown-manufacturer model.
const NEUTRAL_RULES: &[FamilyRule] = &[FamilyRule {
    brand: "openconfig",
    namespace_prefix: "http://openconfig.net/yang/",
    module_prefix: "openconfig-",
    configuration_module: None,
    configuration_root: None,
    probable_family: None,
}];

impl FamilyRule {
    fn matches(&self, module: &AnnouncedModule) -> bool {
        module.namespace.starts_with(self.namespace_prefix)
            || module.name.starts_with(self.module_prefix)
    }
}

fn query_module(uri: &str) -> Option<String> {
    let (_, query) = uri.split_once('?')?;
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix("module="))
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

/// Modules announced by the device that are not standard (`urn:ietf:`), sorted, without duplicates.
fn announced_modules(capabilities: &Capabilities) -> Vec<AnnouncedModule> {
    let mut list: Vec<AnnouncedModule> = capabilities
        .announced_modules
        .iter()
        .filter(|uri| !uri.starts_with("urn:ietf:"))
        .filter_map(|uri| {
            let base = uri.split('?').next().unwrap_or(uri);
            if base.is_empty() {
                None
            } else {
                Some(AnnouncedModule {
                    name: query_module(uri).unwrap_or_default(),
                    namespace: base.to_owned(),
                })
            }
        })
        .collect();
    list.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
    list.dedup();
    list
}

/// What the capabilities say about the device.
struct Detected {
    /// Known family that matched, if any.
    rule: Option<&'static FamilyRule>,
    /// Namespaces to recognize (sorted, without duplicates, at most `MAX_RECOGNITION`).
    namespaces: Vec<String>,
    /// All the namespaces of the retained modules (used to pick the departure schemas).
    all_namespaces: Vec<String>,
    /// Names of the departure modules imposed by the family (empty: all the retained ones).
    departure_modules: Vec<String>,
    /// Warnings about the choice.
    warnings: Vec<String>,
}

fn distinct_namespaces(modules: &[&AnnouncedModule]) -> Vec<String> {
    let mut list: Vec<String> = modules.iter().map(|m| m.namespace.clone()).collect();
    list.sort();
    list.dedup();
    list
}

/// Picks the family of models to recognize: a native family first, then the models of an unknown
/// manufacturer, then a neutral family (OpenConfig).
fn detect(modules: &[AnnouncedModule], schemas: &[RemoteSchema]) -> Option<Detected> {
    for rule in NATIVE_RULES {
        let own: Vec<&AnnouncedModule> = modules.iter().filter(|m| rule.matches(m)).collect();
        if own.is_empty() {
            continue;
        }
        let all_namespaces = distinct_namespaces(&own);
        let mut namespaces = all_namespaces.clone();
        let mut departure_modules = Vec::new();
        if let Some(configuration) = rule.configuration_module {
            let carriers: Vec<&AnnouncedModule> = own
                .iter()
                .copied()
                .filter(|m| m.name == configuration)
                .collect();
            let has_schema = schemas
                .iter()
                .any(|s| s.is_yang() && s.identifier == configuration);
            if !carriers.is_empty() && has_schema {
                namespaces = distinct_namespaces(&carriers);
                departure_modules.push(configuration.to_owned());
            }
        }
        namespaces.truncate(MAX_RECOGNITION);
        return Some(Detected {
            rule: Some(rule),
            namespaces,
            all_namespaces,
            departure_modules,
            warnings: Vec::new(),
        });
    }
    let neutral: Vec<&AnnouncedModule> = modules
        .iter()
        .filter(|m| NEUTRAL_RULES.iter().any(|r| r.matches(m)))
        .collect();
    let others: Vec<&AnnouncedModule> = modules
        .iter()
        .filter(|m| !NEUTRAL_RULES.iter().any(|r| r.matches(m)))
        .collect();
    if !others.is_empty() {
        let all_namespaces = distinct_namespaces(&others);
        let mut namespaces = all_namespaces.clone();
        namespaces.truncate(MAX_RECOGNITION);
        let mut warnings = Vec::new();
        if !neutral.is_empty() {
            warnings.push(
                "OpenConfig modules are also announced: they are ignored, the profile follows the models of the device's own manufacturer"
                    .to_owned(),
            );
        }
        return Some(Detected {
            rule: None,
            namespaces,
            all_namespaces,
            departure_modules: Vec::new(),
            warnings,
        });
    }
    let rule = NEUTRAL_RULES
        .iter()
        .find(|r| neutral.iter().any(|m| r.matches(m)))?;
    let all_namespaces = distinct_namespaces(&neutral);
    let mut namespaces = all_namespaces.clone();
    namespaces.truncate(MAX_RECOGNITION);
    Some(Detected {
        rule: Some(rule),
        namespaces,
        all_namespaces,
        departure_modules: Vec::new(),
        warnings: Vec::new(),
    })
}

/// Deduces a brand from a namespace URI (`urn:nokia.com:...` gives `nokia`).
fn deduce_brand(namespace: &str) -> Option<String> {
    let rest = namespace
        .strip_prefix("urn:")
        .or_else(|| namespace.strip_prefix("https://"))
        .or_else(|| namespace.strip_prefix("http://"))?;
    let host = rest.split([':', '/']).next().unwrap_or("");
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    let label = labels.get(labels.len() - 2)?.to_ascii_lowercase();
    let clean: String = label
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
        .collect();
    if clean.is_empty() { None } else { Some(clean) }
}

/// Proposes a `profile.yaml` from the capabilities `<hello>` and the list of remote schemas.
///
/// The text is deterministic (everything is sorted) and holds no address, identifier or secret.
///
/// # Errors
///
/// - [`ConnectionError::InvalidProfile`]: invalid name, no vendor capability, or no vendor schema.
/// - [`ConnectionError::AbsentCapability`]: neither `:candidate` nor `:writable-running`, or
///   `ietf-netconf-monitoring` missing (no `get-schema`).
pub fn proposer_profil(
    capacites: &Capabilities,
    schemas: &[RemoteSchema],
    options: &OptionsGeneration,
) -> Result<ProfilPropose, ConnectionError> {
    validate_profile_name(&options.name)?;
    let datastore = if capacites.candidate {
        "candidate"
    } else if capacites.writable_running {
        "running"
    } else {
        return Err(ConnectionError::AbsentCapability {
            capability: "candidate or writable-running".to_owned(),
        });
    };
    if !capacites.monitoring {
        return Err(ConnectionError::AbsentCapability {
            capability: "ietf-netconf-monitoring".to_owned(),
        });
    }
    let modules = announced_modules(capacites);
    let Some(detected) = detect(&modules, schemas) else {
        return Err(invalid_profile(
            &options.name,
            "recognition",
            "the device announces no vendor module capability: a profile recognizing anything would be ambiguous",
        ));
    };
    let namespaces = &detected.namespaces;
    let first_namespace = namespaces.first().cloned().unwrap_or_default();
    let mut departure: Vec<&str> = schemas
        .iter()
        .filter(|s| s.is_yang() && detected.all_namespaces.contains(&s.namespace))
        .filter(|s| {
            detected.departure_modules.is_empty()
                || detected.departure_modules.contains(&s.identifier)
        })
        .map(|s| s.identifier.as_str())
        .collect();
    departure.sort_unstable();
    departure.dedup();
    if departure.is_empty() {
        return Err(invalid_profile(
            &options.name,
            "modules.departure",
            "no YANG schema of the device matches a vendor capability",
        ));
    }

    let mut warnings = detected.warnings.clone();
    let brand = match &options.brand {
        Some(b) => b.clone(),
        None => match detected.rule {
            Some(rule) => rule.brand.to_owned(),
            None => match deduce_brand(&first_namespace) {
                Some(b) => b,
                None => {
                    warnings.push(
                        "brand (marque) could not be deduced from the capabilities: replace `inconnue`"
                            .to_owned(),
                    );
                    UNKNOWN_BRAND.to_owned()
                }
            },
        },
    };
    let model = match &options.model {
        Some(m) => m.clone(),
        None => {
            warnings.push("model is not known: replace `a-completer` (to complete)".to_owned());
            TO_COMPLETE.to_owned()
        }
    };
    let family = match &options.family {
        Some(f) => f.clone(),
        None => {
            warnings.push(match detected.rule.and_then(|r| r.probable_family) {
                Some(f) => format!(
                    "family is not known: replace `a-completer` (to complete; `{f}` is the usual family for these models)"
                ),
                None => "family is not known: replace `a-completer` (to complete)".to_owned(),
            });
            TO_COMPLETE.to_owned()
        }
    };
    // Read filter: the root container of the configuration module when the family knows it,
    // a placeholder otherwise.
    let known_root = detected.rule.and_then(|r| {
        let module = r.configuration_module?;
        let root = r.configuration_root?;
        let namespace = modules.iter().find(|m| m.name == module)?.namespace.clone();
        Some((root, namespace))
    });
    match &known_root {
        Some((root, _)) => warnings.push(format!(
            "read_filters (filtre de lecture) reads the whole `{root}` tree: check it and narrow it down if needed"
        )),
        None => warnings.push(
            "read_filters (filtre de lecture) is a placeholder: complete it with the subtrees to read"
                .to_owned(),
        ),
    }

    let mut yaml = String::new();
    yaml.push_str("# Generated by NOS from the capabilities announced by a device.\n");
    yaml.push_str("# This is a first draft: it must be reviewed and completed before use.\n");
    yaml.push_str("# Fields to complete: model, family, read_filters.\n");
    yaml.push_str(&format!("name: {}\n", options.name));
    yaml.push_str(&format!("brand: {}\n", yaml_quote(&brand)));
    yaml.push_str(&format!("model: {}\n", yaml_quote(&model)));
    yaml.push_str(&format!("family: {}\n", yaml_quote(&family)));
    yaml.push_str("support_level: communautaire\n");
    yaml.push_str("recognition:\n");
    for n in namespaces {
        yaml.push_str(&format!("  - {}\n", yaml_quote(&format!("{n}*"))));
    }
    yaml.push_str("modules:\n  source: get-schema\n  departure:\n");
    for m in &departure {
        yaml.push_str(&format!("    - {}\n", yaml_quote(m)));
    }
    yaml.push_str(&format!("target_datastore: {datastore}\n"));
    yaml.push_str("acquire_lock: true\n");
    yaml.push_str(&format!("validate_before_commit: {}\n", capacites.validate));
    if datastore == "candidate" {
        yaml.push_str("write_strategy:\n  type: candidate-commit\n");
        if capacites.confirmed_commit {
            yaml.push_str(&format!(
                "  confirmed_commit:\n    timeout_s: {CONFIRMED_TIMEOUT_S}\n    persist: false\n"
            ));
        }
    } else {
        yaml.push_str("write_strategy:\n  type: running-direct\n");
    }
    let filter = match &known_root {
        Some((root, namespace)) => format!("<{root} xmlns=\"{}\"/>", xml_attr_escape(namespace)),
        None => format!(
            "<{TO_COMPLETE} xmlns=\"{}\"/>",
            xml_attr_escape(&first_namespace)
        ),
    };
    yaml.push_str(&format!(
        "read_filters:\n  - '{}'\n",
        filter.replace('\'', "''")
    ));
    Ok(ProfilPropose { yaml, warnings })
}

/// Queries an open NETCONF session (`ietf-netconf-monitoring`) and proposes a `profile.yaml`.
///
/// # Errors
///
/// Returns the errors of [`list_schemas`] and of [`proposer_profil`].
pub async fn generer_depuis_session<S: DeviceSession>(
    session: &mut S,
    options: &OptionsGeneration,
) -> Result<ProfilPropose, ConnectionError> {
    validate_profile_name(&options.name)?;
    let schemas = list_schemas(session).await?;
    proposer_profil(session.capabilities(), &schemas, options)
}
