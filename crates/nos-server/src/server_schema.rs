//! Schema served by the northbound listeners: the compatible `ncs` models, the YANG models of the
//! loaded service packages and the `nos-server` module.
//!
//! The J6 loader reads `src/yang/*.yang` of every package, but the schema that NETCONF and RESTCONF
//! serve (`hello`, `get-schema`, `netconf-state/schemas`) and that decodes an `edit-config` was
//! built without them: a service model was therefore unknown to its own node. This module compiles
//! them into that schema. A package whose models do not compile with the others is left out and
//! reported; it never stops the node.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use nos_compat::ncs_models::NcsModelSource;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

/// Text of the `nos-server` module that every NOS node serves.
const NOS_SERVER_MODULE: &str = "module nos-server { yang-version 1.1; namespace \"urn:nos:server\"; prefix ns; container system-state { config false; leaf status { type enumeration { enum running; } } leaf pending-confirmed-commits { type uint32; } } }";

/// The YANG files of one loaded package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageYang {
    /// Name of the package.
    pub package: String,
    /// Its `src/yang/*.yang` files, sorted by file name.
    pub files: Vec<PathBuf>,
}

/// The schema to serve and the packages whose models were left out of it.
pub struct ServerSchema {
    /// The compiled schema.
    pub schema: YangContext,
    /// `(package, reason)` of every package left out because its models do not compile.
    pub refused: Vec<(String, String)>,
    /// Names of the modules that the accepted packages add to the schema (the ones to announce).
    pub package_modules: Vec<String>,
}

fn compile(ncs: Option<&NcsModelSource>, files: &[PathBuf]) -> anyhow::Result<YangContext> {
    let mut builder = ContextBuilder::new();
    if let Some(source) = ncs {
        builder = source.clone().add_to_builder(builder)?;
    }
    for file in files {
        builder = builder
            .add_file(file)
            .with_context(|| format!("module YANG {}", file.display()))?;
    }
    Ok(builder
        .add_module_text(NOS_SERVER_MODULE, FormatSource::Yang)?
        .compile()?)
}

fn read_text(file: &Path) -> Option<String> {
    std::fs::read_to_string(file).ok()
}

/// Builds the served schema.
///
/// Input: the optional `ncs` models and the YANG files of the loaded packages, in loading order.
/// A file whose text is identical to one already taken (the same helper module shipped by two
/// packages) is taken once.
/// Output: the schema and the packages left out.
/// Errors: only the part without any package fails (the `ncs` models or the `nos-server` module).
///
/// ```
/// # fn main() -> anyhow::Result<()> {
/// let served = nos_server::server_schema::build(None, &[])?;
/// assert!(served.schema.module_ref("nos-server").is_some());
/// assert!(served.refused.is_empty());
/// # Ok(()) }
/// ```
pub fn build(
    ncs: Option<&NcsModelSource>,
    packages: &[PackageYang],
) -> anyhow::Result<ServerSchema> {
    let mut schema = compile(ncs, &[])?;
    let base: HashSet<String> = schema
        .modules_ref()
        .iter()
        .map(|module| module.name.clone())
        .collect();
    let mut accepted: Vec<PathBuf> = Vec::new();
    let mut texts: HashSet<String> = accepted.iter().filter_map(|f| read_text(f)).collect();
    let mut refused = Vec::new();
    for package in packages {
        if package.files.is_empty() {
            continue;
        }
        let mut candidate = accepted.clone();
        let mut new_texts = Vec::new();
        for file in &package.files {
            match read_text(file) {
                Some(text) if texts.contains(&text) || new_texts.contains(&text) => {}
                Some(text) => {
                    new_texts.push(text);
                    candidate.push(file.clone());
                }
                None => candidate.push(file.clone()),
            }
        }
        match compile(ncs, &candidate) {
            Ok(compiled) => {
                schema = compiled;
                accepted = candidate;
                texts.extend(new_texts);
            }
            Err(error) => refused.push((package.package.clone(), format!("{error:#}"))),
        }
    }
    let package_modules = schema
        .modules_ref()
        .iter()
        .filter(|module| module.implemented && !base.contains(&module.name))
        .map(|module| module.name.clone())
        .collect();
    Ok(ServerSchema {
        schema,
        refused,
        package_modules,
    })
}
