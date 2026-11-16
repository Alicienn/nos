//! Tests d'acceptation (WP311T) : modèles `ncs` compatibles, vue d'inventaire et traduction de
//! chemins de `nos_compat::ncs_models` (contrat WP301, § 3).
//!
//! Aucun modèle `ncs` n'est dans le dépôt (`BRIEF-JUR-3`) : les vrais modèles viennent du dossier
//! donné par `NOS_MODELES_NCS`. Les tests qui en ont besoin commencent par
//! `NcsModelSource::from_environment()` ; variable absente, ils sortent tôt avec un message
//! (jamais d'attribut d'exclusion). Les fichiers de test fabriqués ici ne sont que des
//! coquilles à l'en-tête de provenance, écrites dans un dossier temporaire supprimé à la fin.
//!
//! Le modèle de service d'essai (`example-vpn`) est une chaîne de ce fichier : aucun `.yang` n'est versionné.
//!
//! Lectures du contrat que ces tests fixent :
//! - `Internal` porte le chemin donné, inchangé ;
//! - les contrôles de `project_inventory` se font ligne par ligne, dans l'ordre des lignes.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_compat::errors::CompatError;
use nos_compat::ncs_models::{
    PathTarget, PROVENANCE_HEADER, InventoryLine, NcsModelSource, project_inventory,
    translate_path,
};
use nos_data::tree::DataTree;
use nos_data::path::{DataPath, Step, Predicate};
use nos_data::errors::{ValidationKind, ValidationReport};
use nos_data::value::DataValue;
use nos_data::validation::{OptionsValidationComplete, validate_complete};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource, VersionYang};

/// Modèle de service d'essai : écrit pour ces tests, il imite seulement la forme d'un service.
const EXAMPLE_VPN: &str = r#"
module ex-vpn {
  yang-version 1.1;
  namespace "urn:nos:test:ex-vpn";
  prefix exv;
  import tailf-ncs { prefix ncs; }
  list vpn {
    key name;
    leaf name { type string; }
    uses ncs:service-data;
    ncs:servicepoint "ex-vpn-sp";
    leaf equipement { type leafref { path "/ncs:devices/ncs:device/ncs:name"; } }
    leaf mtu { type uint16; }
  }
}
"#;

/// Module sans rapport avec `ncs` (pour `ModelsAbsent`).
const EXAMPLE_OTHER: &str = r#"
module ex-autre {
  namespace "urn:nos:test:ex-autre";
  prefix exa;
  container c { leaf x { type string; } }
}
"#;

// ---------------------------------------------------------------------------------------
// Aides (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

fn succeeded<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

/// Source des vrais modèles `ncs` : `None` (avec un message) si `NOS_MODELES_NCS` est absente.
fn source() -> Option<NcsModelSource> {
    match NcsModelSource::from_environment() {
        Ok(Some(s)) => Some(s),
        Ok(None) => {
            eprintln!("ignoré : NOS_MODELES_NCS absente");
            None
        }
        Err(e) => panic!("NOS_MODELES_NCS refusée : {e:?}"),
    }
}

fn cur_path(text: &str) -> DataPath {
    succeeded(DataPath::parse(text), text)
}

/// Contexte `tailf-common` + `tailf-ncs` + `example-vpn`.
fn vpn_context(source: &NcsModelSource) -> Arc<YangContext> {
    let b = succeeded(
        source.add_to_builder(ContextBuilder::new()),
        "ajout des modèles ncs",
    );
    let b = succeeded(
        b.add_module_text(EXAMPLE_VPN, FormatSource::Yang),
        "module ex-vpn",
    );
    Arc::new(succeeded(b.compile(), "compilation avec ex-vpn"))
}

/// Contexte `tailf-common` + `tailf-ncs` seuls.
fn ncs_context(source: &NcsModelSource) -> Arc<YangContext> {
    let b = succeeded(
        source.add_to_builder(ContextBuilder::new()),
        "ajout des modèles ncs",
    );
    Arc::new(succeeded(b.compile(), "compilation des modèles ncs"))
}

fn line(name: &str, address: &str, port: u16) -> InventoryLine {
    InventoryLine {
        name: name.to_owned(),
        address: address.to_owned(),
        port,
        profile: "sros".to_owned(),
    }
}

fn three_lines() -> Vec<InventoryLine> {
    vec![
        line("r3", "192.0.2.3", 65535),
        line("r1", "192.0.2.1", 830),
        line("r2", "r2.exemple.test", 22),
    ]
}

/// Texte (forme canonique) de la valeur de la feuille désignée.
fn text_of(a: &DataTree, path: &str) -> Option<String> {
    a.obtain(&cur_path(path))
        .and_then(|v| v.value().map(DataValue::canonical_form))
}

/// Noms des équipements de la vue, dans l'ordre de l'arbre.
fn device_names(a: &DataTree) -> Vec<String> {
    let Some(devices) = a.obtain(&cur_path("/tailf-ncs:devices")) else {
        return Vec::new();
    };
    devices
        .children()
        .iter()
        .filter_map(|e| {
            e.child(&Step::simple(None, "name"))
                .and_then(|n| n.value().map(DataValue::canonical_form))
        })
        .collect()
}

fn options() -> OptionsValidationComplete {
    OptionsValidationComplete::default()
}

fn report_of(r: Result<(), ValidationReport>, what: &str) -> ValidationReport {
    match r {
        Err(r) => r,
        Ok(()) => panic!("{what} : validation acceptée à tort"),
    }
}

fn inventory_error(r: Result<DataTree, CompatError>) -> (String, String) {
    match r {
        Err(CompatError::InventoryInvalid { device, reason }) => (device, reason),
        Err(e) => panic!("autre erreur que InventaireInvalide : {e:?}"),
        Ok(_) => panic!("inventaire accepté à tort"),
    }
}

/// Dossier temporaire supprimé à la fin du test.
struct TempFolder(PathBuf);

impl TempFolder {
    fn new(label: &str) -> TempFolder {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nos-wp311t-{}-{}-{}",
            std::process::id(),
            label,
            N.fetch_add(1, Ordering::SeqCst)
        ));
        succeeded(fs::create_dir_all(&p), "dossier temporaire");
        TempFolder(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, name: &str, content: &[u8]) {
        succeeded(fs::write(self.0.join(name), content), name);
    }
}

impl Drop for TempFolder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Coquille de test : l'en-tête de provenance puis un module qui n'imite que la forme.
fn typo(name: &str) -> Vec<u8> {
    format!(
        "{PROVENANCE_HEADER}\n// Licence : essai\nmodule {name} {{ namespace \"urn:nos:test:{name}\"; prefix t; }}\n"
    )
    .into_bytes()
}

fn without_header(name: &str) -> Vec<u8> {
    format!("module {name} {{ namespace \"urn:nos:test:{name}\"; prefix t; }}\n").into_bytes()
}

fn missing_file(r: Result<NcsModelSource, CompatError>) -> PathBuf {
    match r {
        Err(CompatError::ModelMissing { file }) => file,
        other => panic!("ModeleIntrouvable attendu, obtenu {other:?}"),
    }
}

fn file_without_header(r: Result<NcsModelSource, CompatError>) -> PathBuf {
    match r {
        Err(CompatError::AbsentProvenanceHeader { file }) => file,
        other => panic!("EnteteProvenanceAbsent attendu, obtenu {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------
// Chargement des modèles et service d'essai
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-MODELE-04, BRIEF-JUR-2
#[test]
fn ncs_models_autonomous_loading() {
    let Some(source) = source() else {
        return;
    };
    let ctx = succeeded(
        succeeded(
            source.add_to_builder(ContextBuilder::new()),
            "ajout",
        )
        .compile(),
        "compilation autonome",
    );
    let modules = ctx.modules();
    let names: Vec<&str> = modules.iter().map(|m| m.name.as_str()).collect();
    let common = names.iter().position(|n| *n == "tailf-common");
    let ncs = names.iter().position(|n| *n == "tailf-ncs");
    assert!(common.is_some(), "tailf-common absent : {names:?}");
    assert!(ncs.is_some(), "tailf-ncs absent : {names:?}");
    assert!(
        common < ncs,
        "tailf-common doit précéder tailf-ncs : {names:?}"
    );
    let info = ctx.module("tailf-ncs");
    assert_eq!(info.as_ref().map(|m| m.path_prefix.as_str()), Some("ncs"));
    assert_eq!(
        info.as_ref().map(|m| m.namespace.as_str()),
        Some("http://tail-f.com/ns/ncs")
    );
    assert_eq!(info.as_ref().map(|m| m.version), Some(VersionYang::V1_1));
    assert_eq!(info.as_ref().map(|m| m.implemented), Some(true));
    let common = ctx.module("tailf-common");
    assert_eq!(common.as_ref().map(|m| m.path_prefix.as_str()), Some("tailf"));
    assert_eq!(common.as_ref().map(|m| m.implemented), Some(true));
}

// exigence: NSO-SERVICE-MODELE-03, NSO-SERVICE-MODELE-04
#[test]
fn service_yang_import_ncs() {
    let Some(source) = source() else {
        return;
    };
    let ctx = vpn_context(&source);
    let vpn = succeeded(ctx.node("/ex-vpn:vpn"), "noeud vpn");
    assert_eq!(vpn.service_point().as_deref(), Some("ex-vpn-sp"));
    let points = ctx.service_points();
    let seen_items: Vec<(String, String)> = points
        .iter()
        .map(|(p, n)| (p.clone(), n.schema_path()))
        .collect();
    assert_eq!(
        seen_items,
        vec![("ex-vpn-sp".to_owned(), "/ex-vpn:vpn".to_owned())]
    );
    assert!(ctx.module("ex-vpn").is_some_and(|m| m.implemented));
}

// exigence: NSO-SERVICE-MODELE-06
#[test]
fn service_leafref_to_devices() {
    let Some(source) = source() else {
        return;
    };
    let ctx = vpn_context(&source);
    let leaf = succeeded(ctx.node("/ex-vpn:vpn/equipement"), "feuille equipement");
    let Some(leaf_type) = leaf.leaf_type() else {
        panic!("equipement n'a pas de type de feuille");
    };
    assert_eq!(
        leaf_type.leafref_path().as_deref(),
        Some("/ncs:devices/ncs:device/ncs:name")
    );
    assert!(leaf_type.requires_instance());
    let target = leaf_type.leafref_target();
    assert_eq!(
        target.as_ref().map(|n| n.schema_path()).as_deref(),
        Some("/tailf-ncs:devices/device/name")
    );
}

// ---------------------------------------------------------------------------------------
// Vue d'inventaire
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-MODELE-06, BRIEF-PROD-7
#[test]
fn inventory_view_projection() {
    let Some(source) = source() else {
        return;
    };
    let ctx = ncs_context(&source);
    let a = succeeded(project_inventory(&ctx, &three_lines()), "projection");
    for (name, address, port) in [
        ("r1", "192.0.2.1", "830"),
        ("r2", "r2.exemple.test", "22"),
        ("r3", "192.0.2.3", "65535"),
    ] {
        let base = format!("/tailf-ncs:devices/device[name='{name}']");
        assert_eq!(text_of(&a, &format!("{base}/name")).as_deref(), Some(name));
        assert_eq!(
            text_of(&a, &format!("{base}/address")).as_deref(),
            Some(address)
        );
        assert_eq!(text_of(&a, &format!("{base}/port")).as_deref(), Some(port));
        assert!(
            a.obtain(&cur_path(&format!("{base}/device-type/netconf")))
                .is_some(),
            "device-type/netconf absent pour {name}"
        );
        // Le profil n'est pas projeté, pas de ned-id ni de config (N6).
        let entry = a.obtain(&cur_path(&base));
        let mut children: Vec<String> = entry
            .map(|e| e.children().iter().map(|c| c.name().to_owned()).collect())
            .unwrap_or_default();
        children.sort();
        assert_eq!(children, vec!["address", "device-type", "name", "port"]);
    }
}

// exigence: BRIEF-TEST-1
#[test]
fn inventory_view_sorted_by_name() {
    let Some(source) = source() else {
        return;
    };
    let ctx = ncs_context(&source);
    let lines = vec![
        line("r3", "192.0.2.3", 830),
        line("r1", "192.0.2.1", 830),
        line("r2", "192.0.2.2", 830),
    ];
    let a = succeeded(project_inventory(&ctx, &lines), "projection");
    assert_eq!(device_names(&a), vec!["r1", "r2", "r3"]);
    let b = succeeded(project_inventory(&ctx, &lines), "deuxième projection");
    assert!(a == b, "deux appels doivent rendre le même arbre");
    let mut sorted_entries = lines.clone();
    sorted_entries.sort_by(|x, y| x.name.cmp(&y.name));
    let c = succeeded(project_inventory(&ctx, &sorted_entries), "lignes triées");
    assert!(a == c, "l'ordre des lignes ne change pas l'arbre");
}

// exigence: NSO-SERVICE-MODELE-06
#[test]
fn inventory_view_valid_leafref() {
    let Some(source) = source() else {
        return;
    };
    let ctx = vpn_context(&source);
    let mut a = succeeded(project_inventory(&ctx, &three_lines()), "projection");
    succeeded(
        a.define_text(&cur_path("/ex-vpn:vpn[name='v1']/equipement"), "r1"),
        "equipement",
    );
    succeeded(
        a.define_text(&cur_path("/ex-vpn:vpn[name='v1']/mtu"), "1500"),
        "mtu",
    );
    assert!(validate_complete(&a, &options()).is_ok());
}

// exigence: NSO-SERVICE-MODELE-06
#[test]
fn inventory_view_invalid_leafref() {
    let Some(source) = source() else {
        return;
    };
    let ctx = vpn_context(&source);
    let mut a = succeeded(project_inventory(&ctx, &three_lines()), "projection");
    succeeded(
        a.define_text(&cur_path("/ex-vpn:vpn[name='v1']/equipement"), "r9"),
        "equipement",
    );
    let r = report_of(validate_complete(&a, &options()), "r9 absent de la vue");
    let found_entry = r.errors.iter().find(|e| {
        e.path.to_string() == "/ex-vpn:vpn[name='v1']/equipement"
            && e.kind
                == ValidationKind::InstanceRequired {
                    value: "r9".to_owned(),
                }
    });
    assert!(found_entry.is_some(), "InstanceRequise attendue : {r:?}");
}

// exigence: NSO-SERVICE-MODELE-06
#[test]
fn inventory_view_leafref_without_device() {
    let Some(source) = source() else {
        return;
    };
    let ctx = vpn_context(&source);
    let mut a = succeeded(project_inventory(&ctx, &[]), "vue vide");
    succeeded(
        a.define_text(&cur_path("/ex-vpn:vpn[name='v1']/equipement"), "r1"),
        "equipement",
    );
    let r = report_of(validate_complete(&a, &options()), "vue vide");
    assert!(
        r.errors
            .iter()
            .any(|e| matches!(e.kind, ValidationKind::InstanceRequired { .. })),
        "InstanceRequise attendue : {r:?}"
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn inventory_view_empty_list() {
    let Some(source) = source() else {
        return;
    };
    let ctx = ncs_context(&source);
    let a = succeeded(project_inventory(&ctx, &[]), "liste vide");
    assert!(a.is_empty());
    assert!(device_names(&a).is_empty());
}

// exigence: BRIEF-TEST-1
#[test]
fn inventory_view_invalid_lines() {
    let Some(source) = source() else {
        return;
    };
    let ctx = ncs_context(&source);

    let (device, reason) =
        inventory_error(project_inventory(&ctx, &[line("", "192.0.2.1", 830)]));
    assert_eq!(device, "");
    assert!(!reason.is_empty());

    let duplicate = [line("r1", "192.0.2.1", 830), line("r1", "192.0.2.2", 830)];
    let (device, reason) = inventory_error(project_inventory(&ctx, &duplicate));
    assert_eq!(device, "r1");
    assert!(!reason.is_empty());

    let (device, reason) =
        inventory_error(project_inventory(&ctx, &[line("r1", "192.0.2.1", 0)]));
    assert_eq!(device, "r1");
    assert!(!reason.is_empty());

    let (device, reason) =
        inventory_error(project_inventory(&ctx, &[line("r1", "", 830)]));
    assert_eq!(device, "r1");
    assert!(!reason.is_empty());
}

// exigence: BRIEF-TEST-1
#[test]
fn inventory_view_first_failure_in_order() {
    let Some(source) = source() else {
        return;
    };
    let ctx = ncs_context(&source);
    // Le port 0 de « a » (ligne 1) passe avant le nom vide de la ligne 2.
    let lines = [line("a", "192.0.2.1", 0), line("", "192.0.2.2", 830)];
    let (device, _) = inventory_error(project_inventory(&ctx, &lines));
    assert_eq!(device, "a");
    // Une ligne valide ne cache pas l'erreur de la suivante.
    let lines = [line("ok", "192.0.2.1", 830), line("", "192.0.2.2", 830)];
    let (device, _) = inventory_error(project_inventory(&ctx, &lines));
    assert_eq!(device, "");
}

// exigence: BRIEF-TEST-1
#[test]
fn inventory_view_names_and_port_limits() {
    let Some(source) = source() else {
        return;
    };
    let ctx = ncs_context(&source);
    let lines = vec![
        line("o'brien", "192.0.2.1", 65535),
        line("guillemet\"é", "192.0.2.2", 1),
    ];
    let a = succeeded(project_inventory(&ctx, &lines), "noms limites");
    for (name, port) in [("o'brien", "65535"), ("guillemet\"é", "1")] {
        let path = DataPath::from_steps(vec![
            Step::simple(Some("tailf-ncs"), "devices"),
            Step::new_value(
                Some("tailf-ncs"),
                "device",
                Predicate::Keys(vec![("name".to_owned(), name.to_owned())]),
            ),
            Step::simple(Some("tailf-ncs"), "port"),
        ]);
        assert_eq!(
            a.obtain(&path)
                .and_then(|v| v.value().map(DataValue::canonical_form))
                .as_deref(),
            Some(port),
            "équipement {name}"
        );
    }
}

// exigence: BRIEF-TEST-1
#[test]
fn inventory_view_absent_models() {
    let ctx = Arc::new(succeeded(
        succeeded(
            ContextBuilder::new().add_module_text(EXAMPLE_OTHER, FormatSource::Yang),
            "module autre",
        )
        .compile(),
        "compilation sans ncs",
    ));
    let r = project_inventory(&ctx, &[line("r1", "192.0.2.1", 830)]);
    assert!(
        matches!(r, Err(CompatError::ModelsAbsent)),
        "ModelesAbsents attendu"
    );
}

// ---------------------------------------------------------------------------------------
// Traduction de chemins
// ---------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_config_native() {
    let Some(_source) = source() else {
        return;
    };
    let c = cur_path("/ncs:devices/ncs:device[name='r1']/ncs:config/interfaces/interface[name='eth0']");
    assert_eq!(
        translate_path(&c),
        Ok(PathTarget::Device {
            device: "r1".to_owned(),
            native_path: "/interfaces/interface[name='eth0']".to_owned(),
        })
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_outside_config() {
    let Some(_source) = source() else {
        return;
    };
    let c = cur_path("/ncs:devices/ncs:device[name='r1']/ncs:address");
    assert_eq!(translate_path(&c), Ok(PathTarget::Internal(c.clone())));
}

// exigence: BRIEF-TEST-1
#[test]
fn translation_path_outside_devices() {
    let Some(_source) = source() else {
        return;
    };
    let c = cur_path("/ex-vpn:vpn[name='v1']/mtu");
    assert_eq!(translate_path(&c), Ok(PathTarget::Internal(c.clone())));
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_others_internal() {
    for text in [
        "/",
        "/ncs:devices",
        "/ncs:devices/ncs:device[name='r1']",
        "/ncs:devices/ncs:device/ncs:address",
        // même forme, mais un autre module que ncs (le premier pas d'un chemin a toujours un module)
        "/ex:devices/device[name='r1']/config/x",
    ] {
        let c = cur_path(text);
        assert_eq!(
            translate_path(&c),
            Ok(PathTarget::Internal(c.clone())),
            "{text}"
        );
    }
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_config_without_sequence() {
    let c = cur_path("/ncs:devices/ncs:device[name='r1']/ncs:config");
    assert_eq!(
        translate_path(&c),
        Ok(PathTarget::Device {
            device: "r1".to_owned(),
            native_path: "/".to_owned(),
        })
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_explicit_module_guard() {
    let c = cur_path("/ncs:devices/ncs:device[name='r1']/ncs:config/ex:interface[nom='eth0']");
    assert_eq!(
        translate_path(&c),
        Ok(PathTarget::Device {
            device: "r1".to_owned(),
            native_path: "/ex:interface[nom='eth0']".to_owned(),
        })
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_module_inherits_omitted() {
    // Un pas restant écrit avec ncs: ou tailf-ncs: perd son module ; les autres pas sont inchangés.
    for text in [
        "/ncs:devices/ncs:device[name='r1']/ncs:config/ncs:x/y",
        "/ncs:devices/ncs:device[name='r1']/ncs:config/tailf-ncs:x/y",
    ] {
        assert_eq!(
            translate_path(&cur_path(text)),
            Ok(PathTarget::Device {
                device: "r1".to_owned(),
                native_path: "/x/y".to_owned(),
            }),
            "{text}"
        );
    }
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_module_tailf_ncs_and_without_module() {
    // devices avec tailf-ncs, device et config sans module.
    let c = cur_path("/tailf-ncs:devices/device[name='r2']/config/ex:a/b[k='v']");
    assert_eq!(
        translate_path(&c),
        Ok(PathTarget::Device {
            device: "r2".to_owned(),
            native_path: "/ex:a/b[k='v']".to_owned(),
        })
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_name_with_apostrophe() {
    let c = cur_path("/ncs:devices/ncs:device[name=\"o'brien\"]/ncs:config/x[k=\"a'b\"]");
    assert_eq!(
        translate_path(&c),
        Ok(PathTarget::Device {
            device: "o'brien".to_owned(),
            native_path: "/x[k=\"a'b\"]".to_owned(),
        })
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn translation_path_config_without_valid_name() {
    for text in [
        "/ncs:devices/ncs:device/ncs:config/x",
        "/ncs:devices/ncs:device/ncs:config",
        "/ncs:devices/ncs:device[name='']/ncs:config/x",
        "/ncs:devices/ncs:device[.='r1']/ncs:config/x",
        "/ncs:devices/ncs:device[id='r1']/ncs:config/x",
    ] {
        let r = translate_path(&cur_path(text));
        assert!(
            matches!(&r, Err(CompatError::InvalidPath { reason, .. }) if !reason.is_empty()),
            "CheminInvalide attendu pour {text}, obtenu {r:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Provenance et dossier incomplet
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-JUR-2, BRIEF-JUR-3
#[test]
fn provenance_header_mandatory() {
    let Some(source) = source() else {
        return;
    };
    // Le dossier des vrais modèles passe la même vérification.
    assert_eq!(
        NcsModelSource::from_folder(source.folder()),
        Ok(source)
    );

    let d = TempFolder::new("sans-entete");
    d.write("tailf-common.yang", &without_header("tailf-common"));
    d.write("tailf-ncs.yang", &without_header("tailf-ncs"));
    let file = file_without_header(NcsModelSource::from_folder(d.path()));
    assert_eq!(file, d.path().join("tailf-common.yang"));

    // tailf-common est bon, tailf-ncs sans en-tête : c'est lui qui est nommé.
    d.write("tailf-common.yang", &typo("tailf-common"));
    let file = file_without_header(NcsModelSource::from_folder(d.path()));
    assert_eq!(file, d.path().join("tailf-ncs.yang"));

    // L'en-tête sur la deuxième ligne ne compte pas : seule la première ligne est lue.
    let mut shifted = b"// autre chose\n".to_vec();
    shifted.extend_from_slice(&typo("tailf-ncs"));
    d.write("tailf-ncs.yang", &shifted);
    let file = file_without_header(NcsModelSource::from_folder(d.path()));
    assert_eq!(file, d.path().join("tailf-ncs.yang"));

    // Un contenu qui n'est pas de l'UTF-8 n'a pas l'en-tête.
    d.write("tailf-ncs.yang", &[0xff, 0xfe, 0x00, 0x41, 0x0a, 0x42]);
    let file = file_without_header(NcsModelSource::from_folder(d.path()));
    assert_eq!(file, d.path().join("tailf-ncs.yang"));
}

// exigence: BRIEF-JUR-2, BRIEF-JUR-3
#[test]
fn provenance_comparison_tolerant() {
    let d = TempFolder::new("tolerant");
    // BOM initial, apostrophe typographique, espaces et retour chariot en fin de ligne.
    let mut bom = vec![0xef, 0xbb, 0xbf];
    bom.extend_from_slice(PROVENANCE_HEADER.replace('\'', "’").as_bytes());
    bom.extend_from_slice(
        b"  \r\nmodule tailf-common { namespace \"urn:nos:test:c\"; prefix t; }\r\n",
    );
    d.write("tailf-common.yang", &bom);
    d.write("tailf-ncs.yang", &typo("tailf-ncs"));
    let r = NcsModelSource::from_folder(d.path());
    assert_eq!(r.as_ref().map(|s| s.folder()), Ok(d.path()));
    // Une ligne qui ne fait que commencer comme l'en-tête n'est pas l'en-tête.
    let mut long = PROVENANCE_HEADER.as_bytes().to_vec();
    long.extend_from_slice(b" et autre chose\nmodule x {}\n");
    d.write("tailf-common.yang", &long);
    let file = file_without_header(NcsModelSource::from_folder(d.path()));
    assert_eq!(file, d.path().join("tailf-common.yang"));
}

// exigence: BRIEF-TEST-1
#[test]
fn folder_models_incomplete() {
    let Some(_source) = source() else {
        return;
    };
    let d = TempFolder::new("incomplet");
    d.write("tailf-ncs.yang", &typo("tailf-ncs"));
    let file = missing_file(NcsModelSource::from_folder(d.path()));
    assert_eq!(file, d.path().join("tailf-common.yang"));

    let e = TempFolder::new("incomplet-ncs");
    e.write("tailf-common.yang", &typo("tailf-common"));
    let file = missing_file(NcsModelSource::from_folder(e.path()));
    assert_eq!(file, e.path().join("tailf-ncs.yang"));
}

// exigence: BRIEF-TEST-1
#[test]
fn folder_models_absent_or_empty() {
    let d = TempFolder::new("absent");
    let absent = d.path().join("nexiste-pas");
    let file = missing_file(NcsModelSource::from_folder(&absent));
    assert_eq!(file, absent);

    // Un fichier vide compte comme manquant.
    d.write("tailf-common.yang", b"");
    d.write("tailf-ncs.yang", &typo("tailf-ncs"));
    let file = missing_file(NcsModelSource::from_folder(d.path()));
    assert_eq!(file, d.path().join("tailf-common.yang"));
}

// exigence: BRIEF-TEST-1
#[test]
fn folder_models_checked_in_order() {
    let d = TempFolder::new("ordre");
    // Existence des deux fichiers avant toute lecture d'en-tête.
    d.write("tailf-common.yang", &without_header("tailf-common"));
    let file = missing_file(NcsModelSource::from_folder(d.path()));
    assert_eq!(file, d.path().join("tailf-ncs.yang"));
    // Les deux fichiers présents et complets : accepté, dossier gardé tel que donné.
    d.write("tailf-common.yang", &typo("tailf-common"));
    d.write("tailf-ncs.yang", &typo("tailf-ncs"));
    let r = NcsModelSource::from_folder(d.path());
    assert_eq!(r.as_ref().map(|s| s.folder()), Ok(d.path()));
}
