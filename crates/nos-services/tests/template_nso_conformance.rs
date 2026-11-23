//! compatibility target template engine conformance tests (`nos-services`):
//! Covers every point of the compatibility target template & XPath specification.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use nos_data::path::{DataPath, Predicate, Step};
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_services::cycle::{CycleEntry, CycleServices, OperationService};
use nos_services::errors::TemplateError;
use nos_services::memory::{DevicesState, IdInstance, ServiceMemory};
use nos_services::servicepoint::ServicePointRegistry;
use nos_services::template::evaluation::{
    DeviceEffect, Effects, PositionInsertion, SchemasProvider, TemplateContext, TemplateDebugEvent,
};
use nos_services::template::{CallbackType, Template, TemplateLoadingMode, TemplateOperation};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const TAILF_COMMON: &str = r#"
module tailf-common {
  yang-version 1.1;
  namespace "http://tail-f.com/yang/common";
  prefix tailf;
  extension opaque { argument value; }
  extension secondary-index { argument name; }
  extension index-leafs { argument value; }
}
"#;

const TAILF_NCS: &str = r#"
module tailf-ncs {
  yang-version 1.1;
  namespace "http://tail-f.com/ns/ncs";
  prefix ncs;
  import tailf-common { prefix tailf; }
  extension servicepoint { argument name; }
  container devices {
    list device {
      key name;
      leaf name { type string; }
      leaf address { type string; }
    }
  }
}
"#;

const SVC: &str = r#"
module conf-svc {
  yang-version 1.1;
  namespace "urn:test:conf-svc";
  prefix cs;
  import tailf-common { prefix tailf; }
  import tailf-ncs { prefix ncs; }

  list vpn {
    key name;
    ncs:servicepoint "vpn-sp" {
      tailf:opaque "opaque-from-sp";
    }
    leaf name { type string; }
    leaf device-ref {
      type leafref { path "/ncs:devices/ncs:device/ncs:name"; }
    }
    leaf mtu { type uint16; }
    leaf empty-str { type string; }
    leaf absent-leaf { type string; }
    leaf mode {
      type enumeration {
        enum slow { value 100; }
        enum fast { value 10; }
      }
    }
    leaf-list tag { type string; }
    leaf-list score { type uint16; }
    list ep {
      key id;
      tailf:secondary-index "by-prio" {
        tailf:index-leafs "prio id";
      }
      leaf id { type string; }
      leaf prio { type uint16; }
      leaf iface { type string; }
      leaf mtu { type uint16; }
    }
  }
}
"#;

const DEV: &str = r#"
module conf-dev {
  yang-version 1.1;
  namespace "urn:test:conf-dev";
  prefix cd;

  container sys {
    leaf hostname { type string; }
    leaf note { type string; }
  }
  container bfd {
    presence "bfd enabled";
    leaf interval { type uint16; }
    leaf mode { type string; }
  }
  list iface {
    key name;
    leaf name { type string; }
    leaf mtu { type uint16; }
    leaf desc { type string; }
    leaf flag { type empty; }
  }
  list rule {
    key name;
    ordered-by user;
    leaf name { type string; }
    leaf action { type string; }
  }
  list acl {
    key "group seq";
    ordered-by user;
    leaf group { type string; }
    leaf seq { type uint16; }
    leaf action { type string; }
  }
  leaf-list dns { type string; ordered-by user; }
}
"#;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what}: {e:?}"),
    }
}

fn compile(modules: &[&str]) -> Arc<YangContext> {
    let mut b = ContextBuilder::new();
    for m in modules {
        b = ok(b.add_module_text(m, FormatSource::Yang), "add module");
    }
    Arc::new(ok(b.compile(), "compile schema"))
}

fn view_schema() -> Arc<YangContext> {
    static S: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(S.get_or_init(|| compile(&[TAILF_COMMON, TAILF_NCS, SVC, DEV])))
}

fn dev_schema() -> Arc<YangContext> {
    static S: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(S.get_or_init(|| compile(&[DEV])))
}

struct NedPool {
    devices: BTreeMap<String, (Arc<YangContext>, Option<String>)>,
}

impl SchemasProvider for NedPool {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        self.devices.get(device).map(|(s, _)| Arc::clone(s))
    }
    fn profile(&self, device: &str) -> Option<String> {
        self.devices.get(device).map(|_| "test".to_owned())
    }
    fn devices(&self) -> Vec<String> {
        self.devices.keys().cloned().collect()
    }
    fn ned_id(&self, device: &str) -> Option<String> {
        self.devices.get(device).and_then(|(_, n)| n.clone())
    }
}

fn pool_with_neds(entries: &[(&str, Option<&str>)]) -> Arc<dyn SchemasProvider> {
    let mut devices = BTreeMap::new();
    for &(name, ned) in entries {
        devices.insert(name.to_owned(), (dev_schema(), ned.map(str::to_owned)));
    }
    Arc::new(NedPool { devices })
}

fn default_pool() -> Arc<dyn SchemasProvider> {
    pool_with_neds(&[("r1", None), ("r2", None)])
}

fn norm(tree: &DataTree, path: &str) -> DataPath {
    let parsed = ok(DataPath::parse(path), path);
    ok(parsed.resolve(tree.schema()), path).0
}

fn set(tree: &mut DataTree, path: &str, val: &str) {
    let p = norm(tree, path);
    ok(tree.define_text(&p, val), path);
}

fn build_view(params: &[(&str, &str)]) -> DataTree {
    let mut tree = DataTree::new(view_schema());
    set(
        &mut tree,
        "/tailf-ncs:devices/device[name='r1']/address",
        "10.0.0.1",
    );
    set(
        &mut tree,
        "/tailf-ncs:devices/device[name='r2']/address",
        "10.0.0.2",
    );
    let s1 = "/conf-svc:vpn[name='v1']";
    ok(tree.create(&norm(&tree, s1)), "create v1");
    for &(p, v) in params {
        let full = if p.starts_with("/tailf-") || p.starts_with("/conf-") {
            p.to_owned()
        } else {
            format!("{s1}{p}")
        };
        set(&mut tree, &full, v);
    }
    tree
}

fn v1_path(tree: &DataTree) -> DataPath {
    norm(tree, "/conf-svc:vpn[name='v1']")
}

fn wrap_r1(body: &str) -> String {
    format!(
        r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" xmlns:ncs="http://tail-f.com/ns/ncs" xmlns:cs="urn:test:conf-svc" xmlns:cd="urn:test:conf-dev">
<devices xmlns="http://tail-f.com/ns/ncs">
  <device>
    <name>r1</name>
    <config>
      {body}
    </config>
  </device>
</devices>
</config-template>"#
    )
}

fn summarize(effects: &Effects) -> Vec<String> {
    effects
        .effects()
        .iter()
        .map(|e: &DeviceEffect| {
            let val = e
                .value
                .as_ref()
                .map(|v| format!(" = {}", v.canonical_form()))
                .unwrap_or_default();
            let ins = e
                .insertion
                .as_ref()
                .map(|p| match p {
                    PositionInsertion::First => " @first".to_owned(),
                    PositionInsertion::Last => " @last".to_owned(),
                    PositionInsertion::Before(s) => format!(" @before {}", step_str(s)),
                    PositionInsertion::After(s) => format!(" @after {}", step_str(s)),
                })
                .unwrap_or_default();
            format!("{} {:?} {}{val}{ins}", e.device, e.operation, e.path)
        })
        .collect()
}

fn step_str(s: &Step) -> String {
    match &s.predicate {
        Predicate::NoneValue => s.name.clone(),
        Predicate::DataValue(v) => format!("{}[.='{v}']", s.name),
        Predicate::Keys(ks) => {
            let p: String = ks.iter().map(|(k, v)| format!("[{k}='{v}']")).collect();
            format!("{}{p}", s.name)
        }
    }
}

#[test]
fn root_attributes_componenttype_state_and_loading_mode() {
    // Nano service template: componenttype + state accepted.
    let nano = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0"
        servicepoint="nano-sp"
        componenttype="ncs:self"
        state="ncs:ready"
        template-loading-mode="relaxed"/>"#;
    let t = Template::parse("nano", nano).expect("nano template parses");
    assert_eq!(t.servicepoint(), Some("nano-sp"));
    assert_eq!(t.componenttype(), Some("ncs:self"));
    assert_eq!(t.state(), Some("ncs:ready"));
    assert_eq!(t.loading_mode(), TemplateLoadingMode::Relaxed);
    assert_eq!(t.callback_type(), CallbackType::Create);

    // Invalid template-loading-mode rejected.
    let bad = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" template-loading-mode="loose"/>"#;
    assert!(matches!(
        Template::parse("bad", bad),
        Err(TemplateError::InvalidAttribute { name, .. }) if name == "template-loading-mode"
    ));

    // Relaxed loading mode ignores unknown namespaces instead of failing statically.
    let relaxed_xml = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" template-loading-mode="relaxed">
      <devices xmlns="http://tail-f.com/ns/ncs">
        <device>
          <name>r1</name>
          <config>
            <alien xmlns="urn:test:unknown-ned"><x>1</x></alien>
            <sys xmlns="urn:test:conf-dev"><hostname>ok</hostname></sys>
          </config>
        </device>
      </devices>
    </config-template>"#;
    let t = Template::parse("relaxed", relaxed_xml).expect("relaxed parse");
    let tree = build_view(&[]);
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool()).with_trace(true);
    let effects = t.apply(&ctx).expect("relaxed apply succeeds");
    assert_eq!(
        summarize(&effects),
        vec!["r1 Merge /conf-dev:sys/hostname = ok"]
    );
    assert!(effects.debug_trace().iter().any(|ev| matches!(
        ev,
        TemplateDebugEvent::ElementSkipped { element, reason, .. }
            if element == "alien" && reason.contains("urn:test:unknown-ned")
    )));
}

#[test]
fn tags_skipped_leaf_does_not_leak_operation_mode_and_config_tags_propagate() {
    // Regression test: an empty leaf with tags="create" must NOT leak its child mode to siblings.
    let xml = wrap_r1(
        r#"<sys xmlns="urn:test:conf-dev" tags="nocreate">
             <hostname tags="merge">{/absent-leaf}</hostname>
             <note>after</note>
           </sys>"#,
    );
    let t = Template::parse("leak", &xml).expect("parse");
    let tree = build_view(&[]);
    let mut cfg = DataTree::new(dev_schema());
    set(&mut cfg, "/conf-dev:sys/hostname", "existing");
    let configs: DevicesState = BTreeMap::from([("r1".to_owned(), cfg)]);
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool()).with_configs(&configs);
    let effects = t.apply(&ctx).expect("apply");
    // `note` does not exist in config and inherits `nocreate` from `sys` (NOT `merge` leaked by skipped `hostname`).
    assert!(
        effects.is_empty(),
        "expected no effects, got {:?}",
        summarize(&effects)
    );

    // `<config child-tags="nocreate">` propagates to children.
    let cfg_tags = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
      <devices xmlns="http://tail-f.com/ns/ncs">
        <device>
          <name>r1</name>
          <config child-tags="nocreate">
            <sys xmlns="urn:test:conf-dev"><hostname>updated</hostname><note>new</note></sys>
          </config>
        </device>
      </devices>
    </config-template>"#;
    let t2 = Template::parse("cfg-tags", cfg_tags).expect("parse");
    let effects2 = t2.apply(&ctx).expect("apply");
    assert_eq!(
        summarize(&effects2),
        vec!["r1 WithoutCreation /conf-dev:sys/hostname = updated"]
    );
}

#[test]
fn ordered_by_user_empty_guard_and_multikey_value() {
    let mut cfg = DataTree::new(dev_schema());
    cfg.create(&norm(&cfg, "/conf-dev:rule[name='a']")).unwrap();
    cfg.create(&norm(&cfg, "/conf-dev:rule[name='b']")).unwrap();
    cfg.create(&norm(&cfg, "/conf-dev:acl[group='g1'][seq='10']"))
        .unwrap();
    cfg.create(&norm(&cfg, "/conf-dev:acl[group='g1'][seq='20']"))
        .unwrap();
    let configs: DevicesState = BTreeMap::from([("r1".to_owned(), cfg)]);
    let tree = build_view(&[]);

    // Empty guard (absent XPath node-set) => constraint NOT satisfied => entry IS moved.
    let xml = wrap_r1(
        r#"<rule xmlns="urn:test:conf-dev" insert="first" guard="{/absent-leaf}"><name>a</name></rule>"#,
    );
    let t = Template::parse("empty-guard", &xml).expect("parse");
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool()).with_configs(&configs);
    let effects = t.apply(&ctx).expect("apply");
    assert_eq!(
        summarize(&effects),
        vec!["r1 Merge /conf-dev:rule[name='a'] @first"]
    );

    // Multi-key list with space-separated `value="g1 20"` and `guard="g1 10"`.
    let xml2 = wrap_r1(
        r#"<acl xmlns="urn:test:conf-dev" insert="before" value="g1 20" guard="g1 10">
             <group>g1</group>
             <seq>15</seq>
           </acl>"#,
    );
    let t2 = Template::parse("multikey", &xml2).expect("parse");
    let effects2 = t2.apply(&ctx).expect("apply");
    assert_eq!(
        summarize(&effects2),
        vec!["r1 Merge /conf-dev:acl[group='g1'][seq='15'] @before acl[group='g1'][seq='20']"]
    );
}

#[test]
fn set_mixed_text_concatenates_nodeset_and_for_preserves_outer_var() {
    let tree = build_view(&[("/tag[.='a']", "a"), ("/tag[.='b']", "b")]);
    let xml = wrap_r1(
        r#"<?set joined = pre-{/tag}-post?>
           <?set counter = 0?>
           <?for ; {$counter < 3}; counter={$counter + 1}?>
             <dns xmlns="urn:test:conf-dev">d{$counter}</dns>
           <?end?>
           <sys xmlns="urn:test:conf-dev">
             <hostname>{$joined}</hostname>
             <note>final={$counter}</note>
           </sys>"#,
    );
    let t = Template::parse("set-for", &xml).expect("parse");
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool());
    let effects = t.apply(&ctx).expect("apply");
    assert_eq!(
        summarize(&effects),
        vec![
            "r1 Merge /conf-dev:dns[.='d0'] = d0",
            "r1 Merge /conf-dev:dns[.='d1'] = d1",
            "r1 Merge /conf-dev:dns[.='d2'] = d2",
            "r1 Merge /conf-dev:sys/hostname = pre-ab-post",
            "r1 Merge /conf-dev:sys/note = final=3",
        ]
    );
}

#[test]
fn foreach_over_leaf_list_exposes_value_as_dot() {
    let tree = build_view(&[("/tag[.='x']", "x"), ("/tag[.='y']", "y")]);
    let xml = wrap_r1(
        r#"<?foreach {/tag}?>
             <dns xmlns="urn:test:conf-dev">v-{.}</dns>
           <?end?>"#,
    );
    let t = Template::parse("foreach-ll", &xml).expect("parse");
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool());
    let effects = t.apply(&ctx).expect("apply");
    assert_eq!(
        summarize(&effects),
        vec![
            "r1 Merge /conf-dev:dns[.='v-x'] = v-x",
            "r1 Merge /conf-dev:dns[.='v-y'] = v-y",
        ]
    );
}

#[test]
fn package_wide_macros_visible_across_templates_regardless_of_order() {
    // Template "a" (alphabetically first) expands a macro defined in template "z" (last).
    let tpl_a = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
      <devices xmlns="http://tail-f.com/ns/ncs">
        <device>
          <name>r1</name>
          <config>
            <?expand MK_HOST h='router-1'?>
            <?expand MK_HOST?>
          </config>
        </device>
      </devices>
    </config-template>"#;
    let tpl_z = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
      <?macro MK_HOST h='default-host'?>
        <dns xmlns="urn:test:conf-dev">$h</dns>
      <?endmacro?>
    </config-template>"#;

    let templates = Template::parse_package(&[("a", tpl_a), ("z", tpl_z)])
        .expect("package-wide macros resolve across files");
    assert_eq!(templates.len(), 2);
    assert!(templates[0].definitions_macros().is_empty());
    assert_eq!(templates[1].definitions_macros().len(), 1);

    let tree = build_view(&[]);
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool());
    let effects = templates[0].apply(&ctx).expect("apply expanded template");
    assert_eq!(
        summarize(&effects),
        vec![
            "r1 Merge /conf-dev:dns[.='router-1'] = router-1",
            "r1 Merge /conf-dev:dns[.='default-host'] = default-host",
        ]
    );

    // Duplicate macro across two templates of the same package is rejected.
    let dup = Template::parse_package(&[("t1", tpl_z), ("t2", tpl_z)]);
    assert!(matches!(
        dup,
        Err(TemplateError::MacroAlreadyDefined { name, .. }) if name == "MK_HOST"
    ));

    // Missing required parameter (no default, no value passed) -> error.
    let req_macro = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
      <?macro REQ_M p?>
        <dns xmlns="urn:test:conf-dev">$p</dns>
      <?endmacro?>
      <devices xmlns="http://tail-f.com/ns/ncs"><device><name>r1</name><config>
        <?expand REQ_M?>
      </config></device></devices>
    </config-template>"#;
    assert!(matches!(
        Template::parse("req-macro", req_macro),
        Err(TemplateError::MacroMissingParameter { .. })
    ));

    // Nested macro definition -> rejected.
    let nested = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
      <?macro OUTER?>
        <?macro INNER?><?endmacro?>
      <?endmacro?>
    </config-template>"#;
    assert!(matches!(
        Template::parse("nested-macro", nested),
        Err(TemplateError::MacroNested { .. })
    ));

    // Macro not at top of template (after <devices>) -> rejected.
    let late = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
      <devices xmlns="http://tail-f.com/ns/ncs"/>
      <?macro LATE?><?endmacro?>
    </config-template>"#;
    assert!(matches!(
        Template::parse("late-macro", late),
        Err(TemplateError::UnexpectedInstruction { .. })
    ));
}

#[test]
fn if_ned_id_and_if_ned_id_match_under_config_and_rejected_outside() {
    let pool = pool_with_neds(&[
        ("r1", Some("cisco-ios-cli-6.90:cisco-ios-cli-6.90")),
        ("r2", Some("juniper-junos-nc-4.5:juniper-junos-nc-4.5")),
        ("r3", Some("arista-eos-cli-5.1:arista-eos-cli-5.1")),
    ]);
    let xml = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
      <devices xmlns="http://tail-f.com/ns/ncs">
        <device><name>r1</name><config>
          <?if-ned-id juniper-junos-nc-4.5:juniper-junos-nc-4.5 cisco-ios-cli-6.90:cisco-ios-cli-6.90?>
            <sys xmlns="urn:test:conf-dev"><hostname>matched-exact</hostname></sys>
          <?else?>
            <sys xmlns="urn:test:conf-dev"><hostname>else</hostname></sys>
          <?end?>
        </config></device>
        <device><name>r2</name><config>
          <?if-ned-id cisco-ios-cli-6.90:cisco-ios-cli-6.90?>
            <sys xmlns="urn:test:conf-dev"><hostname>cisco</hostname></sys>
          <?elif-ned-id juniper-junos-nc-4.5:juniper-junos-nc-4.5?>
            <sys xmlns="urn:test:conf-dev"><hostname>matched-elif-id</hostname></sys>
          <?else?>
            <sys xmlns="urn:test:conf-dev"><hostname>else</hostname></sys>
          <?end?>
          <?if-ned-id cisco-ios-cli-6.90:cisco-ios-cli-6.90?>
            <sys xmlns="urn:test:conf-dev"><note>cisco</note></sys>
          <?elif-ned-id-match ^juniper-junos-nc-4\..*$?>
            <sys xmlns="urn:test:conf-dev"><note>matched-regex</note></sys>
          <?else?>
            <sys xmlns="urn:test:conf-dev"><note>else</note></sys>
          <?end?>
        </config></device>
        <device><name>r3</name><config>
          <?if-ned-id-match ^cisco-.*?>
            <sys xmlns="urn:test:conf-dev"><hostname>cisco</hostname></sys>
          <?elif-ned-id-match eos-cli-5\.[0-9]+?>
            <sys xmlns="urn:test:conf-dev"><hostname>matched-unanchored</hostname></sys>
          <?else?>
            <sys xmlns="urn:test:conf-dev"><hostname>else</hostname></sys>
          <?end?>
        </config></device>
      </devices>
    </config-template>"#;
    let t = Template::parse("ned-test", xml).expect("parse");
    let tree = build_view(&[]);
    let ctx = TemplateContext::new(&tree, v1_path(&tree), Arc::clone(&pool)).with_trace(true);
    let effects = t.apply(&ctx).expect("apply with ned-ids");
    assert_eq!(
        summarize(&effects),
        vec![
            "r1 Merge /conf-dev:sys/hostname = matched-exact",
            "r2 Merge /conf-dev:sys/hostname = matched-elif-id",
            "r2 Merge /conf-dev:sys/note = matched-regex",
            "r3 Merge /conf-dev:sys/hostname = matched-unanchored",
        ]
    );
    assert!(
        effects
            .debug_trace()
            .iter()
            .any(|ev| matches!(ev, TemplateDebugEvent::IfNedId { matched: true, .. }))
    );

    // Outside /devices/device/config -> rejected!
    let outside = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
      <?if-ned-id cisco-ios-cli-6.90:cisco-ios-cli-6.90?>
        <devices xmlns="http://tail-f.com/ns/ncs"/>
      <?end?>
    </config-template>"#;
    let t_out = Template::parse("outside", outside).expect("parse");
    let err = t_out
        .apply(&ctx)
        .expect_err("if-ned-id outside config must fail");
    assert!(matches!(err, TemplateError::UnexpectedInstruction { .. }));
}

#[test]
fn predefined_operation_and_schema_opaque_variables_and_immutability() {
    let tree = build_view(&[]);

    // Pre-modification template with $OPERATION and $SCHEMA_OPAQUE (auto-detected from tailf:opaque on servicepoint).
    let pre_xml = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" cbtype="pre-modification">
      <devices xmlns="http://tail-f.com/ns/ncs">
        <device>
          <name>r1</name>
          <config>
            <sys xmlns="urn:test:conf-dev">
              <hostname>{$OPERATION}</hostname>
              <note>{$SCHEMA_OPAQUE}</note>
            </sys>
          </config>
        </device>
      </devices>
    </config-template>"#;
    let t_pre = Template::parse("pre-mod", pre_xml).expect("parse pre-mod");
    for (op, expected) in [
        (TemplateOperation::Create, "create"),
        (TemplateOperation::Update, "update"),
        (TemplateOperation::Delete, "delete"),
    ] {
        let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool())
            .with_operation(op)
            .with_variable("OPERATION", "user-override-ignored")
            .with_variable("SCHEMA_OPAQUE", "user-override-ignored");
        let effects = t_pre.apply(&ctx).expect("apply pre-mod");
        assert_eq!(
            summarize(&effects),
            vec![
                format!("r1 Merge /conf-dev:sys/hostname = {expected}"),
                "r1 Merge /conf-dev:sys/note = opaque-from-sp".to_owned(),
            ]
        );
    }

    // Post-modification template also works with $OPERATION.
    let post_xml = pre_xml.replace("pre-modification", "post-modification");
    let t_post = Template::parse("post-mod", &post_xml).expect("parse post-mod");
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool())
        .with_operation(TemplateOperation::Update);
    let effects = t_post.apply(&ctx).expect("apply post-mod");
    assert_eq!(
        summarize(&effects),
        vec![
            "r1 Merge /conf-dev:sys/hostname = update",
            "r1 Merge /conf-dev:sys/note = opaque-from-sp",
        ]
    );

    // Modifying $OPERATION or $SCHEMA_OPAQUE via `set` is rejected (`ReservedVariable`).
    let mut_op = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" cbtype="pre-modification">
      <?set OPERATION = hack?>
    </config-template>"#;
    let err_op = Template::parse("mut-op", mut_op)
        .unwrap()
        .apply(
            &TemplateContext::new(&tree, v1_path(&tree), default_pool())
                .with_operation(TemplateOperation::Create),
        )
        .expect_err("cannot modify $OPERATION");
    assert!(matches!(
        err_op,
        TemplateError::ReservedVariable { name, .. } if name == "OPERATION"
    ));

    let mut_opaque = wrap_r1("<?set SCHEMA_OPAQUE = hack?>");
    let err_opaque = Template::parse("mut-opaque", &mut_opaque)
        .unwrap()
        .apply(&TemplateContext::new(&tree, v1_path(&tree), default_pool()))
        .expect_err("cannot modify $SCHEMA_OPAQUE");
    assert!(matches!(
        err_opaque,
        TemplateError::ReservedVariable { name, .. } if name == "SCHEMA_OPAQUE"
    ));
}

#[test]
fn string_comparison_in_template_and_number_override() {
    let tree = build_view(&[]);
    let xml = wrap_r1(
        r#"<?set a = 9?>
           <?set b = 11?>
           <?if {$a > $b}?>
             <dns xmlns="urn:test:conf-dev">str-order</dns>
           <?end?>
           <?if {number($a) > number($b)}?>
             <dns xmlns="urn:test:conf-dev">num-gt</dns>
           <?else?>
             <dns xmlns="urn:test:conf-dev">num-lt</dns>
           <?end?>"#,
    );
    let t = Template::parse("cmp", &xml).expect("parse");
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool());
    let effects = t.apply(&ctx).expect("apply");
    assert_eq!(
        summarize(&effects),
        vec![
            "r1 Merge /conf-dev:dns[.='str-order'] = str-order",
            "r1 Merge /conf-dev:dns[.='num-lt'] = num-lt",
        ]
    );
}

#[test]
fn deref_escapes_root_and_set_root_node_keeps_relative_context() {
    let mut tree = build_view(&[("/device-ref", "r2"), ("/mtu", "1500")]);
    // Second service instance outside v1's root.
    set(&mut tree, "/conf-svc:vpn[name='v2']/mtu", "9000");

    // 1. deref(/device-ref) jumps to /tailf-ncs:devices/device[name='r2'] outside v1's root!
    // 2. set-root-node to v2 changes `/` to v2, while relative `mtu` STILL reads v1's context!
    // 3. After `</iface>` closes, `/` is restored to v1!
    // 4. standalone `/` and `2 * /mtu` work properly!
    let xml = wrap_r1(
        r#"<sys xmlns="urn:test:conf-dev">
             <hostname>{deref(/device-ref)/../ncs:address}</hostname>
             <note>{2 * /mtu}-{count(/)}</note>
           </sys>
           <iface xmlns="urn:test:conf-dev">
             <?set-root-node {/cs:vpn[name='v2']}?>
             <name>rel-{mtu}-abs-{/mtu}</name>
           </iface>
           <dns xmlns="urn:test:conf-dev">after-{/mtu}</dns>"#,
    );
    let t = Template::parse("root-deref", &xml).expect("parse");
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool());
    let effects = t.apply(&ctx).expect("apply");
    assert_eq!(
        summarize(&effects),
        vec![
            "r1 Merge /conf-dev:sys/hostname = 10.0.0.2",
            "r1 Merge /conf-dev:sys/note = 3000-1",
            "r1 Merge /conf-dev:iface[name='rel-1500-abs-9000']",
            "r1 Merge /conf-dev:dns[.='after-1500'] = after-1500",
        ]
    );

    // `..` cannot go above the template root.
    let escape = wrap_r1(r#"<sys xmlns="urn:test:conf-dev"><hostname>{..}</hostname></sys>"#);
    let err = Template::parse("escape-root", &escape)
        .unwrap()
        .apply(&ctx)
        .expect_err(".. above root must fail");
    assert!(matches!(err, TemplateError::ExpressionXPath { .. }));

    // `set-root-node` requires exactly 1 node (0 or >1 fails with NonUniqueSet).
    let zero_root = wrap_r1(r#"<?set-root-node {/cs:vpn[name='missing']}?>"#);
    assert!(matches!(
        Template::parse("zero-root", &zero_root)
            .unwrap()
            .apply(&ctx),
        Err(TemplateError::NonUniqueSet { found_all: 0, .. })
    ));
    let multi_root = wrap_r1(r#"<?set-root-node {/cs:vpn}?>"#);
    assert!(matches!(
        Template::parse("multi-root", &multi_root)
            .unwrap()
            .apply(&ctx),
        Err(TemplateError::NonUniqueSet { found_all: 2, .. })
    ));
}

#[test]
fn empty_expression_ignored_and_string_forces_empty_and_list_key_type_checked() {
    let tree = build_view(&[("/empty-str", "")]);

    // Empty expressions (`{''}`, `{substring-before('abc','z')}`, `{/empty-str}`) are ignored;
    // `{string('')}` forces an actual empty string!
    let xml = wrap_r1(
        r#"<iface xmlns="urn:test:conf-dev">
             <name>eth0</name>
             <desc>{''}</desc>
           </iface>
           <iface xmlns="urn:test:conf-dev">
             <name>eth1</name>
             <desc>{substring-before('abc', 'z')}</desc>
           </iface>
           <iface xmlns="urn:test:conf-dev">
             <name>eth2</name>
             <desc>{/empty-str}</desc>
           </iface>
           <iface xmlns="urn:test:conf-dev">
             <name>eth3</name>
             <desc>{string('')}</desc>
           </iface>"#,
    );
    let t = Template::parse("empty-expr", &xml).expect("parse");
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool());
    let effects = t.apply(&ctx).expect("apply");
    assert_eq!(
        summarize(&effects),
        vec![
            "r1 Merge /conf-dev:iface[name='eth0']",
            "r1 Merge /conf-dev:iface[name='eth1']",
            "r1 Merge /conf-dev:iface[name='eth2']",
            "r1 Merge /conf-dev:iface[name='eth3']",
            "r1 Merge /conf-dev:iface[name='eth3']/desc = ",
        ]
    );

    // List key type canonicalization (`+10` -> `10`) and invalid key (`abc` for uint16) rejected.
    let valid_key = wrap_r1(
        r#"<acl xmlns="urn:test:conf-dev"><group>g1</group><seq>+10</seq><action>ok</action></acl>"#,
    );
    let effects_key = Template::parse("canon-key", &valid_key)
        .unwrap()
        .apply(&ctx)
        .expect("canonical key");
    assert_eq!(
        summarize(&effects_key),
        vec![
            "r1 Merge /conf-dev:acl[group='g1'][seq='10']",
            "r1 Merge /conf-dev:acl[group='g1'][seq='10']/action = ok",
        ]
    );

    let invalid_key =
        wrap_r1(r#"<acl xmlns="urn:test:conf-dev"><group>g1</group><seq>not-a-uint16</seq></acl>"#);
    let err = Template::parse("bad-key", &invalid_key)
        .unwrap()
        .apply(&ctx)
        .expect_err("invalid uint16 key must fail");
    assert!(matches!(err, TemplateError::InvalidValue { .. }));
}

#[test]
fn nso_xpath_extensions_inside_templates() {
    let tree = build_view(&[
        ("/score[.='10']", "10"),
        ("/score[.='20']", "20"),
        ("/score[.='30']", "30"),
        ("/mode", "slow"),
        ("/ep[id='e1']/prio", "100"),
        ("/ep[id='e1']/iface", "eth1"),
        ("/ep[id='e2']/prio", "9"),
        ("/ep[id='e2']/iface", "eth2"),
        ("/ep[id='e3']/prio", "11"),
        ("/ep[id='e3']/iface", "eth3"),
    ]);

    let xml = wrap_r1(
        r#"<sys xmlns="urn:test:conf-dev">
             <hostname>{avg(/score)}-{string-compare('9','11')}-{compare(/mode,'fast')}</hostname>
             <note>{band(6,3)}-{bor(4,3)}-{bxor(5,3)}-{bnot(0)}</note>
           </sys>
           <?foreach {sort-by(/ep, 'by-prio')}?>
             <dns xmlns="urn:test:conf-dev">{id}</dns>
           <?end?>"#,
    );
    let t = Template::parse("xpath-ext", &xml).expect("parse");
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool());
    let effects = t.apply(&ctx).expect("apply");
    assert_eq!(
        summarize(&effects),
        vec![
            "r1 Merge /conf-dev:sys/hostname = 20-1--1",
            "r1 Merge /conf-dev:sys/note = 2-7-6--1",
            "r1 Merge /conf-dev:dns[.='e2'] = e2",
            "r1 Merge /conf-dev:dns[.='e3'] = e3",
            "r1 Merge /conf-dev:dns[.='e1'] = e1",
        ]
    );
}

#[test]
fn debug_template_trace_in_dry_run_and_filtering() {
    let tree = build_view(&[
        ("/mtu", "1500"),
        ("/ep[id='a']/iface", "eth0"),
        ("/ep[id='b']/iface", "eth1"),
    ]);
    let xml = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="vpn-sp">
      <devices xmlns="http://tail-f.com/ns/ncs">
        <device>
          <name>r1</name>
          <config>
            <iface xmlns="urn:test:conf-dev" foreach="{/ep}" when="{iface = 'eth1'}">
              <name>{iface}</name>
              <desc>{/absent-leaf}</desc>
              <mtu>{/mtu}</mtu>
            </iface>
          </config>
        </device>
      </devices>
    </config-template>"#;
    let template = Template::parse("vpn-tpl", xml).expect("parse");
    let registry = Arc::new(ServicePointRegistry::new());
    registry
        .record_template(template)
        .expect("register servicepoint template");
    let cycle = CycleServices::new(registry, default_pool()).with_trace(true);
    let configs = DevicesState::new();
    let memory = ServiceMemory::new_value();
    let op = OperationService::Create {
        instance: IdInstance::from_path(&v1_path(&tree)),
        point: "vpn-sp".to_owned(),
    };
    let plan = cycle
        .compute(&CycleEntry {
            data: &tree,
            configs: &configs,
            memory: &memory,
            operations: &[op],
        })
        .expect("compute dry-run plan");

    let all_trace = plan.format_template_debug_trace(None);
    assert!(all_trace.contains("template vpn-tpl:"), "{all_trace}");
    assert!(
        all_trace.contains("foreach {/ep} -> 2 node(s)"),
        "{all_trace}"
    );
    assert!(
        all_trace.contains("if {iface = 'eth1'} -> false"),
        "{all_trace}"
    );
    assert!(
        all_trace.contains("if {iface = 'eth1'} -> true"),
        "{all_trace}"
    );
    assert!(
        all_trace.contains("skip r1:/conf-dev:iface[name='eth1']/desc (empty expression"),
        "{all_trace}"
    );
    assert!(
        all_trace.contains("apply [Merge] r1:/conf-dev:iface[name='eth1']/mtu"),
        "{all_trace}"
    );

    // Filter by matching vs non-matching template name.
    assert_eq!(plan.format_template_debug_trace(Some("vpn-tpl")), all_trace);
    assert!(
        plan.format_template_debug_trace(Some("other-tpl"))
            .is_empty()
    );

    // Verify leaf type conversion produced Uint16(1500) in target config.
    let target = plan.targets().get("r1").expect("r1 target");
    let mtu_val = target
        .obtain(&norm(target, "/conf-dev:iface[name='eth1']/mtu"))
        .and_then(|n| n.value().cloned());
    assert_eq!(mtu_val, Some(DataValue::Uint16(1500)));
}

#[test]
fn tags_all_five_operations_inheritance_child_tags_and_inherit() {
    let tree = build_view(&[]);
    let mut cfg = DataTree::new(dev_schema());
    set(&mut cfg, "/conf-dev:iface[name='eth0']/desc", "old-desc");
    set(&mut cfg, "/conf-dev:iface[name='eth0']/mtu", "1400");
    let configs: DevicesState = BTreeMap::from([("r1".to_owned(), cfg)]);
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool()).with_configs(&configs);

    // 1. `create` fails if node already exists.
    let dup_create = wrap_r1(
        r#"<iface xmlns="urn:test:conf-dev" tags="create"><name>eth0</name><mtu>1500</mtu></iface>"#,
    );
    assert!(matches!(
        Template::parse("dup-create", &dup_create)
            .unwrap()
            .apply(&ctx),
        Err(TemplateError::ExistingCreation { .. })
    ));

    // 2. `create` succeeds on absent node; its children default to `merge` (not `create`),
    //    `replace` applies only to its node (children default to `merge`),
    //    `delete` ignores non-key children.
    let ops_xml = wrap_r1(
        r#"<iface xmlns="urn:test:conf-dev" tags="create">
             <name>eth1</name>
             <mtu>1500</mtu>
           </iface>
           <bfd xmlns="urn:test:conf-dev" tags="replace">
             <interval>50</interval>
           </bfd>
           <iface xmlns="urn:test:conf-dev" tags="delete">
             <name>eth0</name>
             <desc>ignored-child</desc>
           </iface>"#,
    );
    let effects = Template::parse("ops", &ops_xml)
        .unwrap()
        .apply(&ctx)
        .expect("apply ops");
    assert_eq!(
        summarize(&effects),
        vec![
            "r1 Creation /conf-dev:iface[name='eth1']",
            "r1 Merge /conf-dev:iface[name='eth1']/mtu = 1500",
            "r1 Replacement /conf-dev:bfd",
            "r1 Merge /conf-dev:bfd/interval = 50",
            "r1 Deletion /conf-dev:iface[name='eth0']",
        ]
    );

    // 3. `inherit="false"` stops `nocreate` propagation; `child-tags` overrides `inherit="false"`.
    let inherit_false_xml = wrap_r1(
        r#"<iface xmlns="urn:test:conf-dev" tags="nocreate" inherit="false">
             <name>eth0</name>
             <desc>merged</desc>
             <flag/>
           </iface>"#,
    );
    let effects_inh = Template::parse("inh-false", &inherit_false_xml)
        .unwrap()
        .apply(&ctx)
        .expect("apply inherit=false");
    assert_eq!(
        summarize(&effects_inh),
        vec![
            "r1 WithoutCreation /conf-dev:iface[name='eth0']",
            "r1 Merge /conf-dev:iface[name='eth0']/desc = merged",
            "r1 Merge /conf-dev:iface[name='eth0']/flag = ",
        ]
    );

    // `child-tags="nocreate"` overrides `inherit="false"`: existing `mtu` updated, absent `flag` skipped.
    let child_tags_xml = wrap_r1(
        r#"<iface xmlns="urn:test:conf-dev" tags="merge" inherit="false" child-tags="nocreate">
             <name>eth0</name>
             <mtu>1600</mtu>
             <flag/>
           </iface>"#,
    );
    let effects_ct = Template::parse("child-tags", &child_tags_xml)
        .unwrap()
        .apply(&ctx)
        .expect("apply child-tags");
    assert_eq!(
        summarize(&effects_ct),
        vec![
            "r1 Merge /conf-dev:iface[name='eth0']",
            "r1 WithoutCreation /conf-dev:iface[name='eth0']/mtu = 1600",
        ]
    );

    // `inherit="true"` propagates `create` to children (fails on existing child `mtu`).
    let inherit_true_xml = wrap_r1(
        r#"<sys xmlns="urn:test:conf-dev" tags="create" inherit="true">
             <hostname>new-h</hostname>
           </sys>"#,
    );
    let effects_it = Template::parse("inh-true", &inherit_true_xml)
        .unwrap()
        .apply(&ctx)
        .expect("apply inherit=true");
    assert_eq!(
        summarize(&effects_it),
        vec!["r1 Creation /conf-dev:sys/hostname = new-h"]
    );
}

#[test]
fn ordered_by_user_first_last_before_after_guard_satisfied_and_leaf_list() {
    let mut cfg = DataTree::new(dev_schema());
    cfg.create(&norm(&cfg, "/conf-dev:rule[name='r1']"))
        .unwrap();
    cfg.create(&norm(&cfg, "/conf-dev:rule[name='r2']"))
        .unwrap();
    cfg.create(&norm(&cfg, "/conf-dev:rule[name='r3']"))
        .unwrap();
    set(&mut cfg, "/conf-dev:dns[.='1.1.1.1']", "1.1.1.1");
    set(&mut cfg, "/conf-dev:dns[.='8.8.8.8']", "8.8.8.8");
    let configs: DevicesState = BTreeMap::from([("r1".to_owned(), cfg)]);
    let tree = build_view(&[("/tag[.='r2']", "r2"), ("/tag[.='r3']", "r3")]);
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool()).with_configs(&configs);

    // 1. Existing order [r1, r2, r3]: `r1` with `insert="first" guard="{/tag}"` (multi-node XPath -> first node `r2`):
    //    `r1` is already before `r2` => NO move (no `@first`)!
    // 2. `r3` with `insert="last" guard="r2"`: already after `r2` => NO move!
    // 3. `r2` with `insert="after" value="r1" guard="r3"`: already between `r1` and `r3` => NO move!
    // 4. `r3` with `insert="before" value="r2" guard="r1"`: NOT before `r2` => moved `@before rule[name='r2']`!
    // 5. Leaf-list `dns` ordered-by user with `insert="before" value="8.8.8.8"`.
    let xml = wrap_r1(
        r#"<rule xmlns="urn:test:conf-dev" insert="first" guard="{/tag}"><name>r1</name></rule>
           <rule xmlns="urn:test:conf-dev" insert="last" guard="r2"><name>r3</name></rule>
           <rule xmlns="urn:test:conf-dev" insert="after" value="r1" guard="r3"><name>r2</name></rule>
           <rule xmlns="urn:test:conf-dev" insert="before" value="r2" guard="r1"><name>r3</name></rule>
           <dns xmlns="urn:test:conf-dev" insert="before" value="8.8.8.8">9.9.9.9</dns>"#,
    );
    let effects = Template::parse("order-guard", &xml)
        .unwrap()
        .apply(&ctx)
        .expect("apply");
    assert_eq!(
        summarize(&effects),
        vec![
            "r1 Merge /conf-dev:rule[name='r1']",
            "r1 Merge /conf-dev:rule[name='r3']",
            "r1 Merge /conf-dev:rule[name='r2']",
            "r1 Merge /conf-dev:rule[name='r3'] @before rule[name='r2']",
            "r1 Merge /conf-dev:dns[.='9.9.9.9'] = 9.9.9.9 @before dns[.='8.8.8.8']",
        ]
    );
}

#[test]
fn if_elif_else_nested_falsy_values_and_foreach_set_scoping() {
    let tree = build_view(&[
        ("/tag[.='t1']", "t1"),
        ("/tag[.='t2']", "t2"),
        ("/ep[id='e1']/iface", "eth0"),
        ("/ep[id='e2']/iface", "eth1"),
    ]);
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool())
        .with_variable("CALLER", "from-caller");

    // 1. Nested if/elif/else + all 4 falsy values (empty set, '', 0, false()).
    // 2. `<?set?>` converts number and boolean to string; var created inside `foreach` disappears after iteration.
    // 3. `<?foreach {/ep[id='e1'] | /ep[id='e2']}?>` union + list entry context.
    // 4. `<?for i = 1; {$i <= 2}; i = {$i + 1}?>` and `<?for ; {$flag = 'go'}; ?>`.
    // 5. Predefined $DEVICE, $TEMPLATE_NAME, and caller $CALLER.
    let xml = wrap_r1(
        r#"<?set num = {1 + 2}?>
           <?set bval = {true()}?>
           <?if {/absent-leaf}?>
             <dns xmlns="urn:test:conf-dev">bad-empty-set</dns>
           <?elif {''}?>
             <dns xmlns="urn:test:conf-dev">bad-empty-str</dns>
           <?elif {0}?>
             <dns xmlns="urn:test:conf-dev">bad-zero</dns>
           <?elif {false()}?>
             <dns xmlns="urn:test:conf-dev">bad-false</dns>
           <?else?>
             <?if {1 = 1}?>
               <sys xmlns="urn:test:conf-dev">
                 <hostname>{$DEVICE}-{$TEMPLATE_NAME}-{$CALLER}</hostname>
                 <note>{$num}-{$bval}</note>
               </sys>
             <?end?>
           <?end?>
           <?foreach {/ep[id='e1'] | /ep[id='e2']}?>
             <?set iter_only = {iface}?>
             <dns xmlns="urn:test:conf-dev">u-{$iter_only}</dns>
           <?end?>
           <?for i = 1; {$i <= 2}; i = {$i + 1}?>
             <dns xmlns="urn:test:conf-dev">f{$i}</dns>
           <?end?>
           <?set flag = go?>
           <?for ; {$flag = 'go'}; ?>
             <dns xmlns="urn:test:conf-dev">once</dns>
             <?set flag = done?>
           <?end?>"#,
    );
    let effects = Template::parse("ctrl-flow", &xml)
        .unwrap()
        .apply(&ctx)
        .expect("apply");
    assert_eq!(
        summarize(&effects),
        vec![
            "r1 Merge /conf-dev:sys/hostname = r1-ctrl-flow-from-caller",
            "r1 Merge /conf-dev:sys/note = 3-true",
            "r1 Merge /conf-dev:dns[.='u-eth0'] = u-eth0",
            "r1 Merge /conf-dev:dns[.='u-eth1'] = u-eth1",
            "r1 Merge /conf-dev:dns[.='f1'] = f1",
            "r1 Merge /conf-dev:dns[.='f2'] = f2",
            "r1 Merge /conf-dev:dns[.='once'] = once",
        ]
    );

    // Variable created in a `foreach` iteration disappears after the iteration.
    let leak_var = wrap_r1(
        r#"<?foreach {/tag}?>
             <?set local_v = {.}?>
           <?end?>
           <sys xmlns="urn:test:conf-dev"><hostname>{$local_v}</hostname></sys>"#,
    );
    assert!(matches!(
        Template::parse("leak-var", &leak_var).unwrap().apply(&ctx),
        Err(TemplateError::AbsentVariable { name, .. }) if name == "local_v"
    ));

    // $DEVICE and $TEMPLATE_NAME are non-modifiable.
    assert!(matches!(
        Template::parse("mut-dev", &wrap_r1("<?set DEVICE = x?>"))
            .unwrap()
            .apply(&ctx),
        Err(TemplateError::ReservedVariable { name, .. }) if name == "DEVICE"
    ));
    assert!(matches!(
        Template::parse("mut-tpl", &wrap_r1("<?set TEMPLATE_NAME = x?>"))
            .unwrap()
            .apply(&ctx),
        Err(TemplateError::ReservedVariable { name, .. }) if name == "TEMPLATE_NAME"
    ));
}

#[test]
fn copy_tree_single_node_and_errors_on_zero_or_multiple() {
    let mut tree = build_view(&[]);
    set(&mut tree, "/conf-dev:sys/hostname", "copied-host");
    set(&mut tree, "/conf-dev:sys/note", "copied-note");
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool());

    // Set root to datastore root so copy-tree can copy `/conf-dev:sys`.
    let ok_xml = wrap_r1(
        r#"<?set-root-node {/cd:sys}?>
           <?copy-tree {/}?>"#,
    );
    let effects = Template::parse("copy-ok", &ok_xml)
        .unwrap()
        .apply(&ctx)
        .expect("copy-tree succeeds");
    assert_eq!(
        summarize(&effects),
        vec![
            "r1 Merge /conf-dev:sys/hostname = copied-host",
            "r1 Merge /conf-dev:sys/note = copied-note",
        ]
    );

    // 0 nodes -> NonUniqueSet
    let zero_xml = wrap_r1(r#"<?copy-tree {/absent-leaf}?>"#);
    assert!(matches!(
        Template::parse("copy-zero", &zero_xml).unwrap().apply(&ctx),
        Err(TemplateError::NonUniqueSet { found_all: 0, .. })
    ));

    // >1 nodes -> NonUniqueSet
    let mut tree2 = build_view(&[("/tag[.='a']", "a"), ("/tag[.='b']", "b")]);
    set(&mut tree2, "/conf-dev:sys/hostname", "h");
    let ctx2 = TemplateContext::new(&tree2, v1_path(&tree2), default_pool());
    let multi_xml = wrap_r1(r#"<?copy-tree {/tag}?>"#);
    assert!(matches!(
        Template::parse("copy-multi", &multi_xml)
            .unwrap()
            .apply(&ctx2),
        Err(TemplateError::NonUniqueSet { found_all: 2, .. })
    ));
}

#[test]
fn set_context_node_save_context_and_switch_context_reusable() {
    let mut tree = build_view(&[
        ("/mtu", "1500"),
        ("/ep[id='e1']/iface", "eth0"),
        ("/ep[id='e1']/mtu", "1400"),
    ]);
    set(&mut tree, "/conf-svc:vpn[name='v2']/mtu", "9000");
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool());

    // Save initial context+root, change both, restore via switch-context twice, and use `set-context-node {..}`.
    let xml = wrap_r1(
        r#"<?save-context orig?>
           <?set-context-node {/ep[id='e1']}?>
           <?set-root-node {/cs:vpn[name='v2']}?>
           <dns xmlns="urn:test:conf-dev">changed-{iface}-{/mtu}</dns>
           <?switch-context orig?>
           <dns xmlns="urn:test:conf-dev">restored1-{mtu}-{/mtu}</dns>
           <?set-context-node {/ep[id='e1']}?>
           <?set-context-node {..}?>
           <dns xmlns="urn:test:conf-dev">parent-{mtu}</dns>
           <?switch-context orig?>
           <dns xmlns="urn:test:conf-dev">restored2-{/mtu}</dns>"#,
    );
    let effects = Template::parse("ctx-ops", &xml)
        .unwrap()
        .apply(&ctx)
        .expect("apply ctx ops");
    assert_eq!(
        summarize(&effects),
        vec![
            "r1 Merge /conf-dev:dns[.='changed-eth0-9000'] = changed-eth0-9000",
            "r1 Merge /conf-dev:dns[.='restored1-1500-1500'] = restored1-1500-1500",
            "r1 Merge /conf-dev:dns[.='parent-1500'] = parent-1500",
            "r1 Merge /conf-dev:dns[.='restored2-1500'] = restored2-1500",
        ]
    );

    // Unknown saved context name -> error.
    let unknown = wrap_r1(r#"<?switch-context does-not-exist?>"#);
    assert!(matches!(
        Template::parse("ctx-unk", &unknown).unwrap().apply(&ctx),
        Err(TemplateError::UnknownContext { name, .. }) if name == "does-not-exist"
    ));
}

#[test]
fn key_context_shift_string_avoids_it_and_multinode_expansion() {
    let tree = build_view(&[
        ("/mtu", "1500"),
        ("/tag[.='a']", "a"),
        ("/tag[.='b']", "b"),
        ("/ep[id='e1']/iface", "eth0"),
        ("/ep[id='e1']/mtu", "1400"),
        ("/ep[id='e2']/iface", "eth1"),
        ("/ep[id='e2']/mtu", "1450"),
    ]);
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool());

    // 1. Multi-node set to leaf-list -> one entry per node.
    // 2. Multi-node set to list key -> one list entry per node, with context shifted to each `ep` entry (`{mtu}` reads ep's mtu!).
    // 3. `string(/ep[id='e1']/iface)` avoids key context shift (`{mtu}` stays on service root = 1500!).
    let xml = wrap_r1(
        r#"<dns xmlns="urn:test:conf-dev">{/tag}</dns>
           <iface xmlns="urn:test:conf-dev">
             <name>{/ep/iface}</name>
             <mtu>{mtu}</mtu>
           </iface>
           <iface xmlns="urn:test:conf-dev">
             <name>{string(/ep[id='e1']/iface)}</name>
             <desc>svc-mtu-{mtu}</desc>
           </iface>"#,
    );
    let effects = Template::parse("key-shift", &xml)
        .unwrap()
        .apply(&ctx)
        .expect("apply key shift");
    assert_eq!(
        summarize(&effects),
        vec![
            "r1 Merge /conf-dev:dns[.='a'] = a",
            "r1 Merge /conf-dev:dns[.='b'] = b",
            "r1 Merge /conf-dev:iface[name='eth0']",
            "r1 Merge /conf-dev:iface[name='eth0']/mtu = 1400",
            "r1 Merge /conf-dev:iface[name='eth1']",
            "r1 Merge /conf-dev:iface[name='eth1']/mtu = 1450",
            "r1 Merge /conf-dev:iface[name='eth0']",
            "r1 Merge /conf-dev:iface[name='eth0']/desc = svc-mtu-1500",
        ]
    );
}

#[test]
fn foreach_and_when_attributes_coherence_with_tags_and_set() {
    let tree = build_view(&[
        ("/ep[id='e1']/iface", "eth0"),
        ("/ep[id='e1']/mtu", "1400"),
        ("/ep[id='e2']/iface", "eth1"),
        ("/ep[id='e2']/mtu", "9000"),
    ]);
    let mut cfg = DataTree::new(dev_schema());
    cfg.create(&norm(&cfg, "/conf-dev:iface[name='eth1']"))
        .unwrap();
    let configs: DevicesState = BTreeMap::from([("r1".to_owned(), cfg)]);
    let ctx = TemplateContext::new(&tree, v1_path(&tree), default_pool()).with_configs(&configs);

    let xml = wrap_r1(
        r#"<?set min_mtu = 1500?>
           <iface xmlns="urn:test:conf-dev" foreach="{/ep}" when="{number(mtu) >= number($min_mtu)}" tags="nocreate">
             <name>{iface}</name>
             <mtu tags="merge">{mtu}</mtu>
           </iface>"#,
    );
    let effects = Template::parse("fw-coherence", &xml)
        .unwrap()
        .apply(&ctx)
        .expect("apply");
    assert_eq!(
        summarize(&effects),
        vec![
            "r1 WithoutCreation /conf-dev:iface[name='eth1']",
            "r1 Merge /conf-dev:iface[name='eth1']/mtu = 9000",
        ]
    );
}
