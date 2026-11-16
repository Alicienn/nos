#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::errors::XPathError;
use nos_data::xpath::{
    XPathContext, Expression, XPathFunction, XPathLimits, Prefixes, XPathValue,
};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const SCHEMA: &str = r#"
module fuzz_xpath {
  yang-version 1.1;
  namespace "urn:nos:fuzz:xpath";
  prefix fx;

  identity base-type;
  identity middle-type { base base-type; }
  identity leaf-type { base middle-type; }
  container interfaces {
    list interface {
      key name;
      leaf name { type string; }
      leaf mtu { type uint16; }
      leaf enabled { type boolean; }
      leaf description { type string; }
      leaf kind { type enumeration { enum physical; enum logical; } }
      leaf flags { type bits { bit up { position 0; } bit tested { position 1; } } }
      leaf identity { type identityref { base base-type; } }
      leaf reference { type leafref { path "/fx:interfaces/fx:interface/fx:name"; } }
      leaf-list aliases { type string; }
    }
  }
}
"#;

// exigence: BRIEF-TEST-7
// exigence: RFC7950-6.4-MUST-2
// exigence: RFC7950-6.4-MUST-3
// exigence: BRIEF-TRACE-1
// exigence: BRIEF-JUR-3
const TOKENS_XPATH: &[&str] = &[
    "/fx:interfaces/fx:interface",
    "../fx:interface",
    "self::node()",
    "parent::node()",
    "child::fx:name",
    "attribute::node()",
    "namespace::node()",
    "descendant::fx:interface",
    "descendant-or-self::node()",
    "ancestor::node()",
    "ancestor-or-self::node()",
    "following::node()",
    "preceding::node()",
    "ancestor::fx:interfaces",
    "following-sibling::fx:interface",
    "preceding-sibling::fx:interface",
    "[fx:mtu >= 1500]",
    "[position() = 1]",
    " + ",
    " - ",
    " * ",
    " and ",
    " or ",
    " = ",
    " != ",
    " < ",
    " <= ",
    " > ",
    " >= ",
    " div ",
    " mod ",
    " | ",
    "last()",
    "position()",
    "count(",
    "id(",
    "local-name(",
    "namespace-uri(",
    "name(",
    "string(",
    "concat(",
    "starts-with(",
    "contains(",
    "substring-before(",
    "substring-after(",
    "substring(",
    "string-length(",
    "normalize-space(",
    "translate(",
    "boolean(",
    "not(",
    "true()",
    "false()",
    "lang(",
    "number(",
    "sum(",
    "floor(",
    "ceiling(",
    "round(",
    "current()",
    "re-match(",
    "deref(",
    "derived-from(",
    "derived-from-or-self(",
    "enum-value(",
    "bit-is-set(",
    "fuzz-test(",
    "$X",
    "unknown:",
];

static YANG_CONTEXT: OnceLock<Option<Arc<YangContext>>> = OnceLock::new();

#[derive(Debug)]
struct TestFunction;

impl XPathFunction for TestFunction {
    fn call(
        &self,
        _context: &XPathContext<'_>,
        arguments: &[XPathValue],
    ) -> Result<XPathValue, XPathError> {
        Ok(match arguments.first() {
            Some(value) => value.clone(),
            None => XPathValue::Boolean(true),
        })
    }
}

fn yang_context() -> Option<&'static Arc<YangContext>> {
    YANG_CONTEXT
        .get_or_init(|| {
            ContextBuilder::new()
                .add_module_text(SCHEMA, FormatSource::Yang)
                .and_then(ContextBuilder::compile)
                .map(Arc::new)
                .ok()
        })
        .as_ref()
}

fn insert(tree: &mut DataTree, path: &str, value: Option<&str>) -> bool {
    let mut builder = tree.builder();
    builder.insert(path, value).is_ok()
}

fn tree_fixed(schema: Arc<YangContext>) -> Option<DataTree> {
    let mut tree = DataTree::new(schema);
    let data = [
        ("/fuzz_xpath:interfaces/interface[name='eth0']/mtu", Some("1500")),
        ("/fuzz_xpath:interfaces/interface[name='eth0']/enabled", Some("true")),
        (
            "/fuzz_xpath:interfaces/interface[name='eth0']/description",
            Some("port de test"),
        ),
        (
            "/fuzz_xpath:interfaces/interface[name='eth0']/kind",
            Some("physical"),
        ),
        (
            "/fuzz_xpath:interfaces/interface[name='eth0']/flags",
            Some("up tested"),
        ),
        (
            "/fuzz_xpath:interfaces/interface[name='eth0']/identity",
            Some("fuzz_xpath:leaf-type"),
        ),
        (
            "/fuzz_xpath:interfaces/interface[name='eth0']/reference",
            Some("eth1"),
        ),
        (
            "/fuzz_xpath:interfaces/interface[name='eth0']/aliases[.='uplink']",
            Some("uplink"),
        ),
        ("/fuzz_xpath:interfaces/interface[name='eth1']/mtu", Some("9000")),
        ("/fuzz_xpath:interfaces/interface[name='eth1']/enabled", Some("false")),
        (
            "/fuzz_xpath:interfaces/interface[name='eth1']/kind",
            Some("logical"),
        ),
        (
            "/fuzz_xpath:interfaces/interface[name='eth1']/identity",
            Some("fuzz_xpath:middle-type"),
        ),
        (
            "/fuzz_xpath:interfaces/interface[name='eth1']/reference",
            Some("missing"),
        ),
    ];
    for (path, value) in data {
        if !insert(&mut tree, path, value) {
            return None;
        }
    }
    Some(tree)
}

fn try_expression(text: &str, tree: &DataTree, value_variable: &str) {
    let prefixes = Prefixes::new()
        .with("fx", "fuzz_xpath")
        .with_current_module("fuzz_xpath");
    let Ok(expression) = Expression::parse(text, &prefixes) else {
        return;
    };
    let node = DataPath::root();
    let limits = XPathLimits {
        depth: 12,
        steps: 512,
        set_size: 128,
        text_length: 512,
    };
    let context = XPathContext::new(tree, &node)
        .with_limits(limits)
        .with_variable(
            "X",
            XPathValue::Chain(value_variable.chars().take(64).collect()),
        )
        .with_function("fuzz-test", Arc::new(TestFunction));
    let _ = expression.evaluate(&context);
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Some(schema) = yang_context() else {
        return;
    };
    let Some(tree) = tree_fixed(Arc::clone(schema)) else {
        return;
    };

    try_expression(text, &tree, text);

    // Le premier octet choisit un jeton du dictionnaire en code ; le reste fournit une queue
    // mutée par libFuzzer pour explorer les expressions construites autour de ces graines.
    if let Some((&choice, sequence)) = data.split_first() {
        let token = TOKENS_XPATH[usize::from(choice) % TOKENS_XPATH.len()];
        if let Ok(sequence) = std::str::from_utf8(sequence) {
            let mut seed = String::with_capacity(token.len().saturating_add(sequence.len()));
            seed.push_str(token);
            seed.push_str(sequence);
            try_expression(&seed, &tree, text);
        }
    }
});
