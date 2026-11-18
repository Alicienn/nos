//! Maximum size tests for YANG modules (NSO-DEVICE-SCHEMAS-04).

use nos_yang::context::{ContextBuilder, FormatSource};
use nos_yang::errors::YangError;

const MIB: usize = 1024 * 1024;
const MAX_MODULE: usize = 64 * MIB;

fn module_size(size: usize) -> String {
    let path_prefix =
        "module m { namespace \"urn:m\"; prefix m; leaf a { type string; description \"";
    let suffix = "\"; } }\n";
    assert!(size >= path_prefix.len() + suffix.len());
    let description_size = size - path_prefix.len() - suffix.len();
    let mut text = String::with_capacity(size);
    text.push_str(path_prefix);
    text.extend(std::iter::repeat_n('x', description_size));
    text.push_str(suffix);
    assert_eq!(text.len(), size);
    text
}

// exigence: NSO-DEVICE-SCHEMAS-04
#[test]
fn tm_module_twenty_mib_accepted() {
    let text = module_size(20 * MIB);
    let context = ContextBuilder::new()
        .add_module_text(&text, FormatSource::Yang)
        .and_then(ContextBuilder::compile);
    let context = context.expect("a valid 20 MiB YANG module must compile");
    assert_eq!(context.node("/m:a").expect("node /m:a present").name(), "a");
}

// exigence: NSO-DEVICE-SCHEMAS-04
#[test]
fn tm_module_beyond_64_mib_refused() {
    let text = module_size(MAX_MODULE + 1);
    let outcome = ContextBuilder::new()
        .add_module_text(&text, FormatSource::Yang)
        .and_then(ContextBuilder::compile);
    match outcome {
        Err(YangError::Syntax { message, .. }) => {
            assert!(
                message.contains("67108864"),
                "message without limit expected: {message}"
            );
        }
        other => panic!("Syntax with the 67108864-byte limit expected, got {other:?}"),
    }
}

// exigence: NSO-DEVICE-SCHEMAS-04
#[test]
fn tm_module_exactly_64_mib_accepted_or_refused_without_panic() {
    let text = module_size(MAX_MODULE);
    let outcome = ContextBuilder::new()
        .add_module_text(&text, FormatSource::Yang)
        .and_then(ContextBuilder::compile);
    match outcome {
        Ok(context) => assert_eq!(context.node("/m:a").expect("node /m:a present").name(), "a"),
        Err(YangError::Syntax { message, .. }) => assert!(
            !message.contains("67108864") && !message.contains("maximum size"),
            "the exact module must not be refused for its size: {message}"
        ),
        Err(error) => assert!(
            !error.to_string().contains("maximum size"),
            "the exact module must not be refused for its size: {error}"
        ),
    }
}
