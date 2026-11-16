//! Generation of the gNMI stubs for the Tonic client.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/gnmi.proto");
    tonic_build::configure()
        .build_server(false)
        .build_client(false)
        .btree_map(["."])
        .type_attribute(
            ".gnmi.SubscribeResponse.response",
            "#[allow(clippy::enum_variant_names)]",
        )
        // Subscription messages of the gNMI schema: generated with the rest of the schema, they serve
        // only subscriptions (J7, WP713). Only these five generated types are marked, never the
        // hand-written code.
        // (prost also applies a message's attribute to its nested types: `request`, `response`.)
        .type_attribute(".gnmi.SubscribeRequest", "#[allow(dead_code)]")
        .type_attribute(".gnmi.SubscribeResponse", "#[allow(dead_code)]")
        .type_attribute(".gnmi.Poll", "#[allow(dead_code)]")
        .extern_path(".google.protobuf.Any", "crate::gnmi::protocole::Any")
        .compile_protos(&["proto/gnmi.proto"], &["proto"])?;
    Ok(())
}
