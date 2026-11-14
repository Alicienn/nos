//! Génération des stubs gNMI pour le client Tonic.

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
        .extern_path(".google.protobuf.Any", "crate::gnmi::protocole::Any")
        .compile_protos(&["proto/gnmi.proto"], &["proto"])?;
    Ok(())
}
