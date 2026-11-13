//! Génération des stubs gNMI pour le client Tonic.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/gnmi.proto");
    tonic_build::configure()
        .build_server(false)
        .build_client(false)
        .btree_map(["."])
        .compile_protos(&["proto/gnmi.proto"], &["proto"])?;
    Ok(())
}
