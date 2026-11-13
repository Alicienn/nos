//! Compile le contrat protobuf gNMI du simulateur.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/gnmi.proto");
    tonic_build::configure()
        .build_client(false)
        .build_server(true)
        .compile_protos(&["proto/gnmi.proto"], &["proto"])?;
    Ok(())
}
