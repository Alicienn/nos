//! Compiles the simulator's gNMI protobuf contract.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/gnmi.proto");
    tonic_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_protos(&["proto/gnmi.proto"], &["proto"])?;
    Ok(())
}
