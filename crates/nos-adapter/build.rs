//! Compiles the gRPC protocol of the southbound adapters (`nos.adapter.v1`).

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/nos_adapter_v1.proto");
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .build_transport(false)
        .compile_protos(&["proto/nos_adapter_v1.proto"], &["proto"])?;
    Ok(())
}
