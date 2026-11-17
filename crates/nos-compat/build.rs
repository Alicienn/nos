//! Compiles the gRPC protocol of the Python bridge.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/pont_python.proto");
    tonic_build::configure()
        .build_server(true)
        .build_client(false)
        .enum_attribute(
            "nos.pont.v1.BaseDonnees",
            "#[allow(clippy::enum_variant_names)]",
        )
        .enum_attribute(
            "nos.pont.v1.ModeTransaction",
            "#[allow(clippy::enum_variant_names)]",
        )
        .compile_protos(&["proto/pont_python.proto"], &["proto"])?;
    Ok(())
}
