//! Generation of the gRPC code for the Raft transport.

fn main() {
    println!("cargo:rerun-if-changed=proto/raft.proto");
    if let Err(error) = tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&["proto/raft.proto"], &["proto"])
    {
        eprintln!("Raft protocol generation failed: {error}");
        std::process::exit(1);
    }
}
