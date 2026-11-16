//! Génération du code gRPC du transport Raft.

fn main() {
    println!("cargo:rerun-if-changed=proto/raft.proto");
    if let Err(erreur) = tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&["proto/raft.proto"], &["proto"])
    {
        eprintln!("échec de génération du protocole Raft : {erreur}");
        std::process::exit(1);
    }
}
