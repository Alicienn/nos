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
        // Messages d'abonnement du schéma gNMI : générés avec le reste du schéma, ils ne servent
        // qu'aux subscriptions (J7, WP713). Seuls ces cinq types générés sont marqués, jamais le
        // code écrit à la main.
        // (prost applique aussi l'attribut d'un message à ses types imbriqués : `request`, `response`.)
        .type_attribute(".gnmi.SubscribeRequest", "#[allow(dead_code)]")
        .type_attribute(".gnmi.SubscribeResponse", "#[allow(dead_code)]")
        .type_attribute(".gnmi.Poll", "#[allow(dead_code)]")
        .extern_path(".google.protobuf.Any", "crate::gnmi::protocole::Any")
        .compile_protos(&["proto/gnmi.proto"], &["proto"])?;
    Ok(())
}
