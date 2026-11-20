# Fuzzing (`cargo-fuzz`)

Package `nos-fuzz`, outside the root workspace (`exclude = ["fuzz"]`). Thirteen targets in
`fuzz_targets/`: `fuzz_xml`, `fuzz_yang`, `fuzz_netconf_trame`, `fuzz_netconf_serveur`, `fuzz_xpath`,
`fuzz_template`, `fuzz_json`, `fuzz_restconf_uri`, `fuzz_cli`, `fuzz_gnmi`, `fuzz_paquet_meta`, `fuzz_package_archive` (package `.tar.gz` extractor, `Loader::extract_package_archive`), `fuzz_bridge_protobuf` (protobuf messages of the Python bridge, `decode_vm_messages`). The WP of each
reader fills in its target.

`cargo-fuzz` requires the **nightly** toolchain: `cargo +nightly fuzz ...` (installed by CI, WP020).

```sh
cargo +nightly fuzz build <cible>
rm -rf target/fuzz-corpus/<cible> && mkdir -p target/fuzz-corpus/<cible>
cargo +nightly fuzz run <cible> target/fuzz-corpus/<cible> -- -max_total_time=60
```

The corpus is built in `target/fuzz-corpus/<cible>`, never in the repository (CATALOGUE §1.4). At most 60 s per
target in a `done_when`; long campaigns run in `nuit.yml` (WP020). `cargo check --manifest-path
fuzz/Cargo.toml` checks that the targets compile with the stable toolchain.
