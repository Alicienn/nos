# Fuzzing (`cargo-fuzz`)

Paquet `nos-fuzz`, hors du workspace racine (`exclude = ["fuzz"]`). Onze cibles minimales (corps vide) dans
`fuzz_targets/` : `fuzz_xml`, `fuzz_yang`, `fuzz_netconf_trame`, `fuzz_netconf_serveur`, `fuzz_xpath`,
`fuzz_template`, `fuzz_json`, `fuzz_restconf_uri`, `fuzz_cli`, `fuzz_gnmi`, `fuzz_paquet_meta`. Le WP de chaque
lecteur remplit sa cible.

`cargo-fuzz` exige la chaîne **nightly** : `cargo +nightly fuzz ...` (installée par la CI, WP020).

```sh
cargo +nightly fuzz build <cible>
rm -rf target/fuzz-corpus/<cible> && mkdir -p target/fuzz-corpus/<cible>
cargo +nightly fuzz run <cible> target/fuzz-corpus/<cible> -- -max_total_time=60
```

Le corpus est construit dans `target/fuzz-corpus/<cible>`, jamais dans le dépôt (CATALOGUE §1.4). 60 s au plus par
cible dans un `done_when` ; les campagnes longues tournent dans `nuit.yml` (WP020). `cargo check --manifest-path
fuzz/Cargo.toml` vérifie que les cibles compilent avec la chaîne stable.
