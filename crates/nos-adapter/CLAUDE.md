# nos-adapter (J11)

**Rôle** : Adaptateurs sud multi-protocoles : protocole gRPC `nos.adapter.v1` sur socket Unix, chargement et validation des paquets (`adapter.yaml`), supervision de processus isolés, intégration transactionnelle (`ExternalParticipant`), synchronisation/dry-run, notifications/actions et adaptateurs intégrés (`cli`, `tl1`, `restconf`).

**Contrat** : `agentwork/propositions/contrats/WP1101-contrat-j11-adaptateurs.md` (à recopier dans `contrats/` après validation humaine).

## Fichiers

- `proto/nos_adapter_v1.proto` — définition gRPC `nos.adapter.v1` (13 RPC, limites, délais) ;
- `src/lib.rs`, `src/errors.rs`, `src/protocol.rs`, `src/package.rs`, `src/backend.rs`, `src/credentials.rs`, `src/client.rs`, `src/supervisor.rs`, `src/mock.rs`, `src/participant.rs`, `src/sync.rs`, `src/events.rs`, `src/registry.rs` ;
- `src/bin/nos-mock-adapter.rs` — binaire de test scripté (jamais livré en production) ;
- `src/builtin/{mod,cli,tl1,tl1_codec,restconf}.rs` — adaptateurs Rust intégrés (`runtime.type: builtin`, même processus, aucune isolation).

## Tests

- `tests/*.rs` : tests d'acceptation verrouillés (écrits par les WP `T`) ;
- tests unitaires libres dans `src/`.

## Seuils

- mutation (`cargo mutants`) : au moins 70 % (80 % pour `credentials.rs`) ;
- couverture des lignes (`cargo llvm-cov`) : au moins 75 % ;
- recul des mesures de plus de 5 % : fusion bloquée.

## Règles Rust (brief)

- jamais de `unwrap()` / `expect()` en production, jamais de `#![allow(...)]`, pas de `panic!` sur une donnée externe ;
- pas d'`unsafe` (`unsafe_code = "forbid"`) ;
- erreurs typées avec `thiserror` (pas d'`anyhow`) ;
- chaque élément public est documenté (`missing_docs`) ;
- aucun secret (mot de passe, jeton, clé privée) dans un `Debug`, un `Display`, un journal, une trace ou un plan ;
- tout artefact distribué respecte la politique de provenance et de redistribution (`BRIEF-JUR-1`, `BRIEF-JUR-3`).
