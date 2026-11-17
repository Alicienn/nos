# Adaptateurs NOS en Python

Ce dossier contient tout ce qu'il faut pour écrire et lancer des adaptateurs sud en Python : un kit
(`sdk-python/nos_adapter`), un adaptateur d'exemple, un adaptateur SNMP et un adaptateur REST générique.
Le protocole est `nos.adapter.v1` (fichier `crates/nos-adapter/proto/nos_adapter_v1.proto`).
Le contrat complet est `agentwork/propositions/contrats/WP1112-contrat-j11-python.md`.

## Disposition

| Dossier | Contenu |
|---|---|
| `sdk-python/nos_adapter/` | Le kit : `Adapter`, serveur gRPC, types, erreurs, identifiants, aide aux tests, kit de conformité, code généré `_proto/` |
| `example/` | Adaptateur d'exemple : un équipement inventé, en mémoire (module YANG `example-system`) |
| `snmp/` | Adaptateur SNMP v1, v2c, v3 : `nos_snmp/`, `mibs/`, `yang/`, `mappings/` |
| `rest/` | Adaptateur REST générique piloté par un fichier de correspondance YAML : `nos_rest/`, `yang/`, `mappings/` |
| `docs/` | Documentation de l'utilisateur (écrite par WP1130) |
| `requirements.txt` | Bibliothèques Python, licences permissives seulement |

Chaque adaptateur est un paquet d'adaptateur au sens de WP1102 : `adapter.yaml`, `yang/`, `bin/<exécutable>`.
Les exécutables ajoutent seuls `sdk-python` au chemin de Python : aucune variable `PYTHONPATH` n'est nécessaire.

## Lancer

NOS lance l'exécutable avec `NOS_ADAPTER_SOCKET`, `NOS_ADAPTER_TOKEN`, `NOS_ADAPTER_NAME` et
`NOS_ADAPTER_PROTOCOL`. Pour essayer à la main :

```sh
D=$(mktemp -d); chmod 700 "$D"
NOS_ADAPTER_SOCKET="$D/a.sock" NOS_ADAPTER_TOKEN=$(python3 -c 'import secrets;print(secrets.token_hex(32))') \
  adapters/example/bin/nos-example-adapter
```

## Tests

```sh
python3 -m pip install -r adapters/requirements.txt
python3 -m pytest -q adapters/sdk-python/tests
python3 -m pytest -q adapters/example/tests
python3 -m pytest -q adapters/snmp/tests
python3 -m pytest -q adapters/rest/tests
python3 -m compileall -q adapters
python3 -m pyflakes adapters
```

Dans un test, `nos_adapter.testing.AdapterHarness(adapter)` lance l'adaptateur sur une socket Unix
temporaire et l'appelle comme NOS. `nos_adapter.conformance.run(factory, scenario)` rend la liste des
manquements (vide = conforme).

## État

Le kit, l'adaptateur d'exemple et le banc de test fonctionnent. Le kit de conformité, SNMP et REST sont
des squelettes (`NotImplementedError("WP11xx")`) : le paquet qui les réalise est indiqué dans chaque corps.
