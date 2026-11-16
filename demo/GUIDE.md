# Démo locale NOS

Cette démo démarre le serveur et trois routeurs simulés (`pe-paris`, `pe-lyon`,
`pe-lille`). Elle recrée les certificats et les données à chaque démarrage.
Le compte `demo` / `demo` est public et réservé à cette démo locale : ne le
réutilisez pas ailleurs et n'exposez pas ses ports sur un réseau public.

## Démarrer

Depuis la racine du dépôt, avec Rust, OpenSSL et les outils SSH installés :

```sh
CARGO_BUILD_JOBS=3 demo/demarrer.sh
```

Le script compile les deux binaires, démarre les routeurs, enregistre les trois
équipements, lance `sync-from`, puis démarre le serveur. Il affiche les ports,
les identifiants de démo et le chemin des journaux. Pour ouvrir la CLI :

```sh
ssh -o PubkeyAuthentication=no -p 12024 demo@127.0.0.1
```

Saisissez `demo` au prompt du mot de passe. `?` affiche l'aide. Dans la CLI,
les opérations d'équipement peuvent être lancées pendant que le serveur reste
actif :

```text
devices device pe-paris check-sync
devices device pe-paris sync-from
devices device pe-paris compare-config
```

Ces commandes sont prises en charge par la CLI interactive depuis WP829. Le
test de démarrage vérifie le `sync-from` initial des trois routeurs ; les
commandes ci-dessus sont un parcours manuel et leur sortie dépend des
changements effectués depuis le démarrage.

RESTCONF est disponible sur
`https://127.0.0.1:18888/restconf/data/nos-server:system-state/status` :

```sh
curl --cacert "/tmp/nos-demo-$(id -u)/ca.pem" -u demo:demo \
  https://127.0.0.1:18888/restconf/data/nos-server:system-state/status
```

## Conteneur

Le banc humain de construction et de vérification est :

```sh
bash demo/conteneur/test-demo.sh
```

Il construit l'image depuis la racine du dépôt, lance les vérifications puis
supprime son conteneur, son image et ses fichiers temporaires. Pour démarrer
la démo en mode interactif :

```sh
demo/docker.sh
```

La sortie Docker complète n'est pas exercée dans ce clone ; voir
`agentwork/reports/wp835.md`.

## Arrêter

```sh
demo/arreter.sh
```

Le script arrête le serveur et les simulateurs. Les fichiers locaux restent
dans `/tmp/nos-demo-$(id -u)` et peuvent être supprimés manuellement.
