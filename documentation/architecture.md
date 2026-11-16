# Architecture

Le dépôt est un workspace Cargo. Chaque module est une crate. Le résultat est un seul binaire :
`nos-server`.

## Les modules

| # | Crate | Rôle |
|---|---|---|
| M1 | `nos-yang` | Charger, compiler et interroger les modèles YANG (libyang 3 par la crate `yang3`) |
| M2 | `nos-data` | Arbre de données typé, chemins, fusion, différence, validation, XPath, codecs XML et JSON |
| M3 | `nos-store` | Stockage sur disque (`redb`), historique, empreintes, audit, export Git, réplication Raft |
| M4 | `nos-txn` | Transactions sur plusieurs équipements : plan, application, verrous, commit confirmé, vagues, règles |
| M5 | `nos-devices` | Inventaire, identifiants chiffrés, synchronisation, détection d'écarts, alarmes, flotte |
| M6 | `nos-connect` | Connecteurs NETCONF et gNMI, profils d'équipements, OpenConfig, interface des plugins CLI |
| M7 | `nos-services` | Templates XML, mémoire de service, cycle de vie, recalcul partiel, prévisualisation |
| M8 | `nos-north` | Portes d'entrée : RESTCONF, serveur NETCONF, JSON-RPC, CLI interactive, NACM, TLS |
| M9 | `nos-compat` | Chargement des paquets NSO, modèles de compatibilité, pont vers l'API Python |
| — | `nos-server` | Le binaire : assemblage, configuration, observabilité, grappe, mise à jour |
| — | `nos-testkit` | Simulateur d'équipements, scénarios, comparaison, kit de conformité, mesures |

Le cœur, celui sur lequel le projet est jugé, est **M2, M4 et M7**. Ses seuils de qualité sont plus hauts.

## Les couches

```text
        RESTCONF      JSON-RPC      NETCONF      CLI SSH      commandes
            \            |             |            |            /
             +-----------+------ nos-north (M8) ----+-----------+
                                    |
                              nos-server (assemblage)
                                    |
        +---------------------------+---------------------------+
        |                           |                           |
  nos-services (M7)           nos-txn (M4)               nos-compat (M9)
  templates, mémoire          plan, application          paquets, Python
        |                           |                           |
        +-------------+-------------+                           |
                      |                                         |
               nos-devices (M5) ---------- nos-connect (M6) ----+--> équipements
               inventaire, écarts          NETCONF, gNMI, profils
                      |
        +-------------+-------------+
        |             |             |
  nos-store (M3)  nos-data (M2)  nos-yang (M1)
  disque, Raft    arbre, diff    modèles YANG
```

## Les contrats

Un module n'utilise un autre module **qu'à travers son contrat**. Les contrats sont dans `contrats/` : des
traits Rust et le comportement attendu, cas limites compris. Seul un humain peut les modifier.

Cette règle a deux effets :

- une bibliothèque externe reste cachée derrière un contrat. `libyang` n'est visible que dans `nos-yang`,
  `redb` que dans `nos-store` ;
- un agent peut travailler sur un module en ne lisant que les contrats de ses voisins.

## Le trajet d'une transaction

Prenons `nos-server equipement r1 appliquer --set /ex-conf:conf/description=nouvelle`.

1. **Analyse** (`nos-north`) : la ligne de commande devient une modification typée. Le chemin est vérifié
   contre le modèle YANG.
2. **Plan** (`nos-txn`, avec `nos-data`) : la modification est appliquée à la copie de la configuration. La
   différence entre l'ancienne et la nouvelle copie donne le plan, avec son empreinte. Cette étape est une
   fonction pure : aucune connexion.
3. **Contrôles** (`nos-txn`) : validation YANG (`must`, `when`, `leafref`), règles de sécurité, droits NACM.
4. **Verrous** (`nos-txn`) : seuls les équipements touchés sont verrouillés. Deux transactions sur des
   équipements différents ne se bloquent jamais.
5. **Intention** (`nos-store`) : la transaction est notée sur disque **avant** tout envoi. Après un arrêt
   brutal, le serveur sait donc ce qui était en cours.
6. **Envoi** (`nos-connect`) : sur chaque équipement, `lock`, `edit-config`, `validate`, `commit`, selon les
   réglages du profil. Si un équipement refuse, les autres sont restaurés.
7. **Vérification** (`nos-devices`) : la configuration est relue et comparée à la configuration voulue.
8. **Clôture** (`nos-store`) : la nouvelle copie devient un commit de l'historique, avec l'auteur, le message
   et l'identifiant de transaction.

L'engagement central du projet tient à l'étape 2 : **le plan affiché est exactement ce qui est envoyé**.

## Le stockage

- Le magasin est transactionnel et pur Rust (`redb`), caché derrière le contrat de M3.
- Il garde tout l'historique : on peut relire la configuration d'un équipement à n'importe quel instant.
- Chaque branche de l'arbre porte une empreinte. Comparer deux configurations revient souvent à comparer
  deux empreintes, ce qui rend la détection d'écarts rapide.
- Le format a été conçu dès J1 pour la réplication Raft de J8.

## Les services Python

Le code Python d'un paquet tourne dans un processus séparé, relié au serveur par gRPC (`tonic`). Le serveur
surveille ces processus et les relance. Un plantage du code Python ne fait pas tomber le serveur.

## Choix techniques

| Sujet | Choix |
|---|---|
| Langage | Rust stable, édition 2024, `unsafe` interdit dans le workspace |
| Asynchrone | `tokio` |
| YANG | libyang 3 par `yang3` |
| SSH et NETCONF | `russh`, XML avec `quick-xml` |
| HTTP et TLS | `axum`, `rustls` |
| gRPC | `tonic`, `prost` |
| Stockage | `redb` |
| Réplication | `openraft` |
| Suivi | `tracing`, OpenTelemetry, Prometheus |
| Sécurité | `aes-gcm` (identifiants), `argon2` (mots de passe), `x509-parser` |
| Git | `gix` |

Les règles de lint du workspace interdisent `unwrap()` et `expect()` dans le code, et demandent une
documentation pour chaque élément public.

## Feuille de route

| Jalon | Contenu |
|---|---|
| J0 | Banc de test et outillage |
| J1 | Tranche fine : un équipement, plan, application, vérification, écart |
| J2 | Tout ou rien : plusieurs équipements, verrous, retour en arrière, commit confirmé |
| J3 | Services : templates, mémoire de service, prévisualisation, redéploiement |
| J4 | Portes d'entrée : RESTCONF, NETCONF, JSON-RPC, CLI |
| J5 | Multi-constructeurs : Juniper, Arista, OpenConfig, gNMI, kit de conformité |
| J6 | Compatibilité avec les paquets NSO, API Python |
| J7 | Exploitation : NACM, audit, alarmes, notifications, vagues, règles, Git |
| J8 | Échelle : 10 000 équipements simulés, plusieurs serveurs, mises à jour sans coupure |
| v1.0 | J0 à J8 terminés et validés |

Un jalon est terminé quand tous ses scénarios de bout en bout passent **et** qu'un humain l'a validé. Le
détail est dans [BRIEF-AGENTS.md](../BRIEF-AGENTS.md).
