# Proposition de contrat — `nos-connect` (M6, J1) (WP104)

Proposition à recopier par l'humain dans `contrats/nos-connect/` après validation. Les signatures Rust font foi dans `crates/nos-connect/src/{erreurs,netconf_transport,netconf_client,schemas,profil}.rs` (corps `unimplemented!()`, sauf accesseurs et constructeurs triviaux) ; la documentation `///` de chaque fonction contient les règles détaillées et un exemple (`no_run` quand il ouvre une connexion). Ce document donne la vue d'ensemble, les séquences d'échanges, les invariants, le format du profil, les choix, et les points qui demandent une décision humaine.

Consommateurs : M5 `nos-devices` (WP105, WP121, WP122), M4 `nos-txn` (WP106, WP123, WP124), `nos-server` (WP127). Réalisation : WP118 (`netconf_transport.rs`), WP119 (`netconf_client.rs`, `schemas.rs`), WP120 (`profil.rs`). Tests : WP118T, WP119T, WP120T.

## 1. Rôle et frontières

`nos-connect` parle aux équipements. En J1 : NETCONF sur SSH (RFC 6241, 6242), téléchargement des modèles (RFC 6022 `get-schema`, YANG library RFC 8525 / RFC 7895) et profils déclaratifs. Le brief exclut tout NED Cisco : le connecteur est générique et un **profil YAML** dit comment piloter l'équipement. gNMI, OpenConfig, plugins CLI, notifications, abonnements sont hors de ce contrat (J5, J7).

| Fichier | Contenu public |
|---|---|
| `erreurs.rs` | `ErreurConnexion`, `ErreurRpc`, `TypeErreurRpc`, `EtiquetteRpc`, `SeveriteRpc`, `ElementInfo` |
| `netconf_transport.rs` | `ModeTrames`, `DecodeurTrames`, `encoder_trame`, `Secret`, `Authentification`, `VerificationHote`, `DelaisTransport`, `CibleSsh`, `FluxSsh`, `TransportNetconf`, constantes |
| `netconf_client.rs` | `Capacites`, `Filtre`, `OptionTest`, `OptionErreur`, `OptionsEdition`, `ObservateurEchanges`, `ClientNetconf`, `SessionEquipement`, `Connecteur`, `ConnecteurNetconf`, constantes de capacités |
| `schemas.rs` | `SchemaDistant`, `lister_schemas`, `telecharger_schema`, `lire_bibliotheque`, `CacheSchemas` (implémente `SourceModules`) |
| `profil.rs` | `NiveauSupport`, `SourceModeles`, `SelectionModules`, `ProfilEquipement`, `ReglagesEffectifs`, `correspond_motif`, `RegistreProfils` |

Dépendances (contrat WP102 accepté, `d128917`) : `nos_yang` (`JeuDeModules`, `SourceModules`, `IdentifiantBibliotheque`, `ErreurYang`, `analyser_module`), `nos_data` (`IdDatastore`, `ModeDefauts`, `CapaciteAvecDefauts`, `Suppression`, `OperationParDefaut`, `ErreurDonnees`) ; contrat WP101 corrigé `63a1d8e`. Le client **n'encode ni ne décode** de données : `edit_config` reçoit les octets du contenu de `<config>`, `get_config` rend ceux du contenu de `<data>` ; l'encodage et le décodage sont ceux de `nos_data::codec_xml` (pas de second encodeur XML). `Cargo.toml` : le workspace déclare `yaml_serde` (pas `serde_yaml`, que la spec cite) ; c'est `yaml_serde` qui lit les profils.

## 2. Séquences d'échanges

Les exemples utilisent un module inventé `ex-conf` (`urn:example:conf`). Les messages sont montrés sans le découpage.

### 2.1 Ouverture : SSH, `<hello>`, version de base

```text
TransportNetconf::connecter_ssh      TCP (port 830 par défaut) ; échange de clés ; la clé d'hôte est
                                     comparée à VerificationHote AVANT l'authentification ; mot de
                                     passe ; sous-système "netconf" (jamais un shell)
ClientNetconf::ouvrir
  client  -> <hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities>
               <capability>urn:ietf:params:netconf:base:1.0</capability>
               <capability>urn:ietf:params:netconf:base:1.1</capability>
             </capabilities></hello>]]>]]>          (envoyé sans attendre celui du serveur)
  serveur -> <hello ...><capabilities>... base:1.0, base:1.1, candidate, validate,
               urn:example:conf?module=ex-conf&amp;revision=2024-01-10 ...</capabilities>
             <session-id>4</session-id></hello>]]>]]>
  les deux ont base:1.1 -> TransportNetconf::passer_aux_morceaux (plus haute version commune)
  seulement base:1.0 en commun -> on reste en fin de message pour toute la session
  aucune base commune -> AucuneVersionCommune ; pas de session-id -> HelloInvalide
                         (session fermée sans <close-session>)
```

Les deux `<hello>` sont **toujours** en mode fin de message, même quand 1.1 est négociée (RFC 6242 §4.1). Le `<hello>` du client ne contient jamais de `<session-id>` (RFC 6241 §8.1).

### 2.2 Lecture de la configuration (M5)

```text
client  -> <rpc message-id="1" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><get-config><source><running/></source><filter type="subtree"><conf xmlns="urn:example:conf"/></filter></get-config></rpc>
serveur -> <rpc-reply message-id="1" xmlns="..."><data><conf xmlns="urn:example:conf">...</conf></data></rpc-reply>
```

`lire_config` rend les octets de `<conf ...>...</conf>` (l'intérieur de `<data>`), sans re-sérialisation **hormis** la recopie, sur chaque élément de premier niveau, des `xmlns` hérités de `<rpc-reply>` et de `<data>` (§4.2) ; le fragment peut donc porter le `xmlns` NETCONF par défaut, que `decoder_xml` accepte (il permet toujours les déclarations `xmlns`, voir la doc de `crates/nos-data/src/codec_xml.rs`, section « Entrée » ; `contrats/nos-data/data.md` n'existe pas encore) ; M5 les décode avec `nos_data::codec_xml::decoder_xml`. Le filtre vient de `ReglagesEffectifs::filtres_lecture` (un appel par racine, ou une racine par appel, au choix de M5).

### 2.3 Écriture sur un datastore candidat (M4)

Séquence imposée par les `etapes` du plan (WP106) ; chaque ligne est une opération du client :

```text
1. lock(candidate)               <lock><target><candidate/></target></lock>                  -> <ok/>
2. edit_config(candidate, charge) <edit-config><target><candidate/></target><config>CHARGE</config></edit-config> -> <ok/>
3. validate(candidate)           <validate><source><candidate/></source></validate>          -> <ok/>   (si reglages.valider)
4. commit                        <commit/>                                                   -> <ok/>
5. unlock(candidate)             <unlock><target><candidate/></target></unlock>              -> <ok/>
```

`CHARGE` est le contenu de `<config>` **octet pour octet** (apport « signature » n°1) ; `default-operation`, `test-option` et `error-option` ne sont écrits que si `OptionsEdition` les donne (M4 met `OptionsEdition::operation_defaut = Some(reglages.operation_par_defaut)`, donc `<default-operation>` est écrit ; seuls `test-option` et `error-option` restent absents en J1). Échec après l'étape 2 : `discard_changes` puis `unlock`. Échec avant : `unlock` si le verrou a été pris. Pour un datastore `running` : `lock(running)`, `edit_config(running)` (exige `:writable-running`), `unlock(running)`.

L'observateur ([`ObservateurEchanges`]) reçoit chaque message envoyé et reçu, `<hello>` compris, **avant découpage** : c'est ce qui permet à M4 de comparer le contenu de `<config>` envoyé à `plan.charge`.

### 2.4 Modèles : liste puis téléchargement

```text
lire_bibliotheque:
  capacité yang-library:1.1 annoncée (ou aucune) -> <get><filter type="subtree"><yang-library xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-library"/></filter></get>
  sinon / en cas d'échec                         -> <get><filter type="subtree"><modules-state xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-library"/></filter></get>
  puis JeuDeModules::depuis_bibliotheque_xml(octets, "ietf-datastores:running")
  puis completer_avec(JeuDeModules::depuis_capacites(hello.toutes))
lister_schemas:
  <get><filter type="subtree"><netconf-state xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"><schemas/></netconf-state></filter></get>
telecharger_schema:
  <get-schema xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"><identifier>ex-conf</identifier><version>2024-01-10</version><format>yang</format></get-schema>
  -> <rpc-reply ...><data xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring">module ex-conf { ... }</data></rpc-reply>
```

Règle de `remplir` (alignée sur le contrat WP101 corrigé) : les modules du jeu **et** les dépendances `import` / `include` absentes du jeu sont téléchargés, ces dépendances étant lues par `nos_yang::contexte::analyser_module` (publique, avec `AnalyseModule` et `DependanceModule`) ; `depuis_capacites` ne retient que les capacités portant `module=`.

Ensuite, côté M5 : `ProfilEquipement::appliquer_selection(&mut jeu)`, `CacheSchemas::remplir(&mut session, &jeu)` (modules du jeu et dépendances `import` / `include`, une seule fois chacun), `ConstructeurContexte::depuis_jeu(&jeu, &cache)?.compiler()`.

## 3. Découpage des messages (`DecodeurTrames`, `encoder_trame`)

Aucune entrée-sortie : testable et fuzzable (WP126).

- **Fin de message** : `message` + `]]>]]>`. Le séparateur peut être coupé entre deux lectures.
- **Morceaux** : `\n#<taille>\n<octets>` répété, puis `\n##\n`. Exemple exact : `<rpc/>` (6 octets) s'encode `\n#6\n<rpc/>\n##\n`. La taille compte des **octets** UTF-8. Taille : 1 à 10 chiffres, sans zéro initial, de 1 à 4294967295.
- Rejets (`TrameInvalide`, jamais de `panic!`) : taille de morceau 0, zéro initial (`#012`), plus de 10 chiffres, valeur > 4294967295, caractère non chiffre, LF initial manquant, `\n##\n` sans morceau préalable, **`]]>]]>` reçu à la place d'un en-tête en mode morceaux** (équipement resté en 1.0), message vide dans les deux modes. Dans la charge d'un morceau, `]]>]]>` est une donnée.
- Blancs (espace, tabulation, `\r`, `\n`) entre deux messages en mode fin de message : ignorés.
- Limite de taille (défaut 256 Mio, `avec_limite`) : elle porte sur la **charge utile** (sans séparateur ni en-têtes) ; un message de `limite` octets est accepté, `limite + 1` refusé (`MessageTropGrand { limite }`), dans les deux modes ; **aucune** réservation de mémoire d'après une taille annoncée (RFC 6242 §4.2).
- `alimenter` n'analysis rien : elle vérifie seulement que le décodeur n'est pas en erreur et que les octets non analysés ne dépassent pas `limite + 64` (borne de mémoire si l'appelant n'appelle pas `suivant`). Syntaxe et taille sont contrôlées par `suivant` (et donc `pousser`), à chaque message.
- Après une erreur, le décodeur est définitivement en erreur. `terminer()` rend `TrameInvalide` si un message est incomplet à la fin du flux.
- `changer_mode` entre deux messages relit les octets en attente dans le nouveau mode ; `TransportNetconf` utilise `alimenter` + `suivant` (un message à la fois) pour que le passage après le `<hello>` soit sûr même quand le message suivant est déjà arrivé dans le même paquet. `pousser` (= `alimenter` + `suivant` en boucle) ne sert que quand le mode ne change plus.

## 4. Capacités et contrôle avant envoi

`Capacites` (champs publics, `Default`) : `base_1_0`, `base_1_1`, `candidate`, `writable_running`, `validate`, `confirmed_commit`, `rollback_on_error`, `startup`, `xpath`, `monitoring`, `avec_defauts`, `bibliotheque`, `modules_annonces`, `toutes`. Une capacité se reconnaît à son URI sans paramètres ; les inconnues restent dans `toutes` et sont ignorées (RFC 6241 §8).

| Opération | Capacité exigée si absente → `CapaciteAbsente { capacite }`, rien d'envoyé |
|---|---|
| `lock`, `unlock`, `get_config`, `edit_config`, `validate` sur `Candidate` | `candidate` |
| `commit`, `discard_changes` | `candidate` |
| tout sur `Startup` | `startup` |
| `edit_config` sur `Running` | `writable-running` |
| `validate`, `OptionsEdition::test` | `validate` |
| `OptionErreur::RollbackOnError` | `rollback-on-error` |
| `Filtre::XPath` | `xpath` |
| `get_schema`, `lister_schemas`, `telecharger_schema` | `ietf-netconf-monitoring` |
| `copy_config` vers `Running` | `writable-running` ; vers `Candidate` / `Startup` : `candidate` / `startup` |
| `Intended`, `Operational` | `datastore <identité>` (pas une cible NETCONF 1.x) |

Refus locaux (`OperationRefusee`, rien d'envoyé, testables par WP119T) : `delete_config(Running)` ; `copy_config(x, x)`.

Le client ne réessaie jamais seul une opération. Le délai `reponse` est un délai d'inactivité. `DelaiDepasse.operation` est toujours le nom de l'opération NETCONF (`connexion`, `hello`, `get-config`...).

### 4.1 Session inutilisable, annulation, fermeture

- Après `DelaiDepasse`, `TrameInvalide`, `MessageTropGrand`, `ReponseInattendue`, une erreur réseau **ou l'abandon du futur d'une opération entre l'envoi et la fin de la lecture de la réponse**, `est_utilisable()` vaut `false` et toute opération rend `SessionFermee` sans rien envoyer.
- Cas de test (annulation) : `get_config` contre un simulateur muet, futur abandonné au bout de 100 ms (`tokio::time::timeout`), puis `get_config` : `SessionFermee` ; le simulateur n'a reçu qu'une requête. Un futur abandonné avant l'envoi ne change rien.
- `close_session` / `fermer` sur une session inutilisable : ferme le transport **sans rien envoyer** et rend `Ok(())` ; la fermeture de la session SSH rend les verrous. `est_utilisable()` fait partie du trait `SessionEquipement`.
- « Deux RPC en même temps » et « envoi après `close_session` » sont impossibles par le typage (`&mut self`, `close_session(self)`) : garanties de compilation, pas des cas de test.

### 4.2 Octets rendus par `get_config` et `get`

Fragment autonome, valide pour `decoder_xml` : les enfants de `<data>`, chacun tel que reçu, avec en plus, **sur chaque élément de premier niveau, les déclarations `xmlns` / `xmlns:préfixe` héritées de `<rpc-reply>` et de `<data>`** qu'il ne porte pas déjà (la sienne l'emporte) ; blancs entre éléments de premier niveau supprimés, rien d'autre modifié. Exemple :

```text
<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="3"><data xmlns:ex="urn:example:conf"><ex:conf><ex:nom>a</ex:nom></ex:conf></data></rpc-reply>
  rend : <ex:conf xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:ex="urn:example:conf"><ex:nom>a</ex:nom></ex:conf>
```

Toute valeur interpolée dans une requête (identifiant, version, format, XPath, `session-id`) est échappée ; `config` et le contenu d'un filtre de sous-arbre sont du XML copié tel quel. Le client ne journalise jamais le contenu d'un message ; l'observateur reçoit les octets bruts (à lui de filtrer). `with-defaults` est une déclaration de l'équipement : le client ne l'envoie pas en paramètre.

## 5. Erreurs

| Variante | Quand |
|---|---|
| `Reseau`, `Ssh` | TCP / SSH (sous-système refusé, algorithmes, canal), avec `hote:port` |
| `CleHoteRefusee` | clé d'hôte différente ou inconnue ; **avant** l'authentification ; `empreinte_attendue: None` = hôte absent du fichier des hôtes connus |
| `AuthentificationRefusee` | mot de passe refusé ; nomme l'hôte et l'utilisateur, jamais le secret |
| `DelaiDepasse` | `operation` = nom de l'opération NETCONF (`connexion`, `hello`, `get-config`...) |
| `TrameInvalide`, `MessageTropGrand` | découpage (§3) |
| `HelloInvalide`, `AucuneVersionCommune` | `<hello>` du serveur (§2.1) |
| `XmlInvalide` | XML mal formé, `<!DOCTYPE`, réponse sans `<data>`, `get-schema` illisible |
| `ReponseInattendue` | `message-id` absent ou différent, ou réponse qui n'est pas un `<rpc-reply>` ; garde les `<rpc-error>` éventuelles (`erreurs`) |
| `OperationRefusee` | refus local de la RFC (`delete_config(Running)`, `copy_config(x, x)`) |
| `Rpc` | au moins une `<rpc-error>` `error` ; **toutes** les `<rpc-error>` de la réponse sont gardées, dans l'ordre, avec `type`, `tag`, `severity`, `app-tag`, `path`, `message`, `info` |
| `CapaciteAbsente` | §4 |
| `SessionFermee` | session close ou inutilisable |
| `ProfilInvalide` | fichier ou champ de profil fautif (avec chemin, ligne et champ si connus) |
| `ProfilIncompatible` | profil incompatible avec les capacités ou les modules de l'équipement |
| `AucunProfilReconnu`, `ProfilsAmbigus` | registre de profils (§6.3) |
| `CacheDansLeDepot` | cache des modèles dans un dépôt git du projet |
| `SecretAbsent` | variable d'environnement absente ou vide ; nomme la variable |
| `Schema`, `Donnees` | erreurs transmises de M1 et M2 |
| `Io` | fichier du cache, d'un profil, clé privée |
| `Operation` | enveloppe ajoutée par `ClientNetconf` **et par `connecter_ssh`** (opération `connexion`) : équipement + opération + erreur de fond (`cause()`) |

`ErreurConnexion` dérive `Debug, Clone, PartialEq, Eq`.

`ErreurRpc` : `type_erreur` (`transport`, `rpc`, `protocol`, `application`), `etiquette` (annexe A de RFC 6241, `Autre(String)` pour une étiquette inconnue), `severite` (`Error`, `Warning`), `etiquette_app`, `chemin`, `message`, `info: Vec<ElementInfo>` ; `info_texte("session-id")` donne le détenteur d'un verrou refusé. Réponse dont toutes les `<rpc-error>` sont `warning` : succès, avertissements lisibles par `derniers_avertissements()`.

Aucune erreur, aucun `Debug`, aucun `Display` ni événement `tracing` ne contient un secret (`Secret` affiche `***`).

## 6. Profils

### 6.1 Format YAML — exemple complet (équipement inventé)

```yaml
# profils/exemple-routeur/profil.yaml — équipement fictif, aucune marque réelle
nom: exemple-routeur
marque: exemple
modele: routeur-x1000        # modèle ou simulateur (`sr-os` pour le profil SR OS)
famille: routeur-x
versions_logiciel: ["1.2", "1.3"]
niveau_support: communautaire          # certifie | simulateur | communautaire
reconnaissance:
  - "urn:example:conf*"
  - "urn:ietf:params:netconf:capability:candidate:1.0"
modules:
  source: get-schema
  depart: ["example-conf"]
  inclure: ["example-*"]
  exclure: ["example-debug"]
fonctionnalites:
  example-conf: ["ipv6", "vlan"]
datastore_cible: candidate             # running | candidate
verrouiller: true
valider_avant_commit: true
suppression: delete                    # delete | remove
operation_par_defaut: merge            # merge | replace | none (défaut merge)
mode_defauts: ~                        # report-all | trim | explicit | report-all-tagged ; absent = hello
filtres_lecture:
  - '<conf xmlns="urn:example:conf"/>'
delais:
  connexion_s: 10
  reponse_s: 60
```

Règles : champs inconnus refusés ; obligatoires `nom`, `marque`, `modele`, `famille`, `niveau_support`, `reconnaissance`, `modules.depart`, `datastore_cible`, `filtres_lecture` ; un champ absent d'un profil n'est jamais deviné quand il est obligatoire ; défauts des autres : `versions_logiciel: []`, `modules.source: get-schema`, `inclure: []`, `exclure: []`, `fonctionnalites: {}`, `verrouiller: true`, `valider_avant_commit: true`, `suppression: delete`, `operation_par_defaut: merge`, `mode_defauts` absent, délais 10 s / 60 s. Une valeur hors liste donne `ProfilInvalide` avec la valeur reçue et les valeurs permises. **Aucun secret** dans un profil (ni mot de passe, ni phrase, ni clé).

Niveaux de support (brief) : `certifie` = « validé sur matériel », `simulateur` = « testé sur simulateur », `communautaire` = « communautaire non vérifié ».

### 6.2 Réglages effectifs

`reglages_effectifs(&Capacites)` : `valider` = profil **et** `:validate` ; `cible = Candidate` sans `:candidate` ou `Running` sans `:writable-running` → `ProfilIncompatible` ; `mode_defauts` = celui du profil s'il est forcé (il prime comme une capacité de NED chez NSO, `NSO-DEVICE-DEFAUTS-01`), sinon le mode de base annoncé par `with-defaults` (`NSO-DEVICE-DEFAUTS-06`, `RFC6243-4.3`), sinon `Explicite` (`RFC6243-2`). M4 et M5 n'utilisent que ces réglages.

**Flux des réglages (B5)** : (1) un `ConnecteurNetconf` par profil (`pour_profil` : délais du profil, réglages calculés à chaque ouverture depuis le `<hello>`) ; la session expose `reglages()` ; (2) pour un calcul sans connexion (M4 `calculer_plan`, fonction pure), M5 conserve dans l'inventaire les `Capacites` du dernier `<hello>` (leurs URI) et M4 appelle `reglages_effectifs(&Capacites)` ; (3) les deux voies donnent les mêmes réglages. `operation_par_defaut` est dans les réglages : M4 la met dans `OptionsEdition::operation_defaut`. `with-defaults` : déclaration lue, jamais demandée.

### 6.3 Reconnaissance et sélection des modules

- `reconnait` : chaque motif de `reconnaissance` (`*` = toute suite de caractères, correspondance sur l'URI **entière** paramètres compris) doit correspondre à au moins une capacité.
- `RegistreProfils::reconnaitre` : zéro profil → `AucunProfilReconnu { essayes }`, plusieurs → `ProfilsAmbigus { candidats }`. Jamais « le premier ». `depuis_repertoire("profils")` lit `profils/<nom>/profil.yaml` (le dossier porte le nom du profil) ; `noms()` fournit à M5 la liste `profils_connus`.
- `appliquer_selection` (voir sa doc) : garde les modules implémentés qui correspondent à `depart` ou `inclure` et pas à `exclure`, retire les modules importés seulement (les imports sont résolus par `depuis_jeu` via les textes), garde les modules de déviation nécessaires, remplace les fonctionnalités annoncées par celles du profil avec `JeuDeModules::definir_fonctionnalites` (WP101, qui garde `identifiant_contenu` et `format_source`).

## 7. Invariants

- **C1** : `encoder_trame` puis `DecodeurTrames::pousser` redonne le message, quelle que soit la façon dont le flux est découpé en lectures (tests de propriétés, WP118T).
- **C2** : le décodeur ne panique sur aucune suite d'octets, et ne réserve pas de mémoire d'après une taille annoncée.
- **C3** : la clé d'hôte est vérifiée avant l'envoi de tout secret ; aucune option n'accepte une clé inconnue.
- **C4** : le `message-id` est un entier croissant à partir de 1 ; une réponse au `message-id` différent ferme la session.
- **C5** : le contenu de `<config>` (et du filtre) émis est égal octet pour octet à l'argument de l'appelant.
- **C6** : une opération dont la capacité manque n'envoie rien et ne consomme pas de `message-id`.
- **C7** : l'observateur voit exactement les octets confiés au transport (avant découpage), dans l'ordre.
- **C8** : aucun secret dans `Debug`, `Display`, erreurs, traces.
- **C9** : aucun fichier du cache dans le dépôt ; aucune URL de `location` n'est suivie.
- **C10** : un futur d'opération abandonné entre l'envoi et la réponse rend la session inutilisable ; `close_session` sur une session inutilisable n'envoie rien et rend `Ok(())`.
- **C11** : toute valeur interpolée dans une requête est échappée ; aucun contenu de message n'est journalisé.

## 8. Choix qui s'écartent de la spec ou la complètent

Chacun est aussi dans le rapport (`agentwork/reports/wp104.md`) ; la plupart sont des ajouts, pas des changements de signature.

1. **Trait `SessionEquipement`** : en plus de la liste de la spec (`capacites`, `lire_config`, `editer`, `verrouiller`, `deverrouiller`, `valider`, `valider_candidat`, `abandonner`, `fermer`), ajout de `lire_etat` (`<get>`) et `obtenir_schema` (`<get-schema>`). Sans eux, `lire_bibliotheque`, `lister_schemas` et `CacheSchemas::remplir`, génériques sur le trait (M5 les appelle sur une session générique), ne pourraient rien lire. Ajout aussi de `derniers_avertissements` (méthode par défaut).
2. **`CleHoteRefusee`** gagne `empreinte_attendue: Option<String>` : WP118T exige que l'erreur « donne les deux empreintes ».
3. **Variantes ajoutées** : `AucuneVersionCommune`, `ReponseInattendue`, `AucunProfilReconnu`, `ProfilsAmbigus` (les tests de WP118T à WP120T attendent des erreurs typées distinctes), `Operation` (WP119T : « l'erreur nomme l'équipement et l'opération » pour toutes les erreurs ; les variantes imposées ne portent pas toujours ces informations). Conséquence : une erreur rendue par `ClientNetconf` est `Operation { source }` ; on teste sa nature par `cause()` (`Rpc` reste la variante de fond d'une `<rpc-error>`). Variante de repli si l'humain refuse l'enveloppe : ajouter `equipement` et `operation` aux variantes concernées.
4. **`ErreurConnexion` dérive `Debug, Clone, PartialEq, Eq`** (`ErreurDonnees` l'est depuis WP102).
5. **`ClientNetconf` n'est pas générique** : `ouvrir` accepte un `TransportNetconf<F>` quelconque et efface le type du flux.
6. **`Capacites`** gagne `base_1_0`, `startup`, `xpath`, `monitoring` (conditions de contrôle du §4) ; `depuis_uris` et `depuis_hello_xml` permettent de la construire (tests de profil : `hello_exemple.xml`).
7. **`DecodeurTrames`** gagne `alimenter`, `suivant`, `terminer`, `mode`, `limite`, `octets_en_attente` (§3).
8. **`ClientNetconf::ouvrir_avec_observateur`** : pour que l'observateur voie aussi les `<hello>` (M4 : `MessageEnvoye { etape: None }`).
9. **`appliquer_selection` rend `Result`** (la spec ne dit rien) : un module de départ introuvable doit être une erreur.
10. **`RegistreProfils`** (absent de la liste du WP104, requis par WP120 et WP120T).
11. **`Secret::nouveau`, `Secret::exposer`** (tests et SSH). `Display` de `Secret` existe et affiche `***` (spec de WP104) ; WP118 dit « n'implémente pas `Display` » : la spec du contrat prime.
12. **`FluxSsh`** : type opaque du flux SSH (le type de canal `russh` ne fait pas partie du contrat).
13. **`rpc_brut`** rend l'intérieur du `<rpc-reply>` ; il contourne le contrôle de capacités (tests seulement). `delete-config` et `copy-config` n'ont pas de méthode (non utilisés en J1, la spec dit « non utilisé »).
14. **`yaml_serde`** à la place de `serde_yaml` (workspace).
15. **Corrections après relecture** : `copy_config` et `delete_config` (avec refus locaux) ; `SessionEquipement::est_utilisable` et `reglages` ; `ClientNetconf::reglages`, `avec_reglages`, `ConnecteurNetconf::pour_profil` ; `TransportNetconf::operation_courante` ; variante `OperationRefusee` ; `ReponseInattendue.erreurs` ; champs de profil `modele` et `operation_par_defaut` ; `connecter_ssh` enveloppe ses erreurs dans `Operation` (opération `connexion`) ; règles `known_hosts` (`[hote]:port`, plusieurs clés, `@revoked`, entrées hachées et `@cert-authority` refusées en J1) ; `texte_module` du cache aligné sur `RepertoireModules` ; `session-id` dans `1..=u32::MAX`.

## 9. Exigences couvertes

| Identifiants | Où |
|---|---|
| `RFC6242-3-MUST-2` | port 830 par défaut, sous-système `netconf` : `CibleSsh::nouvelle`, `connecter_ssh` |
| `RFC6241-8.1-MUST-1`, `-MUST-10` | `ClientNetconf::ouvrir` : `<hello>` envoyé sans attendre |
| `RFC6241-8.1-MUST-4`, `-MUST-5` | `AucuneVersionCommune`, plus haute version commune |
| `RFC6241-8.1-MUST-6`, `-MUST-9` | `session-id` obligatoire du serveur → `HelloInvalide`, fermeture sans `close-session` |
| `RFC6241-8.1-MUST-7` | `<hello>` du client sans `session-id` |
| `RFC6241-8-MUST-1` | capacités inconnues ignorées (`Capacites::depuis_uris`) |
| `RFC6242-4.1-MUST-1`, `RFC6242-4.3-MUST-1` | `]]>]]>` après chaque message en fin de message, y compris les `<hello>` |
| `RFC6242-4.2-MUST-1`, `RFC6242-4.2-MUST-2` | rejet des morceaux invalides, limite de taille, aucune allocation d'après la taille annoncée |
| `RFC6242-6-MUST-1`, `NSO-DEVICE-HOSTKEY-03` | `VerificationHote` obligatoire avant l'authentification ; empreinte attendue comparée |
| `RFC6242-6-MUST-2` | `AuthentificationRefusee` |
| `RFC6241-4.1-MUST-1`, `-MUST-2` | `message-id`, réponse au même `message-id` |
| `RFC6241-4.3-MUST-1` | `ErreurRpc` complète, `Rpc` |
| `RFC6241-4.5-MUST-2` | une opération à la fois (`&mut self`), réponses dans l'ordre |
| `RFC6241-7.2-MUST-1`, `-MUST-2` | `edit_config` : `config` dans l'espace de noms du modèle, copié tel quel |
| `RFC6241-7.3-MUST-1` | `exigence-na` : règle du **serveur** (il rend `invalid-value`). Le client ajoute un refus local (`copy_config(x, x)`), mais ne « couvre » pas l'exigence |
| `RFC6241-7.5-MUST-1`, `-MUST-5`, `RFC6241-7.6-MUST-1` | `lock`, `unlock`, détenteur du verrou dans `info` |
| `RFC6241-8.3.4.1-MUST-2`, `-MUST-3` | `commit`, `in-use` rendu en `Rpc` |
| `RFC6022-2.1.3-MUST-1` | `lister_schemas` : une entrée par version |
| `RFC7895-2.1.2-MUST-1` | `lire_bibliotheque` (`modules-state`) |
| `NSO-DEVICE-SCHEMAS-01`, `-03`, `-04` | modèles de l'équipement : `hello`, YANG library, `get-schema`, cache |
| `NSO-DEVICE-SYNCFROM-01` | `lire_config` (lecture de la config de l'équipement) |
| `RFC6243-2-MUST-1`, `RFC6243-4.3-MUST-1`, `NSO-DEVICE-DEFAUTS-01`, `-06` | `with-defaults` dans `Capacites`, `ReglagesEffectifs::mode_defauts` |

## 9 bis. Alignement sur le contrat WP102 corrigé (`9989a44`, accepté en `d128917`)

- `nos_data::codec_xml::encoder_edition_xml` rend maintenant un `Result` (une valeur mêlant `'` et `"` donne `ErreurDonnees::AttributInvalide`). `nos-connect` **n'appelle pas** l'encodeur : `edit_config` reçoit déjà les octets du contenu de `<config>`. Aucune signature de M6 ne change ; si une erreur d'encodage doit traverser M6, elle prend la forme `ErreurConnexion::Donnees(ErreurDonnees::AttributInvalide { .. })` (conversion `From` déjà fournie). C'est M4 qui l'obtient, avant d'ouvrir une session, et la propage dans `ErreurTxn`.
- Lecture de la config (M5) : `Inconnus::Rejeter` est recommandé pour les synchronisations ; `decoder_xml_detaille` / `decoder_edition_xml_detaille` rendent les éléments ignorés. Le client rend les octets de `<data>` sans les interpréter, mais avec les `xmlns` hérités recopiés sur chaque élément de premier niveau (§4.2) : le fragment est autonome et accepté tel quel par `decoder_xml` ; rien à retirer côté M6.
- `GenreOperation::Suppression` devient `Effacement` : M6 ne cite que `nos_data::fusion::Suppression` (`Delete` / `Remove`, choix du profil), inchangé.

## 10. Points ouverts (détail dans le rapport, `## Question`)

1. Enveloppe `Operation` : acceptée par l'orchestrateur (décision après relecture).
2. **Garanties de compilation** : « deux RPC en même temps sur la même session » (toutes les opérations prennent `&mut self`) et « un envoi après `close_session` » (`close_session(self)` consomme le client) sont impossibles par le typage ; ce ne sont pas des cas de test. L'orchestrateur corrige la spec de WP119T.
3. Noms et dérivations de `nos_data` : vérifiés le 2026-11-10 contre le squelette de WP102 (`IdDatastore` dans `arbre`, `ModeDefauts` et `CapaciteAvecDefauts` dans `defauts`, `Suppression` et `OperationParDefaut` dans `fusion`, `ErreurDonnees` dans `erreurs`) : le contrat compile tel quel. À revérifier si WP102 change ces noms. `ErreurDonnees` étant `Clone + PartialEq`, `ErreurConnexion` pourrait dériver `Clone` et `PartialEq` plus tard.
4. Filtre XPath : les préfixes de `select` ne sont pas déclarés (non utilisé en J1).
5. Authentification par clé : le type existe, la réalisation est hors J1.
7. `ProfilsAmbigus` est gardé (jamais « le premier ») : question humaine notée au rapport (faut-il une priorité explicite entre profils ?).
8. Risque `ImportSeulement` : un `import` sans `revision-date` peut être résolu à une autre révision que celle de l'équipement ; à surveiller en WP119/WP121.
9. `Secret` n'est pas effacé de la mémoire (pas de `zeroize` en J1).
10. Une capacité connue mal formée (`with-defaults`, `yang-library`) fait échouer l'ouverture (échec strict, gardé).
6. Profil SR OS : `nom` = `nokia-sros`, `modele` = `sr-os` (champ ajouté sur décision de l'orchestrateur). Points 4 (XPath sans préfixes) et 5 (clé SSH) acceptés, non utilisés en J1.
