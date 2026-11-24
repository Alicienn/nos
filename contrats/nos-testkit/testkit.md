<!-- Contrat validé par relecture indépendante (remplace la validation humaine), copié de agentwork/propositions/contrats/WP014-contrat-testkit.md le 2026-11-10 (commit 5e238aa). Voir agentwork/state/A-VALIDER-PAR-HUMAIN.md. -->

# Proposition de contrat — `nos-testkit` (WP014)

Proposition à recopier par l'humain dans `contrats/nos-testkit/` après validation. Les signatures Rust font foi dans `crates/nos-testkit/src/` (corps `unimplemented!()`) ; ce document donne les règles que les signatures ne disent pas.

Exigences : BRIEF-BANC-2, BRIEF-BANC-3, BRIEF-TEST-4, . RFC 6241 §3.2, §4.1 à §4.3, §6, §7.1 à §7.9, §8.1 à §8.3, annexe A ; RFC 6242 §3, §4.1 à §4.3, §5 ; RFC 6022 §2, §3.1 ; RFC 7895 §2 ; RFC 8525 §3.

## 1. Rôle et indépendance

`nos-testkit` fournit : un simulateur d'équipements NETCONF léger (lançable par milliers, réglable), un client NETCONF de test, un moteur de scénarios, un outil de comparaison de captures et des mesures de performance locales. C'est un **oracle indépendant** :

- aucune dépendance vers `nos-yang`, `nos-data`, `nos-store`, `nos-txn`, `nos-devices`, `nos-connect`, `nos-services`, `nos-north`, `nos-compat`, `nos-server` (contrôlé par `cargo tree -p nos-testkit --edges normal`) ;
- le client (`client_netconf`) a son propre code de trames ; il ne réutilise rien du simulateur sauf les types de données (`NoeudXml`, `ErreurRpc`, `MessageJournal`, `VersionBase`, `Datastore`...) ;
- dépendances : celles de `crates/nos-testkit/Cargo.toml` (écrit par WP004). Le contrat parle de `serde_yaml` ; le workspace déclare `yaml_serde` : c'est ce dernier qui sert pour tout le YAML.

Aucun secret n'apparaît dans un `Debug` : `Secret`, `Authentification` et `Cible` affichent `"***"` à la place des mots de passe.

## 2. Convention de paramètres

Dans le squelette, les paramètres des fonctions à corps `unimplemented!()` sont préfixés par `_` (`_session`) pour que `clippy -D warnings` passe sans `#[allow]`. Les **noms du contrat** sont les noms sans le `_` ; le WP de code retire le `_` en écrivant le corps.

## 3. `sim_store` — XML, schéma léger, erreurs, magasin

- `NoeudXml` : élément (espace de noms en URI, nom local, attributs, enfants, texte). Constructeurs chaînables `element`, `avec_texte`, `avec_enfant`, `avec_attribut`. `analyser` exige un seul élément racine, résout les préfixes en URI, refuse la déclaration de type de document (RFC 6241 §3.2) ; erreurs `ErreurXml::{Syntaxe, Vide, RacineMultiple, DtdInterdite, PrefixeInconnu}`. `serialiser` : une ligne, déterministe. `serialiser_indente` : un élément par ligne ; **c'est l'unité de « ligne de config »**. `enfant` / `enfants_nommes` : enfants directs par (espace de noms, nom).
- `Selecteur` : `/a/b[c='v']/d`, noms locaux sans préfixe, prédicat d'égalité sur le texte d'un enfant. La première étape correspond à la racine fournie.
- `CheminLeger` : `/{urn:...}a/{urn:...}b`. `SchemaLeger` (YAML : `listes` → `chemin`, `cles` ; `listes_feuilles`) dit, sans YANG, quelles entrées sont des listes et par quelles clés on les identifie (fusion, remplacement, suppression).
- `TypeErreur`, `Severite`, `TagErreur` (annexe A de RFC 6241, `comme_texte` / `depuis_texte` sont réciproques), `ErreurRpc` (`vers_xml`, `depuis_xml`). `ErreurRpc` implémente `Display` et `std::error::Error` (corrigé en tentative 2).
- `FiltreSousArbre` : règles de RFC 6241 §6 (sélection d'espace de noms, d'attributs, nœuds conteneurs, de sélection, de correspondance de contenu) ; un filtre vide ne retient rien.
- `MagasinSimule` : `running` et `candidate` facultatif. Règles :
  - `editer` : attributs `operation` de RFC 6241 §7.2 ; `create` sur une donnée existante → `data-exists` ; `delete` sur une donnée absente → `data-missing` ; `remove` sur une donnée absente → succès ; options d'erreur `stop-on-error`, `continue-on-error`, `rollback-on-error`.
  - `copier` : même source et cible → `invalid-value`. `supprimer` sur `running` → erreur.
  - `valider_candidate` (`<commit>`), `abandonner_candidate` (`<discard-changes>`), `candidate_modifiee`.
  - `verrouiller` : `lock-denied` avec, dans `info`, un élément `session-id` portant le détenteur. `deverrouiller` par une autre session → `operation-failed`.
  - Une écriture par une session alors qu'une autre tient le verrou → `in-use`.
  - `liberer_session` : verrous libérés ; changements de `candidate` abandonnés si cette session tenait le verrou de `candidate`.
  - `instantane` : copie d'un datastore ; `nombre_lignes` : nombre de lignes de `serialiser_indente`.

## 4. `sim_netconf` — trames, processeur, simulateur, journal

- `VersionBase::{V1_0, V1_1}` et `urn()`. `encoder_trame` : 1.0 = message + `]]>]]>` ; 1.1 = blocs `\n#<taille>\n...\n##\n` (RFC 6242 §4.2). `DecodeurTrames::{nouveau, passer_en, pousser}` : `pousser` renvoie les messages complets et garde le reste ; `ErreurTrame::{EnTeteInvalide, TailleBlocInvalide, MessageTropGrand{limite}, Utf8Invalide}`.
- `ConfigSimulateur` : champs publics (voir le code) ; `nouvelle(nom, authentification)` donne `127.0.0.1:0`, les deux versions de base, `candidate` et `running` modifiables, journal actif, `delai_hello` 30 s, `taille_max_message` 64 Mio, `modules` vide, comportements neutres. Le champ `modules: Vec<ModuleYang>` s'ajoute à la liste du paquet (il sert `get-schema`).
- `ProcesseurNetconf` (sans réseau, `Arc<std::sync::Mutex<MagasinSimule>>`) : `hello_serveur`, `traiter_hello_client` (version la plus haute commune ; `ErreurHello::{XmlInvalide, SansVersionCommune, SessionIdPresent}`), `traiter` : opérations de RFC 6241 §7.1 à §7.9, `commit` / `discard-changes` (§8.3), `get-schema` (RFC 6022 §3.1, module inconnu → `invalid-value`), `/netconf-state/schemas` (RFC 6022 §2), YANG library (`/yang-library`, RFC 8525 §3 ; `/modules-state`, RFC 7895 §2) calculée depuis `modules`. Les attributs du `<rpc>` sont renvoyés dans le `<rpc-reply>` (§4.2) ; `message-id` absent → `missing-attribute` (§4.1) ; message illisible → `malformed-message`. `ReponseProcesseur { xml, fermer, tuer_session }`.
- `Simulateur::demarrer(config) -> PoigneeSimulateur` (`async`, serveur SSH `russh`, sous-système `netconf`). `PoigneeSimulateur` : `nom`, `adresse` (port réel), `empreinte_cle_hote` (`SHA256:<base64 sans =>`), `capacites`, `config`, `remplacer_config`, `journal`, `vider_journal`, `sessions_ouvertes`, `arreter` (`async`). `ErreurSimulateur::{Ecoute, CleHote, Configuration, Interne}`.
- Journal : `Sens::{Recu, Envoye}` (du point de vue de l'équipement) ; `MessageJournal { session_id, sens, instant_ms, xml, octets }` ; `octets` = octets reçus ou envoyés tels quels, trames comprises. YAML (`journal_vers_yaml` / `journal_depuis_yaml`) : liste de `{session_id, sens: recu|envoye, instant_ms, xml}` ; les `octets` ne sont pas écrits.

## 5. `sim_comportements` — réglages

- `Alea` : générateur déterministe sans dépendance (`nouveau(graine)`, `suivant`, `entre(min, max)` bornes incluses).
- `Latence { fixe, gigue, par_kio }` : `calculer(taille, alea)` = `fixe` + gigue tirée + `par_kio` par Kio entamé. Neutre par dérivation de `Default`.
- `Declencheur::{Toujours, ApresMessages(n), Operation(nom), ApresConnexions(n)}` : `ApresMessages(n)` = les `n` premiers RPC sont normaux, le `n+1`-ième déclenche ; `Operation` = injection d'erreurs sur l'opération choisie. Les étapes fines (« après réception du `commit`, avant la réponse ») arrivent en J2 (WP203, WP223).
- `Effet::{CouperConnexion, Muet, ErreurRpc{tag, message}, Delai, RefuserConnexion, FermerApresReponse}` ; `Repetition::{UneFois, Toujours}` ; `Panne` ; `EtatPannes::{nouveau, sur_connexion, sur_message}`.
- `Particularites` : remplacent des valeurs de `ConfigSimulateur` (`apply`). **Aucune particularité de marque n'est en dur** : elles viennent des fichiers de comportements.
- `Comportements { latence, pannes, particularites, graine }` : neutre par `Default` dérivé.
- `GenerateurConfig { lignes_cible, graine }.generer()` → (config, schéma). Espace de noms `urn:nosopensource:testkit:synthetique`. Nombre de lignes de `serialiser_indente` entre `lignes_cible` et `lignes_cible + 9`. Même graine, même sortie.

### Format YAML des comportements

```yaml
graine: 7
latence: {fixe_ms: 20, gigue_ms: 5, par_kio_ms: 1}
pannes:
  - declencheur: toujours            # | {apres_messages: n} | {operation: commit} | {apres_connexions: n}
    effet: muet                      # couper_connexion | muet | {erreur_rpc: {tag: operation-failed, message: "..."}}
                                     # | {delai_ms: n} | refuser_connexion | fermer_apres_reponse
    repetition: une_fois             # | toujours
particularites:
  capacites: ["urn:..."]
  versions_base: ["1.0", "1.1"]
  avec_candidate: true
  running_modifiable: true
  prefixe_reponse: nc
  attributs_reponse: [[nom, valeur]]
```

Toute clé absente prend la valeur neutre. `tag` utilise les textes de l'annexe A de RFC 6241.

## 6. `sim_flotte` — flotte

`ConfigFlotte { prefixe_nom, nombre, gabarit, ip, port_base, surcharges }`. Noms : `<prefixe_nom><index sur 5 chiffres>`, index à partir de 1. `port_base` 0 : ports choisis par le système ; sinon `port_base + index - 1`. `surcharges` : comportements par index, remplaçant ceux du gabarit. `Flotte::demarrer` (`async`) → `PoigneeFlotte { nombre, devices, simulateur, arreter }`. `memoire_residente_octets()` : Linux = mémoire résidente du processus, ailleurs `None`. Règle : une seule clé d'hôte et une seule config initiale partagée pour toute la flotte, copiée seulement quand un équipement la modifie.

## 7. `client_netconf` — client de test

`Secret::{MotDePasse, ClePrivee}` (Debug masqué), `PolitiqueCleHote::{AccepterTout, Empreinte}`, `ParametresConnexion`, `OptionsEdition` (`Default` : `Merge` et `StopOnError`), `ReponseRpc { message_id, ok, erreurs, donnees, brut }`. `ClientNetconf::connecter` (`async`) → `SessionNetconf`. Méthodes réseau `async` : `rpc` (ajoute `<rpc message-id>` et vérifie le `message-id` de la réponse), `rpc_brut`, `get_config`, `edit_config`, `copy_config`, `delete_config`, `lock`, `unlock`, `get`, `commit`, `discard_changes`, `kill_session`, `close_session(self)`. Accesseurs synchrones : `id_session`, `capacites_serveur`, `version_base`, `journal`. **Une `<rpc-error>` n'est pas une `ErreurClient`** : elle est dans `ReponseRpc.erreurs`. `ErreurClient::{Connexion, Authentification, CleHoteRefusee, Hello, Trame, Delai, SessionFermee, Xml, MessageIdIncoherent}`.

## 8. `scenario` — format et moteur

### Format du fichier (YAML, clés fixées)

```yaml
version: 1
nom: lecture_simple              # [a-z0-9_]+
description: ...
exigences: [BRIEF-TEST-4]        # liste non vide, identifiants précis (CATALOGUE §1.8)
banc: false                      # true : a besoin du banc Containerlab
variables: {NOM: valeur}         # non secrètes
cibles:
  sim:  {type: simulateur, config_initiale: a.xml, schema: s.yaml, capacites: [], comportements: c.yaml}
  reference: {type: netconf, hote: h, port: 2022, utilisateur: u, mot_de_passe: "${REFERENCE_MDP}", empreinte: "SHA256:...", delai_s: 30}
etapes:
  - nom: ouvrir                  # unique
    cible: sim
    session: principale          # défaut
    connecter: {}
    attendu: {ok: true}
```

- `mot_de_passe` d'une cible `netconf` : obligatoirement `${VAR}` (un littéral est invalide).
- Cible `simulateur` : chemins relatifs au fichier de scénario ; le moteur lance le simulateur dans le processus avec des identifiants aléatoires.
- **Une seule** clé d'action par étape : `connecter`, `rpc` {`xml` | `fichier`}, `get-config` {`source`, `filtre`}, `edit-config` {`cible`, `config`, `operation_defaut`, `option_erreur`}, `copy-config` {`cible`, `source`}, `delete-config` / `lock` / `unlock` {`datastore`}, `get` {`filtre`}, `commit`, `discard-changes`, `close-session`, `kill-session` {`session_de`}, `capturer`, `comparer`, `attendre` {`secondes`}, `programme`.
- `attendu` (facultatif) : `ok`, `erreur` {`type`, `tag`}, `contient_xml`, `egal_xml`, `capacites_contiennent`, `echec_connexion`, `identique`, `code_sortie`, `sortie_contient`. Autres clés d'étape : `capturer_sous`, `delai_s`.
- `capturer` : `config` {`datastore`, `filtre`} (contenu de `<data>` lu sur la cible de l'étape), ou `reponse` {`etape`, `selecteur`, `texte_xml`}, ou `journal` ; plus `vers` (chemin relatif dans le dossier de captures).
- `comparer` : `a`, `b` (dossiers de capture), `aspects` (`config`, `echanges`, `plan`), `regles` (fichier).
- `programme` : `nom` (uniquement un binaire `nos-*` du workspace), `arguments`.
- `${NOM}` est remplacé par `variables`, puis par l'environnement. Partout où un fichier est attendu, un chemin qui commence par `capture:` est lu dans le dossier de captures (`capture:reference/plan/device.xml`) ; `verifier()` contrôle qu'une étape précédente écrit ce chemin.

### Types et fonctions

`Scenario` (champs publics + `dossier`), `Cible::{Netconf(CibleNetconf), Simulateur(CibleSimulateur)}` (Debug masqué), `Etape`, `Action` (`#[non_exhaustive]`), `Attendu`, `SourceXml`, `CaptureDemandee`, `ErreurAttendue`. `Scenario::{charger, analyser, verifier, charger_dossier, executer}` ; `verifier` est statique (noms uniques, cibles connues, captures utilisées après leur création, fichiers présents, identifiants d'exigence bien formés, mots de passe en `${...}`, programme `nos-*`). `charger_dossier` : fichiers `*.yaml`, non récursif, ordre alphabétique. `executer` : étapes dans l'ordre, après le premier échec les suivantes sont `NonExecutee`, sessions et simulateurs fermés dans tous les cas. `OptionsExecution::depuis_environnement`. `StatutEtape`, `ResultatEtape`, `RapportScenario::vers_yaml`, `Probleme`.

### Codes de sortie de `nos-scenario` (`code_sortie`)

| Code | Sens |
|---|---|
| 0 | tout a réussi |
| 1 | au moins une attente non satisfaite |
| 2 | au moins un fichier invalide |
| 3 | au moins une erreur d'exécution (cible injoignable, variable manquante) |

Le plus grand code l'emporte.

## 9. `comparaison` — comparaison de captures de scénarios

### Dossier de capture (fixé)

```
<dossier>/
  config/<equipement>.xml      configuration lue sur l'équipement
  plan/<equipement>.xml        contenu <config> envoyé ou à envoyer par un scénario
  echanges/<equipement>.yaml   journal au format journal_vers_yaml
```

### Règles (YAML, clés = noms des champs)

```yaml
ignorer:
  - {chemin: "/system/horodatage", raison: "varie à chaque lecture", decision: "validée par ..."}
listes_ordonnees: ["/acl/regles"]
attributs_ignores: [message-id]     # défaut
operations_ignorees: [get-config]
```

Une règle `ignorer` sans `raison` ni `decision` est refusée (`ErreurComparaison::Regles`). `ReglesComparaison::default()` : `attributs_ignores = [message-id]`, rien d'autre.

### Chemins et appariement (convention WP018T, fixée)

- `Difference.chemin` : suite des noms locaux depuis la racine, séparés par `/`, **sans nommer la racine** (`<data>` ou `<config>`) : `/interfaces/interface[name='e2']/mtu`. Syntaxe de `Selecteur`, donc une règle `ignorer` s'écrit en copiant le chemin ; une règle couvre aussi la sous-arborescence.
- Frères de même nom : appariés par la valeur de leur **premier enfant feuille** (prédicat `[<nom>='<valeur>']`) ; sans enfant feuille, par leur rang après tri canonique (prédicat `[n]`, à partir de 1). Une entrée en plus donne **une seule** différence (`AbsentDansA`/`AbsentDansB`) au chemin de l'entrée, sans décalage des suivantes.
- Échanges : le chemin commence par `#<rang du message>` (à partir de 1) ; équipement présent d'un seul côté : chemin `/`.
- `Selecteur::selectionner` : la première étape désigne un **enfant** de la racine fournie.

### Règles de comparaison

- `canonicaliser` : espaces de noms par URI, attributs triés, textes sans espaces autour, nœuds de texte blancs retirés, frères triés sauf sous un chemin de `listes_ordonnees`, attributs de `attributs_ignores` retirés.
- `comparer_xml(aspect, equipement, a, b, regles) -> Vec<Difference>` ; `Nature::{AbsentDansA, AbsentDansB, ValeurDifferente{a, b}, OrdreDifferent, MessageEnTrop{cote, index}}` ; `Cote::{A, B}` (type ajouté pour `MessageEnTrop`).
- `comparer_captures` : les échanges sont les messages reçus par l'équipement (`Sens::Recu`), sans le `<hello>`, comparés **dans l'ordre**, opérations de `operations_ignorees` retirées ; un équipement présent d'un seul côté donne une différence au chemin `/`. Les différences couvertes par une règle `ignorer` vont dans `ignorees` avec leur raison.
- `RapportComparaison { aspects, differences, ignorees }` : `est_identique()` (ignorées exclues), `texte()`, `vers_yaml()`.

## 10. `bench` — mesures locales

- `SensMesure::{PlusPetitMeilleur, PlusGrandMeilleur}`, `Profil::{Petit, Gros}`. YAML : `plus_petit_meilleur` / `plus_grand_meilleur`, `petit` / `gros`.
- `bench/objectifs.yaml` : clé `objectifs`, éléments `Objectif { id (BRIEF-PERF-n), description, mesure, seuil, unite, sens, jalon }`.
- Résultats : `ResultatsMesures { profil, machine, commit, mesures }`, `Mesure { id, unite, sens, echantillons }` (`mediane`) ; `ecrire` trie les mesures par `id`.
- `ecart_relatif(reference, nouvelle, sens)` : positif = moins bien. `detecter_reculs(reference, nouveau, seuil)` : recul si l'écart des médianes est **strictement** supérieur au seuil ; mesure de la référence absente du nouveau = recul (`nouvelle` et `ecart_relatif` à `None`) ; profil ou machine différents → `ErreurBench::ReferenceIncompatible`.
- `bench/scenarios/<profil>.yaml` : clé `mesures`, liste de `{id, type, parametres, repetitions}`. Types de J0 : `demarrage_flotte` {`nombre`, `lignes`}, `memoire_flotte` {`nombre`, `lignes`}, `traitement_get_config` {`lignes`}, `traitement_edit_config` {`lignes`} ; les deux derniers passent par `ProcesseurNetconf`, sans SSH. Type inconnu → `ErreurBench::Execution`.
- `EtatObjectif::{Atteint{valeur}, NonAtteint{valeur}, NonMesure}`, `etat_objectifs`.

## 11. Binaires (écrits par les WP de code)

| Binaire | WP | Rôle | Codes de sortie |
|---|---|---|---|
| `nos-sim` | WP015 | lance un simulateur ou une flotte | 0 arrêt normal ; 2 arguments, identifiants ou configuration invalides (refus de démarrer sans identifiants) ; 3 erreur d'exécution |
| `nos-scenario` | WP017 | rejoue des scénarios | table de `code_sortie` (§8) : 0 / 1 / 2 / 3 |
| `nos-compare` | WP018 | compare deux dossiers de capture de scénarios | 0 identiques ; 1 différences ; **2 pour toute erreur** (dossier inexistant, XML ou règles invalides, usage) |
| `nos-bench` | WP019 | mesures et détection de recul | 0 aucun recul ; 1 recul au-delà du seuil ; **2 usage ou erreur d'exécution** ; **3 référence incompatible** (autre machine ou autre profil) |

## 12. Écarts avec la liste du paquet WP014

Voir `agentwork/reports/wp014.md`, section « Écarts ».

## 13. Corrections après relecture (tentative 2)

Cette section **prime** sur les paragraphes précédents en cas de contradiction.

### Consigne aux testeurs (WP015T à WP019T)

Jusqu'aux WP de code, deux formatages paniquent (`unimplemented!()`) :

- **`{:?}` (`Debug`)** de `Authentification`, `Secret`, `Cible`, et des types dont le `Debug` dérivé les contient : `ConfigSimulateur` (champ `authentification`), `ConfigFlotte` (gabarit), `ParametresConnexion` (champ `secret`), `Scenario` (champ `cibles`). Ne pas les formater et ne pas les passer à `assert_eq!` / `assert_ne!` (formatage à l'échec) ; écrire `assert!(a == b)` quand le type a `PartialEq` (`Authentification`, `Secret`, `Cible`, `ParametresConnexion`, `Scenario`).
- **`{}` (`Display`)** d'`ErreurRpc`. Son `Debug` est dérivé et **fonctionne** : `{:?}`, `assert_eq!` et `unwrap()` sur `ErreurRpc` ou `Result<_, ErreurRpc>` sont permis ; `?` vers `Box<dyn Error>` aussi tant qu'on n'affiche pas le message.

Tout autre type du contrat a un `Debug` dérivé qui fonctionne.

### Éléments racine et conventions (B7)

| Où | Racine |
|---|---|
| `config_initiale`, `lire`, `instantane`, `PoigneeSimulateur::config` / `remplacer_config`, `GenerateurConfig::generer`, `config/<equipement>.xml` | `<data>` |
| `MagasinSimule::editer`, `SourceCopie::Config`, `plan/<equipement>.xml`, contenu de `<config>` d'un `edit-config` | `<config>` |

Une autre racine : `bad-element` (RPC) ou `ErreurSimulateur::Configuration` (démarrage). Les chemins ne nomment jamais la racine. Datastore absent : `operation-not-supported` partout où une erreur est possible ; `<data/>` vide ou 0 pour `instantane`, `nombre_lignes`, `config` ; `remplacer_config` sans effet. `analyser` XML : `<?xml?>`, commentaires et instructions ignorés, CDATA en texte, nœuds de texte blancs supprimés, texte des feuilles conservé tel quel. `lock` de `candidate` modifiée : `operation-failed` (RFC 6241 §7.5) ; `unlock` de `candidate` abandonne ses changements (RFC 6241 §8.3.5.2). Constante `NS_NETCONF_BASE`.

### Signatures changées

- `ProcesseurNetconf::nouveau(magasin, &ConfigSimulateur)` : lit `versions_base`, `capacites_supplementaires`, `running_modifiable`, `modules`, `comportements.particularites.{prefixe_reponse, attributs_reponse}`. `:candidate` annoncé selon `MagasinSimule::possede_candidate()` (méthode ajoutée), `:writable-running` selon `running_modifiable`, `ietf-netconf-monitoring` dès que `modules` est non vide ; version commune = la plus haute.
- `ConfigSimulateur.config_initiale: Option<Arc<NoeudXml>>`, `MagasinSimule::nouveau(.., Option<Arc<NoeudXml>>, ..)` ; `ConfigSimulateur.cle_hote: CleHote` avec `CleHote::{Fichier(PathBuf), Generee, Partagee(Arc<CleHotePartagee>)}` et `CleHotePartagee::{generer, charger, empreinte}`. `ConfigSimulateur` et `ConfigFlotte` n'ont plus `PartialEq`.
- Journal : `octets` écrit en **hexadécimal minuscule** sans séparateur ; aller-retour exact ; clé facultative à la lecture. **Sens = vue équipement** ; `capturer journal` écrit la vue équipement (le journal du client est en vue client, le moteur inverse).
- `scenario` : `ValeurOuReference<T>` pour `port`, `delai_s`, `secondes` ; `Etape.cible: Option<String>` ; `SourceXml` pour les filtres, `CopyConfig.source`, `contient_xml`, `egal_xml` ; `sortie_contient: Vec<String>` ; `Probleme.chemin` et `ErreurScenario::{Invalide, Yaml}.chemin` optionnels ; `ErreurScenario::Ecriture`.
- `analyser` / `charger` : contrôles **structurels** (`Invalide`) ; `verifier` : contrôles **sémantiques**.
- `contient_xml` = inclusion de sous-arbre, `egal_xml` = égalité canonique, tous deux contre le contenu de `<data>` (get / get-config) ou de `<rpc-reply>` (autres).
- `ErreurXml::ChampInvalide`, `ErreurComparaison::Ecriture`, `ErreurBench::Ecriture`.
- `ErreurRpc` : `Display` et `std::error::Error` ; `OperationEdition::comme_texte` ; `Datastore` `#[non_exhaustive]` ; opaques (`FiltreSousArbre`...) sans `PartialEq`.

### Réglages et autres précisions

- `ApresMessages(n)` et `ApresConnexions(n)` : compteurs **par simulateur**. `Toujours` : par message, sauf avec `RefuserConnexion` (par connexion). `Effet::ErreurRpc` : type `protocol`, sévérité `error`. `Latence::calculer` sature à `Duration::MAX`.
- `Flotte::demarrer` : `nombre == 0` ou `port_base + nombre - 1 > 65535` → `ErreurSimulateur::Configuration`. Clé d'hôte et config partagées (Arc).
- `ModuleYang` : `conformance-type` = `implement`, features et déviations vides ; `get-schema` sans `version` avec plusieurs révisions → `operation-failed`, `error-app-tag` `data-not-unique` (RFC 6022 §3.1).
- `ReponseRpc.ok` : vrai s'il n'y a aucune `<rpc-error>` de sévérité `error` (y compris sans `<ok/>` ni `<data>` ; un `warning` ne le rend pas faux).
- `ecart_relatif` avec référence 0 : ±infini ou 0, jamais une division par zéro ; NaN jamais un recul. `etat_objectifs` : mesure retrouvée par `Mesure.id` unique, jugée sur la médiane, seuil égalité comprise. `machine` / `commit` fournis par `nos-bench` (`--machine`, `--commit`, sinon hostname / `git rev-parse HEAD`).
- Clés YAML de `RapportComparaison::vers_yaml` (`identique`, `aspects`, `differences`, `ignorees`, `nature`...) et de `RapportScenario::vers_yaml` (`nom`, `reussi`, `etapes` [`nom`, `statut`, `duree_ms`, `message`]) fixées dans la documentation des fonctions.
- `code_sortie` : `Ok(reussi: true)` 0 ; `Ok(reussi: false)` 1 ; `Lecture` / `Yaml` / `Invalide` 2 ; `VariableManquante` / `Execution` / `Ecriture` 3.
- Codes de sortie des binaires : voir §11 (corrigé).

### Dernières précisions (relecture de la tentative 2)

- `MagasinSimule::nouveau(..) -> Result<MagasinSimule, ErreurRpc>` : `bad-element` (type `protocol`) si la racine de `config_initiale` n'est pas `<data>`. `Simulateur::demarrer` traduit cette erreur en `ErreurSimulateur::Configuration`.
- `Etape.cible` est exigée pour les actions réseau **et** pour `capturer` de type `config` ou `journal`.
- `ValeurOuReference` : `verifier` contrôle le motif `${NOM}` ; une valeur résolue non convertible (port « abc ») donne `ErreurScenario::Execution` à l'exécution.
- `contient_xml` / `egal_xml` : le XML attendu (un élément racine) est comparé à **chacun des enfants** du contenu observé (contenu de `<data>` pour get / get-config, de `<rpc-reply>` sinon), après canonicalisation. `contient_xml` réussit si la racine attendue est incluse comme sous-arbre dans l'un d'eux. `egal_xml` exige que le contenu observé ait exactement un enfant, égal (canonique) au XML attendu ; pour comparer plusieurs enfants, envelopper le XML attendu dans `<data>`.
- `etat_objectifs` renvoie des paires (`Objectif.mesure`, état) : l'identifiant unique de la mesure, pas l'`id` `BRIEF-PERF-n`.
- `comparer_captures`, aspect `Echanges` : seul le champ `xml` des messages est comparé ; `octets`, `session_id` et `instant_ms` sont ignorés (trames 1.0 et 1.1 différentes).

## 14. Précisions après la relecture des tests de WP018T (2026-11-10)

Ajoutées par l'orchestrateur à partir de la relecture indépendante des tests verrouillés de WP018T, à la place d'une
validation humaine (noté dans `agentwork/state/A-VALIDER-PAR-HUMAIN.md`). Elles **priment** sur le reste du contrat et
ne changent aucune signature.

1. **Action `comparer` d'un scénario.** `comparer.a` et `comparer.b` désignent des dossiers de capture **relatifs au
   dossier de captures du scénario** ; le préfixe `capture:` est facultatif. `verifier()` ne les contrôle pas comme des
   fichiers relatifs au scénario.
2. **`attendu.identique`.** `identique: true` attend un rapport sans différence ; `identique: false` attend au moins une
   différence. Une attente non satisfaite donne `StatutEtape::Echouee` (message non vide) et `reussi == false`.
3. **`Nature::OrdreDifferent`.** Son `chemin` est celui de la **liste ordonnée** elle-même (ex. `/acl/regles`), sans
   prédicat d'entrée.
4. **`Nature::MessageEnTrop`.** Une seule différence par côté, même si plusieurs messages sont en trop ; `index` est
   celui du premier message en trop ; `chemin` vaut `#<rang>` (rang = index + 1), sans suffixe.
5. **Équipement présent d'un seul côté.** Une différence par aspect comparé où l'équipement n'apparaît que d'un côté.
6. **Appariement des frères.** La clé d'une entrée est son **premier enfant feuille dans l'ordre du document**, prise
   **avant** le tri canonique. Le prédicat `[clé='valeur']` est utilisé dès qu'**un des deux côtés** a au moins deux frères
   de même nom (décision prise sur l'union des deux côtés). Les frères sans enfant feuille, ou dont la clé est dupliquée,
   sont appariés par rang à l'intérieur de leur groupe (le k-ième avec le k-ième), avec le chemin `[k]`. Cette règle rend
   `comparer_xml(a, b)` symétrique de `comparer_xml(b, a)`.

## 15. Précisions après la relecture des tests de WP017T (2026-11-10)

Ajoutées par l'orchestrateur à partir de la relecture indépendante des tests verrouillés de WP017T, à la place d'une
validation humaine. Elles **priment** sur le reste du contrat et ne changent aucune signature.

1. **`capturer: reponse`.** La racine du sélecteur est l'élément `<rpc-reply>` entier (la première étape désigne un de
   ses enfants, ex. `/data/note`). Avec `texte_xml: true`, le **texte** du nœud sélectionné est lu comme du XML et écrit
   tel quel (désérialisé) dans la capture.
2. **Reprise d'une capture de config.** Une capture de config a pour racine `<data>`. Quand elle sert de contenu à un
   `edit-config` ou un `copy-config`, ce sont **les enfants** de `<data>` qui sont placés dans `<config>`. Un fichier
   dont la racine est `<config>` est repris de la même façon (enfants de `<config>`).
3. **Action `programme`.** Le programme reçoit un environnement **minimal** : `PATH`, `HOME` et `LANG` (lus dans
   `OptionsExecution::environnement`, sinon dans le processus), puis les variables résolues du scénario (`variables`).
   Les autres variables d'`OptionsExecution::environnement` servent à la substitution `${VAR}` mais **ne sont pas
   transmises** (elles peuvent contenir des secrets ; correctif WP027, BRIEF-SEC-5). Il n'hérite pas du reste de
   l'environnement du processus (résultat reproductible). `sortie_contient` porte sur la sortie standard puis sur la
   sortie d'erreur, concaténées.
4. **Refus de `nos-sim` sans identifiants** (§11, WP015). Le message d'erreur, sur la sortie d'erreur, cite le nom de
   la variable attendue, `NOS_SIM_MOT_DE_PASSE` ; code de sortie 2.
5. **Erreur sur une valeur de cible** (port non convertible, cible injoignable). Elle est rattachée à l'étape qui ouvre
   la connexion vers cette cible (`Probleme.etape` / `ResultatEtape` de cette étape).
6. **Clés facultatives du format de scénario et défauts** : `capacites: []`, `banc: false`, `variables: {}`,
   `session: principale`, `operation_defaut: merge`, `option_erreur: stop-on-error`, `delai_s` : celui de la cible,
   sinon 30.
7. **Délai du client** (`ParametresConnexion`). Le délai s'applique **séparément** à l'établissement de la connexion
   (SSH + `<hello>`) et à chaque échange ultérieur.

## 16. Précisions après la relecture des tests de WP015T (2026-11-10)

Ajoutées par l'orchestrateur à partir de la relecture indépendante des tests verrouillés de WP015T, à la place d'une
validation humaine. Elles **priment** sur le reste du contrat et ne changent aucune signature.

1. **`SchemaLeger` en YAML.** `listes_feuilles` est une liste de chaînes, chacune un chemin de la forme
   `/{espace}nom/{espace}nom` (ex. `"/{urn:x}a/{urn:x}dns"`).
2. **`valider_candidate` (`commit`).** Refusé avec `in-use` (type `protocol`) si `running` **ou** `candidate` est
   verrouillé par une autre session (RFC 6241 §8.3.4.1).
3. **`delai_hello`** court à partir de l'ouverture du sous-système `netconf`, pas de l'acceptation TCP.
4. **Session en base 1.0 seule.** Le tag `malformed-message` ne peut être utilisé qu'avec un pair qui a annoncé
   `:base:1.1` (RFC 6241, annexe A). Si la session négociée est en base 1.0, un message illisible **ferme la session**
   sans `rpc-error`. En base 1.1, la réponse reste `malformed-message` (type `rpc`).
5. **Message plus grand que `taille_max_message`.** La session est fermée (en 1.0 comme en 1.1). Le décodeur en 1.0 ne
   rejette qu'au-delà de `taille_max_message + 6` octets en attente sans marque de fin (une marque de fin incomplète
   peut déjà être dans le tampon).
6. **`edit-config` avec `default-operation none`.** Conforme à RFC 6241 §7.2 : un élément sans attribut `operation` sur
   un emplacement absent du datastore donne `data-missing` (type `application`) et laisse le datastore inchangé ; sur
   un emplacement existant, rien n'est modifié.

## 17. Précisions de l'orchestrateur sur l'action `programme` (2026-11-10, relecture de WP128T)

1. **Dossier courant.** Un `programme` est lancé avec pour dossier courant **le dossier du fichier de scénario**.
   Ses `arguments` ne sont pas réécrits : un chemin relatif dans un argument est donc relatif à ce dossier, comme les
   champs `fichier` et `config` des autres actions. Un scénario ne dépend jamais du dossier d'où `nos-scenario` est
   lancé.
2. **`capturer_sous` sur un `programme`.** La sortie standard complète du programme est écrite telle quelle (octets
   reçus) dans `<dossier de captures>/<capturer_sous>`, même si le programme échoue ; la sortie d'erreur n'est pas
   capturée. Le chemin suit les mêmes règles que pour les autres actions (relatif, sans `..`).
3. **Identifiants passés à un programme.** Une valeur de `variables` peut citer une variable d'environnement
   (`MOT_DE_PASSE: "${NOS_BENCH_sros_PASSWORD}"`) ; elle est résolue à l'exécution, jamais écrite dans un fichier
   ni une capture, et masquée dans les messages d'échec. C'est la seule façon de transmettre un secret à un
   `programme` (§15.3 : rien d'autre de l'environnement ne lui parvient). Une valeur littérale de mot de passe reste
   interdite.
