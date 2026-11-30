# Exigences du brief

Décisions de `BRIEF-AGENTS.md` reformulées en une phrase chacune, avec un identifiant `BRIEF-<THEME>-<n>`
(WP009). Les numéros sont fixés par la table de la spec de WP009 et le CATALOGUE §1.8 : ne jamais les
renuméroter. Toutes les exigences sont de niveau MUST. Le format est contrôlé par
`python3 outils/exigences/valider.py connaissances/exigences`.

| id | theme | exigence | rubrique du brief |
|---|---|---|---|
| BRIEF-SIG-1 | SIG | Le plan annoncé à l'utilisateur est exactement ce qui est ensuite appliqué aux équipements. | Décisions > Produit (apports « signature ») |
| BRIEF-SIG-2 | SIG | Un service s'écrit et se teste en quelques minutes, sans aucun équipement. | Décisions > Produit (apports « signature ») |
| BRIEF-SIG-3 | SIG | L'historique complet (quelle config à quelle date, modifiée par qui) est consultable, et la config vit dans Git. | Décisions > Produit (apports « signature ») |
| BRIEF-SIG-4 | SIG | Chaque transaction est suivie de bout en bout, de façon visible de l'extérieur. | Décisions > Produit (apports « signature ») |
| BRIEF-PERF-1 | PERF | La vérification des écarts sur 10 000 équipements inchangés prend moins de 2 minutes. | Performance (tableau des objectifs) |
| BRIEF-PERF-2 | PERF | La synchronisation complète de 1 000 équipements de 50 000 lignes prend moins de 10 minutes, avec un surcoût de l'outil inférieur à 10 % du temps des équipements. | Performance (tableau des objectifs) |
| BRIEF-PERF-3 | PERF | Une petite transaction sur un équipement ajoute moins de 50 ms de surcoût dû à l'outil. | Performance (tableau des objectifs) |
| BRIEF-PERF-4 | PERF | Le déploiement d'un service sur 500 équipements prend moins de 3 minutes. | Performance (tableau des objectifs) |
| BRIEF-PERF-5 | PERF | Modifier un paramètre d'un service sur 500 équipements ne touche que les équipements concernés et prend moins de 30 secondes. | Performance (tableau des objectifs) |
| BRIEF-PERF-6 | PERF | Le démarrage avec 10 000 équipements prend moins de 30 secondes. | Performance (tableau des objectifs) |
| BRIEF-PERF-7 | PERF | La structure des données peut être mise à jour sans coupure du service. | Performance (tableau des objectifs) |
| BRIEF-PERF-8 | PERF | La mémoire est bornée et réglable, indépendante du nombre total d'équipements. | Performance (tableau des objectifs) |
| BRIEF-PERF-10 | PERF | Un recul de plus de 5 % sur une mesure de performance bloque la fusion. | Performance (règles de mesure) |
| BRIEF-PERF-11 | PERF | Les mesures sont rejouées à chaque fusion sur un petit volume et chaque nuit sur un gros volume. | Performance (règles de mesure) |
| BRIEF-PRUD-1 | PRUD | Les déploiements se font par vagues, avec un contrôle de santé après chaque vague et un retour en arrière automatique (commit confirmé). | Décisions > Produit (déploiements prudents) |
| BRIEF-PRUD-2 | PRUD | Des règles de sécurité bloquent un plan jugé dangereux avant son application. | Décisions > Produit (déploiements prudents) |
| BRIEF-PRUD-3 | PRUD | L'interface de management d'un équipement n'est jamais coupée par un plan. | Décisions > Produit (déploiements prudents) |
| BRIEF-SEC-1 | SEC | Toutes les portes d'entrée du serveur sont chiffrées (TLS ou SSH). | Sécurité et secrets |
| BRIEF-SEC-2 | SEC | Les identifiants des équipements sont stockés chiffrés. | Sécurité et secrets |
| BRIEF-SEC-3 | SEC | La configuration Claude des agents est resserrée avant le premier paquet de travail. | Sécurité et secrets |
| BRIEF-SEC-4 | SEC | Chaque version publiée est signée et accompagnée de la liste de ses composants (SBOM). | Sécurité et secrets |
| BRIEF-SEC-5 | SEC | Les identifiants d'accès sont fournis à l'exécution ; les tests emploient des valeurs éphémères. | Sécurité et secrets |
| BRIEF-JUR-1 | JUR | Chaque artefact distribué est écrit par le projet ou rattaché à une source publique dont les conditions permettent la redistribution. | Politique de distribution |
| BRIEF-JUR-2 | JUR | Les affirmations publiques reposent sur des standards ouverts et des tests synthétiques reproductibles écrits par le projet. | Politique de distribution |
| BRIEF-JUR-3 | JUR | L'intégration d'un artefact tiers exige une provenance et des droits de redistribution documentés. | Politique de distribution |
| BRIEF-JUR-4 | JUR | L’API Python compatible est une implémentation indépendante limitée aux interfaces nécessaires à l’interopérabilité. | Politique de distribution |
| BRIEF-JUR-5 | JUR | Les questions d'interopérabilité sans réponse vont dans le registre avec l'étiquette `interop`. | Registre des questions d'interopérabilité |
| BRIEF-JUR-6 | JUR | Tout nouvel exemple importé fait l'objet d'une revue humaine de provenance avant intégration. | Politique de distribution |
| BRIEF-TEST-1 | TEST | Chaque unité de code a des tests unitaires. | Les tests > Les niveaux de test |
| BRIEF-TEST-2 | TEST | Les fonctions centrales de M2, M4 et M7 ont au moins un test de propriétés (`proptest`). | Les tests > Les niveaux de test |
| BRIEF-TEST-3 | TEST | Chaque MUST d'une RFC concernée par un module et listée dans `docs/rfc/index.md` donne au moins un test de conformité. | Les tests > Les niveaux de test |
| BRIEF-TEST-4 | TEST | Le code est essayé sur des équipements de référence : simulateur de `nos-testkit`, Netopeer2, SR OS, puis Junos et EOS. | Les tests > Les niveaux de test |
| BRIEF-TEST-6 | TEST | Chaque jalon à partir de J2 a au moins un scénario de panne (coupure en plein commit, équipement muet, arrêt brutal, accès concurrents, disque plein). | Les tests > Les niveaux de test |
| BRIEF-TEST-7 | TEST | Tous les lecteurs (XML, JSON, YANG, CLI) sont fuzzés en continu et le test de mutation atteint au moins 80 % pour M2, M4, M7, la sécurité (TLS, NACM, identifiants) et la réplication, et 70 % ailleurs. | Les tests > Les niveaux de test |
| BRIEF-TEST-8 | TEST | Les tests verrouillés sont écrits avant le code, rangés dans `tests/`, et jamais modifiés, supprimés ni désactivés par le codeur. | Les tests > Tests verrouillés |
| BRIEF-TEST-9 | TEST | La couverture des lignes atteint au moins 85 % pour M2, M4 et M7 et 75 % pour les autres modules. | Ce que « terminé » veut dire |
| BRIEF-TRACE-1 | TRACE | Chaque exigence a un identifiant, cité par chaque spec et chaque test. | Traçabilité |
| BRIEF-TRACE-2 | TRACE | Un rapport automatique liste les exigences couvertes et non couvertes ; une exigence MUST non couverte bloque la fin du jalon concerné. | Traçabilité |
| BRIEF-TRACE-3 | TRACE | Chaque comportement compatible est défini par un identifiant stable et par les tests synthétiques du projet qui le citent. | Traçabilité |
| BRIEF-BANC-1 | BANC | Le banc comprend des topologies Containerlab pour SR OS, Netopeer2 et les simulateurs de projet, puis Junos router et EOS au jalon J5. | Banc de test |
| BRIEF-BANC-2 | BANC | Un simulateur d'équipements léger, lançable par milliers, permet de régler la taille de config, la lenteur, les pannes et les particularités de chaque marque. | Banc de test |
| BRIEF-BANC-3 | BANC | Un outil rejoue des scénarios sur le serveur du projet et les simulateurs, puis vérifie les configurations, les échanges NETCONF et les plans. | Banc de test |
| BRIEF-CONN-1 | CONN | La base publique rassemble les standards ouverts et les notes rédigées pour la distribution. | Base de connaissances |
| BRIEF-CONN-2 | CONN | Les contrats publics de compatibilité ne contiennent que des identifiants stables reliés aux tests synthétiques du projet. | Où trouver quoi > Connaissances |
| BRIEF-CONN-3 | CONN | Les RFC sont découpées par section, et les exigences RFC renvoient à la fiche de section. | Où trouver quoi > Connaissances |
| BRIEF-CONN-4 | CONN | Un index sert de point d'entrée aux standards ouverts et aux contrats écrits par le projet. | Où trouver quoi > Connaissances |
| BRIEF-TECH-1 | TECH | Le cœur est écrit en Rust stable, édition 2024, avec une version minimale fixée à chaque release. | Choix techniques |
| BRIEF-TECH-2 | TECH | L'asynchrone repose sur `tokio`. | Choix techniques |
| BRIEF-TECH-3 | TECH | Les modèles YANG passent par libyang 3 (crate `yang3`), caché derrière le contrat de M1. | Choix techniques |
| BRIEF-TECH-4 | TECH | SSH et NETCONF utilisent `russh` et `quick-xml`. | Choix techniques |
| BRIEF-TECH-5 | TECH | HTTP et RESTCONF utilisent `axum` et `rustls`. | Choix techniques |
| BRIEF-TECH-6 | TECH | gRPC (gNMI et services Python) utilise `tonic`. | Choix techniques |
| BRIEF-TECH-7 | TECH | Le stockage utilise `redb` derrière le contrat de M3 ; un banc de mesure au jalon J2 décide si on passe à RocksDB. | Choix techniques |
| BRIEF-TECH-8 | TECH | Le fonctionnement sur plusieurs serveurs repose sur la réplication Raft (`openraft`) au jalon J8, et le format de stockage est conçu pour cela dès J1. | Choix techniques |
| BRIEF-TECH-9 | TECH | Le suivi interne utilise `tracing`, OpenTelemetry et des métriques Prometheus. | Choix techniques |
| BRIEF-TECH-10 | TECH | Les outils de test sont `cargo nextest`, `proptest`, `cargo-mutants`, `cargo-fuzz`, `criterion` et `cargo-llvm-cov`. | Choix techniques |
| BRIEF-TECH-11 | TECH | Le banc tourne sous Containerlab, sur Linux ou WSL2 ; les agents ne tournent jamais sous Windows natif. | Choix techniques et Organisation |
| BRIEF-TECH-12 | TECH | Formats et hachage : `serde`, `serde_json`, une crate YAML maintenue et `sha2`. | Choix techniques |
| BRIEF-TECH-13 | TECH | Chiffrement et sécurité : `aes-gcm`, `argon2`, `x509-parser`, et `rcgen` pour les tests seulement. | Choix techniques |
| BRIEF-TECH-14 | TECH | Paquets et Git : `tar`, `flate2` et `gix`. | Choix techniques |
| BRIEF-TECH-15 | TECH | Les journaux utilisent `tracing-subscriber`, avec `tracing-opentelemetry` et `opentelemetry-otlp`. | Choix techniques |
| BRIEF-TECH-16 | TECH | Côté Python, l'API compatible utilise `grpcio` et `protobuf`, et se teste avec `pytest`, `coverage.py` et `mutmut`, aux mêmes seuils que Rust. | Choix techniques |
| BRIEF-PROD-1 | PROD | Les services Python tournent dans un processus séparé relié au serveur par gRPC, et l'API reproduit celle de NSO (`ncs.maapi`, `ncs.maagic`, `ncs.application`). | Décisions > Produit |
| BRIEF-PROD-2 | PROD | Les plugins CLI sont ouverts, le premier visant Cisco IOS et IOS-XE après la v1.0, avec leur interface prévue au jalon J5. | Décisions > Produit |
| BRIEF-PROD-3 | PROD | Aucun NED Cisco n'est livré ni chargé ; le connecteur générique et un profil déclaratif suffisent pour NETCONF et gNMI. | Décisions > Produit |
| BRIEF-PROD-4 | PROD | L'ajout d'équipements est ouvert à la communauté, le kit de conformité est obligatoire pour être accepté, et trois niveaux de support sont affichés. | Décisions > Produit |
| BRIEF-PROD-5 | PROD | Les modèles natifs de chaque marque passent d'abord, avec une couche OpenConfig pour les fonctions courantes. | Décisions > Produit |
| BRIEF-PROD-6 | PROD | Les constructeurs sont traités dans l'ordre Nokia, Juniper, Arista ; Cisco XRd vient après la v1.0. | Décisions > Produit |
| BRIEF-PROD-7 | PROD | Les templates XML au format NSO et les paquets NSO 6.x fonctionnent sans modification. | Décisions > Produit |
| BRIEF-PROD-8 | PROD | Le périmètre de compatibilité annoncé est défini par les tests synthétiques publics et versionné avec le projet. | Référence de compatibilité |
| BRIEF-PROD-9 | PROD | Les écarts volontaires au format des paquets et API compatibles sont documentés dans `DECISIONS.md`. | Périmètre de compatibilité |
| BRIEF-PROD-10 | PROD | Le modèle d'alarmes compatible NSO est exposé au nord, la correspondance avec la RFC 8632 venant après la v1.0. | Référence NSO |
