# gNMI : exigences extraites de la spécification publique OpenConfig

Source primaire : spécification gNMI d'OpenConfig, `rpc/gnmi/gnmi-specification.md` du dépôt public `openconfig/reference` (https://github.com/openconfig/reference/blob/master/rpc/gnmi/gnmi-specification.md). Version du document : 0.10.0 (25 mai 2023 en tête de document ; l'historique cite aussi une entrée 0.11.0 du 5 mars 2026). Dernier commit du fichier relevé : `ba9fb52d1456bb1ec9c58a786fe2f3131ff4af35` (2026-04-28). Date d'accès : 2026-11-13. Licence : Apache 2.0 (section 6 de la spec, « Copyright 2016 Google Inc. »).

Toutes les exigences sont reformulées en français avec nos mots ; aucune phrase de la spec n'est recopiée. Numérotation : `k` est attribué dans l'ordre d'apparition dans la section, séparément pour MUST et pour SHOULD ; le sens de MUST NOT est rangé sous MUST. Une exigence marquée « implicite » reformule une règle que la spec énonce sans le mot MUST ou SHOULD en majuscules ; elle est gardée parce que le client en dépend. Les identifiants cités par les specs J5 sont confirmés dans `agentwork/reports/wp526.md`.

Exigences MUST : 103. Exigences SHOULD : 21.

### gNMI-spec-2.1-MUST-1

Force : MUST

Celui qui crée un message `Notification` doit toujours renseigner le champ `timestamp` ; tous les autres champs sont facultatifs.

Source : gNMI specification §2.1

### gNMI-spec-2.1-MUST-2

Force : MUST

Dans un même `Notification`, les chemins complets (préfixe compris) des mises à jour doivent être tous distincts ; si un doublon apparaît, le receveur ne retient que la dernière mise à jour.

Source : gNMI specification §2.1

### gNMI-spec-2.1-SHOULD-1

Force : SHOULD

Si le serveur fusionne des mises à jour parce que le client ne suit pas, il devrait augmenter le compteur `duplicates` de la mise à jour concernée, pour que le client voie que des changements d'état ont été masqués.

Source : gNMI specification §2.1

### gNMI-spec-2.2.1-MUST-1

Force : MUST

Un horodatage est exprimé en nombre de nanosecondes depuis l'époque Unix (1er janvier 1970, 00:00:00 UTC).

Source : gNMI specification §2.2.1

### gNMI-spec-2.2.1-MUST-2

Force : MUST

Cet horodatage est codé comme un entier signé sur 64 bits (`int64`).

Source : gNMI specification §2.2.1

### gNMI-spec-2.2.2-MUST-1

Force : MUST (implicite)

Un chemin est une liste ordonnée de `PathElem`, de la racine jusqu'au nœud visé, et non une chaîne unique séparée par des `/` ; chaque `PathElem` porte le nom du nœud et ses clés dans une table nom de clé vers valeur codée en chaîne. La racine est une liste vide. (Exigence implicite : la spec décrit ce format sans le mot MUST.)

Source : gNMI specification §2.2.2

### gNMI-spec-2.2.2-MUST-2

Force : MUST

Les chemins d'un message, c'est-à-dire le préfixe suivi du chemin propre, doivent être absolus ; on ne génère pas de chemin relatif.

Source : gNMI specification §2.2.2

### gNMI-spec-2.2.2.1-MUST-1

Force : MUST

Le champ `target` ne peut apparaître que dans le `prefix` des messages de requête et de réponse, jamais dans un chemin ordinaire.

Source : gNMI specification §2.2.2.1

### gNMI-spec-2.2.2.1-MUST-2

Force : MUST

Si le client renseigne `target` dans le `prefix` d'une requête (`GetRequest`, `SetRequest`, `SubscribeRequest`), le serveur doit le reprendre tel quel dans le `prefix` de la réponse correspondante.

Source : gNMI specification §2.2.2.1

### gNMI-spec-2.2.2.1-MUST-3

Force : MUST

Si le client n'a pas renseigné `target` dans le `prefix` de sa requête, le serveur ne doit pas le renseigner dans les réponses.

Source : gNMI specification §2.2.2.1

### gNMI-spec-2.2.3-MUST-1

Force : MUST

Chaque élément d'un `ScalarArray` (`leaflist_val`) doit être de type scalaire.

Source : gNMI specification §2.2.3

### gNMI-spec-2.2.3-MUST-2

Force : MUST (implicite)

La valeur d'un nœud est portée par un `TypedValue` dont exactement un champ est renseigné (choix `oneof`). (Exigence implicite : formulation descriptive de la spec.)

Source : gNMI specification §2.2.3

### gNMI-spec-2.3-MUST-1

Force : MUST

Une donnée structurée envoyée dans un `Update` par le client ou la cible doit être sérialisée selon l'un des encodages de l'énumération `Encoding` (JSON, BYTES, PROTO, ASCII, JSON_IETF).

Source : gNMI specification §2.3

### gNMI-spec-2.3-SHOULD-1

Force : SHOULD (implicite)

La cible n'annonce jamais l'encodage utilisé dans la réponse ; le client doit le déduire du champ `TypedValue` rempli. (Constat de la spec, traité par le client comme règle de lecture.)

Source : gNMI specification §2.3

### gNMI-spec-2.3.1-MUST-1

Force : MUST

Toute valeur JSON doit être du JSON valide : chaînes entre guillemets, nombres sans guillemets. Une feuille est codée par sa valeur nue ; un nœud avec enfants est codé par un objet ou un tableau JSON.

Source : gNMI specification §2.3.1

### gNMI-spec-2.3.1-MUST-2

Force : MUST

Les données `JSON_IETF` doivent suivre les règles de sérialisation de la RFC 7951 ; les données `JSON` doivent seulement être du JSON valide.

Source : gNMI specification §2.3.1

### gNMI-spec-2.3.1-MUST-3

Force : MUST

Une implémentation ne doit pas mélanger les encodages `JSON` et `JSON_IETF` dans une même sérialisation.

Source : gNMI specification §2.3.1

### gNMI-spec-2.3.1-MUST-4

Force : MUST

Le client comme la cible doivent prendre en charge au minimum l'encodage `JSON`.

Source : gNMI specification §2.3.1

### gNMI-spec-2.4.1-MUST-1

Force : MUST (implicite)

Quand un `prefix` est donné dans un message, le chemin absolu est la concaténation des éléments du préfixe puis de ceux du champ `path`. (Exigence implicite : règle de construction énoncée sans le mot MUST.)

Source : gNMI specification §2.4.1

### gNMI-spec-2.4.2-MUST-1

Force : MUST

Dans une requête de lecture, un chemin désigne le nœud correspondant et tous ses descendants, récursivement jusqu'aux feuilles ; le chemin vide désigne la racine, donc tout l'arbre.

Source : gNMI specification §2.4.2

### gNMI-spec-2.4.2-SHOULD-1

Force : SHOULD (implicite)

Dans une opération d'écriture, la récursion n'est pas appliquée : la modification vise le nœud désigné, et la valeur est désérialisée pour modifier les enfants si besoin. (Formulation « should » en minuscules dans la spec.)

Source : gNMI specification §2.4.2

### gNMI-spec-2.5-MUST-1

Force : MUST

Toute erreur est représentée par un code d'erreur gRPC canonique.

Source : gNMI specification §2.5

### gNMI-spec-2.5-MUST-2

Force : MUST

Celui qui produit l'erreur doit fournir un texte libre décrivant le contexte, pour que le receveur puisse journaliser l'erreur de façon lisible par un humain ; il peut ajouter des détails structurés `protobuf.Any`.

Source : gNMI specification §2.5

### gNMI-spec-2.5-MUST-3

Force : MUST

Le code d'erreur choisi doit tenir compte de la réaction attendue du client à sa réception.

Source : gNMI specification §2.5

### gNMI-spec-2.5-SHOULD-1

Force : SHOULD

Un code d'erreur qui laisse entendre qu'un nouvel essai est possible ne devrait être employé que si un nouvel essai a des chances de donner un résultat différent.

Source : gNMI specification §2.5

### gNMI-spec-2.5-MUST-4

Force : MUST

Une erreur est transmise par le message `Status` dans les trailers du retour d'appel RPC (champs `code`, `message`, `details`).

Source : gNMI specification §2.5

### gNMI-spec-2.6-MUST-1

Force : MUST

Si le client précise un ensemble de modèles dans un `Get` ou un `Subscribe`, la cible ne doit utiliser aucun élément de l'arbre défini hors de ces modules.

Source : gNMI specification §2.6

### gNMI-spec-2.6-MUST-2

Force : MUST

Si une énumération est étendue par un module hors de l'ensemble choisi, les valeurs ajoutées ne doivent pas apparaître dans les données envoyées au client, ni les éléments du schéma qui en dépendent.

Source : gNMI specification §2.6

### gNMI-spec-2.6.1-MUST-1

Force : MUST (implicite)

Un modèle est identifié par le triplet `name`, `organization`, `version` du message `ModelData` ; ce triplet désigne une entrée unique du catalogue. (Exigence implicite : définition de l'identité d'un modèle.)

Source : gNMI specification §2.6.1

### gNMI-spec-2.7-MUST-1

Force : MUST

Quand un message utilise plus d'une valeur d'`origin`, il ne faut pas mettre de `prefix`, car le préfixe s'applique à tous les chemins du message.

Source : gNMI specification §2.7

### gNMI-spec-2.7-MUST-2

Force : MUST

Si un `prefix` est donné, il doit porter l'`origin` nécessaire ; une requête ne doit pas renseigner `origin` à la fois dans le `prefix` et dans un `path`.

Source : gNMI specification §2.7

### gNMI-spec-2.7.1-SHOULD-1

Force : SHOULD

Si `origin` est absent, il vaut `openconfig` par défaut, mais la spec recommande de le renseigner explicitement.

Source : gNMI specification §2.7.1

### gNMI-spec-2.7.3-MUST-1

Force : MUST

Dans un `Set`, quand les chemins `delete`, `update` ou `replace` portent un `origin`, le changement doit rester limité à cet `origin`.

Source : gNMI specification §2.7.3

### gNMI-spec-2.7.3-MUST-2

Force : MUST

Un `replace` ne remplace que le contenu de l'`origin` indiqué au chemin indiqué ; les origines non citées gardent leur contenu.

Source : gNMI specification §2.7.3

### gNMI-spec-2.7.3-MUST-3

Force : MUST

Un `delete` ne supprime que le contenu du chemin dans l'`origin` indiqué ; pour supprimer dans plusieurs origines, le client doit lister plusieurs chemins.

Source : gNMI specification §2.7.3

### gNMI-spec-2.7.4-MUST-1

Force : MUST

Un `SetRequest` touchant plusieurs origines forme une seule transaction : le succès n'est annoncé que si tout réussit, sinon toutes les origines sont ramenées à l'état précédent et une erreur est renvoyée.

Source : gNMI specification §2.7.4

### gNMI-spec-2.8-MUST-1

Force : MUST

Une extension ne doit jamais modifier le comportement de base des RPC décrit dans la spec.

Source : gNMI specification §2.8

### gNMI-spec-3-MUST-1

Force : MUST

Le service gNMI ne doit pas être supposé unique : une implémentation ne doit pas faire d'hypothèse qui la limiterait à un seul service.

Source : gNMI specification §3

### gNMI-spec-3-SHOULD-1

Force : SHOULD

Une cible gNMI devrait s'enregistrer auprès du service de réflexion du serveur gRPC, pour que les clients voient que gNMI est disponible.

Source : gNMI specification §3

### gNMI-spec-3.1-MUST-1

Force : MUST

La session entre client et serveur doit être chiffrée en TLS, et ni la cible ni le client ne doivent retomber sur une session non chiffrée.

Source : gNMI specification §3.1

### gNMI-spec-3.1-SHOULD-1

Force : SHOULD

La cible et le client devraient mettre en œuvre TLS 1.2 ou plus récent.

Source : gNMI specification §3.1

### gNMI-spec-3.1-MUST-2

Force : MUST (implicite)

Les nouvelles connexions sont authentifiées dans les deux sens : chaque partie valide le certificat X.509 de l'autre. (Exigence implicite : formulation descriptive de la spec.)

Source : gNMI specification §3.1

### gNMI-spec-3.1-MUST-3

Force : MUST

Si la cible doit authentifier un appel RPC, le client doit fournir un nom d'utilisateur et un mot de passe dans les métadonnées de l'appel ; si le client les fournit, la cible doit authentifier l'appel selon son mécanisme local.

Source : gNMI specification §3.1

### gNMI-spec-3.1-MUST-4

Force : MUST

Les métadonnées d'autorisation du client doivent contenir un nom d'utilisateur et peuvent contenir un mot de passe. Si les deux sont fournis, la cible authentifie et autorise la requête ; si seul le nom est fourni, la cible autorise la requête.

Source : gNMI specification §3.1

### gNMI-spec-3.2-MUST-1

Force : MUST

La cible doit répondre à `CapabilityRequest` par un `CapabilityResponse` donnant sa version du service gNMI, les modèles versionnés qu'elle gère et les encodages pris en charge.

Source : gNMI specification §3.2

### gNMI-spec-3.2-SHOULD-1

Force : SHOULD

Quand le client ne précise pas de modèles, la cible devrait utiliser tous les modules de schéma qu'elle gère pour déterminer l'arbre visé.

Source : gNMI specification §3.2

### gNMI-spec-3.2-MUST-2

Force : MUST

Si le client ne précise pas d'encodage dans un RPC, il doit envoyer des valeurs encodées en JSON (encodage par défaut).

Source : gNMI specification §3.2

### gNMI-spec-3.2.2-MUST-1

Force : MUST (implicite)

La réponse contient `supported_models`, `supported_encodings`, `gNMI_version` (version sémantique, sous forme de chaîne) et éventuellement `extension`. (Exigence implicite : contenu défini par la spec.)

Source : gNMI specification §3.2.2

### gNMI-spec-3.3-MUST-1

Force : MUST

La cible doit refléter dans `GetResponse` les valeurs des feuilles demandées à un instant de collecte, qui peut différer d'un chemin à l'autre.

Source : gNMI specification §3.3

### gNMI-spec-3.3.1-MUST-1

Force : MUST

Si un chemin d'un `GetRequest` est invalide, la cible doit répondre par une erreur `InvalidArgument`.

Source : gNMI specification §3.3.1

### gNMI-spec-3.3.1-SHOULD-1

Force : SHOULD

Pour un chemin invalide, la cible devrait indiquer le chemin fautif dans le message ou les détails de l'erreur.

Source : gNMI specification §3.3.1

### gNMI-spec-3.3.1-MUST-2

Force : MUST

L'encodage demandé doit être l'un des encodages définis en 2.3 ; si `encoding` est absent, la cible doit utiliser JSON.

Source : gNMI specification §3.3.1

### gNMI-spec-3.3.1-SHOULD-2

Force : SHOULD

Si le client a utilisé `Capabilities`, il devrait demander un encodage annoncé comme pris en charge par la cible.

Source : gNMI specification §3.3.1

### gNMI-spec-3.3.1-MUST-3

Force : MUST

Si la cible ne prend pas en charge l'encodage demandé, elle doit renvoyer l'erreur `Unimplemented`, avec un message disant que l'encodage n'est pas pris en charge.

Source : gNMI specification §3.3.1

### gNMI-spec-3.3.1-MUST-4

Force : MUST

Pour que le filtre `type` (CONFIG, STATE, OPERATIONAL) fonctionne, le schéma de la cible doit annoter le type de chaque feuille ou sous-arbre.

Source : gNMI specification §3.3.1

### gNMI-spec-3.3.1-MUST-5

Force : MUST

Si `type` est absent, la cible doit renvoyer les données CONFIG, STATE et OPERATIONAL.

Source : gNMI specification §3.3.1

### gNMI-spec-3.3.2-MUST-1

Force : MUST

La cible doit produire un `Notification` par chemin du `GetRequest` et ne doit pas regrouper les données de plusieurs chemins dans un même `Notification`.

Source : gNMI specification §3.3.2

### gNMI-spec-3.3.2-MUST-2

Force : MUST

Le `timestamp` de chaque `Notification` d'un `GetResponse` doit être l'instant où la cible a pris son instantané du chemin concerné.

Source : gNMI specification §3.3.2

### gNMI-spec-3.3.4-MUST-1

Force : MUST (implicite)

Comportement des erreurs de `Get` : chemin inexistant et sans valeur par défaut en usage, `NOT_FOUND` ; chemin correct mais non implémenté, `UNIMPLEMENTED` ; chemin syntaxiquement incorrect, `INVALID_ARGUMENT` ; chemins existants ou à valeur par défaut, valeurs renvoyées. (Table de comportement de la spec.)

Source : gNMI specification §3.3.4

### gNMI-spec-3.4-MUST-1

Force : MUST

La cible doit traiter les chemins d'un `SetRequest` dans l'ordre : d'abord `delete`, puis `replace`, puis `update`.

Source : gNMI specification §3.4

### gNMI-spec-3.4-MUST-2

Force : MUST

Un `SetRequest` contenant du `union_replace` ne doit contenir ni `delete`, ni `replace`, ni `update`.

Source : gNMI specification §3.4

### gNMI-spec-3.4-MUST-3

Force : MUST

L'ordre des éléments dans un `SetRequest` est significatif : si un chemin est cité plusieurs fois dans `update` ou `replace`, l'état final de la cible doit refléter toutes les opérations appliquées dans l'ordre.

Source : gNMI specification §3.4

### gNMI-spec-3.4-MUST-4

Force : MUST

Un `SetRequest` sans aucun chemin (par exemple avec seulement des extensions) ne doit pas être traité comme une erreur.

Source : gNMI specification §3.4

### gNMI-spec-3.4-MUST-5

Force : MUST

La cible doit répondre à un `SetRequest` par un `SetResponse` contenant un `UpdateResult` par opération, dans le même ordre que les opérations de la requête.

Source : gNMI specification §3.4

### gNMI-spec-3.4-MUST-6

Force : MUST

Si une opération échoue, le statut de son `UpdateResult` doit porter l'erreur ; le statut du `SetResponse` doit aussi indiquer le succès ou l'échec de l'ensemble (règles de 3.4.7).

Source : gNMI specification §3.4

### gNMI-spec-3.4.2-MUST-1

Force : MUST

La cible doit renvoyer une réponse RPC quand le changement est appliqué ; en cas d'échec, le statut de la réponse suit les règles de 3.4.7.

Source : gNMI specification §3.4.2

### gNMI-spec-3.4.2-MUST-2

Force : MUST

Le champ `op` de chaque `UpdateResult` doit valoir `DELETE`, `REPLACE` ou `UPDATE`.

Source : gNMI specification §3.4.2

### gNMI-spec-3.4.3-MUST-1

Force : MUST

Toutes les modifications d'un `SetRequest` forment une transaction : soit tout est appliqué, soit la cible doit revenir à l'état d'avant tout changement.

Source : gNMI specification §3.4.3

### gNMI-spec-3.4.3-MUST-2

Force : MUST

L'état de la cible ne doit pas sembler modifié tant que tous les changements ne sont pas acceptés ; les notifications de télémétrie ne doivent pas refléter un changement avant son acceptation.

Source : gNMI specification §3.4.3

### gNMI-spec-3.4.3-MUST-3

Force : MUST

Le périmètre d'une transaction est un seul `SetRequest` : un client qui veut des changements appliqués ensemble doit les mettre dans le même `SetRequest`.

Source : gNMI specification §3.4.3

### gNMI-spec-3.4.4-MUST-1

Force : MUST

Pour `update` et `replace`, si le chemin n'existe pas, la cible doit créer l'élément et le remplir avec les données du `Update`, à condition que le chemin soit valide selon le schéma.

Source : gNMI specification §3.4.4

### gNMI-spec-3.4.4-MUST-2

Force : MUST

Si une valeur est invalide, la cible doit arrêter le traitement du `SetRequest`, remettre l'arbre dans l'état d'avant et renvoyer un statut d'erreur dans le `SetResponse`.

Source : gNMI specification §3.4.4

### gNMI-spec-3.4.4-MUST-3

Force : MUST

Sur un chemin désignant une collection (liste, table, tableau), un `replace` doit retirer toutes les entrées absentes de la valeur fournie.

Source : gNMI specification §3.4.4

### gNMI-spec-3.4.4-MUST-4

Force : MUST

Sur une collection, un `update` doit ajouter les entrées qui n'existent pas encore, sans toucher aux autres.

Source : gNMI specification §3.4.4

### gNMI-spec-3.4.4-MUST-5

Force : MUST

Lors d'un `replace`, une valeur absente des données fournies et munie d'une valeur par défaut dans le schéma doit revenir à cette valeur par défaut ; sans valeur par défaut, elle doit être supprimée.

Source : gNMI specification §3.4.4

### gNMI-spec-3.4.4-MUST-6

Force : MUST

Un `replace` ne doit pas servir à supprimer en fournissant une valeur nulle ou invalide (par exemple remplacer un élément de liste par `{}` ou une feuille par `nil`) ; la cible doit refuser avec `INVALID_ARGUMENT`.

Source : gNMI specification §3.4.4

### gNMI-spec-3.4.4-MUST-7

Force : MUST (implicite)

Un `update` ne change que les éléments cités explicitement ; il peut créer ou modifier des feuilles, mais ne peut pas en supprimer. (Exigence implicite : règle énoncée en description, sans MUST.)

Source : gNMI specification §3.4.4

### gNMI-spec-3.4.5-MUST-1

Force : MUST

Si plusieurs clés sont nécessaires pour désigner un élément et qu'un chemin d'`update` ou de `replace` n'en donne qu'une partie, la cible doit le traiter comme une erreur avec le code `InvalidArgument (3)`.

Source : gNMI specification §3.4.5

### gNMI-spec-3.4.5-MUST-2

Force : MUST

Si une clé figure à la fois comme attribut du nœud et comme nœud propre de l'arbre, une modification qui les rend contradictoires est une erreur : la cible doit renvoyer `InvalidArgument (3)`.

Source : gNMI specification §3.4.5

### gNMI-spec-3.4.6-MUST-1

Force : MUST

Un chemin dans `delete` supprime l'élément ; si l'élément a des enfants, ils doivent être supprimés récursivement.

Source : gNMI specification §3.4.6

### gNMI-spec-3.4.6-MUST-2

Force : MUST

Les jokers d'un chemin de suppression doivent être développés par la cible, et doivent permettre de ne donner qu'une partie des attributs identifiant les entrées d'une collection.

Source : gNMI specification §3.4.6

### gNMI-spec-3.4.6-MUST-3

Force : MUST

Supprimer un élément qui n'existe pas doit être accepté silencieusement.

Source : gNMI specification §3.4.6

### gNMI-spec-3.4.7-MUST-1

Force : MUST

Si la cible ne peut pas appliquer les changements, elle doit signaler un statut d'erreur au client ; le statut du `SetResponse` doit refléter le résultat global de la transaction.

Source : gNMI specification §3.4.7

### gNMI-spec-3.4.7-MUST-2

Force : MUST

Si une opération échoue, la cible ne doit appliquer aucun des changements et doit considérer la transaction comme échouée ; elle doit mettre dans le `message` de l'`UpdateResult` de l'opération fautive un message d'erreur, et mettre `Aborted (10)` dans celui de toutes les autres opérations.

Source : gNMI specification §3.4.7

### gNMI-spec-3.4.7-SHOULD-1

Force : SHOULD

Pour la transaction échouée, la cible devrait mettre le code `Aborted (10)` dans le statut du `SetResponse`, avec un message d'erreur adapté.

Source : gNMI specification §3.4.7

### gNMI-spec-3.4.7-MUST-3

Force : MUST

Pour l'opération fautive, le code d'erreur doit être précis selon la cause : authentification échouée, `Unauthenticated (16)` ; droit insuffisant sur le chemin, `PermissionDenied (7)` ; chemin non analysable, `InvalidArgument (3)` ; chemin invalide pour un `update`, `replace` ou `union_replace`, `NotFound (5)` ; valeur invalide, `InvalidArgument (3)`.

Source : gNMI specification §3.4.7

### gNMI-spec-3.4.7-SHOULD-2

Force : SHOULD

Le message d'un chemin non analysable devrait le dire en clair ; le message d'un chemin invalide devrait nommer le chemin ; `InvalidArgument` pour une valeur invalide devrait servir surtout aux scalaires de mauvais type.

Source : gNMI specification §3.4.7

### gNMI-spec-3.4.7-SHOULD-3

Force : SHOULD

Si le client utilise un encodage non pris en charge par la cible (par exemple JSON), la cible devrait répondre `Unimplemented (12)`.

Source : gNMI specification §3.4.7

### gNMI-spec-3.5-MUST-1

Force : MUST

Par défaut, une cible ne doit pas agréger plusieurs valeurs dans un message de mise à jour ; l'agrégation exige que le schéma marque les éléments comme agrégables ET que le client la demande avec `allow_aggregation`.

Source : gNMI specification §3.5

### gNMI-spec-3.5-MUST-2

Force : MUST

Sans agrégation, chaque mise à jour d'un abonnement doit contenir un couple (chemin d'une seule feuille, valeur de cette seule feuille) ; avec agrégation permise, le chemin vise l'élément agrégable et la valeur est un objet codant ses enfants.

Source : gNMI specification §3.5

### gNMI-spec-3.5.1.1-MUST-1

Force : MUST

Pour créer un abonnement, le client doit ouvrir un RPC `Subscribe` avec un `SubscribeRequest` contenant le champ `subscribe` ; pour un abonnement ONCE, le RPC doit être fermé après la réponse initiale avec le code de statut adapté.

Source : gNMI specification §3.5.1.1

### gNMI-spec-3.5.1.1-MUST-2

Force : MUST

Pour s'abonner à d'autres chemins, le client doit ouvrir un nouvel appel `Subscribe`, car un abonnement ne se modifie pas ; pour y mettre fin, il annule le RPC.

Source : gNMI specification §3.5.1.1

### gNMI-spec-3.5.1.1-MUST-3

Force : MUST

Si un RPC `Subscribe` est ouvert avec un message sans `SubscriptionList`, la cible doit le traiter comme une erreur, envoyer un `SubscribeResponse` en erreur `InvalidArgument` et fermer le RPC.

Source : gNMI specification §3.5.1.1

### gNMI-spec-3.5.1.1-MUST-4

Force : MUST

Si un `SubscriptionList` est envoyé en plus sur un RPC existant, la cible doit répondre par une erreur `InvalidArgument` sans modifier ni terminer les autres RPC `Subscribe` de la session.

Source : gNMI specification §3.5.1.1

### gNMI-spec-3.5.1.1-SHOULD-1

Force : SHOULD

Le message d'erreur pour une opération hors séquence devrait indiquer qu'une opération a été demandée sur un abonnement inexistant.

Source : gNMI specification §3.5.1.1

### gNMI-spec-3.5.1.2-MUST-1

Force : MUST

Un `SubscriptionList` doit inclure le champ `subscription`, qui doit être un ensemble non vide de `Subscription` ; tous les autres champs sont facultatifs.

Source : gNMI specification §3.5.1.2

### gNMI-spec-3.5.1.2-MUST-2

Force : MUST

Le mode vaut `STREAM` par défaut, parmi `ONCE`, `STREAM`, `POLL` ; sans `use_models`, la cible doit considérer tous les éléments des modules qu'elle gère ; sans agrégation demandée, elle ne doit pas agréger.

Source : gNMI specification §3.5.1.2

### gNMI-spec-3.5.1.2-MUST-3

Force : MUST

Si `updates_only` vaut vrai, la cible ne doit pas envoyer l'état courant des chemins, mais seulement les changements ; pour POLL et ONCE, elle n'envoie que `sync_response`.

Source : gNMI specification §3.5.1.2

### gNMI-spec-3.5.1.2-SHOULD-1

Force : SHOULD

Sans champ `qos`, l'équipement devrait exporter la télémétrie avec son marquage DSCP par défaut du plan de gestion.

Source : gNMI specification §3.5.1.2

### gNMI-spec-3.5.1.3-SHOULD-1

Force : SHOULD

Le chemin d'un abonnement devrait être valide dans les modules de schéma pris en charge par la cible.

Source : gNMI specification §3.5.1.3

### gNMI-spec-3.5.1.3-MUST-1

Force : MUST

S'abonner à tout chemin syntaxiquement valide de ces modules doit être permis ; si le chemin n'existe pas encore, la cible ne doit pas fermer le RPC et doit surveiller son apparition.

Source : gNMI specification §3.5.1.3

### gNMI-spec-3.5.1.4-MUST-1

Force : MUST

Le client ne doit pas supposer que les `SubscribeResponse` de mise à jour arrivent dans l'ordre des horodatages.

Source : gNMI specification §3.5.1.4

### gNMI-spec-3.5.1.5.1-MUST-1

Force : MUST

Pour un abonnement `ONCE`, après toutes les mises à jour, la cible doit envoyer un `SubscribeResponse` avec `sync_response` à vrai, puis fermer le RPC.

Source : gNMI specification §3.5.1.5.1

### gNMI-spec-3.5.1.5.2-MUST-1

Force : MUST

Pour un abonnement `ON_CHANGE`, la cible doit d'abord envoyer les valeurs de tous les chemins correspondants.

Source : gNMI specification §3.5.1.5.2

### gNMI-spec-3.5.1.5.2-SHOULD-1

Force : SHOULD

Après l'envoi initial, un abonnement `ON_CHANGE` devrait n'envoyer une valeur que lorsqu'elle change.

Source : gNMI specification §3.5.1.5.2

### gNMI-spec-3.5.1.5.2-MUST-2

Force : MUST

Si un `heartbeat_interval` est donné avec `ON_CHANGE`, la cible doit renvoyer les valeurs une fois par intervalle, qu'elles aient changé ou non.

Source : gNMI specification §3.5.1.5.2

### gNMI-spec-3.5.1.5.2-MUST-3

Force : MUST

Un abonnement `SAMPLE` doit avoir un `sample_interval` (entier non signé 64 bits, en nanosecondes) et la cible doit envoyer la valeur une fois par intervalle.

Source : gNMI specification §3.5.1.5.2

### gNMI-spec-3.5.1.5.2-MUST-4

Force : MUST

Si la cible ne peut pas tenir l'intervalle demandé, elle doit refuser en fermant le RPC avec `InvalidArgument (3)` ; si l'intervalle vaut 0, elle doit créer l'abonnement avec le plus petit intervalle possible.

Source : gNMI specification §3.5.1.5.2

### gNMI-spec-3.5.1.5.2-SHOULD-2

Force : SHOULD

Avec `suppress_redundant` vrai, la cible ne devrait pas générer de mise à jour si la valeur n'a pas changé depuis la précédente.

Source : gNMI specification §3.5.1.5.2

### gNMI-spec-3.5.1.5.2-MUST-5

Force : MUST

Avec `suppress_redundant`, seules les feuilles qui ont changé doivent produire une mise à jour, et aucune pour celles qui n'ont pas changé.

Source : gNMI specification §3.5.1.5.2

### gNMI-spec-3.5.1.5.2-MUST-6

Force : MUST

Un `heartbeat_interval` sur un abonnement `SAMPLE` oblige la cible à produire une mise à jour par intervalle, même si `suppress_redundant` est vrai.

Source : gNMI specification §3.5.1.5.2

### gNMI-spec-3.5.1.5.2-MUST-7

Force : MUST

Pour `TARGET_DEFINED`, la cible doit choisir le meilleur type d'abonnement feuille par feuille (`ON_CHANGE` ou `SAMPLE`).

Source : gNMI specification §3.5.1.5.2

### gNMI-spec-3.5.1.5.2-SHOULD-3

Force : SHOULD

Si un `sample_interval` est donné avec `TARGET_DEFINED`, la cible devrait refuser en fermant le RPC avec `InvalidArgument (3)`.

Source : gNMI specification §3.5.1.5.2

### gNMI-spec-3.5.1.5.3-MUST-1

Force : MUST

Sur réception d'un message `poll` vide, la cible doit générer des mises à jour pour tous les chemins de la `SubscriptionList` selon les règles d'envoi de 3.5.2.3.

Source : gNMI specification §3.5.1.5.3

### gNMI-spec-3.5.2.1-MUST-1

Force : MUST

Une implémentation ne doit pas masquer les horodatages précis du matériel pour compteurs et événements dans le but de regrouper des mises à jour.

Source : gNMI specification §3.5.2.1

### gNMI-spec-3.5.2.1-SHOULD-1

Force : SHOULD

Quand une valeur vient de plusieurs valeurs matérielles à horodatages différents, l'implémentation devrait fournir un horodatage cohérent et significatif qui introduit le moins d'erreur possible.

Source : gNMI specification §3.5.2.1

### gNMI-spec-3.5.2.3-MUST-1

Force : MUST

Le `timestamp` du `Notification` doit être l'instant où la valeur a été collectée à la source, ou celui de l'événement pour `ON_CHANGE`.

Source : gNMI specification §3.5.2.3

### gNMI-spec-3.5.2.3-MUST-2

Force : MUST

Quand une feuille change ou qu'un nœud est créé, un `Update` avec le chemin et la valeur doit être ajouté au champ `update`.

Source : gNMI specification §3.5.2.3

### gNMI-spec-3.5.2.3-MUST-3

Force : MUST

Quand un nœud est supprimé, son chemin doit être ajouté au champ `delete` du `Notification`.

Source : gNMI specification §3.5.2.3

### gNMI-spec-3.5.2.3-MUST-4

Force : MUST

Quand une feuille passe à sa valeur par défaut, la cible doit envoyer un `update` avec cette valeur par défaut et ne doit pas se contenter d'un `delete` du chemin ou d'un parent.

Source : gNMI specification §3.5.2.3

### gNMI-spec-3.5.2.3-MUST-5

Force : MUST

Une fois les mises à jour initiales envoyées, la cible doit envoyer un `SubscribeResponse` avec `sync_response` à vrai ; pour POLL, un tel message doit aussi suivre chaque ensemble de mises à jour d'une demande de poll.

Source : gNMI specification §3.5.2.3

### gNMI-spec-3.5.2.4-MUST-1

Force : MUST (implicite)

Comportement de `Subscribe` selon la table de la spec : chemins inexistants, ONCE/POLL ne renvoient rien pour eux et STREAM n'envoie rien (et ne ferme pas le RPC) ; chemin non implémenté, `UNIMPLEMENTED` ; chemin syntaxiquement incorrect, `INVALID_ARGUMENT`.

Source : gNMI specification §3.5.2.4

### gNMI-spec-3.5.2.5-MUST-1

Force : MUST

Quand la cible traite un conteneur parent comme atomique et que le client s'abonne à un sous-ensemble de ses feuilles, la charge utile ne doit contenir que les feuilles demandées.

Source : gNMI specification §3.5.2.5

### gNMI-spec-3.5.2.5-SHOULD-1

Force : SHOULD

Dans ce cas, la cible devrait envoyer une mise à jour atomique avec le préfixe du conteneur atomique ; le même comportement s'applique aux requêtes `Get`.

Source : gNMI specification §3.5.2.5
