# Provenance du contrat protobuf

`gnmi.proto` est une définition minimale du protocole gNMI, rédigée indépendamment à partir de
l'API gNMI publiée par OpenConfig sous licence Apache 2.0. Les numéros de champs ont été vérifiés
le 2026-11-13. Aucun commentaire du fichier de référence n'est repris.

Le fichier ne contient que les messages nécessaires à `nos-testkit`, avec les numéros et types
de champ du protocole publié pour l'interopérabilité sur le fil. Il ne contient ni modèle YANG
ni contenu de constructeur. Toute extension doit conserver les numéros du protocole.
