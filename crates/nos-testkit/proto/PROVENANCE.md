# Provenance du contrat protobuf

`gnmi.proto` est une définition minimale du protocole gNMI, rédigée indépendamment à partir de
l'API gNMI publiée par OpenConfig sous licence Apache 2.0. Les numéros et types de champs,
notamment ceux de Subscribe, ont été vérifiés le 2026-11-13.

Le fichier ne reprend aucun commentaire de la spécification. Il contient uniquement les messages
utilisés par `nos-testkit`; les numéros conservés sont ceux du protocole publié pour garantir
l'interopérabilité sur le fil. Toute extension doit conserver ces numéros et ne jamais réutiliser
un numéro absent ou réservé.
