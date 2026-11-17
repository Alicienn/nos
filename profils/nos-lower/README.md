# Profil nos-lower

Ce profil permet à un NOS du haut de piloter un NOS du bas comme un équipement NETCONF ordinaire
(contrat WP1001, section 3). Le profil reconnaît un nœud dont le `<hello>` annonce une capacité
`urn:nos:params:xml:ns:yang:nos-lsa*`. Les modèles sont demandés au nœud par `get-schema`.

Choix des modèles : le haut ne garde que les modèles de service du bas, listés dans `departure`
(ici le motif `example-rfs-*`, nom inventé pour les tests). Les modules internes du bas (`tailf-*`,
`nos-*`, `ietf-*`) sont dans `exclude` : ils ne sont pas implémentés par le haut mais restent
résolus comme modules d'import seul. La carte de répartition de WP1001 (section 4) peut surcharger
la liste `departure` (ou `include`).

Les modifications ciblent `candidate`, avec verrou, validation avant commit et commit confirmé.

Limites : motifs `include` à adapter aux vrais modèles de service ; aucun secret n'est accepté
dans ce fichier (les clés inconnues sont refusées) ; non confirmé sur un vrai nœud du bas.

Filtre de lecture : un seul filtre, sur le conteneur de service inventé `vlan-service`, à remplacer par les racines des vrais modèles de service.
