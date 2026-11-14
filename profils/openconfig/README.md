# Profils OpenConfig

Ce répertoire décrit les modules utilisés par le catalogue OpenConfig sans embarquer
leurs fichiers YANG. Le code prend en charge les interfaces, les VLAN, BGP et le
routage statique, sous réserve que le profil d'équipement déclare les modules requis.

Le dépôt officiel est indiqué dans `catalogue.yaml`. Sa révision et les révisions YANG
exactes restent à fixer par le chargeur de modèles WP501/WP528 avant le premier usage
avec des modèles fournis par l'opérateur. Les profils Juniper et Arista du banc peuvent ajouter leurs
propres déviations dans leur section `openconfig.deviations` ; aucune déviation de
constructeur n'est codée en dur ici.
