"""Paquet `ncs` de NOS : API Python compatible avec celle de NSO, pour les paquets de services.

Reproduit les NOMS publics de l'API Python de NSO pour la compatibilite (BRIEF-JUR-4) ; aucun
code, aucun texte de documentation ni aucun exemple de NSO n'est repris. L'API parle au
serveur par gRPC (BRIEF-PROD-1) ; elle demande Python 3.10 ou plus.

Contrat de WP602 ; ce fichier est possede ensuite par WP615 (qui garde `__nos_compat__`).
"""

# Version de l'API du projet ("api") et version de NSO emulee ("ncs").
__nos_compat__ = {"api": "1", "ncs": "6.1.21"}

# Constantes de haut niveau (faits d'interoperabilite) lues par le code client : `ncs.RUNNING`...
CANDIDATE = 1
RUNNING = 2
STARTUP = 3
OPERATIONAL = 4
READ = 1
READ_WRITE = 2
PROTO_TCP = 1
MOP_CREATED = 1
MOP_DELETED = 2
MOP_MODIFIED = 3
MOP_VALUE_SET = 4
MOP_MOVED_AFTER = 5
MOP_ATTR_SET = 6

from ncs import maapi, maagic, application, template, log, dp, cdb  # noqa: E402,F401
