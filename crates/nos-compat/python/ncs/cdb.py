"""Abonnements aux changements de CDB : squelette DEFINITIF (aucun WP de code n'y touche).

Reproduit les noms publics de `ncs.cdb` pour que `import ncs.cdb` reussisse (BRIEF-JUR-4, texte
ecrit par le projet). Toute construction ou utilisation leve `NotImplementedError` avec un
message se terminant par `non pris en charge par NOS`. Les abonnes sont des fils
d'execution : la classe de base est `threading.Thread`, ce qui laisse un module client definir
des sous-classes a l'import.

Statut : squelette. Exigence : NSO-PYAPI-CDB-01, NSO-PYAPI-CDB-02, NSO-PYAPI-CDB-03.
"""

import threading as _threading

__all__ = ["OperSubscriber", "Subscriber", "TwoPhaseSubscriber"]


def _non_pris_en_charge(nom):
    return NotImplementedError("%s : non pris en charge par NOS" % nom)



class Subscriber(_threading.Thread):
    """Abonne aux changements de configuration.

    Statut : squelette. Exigence : NSO-PYAPI-CDB-01. Voir fiche `ncs.cdb`, classe `Subscriber`.
    """

    def __init__(self, app=None, log=None, host="127.0.0.1", port=None, subtype=1, name="", path="/tmp/nso/nso-ipc"):
        raise _non_pris_en_charge("ncs.cdb.Subscriber")

    def init(self):
        """Initialiser l'abonne.

        Statut : squelette. Exigence : NSO-PYAPI-CDB-01. Voir fiche `ncs.cdb`, methode `Subscriber.init`.
        """
        raise _non_pris_en_charge("ncs.cdb.Subscriber.init")

    def register(self, path, iter_obj=None, iter_flags=1, priority=0, flags=0, subtype=None):
        """Enregistrer un point d'abonnement.

        Statut : squelette. Exigence : NSO-PYAPI-CDB-01. Voir fiche `ncs.cdb`, methode `Subscriber.register`.
        """
        raise _non_pris_en_charge("ncs.cdb.Subscriber.register")

    def run(self):
        """Corps du fil de l'abonne.

        Statut : squelette. Exigence : NSO-PYAPI-CDB-01. Voir fiche `ncs.cdb`, methode `Subscriber.run`.
        """
        raise _non_pris_en_charge("ncs.cdb.Subscriber.run")

    def start(self):
        """Demarrer l'abonne.

        Statut : squelette. Exigence : NSO-PYAPI-CDB-01. Voir fiche `ncs.cdb`, methode `Subscriber.start`.
        """
        raise _non_pris_en_charge("ncs.cdb.Subscriber.start")

    def stop(self):
        """Arreter l'abonne.

        Statut : squelette. Exigence : NSO-PYAPI-CDB-01. Voir fiche `ncs.cdb`, methode `Subscriber.stop`.
        """
        raise _non_pris_en_charge("ncs.cdb.Subscriber.stop")



class OperSubscriber(_threading.Thread):
    """Abonne aux donnees operationnelles.

    Statut : squelette. Exigence : NSO-PYAPI-CDB-03. Voir fiche `ncs.cdb`, classe `OperSubscriber`.
    """

    def __init__(self, app=None, log=None, host="127.0.0.1", port=None, path="/tmp/nso/nso-ipc"):
        raise _non_pris_en_charge("ncs.cdb.OperSubscriber")

    def init(self):
        """Initialiser l'abonne.

        Statut : squelette. Exigence : NSO-PYAPI-CDB-01. Voir fiche `ncs.cdb`, methode `OperSubscriber.init`.
        """
        raise _non_pris_en_charge("ncs.cdb.OperSubscriber.init")

    def register(self, path, iter_obj=None, iter_flags=1, priority=0, flags=0, subtype=None):
        """Enregistrer un point d'abonnement.

        Statut : squelette. Exigence : NSO-PYAPI-CDB-01. Voir fiche `ncs.cdb`, methode `OperSubscriber.register`.
        """
        raise _non_pris_en_charge("ncs.cdb.OperSubscriber.register")

    def run(self):
        """Corps du fil de l'abonne.

        Statut : squelette. Exigence : NSO-PYAPI-CDB-01. Voir fiche `ncs.cdb`, methode `OperSubscriber.run`.
        """
        raise _non_pris_en_charge("ncs.cdb.OperSubscriber.run")

    def start(self):
        """Demarrer l'abonne.

        Statut : squelette. Exigence : NSO-PYAPI-CDB-01. Voir fiche `ncs.cdb`, methode `OperSubscriber.start`.
        """
        raise _non_pris_en_charge("ncs.cdb.OperSubscriber.start")

    def stop(self):
        """Arreter l'abonne.

        Statut : squelette. Exigence : NSO-PYAPI-CDB-01. Voir fiche `ncs.cdb`, methode `OperSubscriber.stop`.
        """
        raise _non_pris_en_charge("ncs.cdb.OperSubscriber.stop")



class TwoPhaseSubscriber(_threading.Thread):
    """Abonne en deux phases.

    Statut : squelette. Exigence : NSO-PYAPI-CDB-03. Voir fiche `ncs.cdb`, classe `TwoPhaseSubscriber`.
    """

    def __init__(self, name=None, app=None, log=None, host="127.0.0.1", port=None, path="/tmp/nso/nso-ipc"):
        raise _non_pris_en_charge("ncs.cdb.TwoPhaseSubscriber")

    def init(self):
        """Initialiser l'abonne.

        Statut : squelette. Exigence : NSO-PYAPI-CDB-01. Voir fiche `ncs.cdb`, methode `TwoPhaseSubscriber.init`.
        """
        raise _non_pris_en_charge("ncs.cdb.TwoPhaseSubscriber.init")

    def register(self, path, iter_obj=None, iter_flags=1, priority=0, flags=0, subtype=None):
        """Enregistrer un point d'abonnement.

        Statut : squelette. Exigence : NSO-PYAPI-CDB-01. Voir fiche `ncs.cdb`, methode `TwoPhaseSubscriber.register`.
        """
        raise _non_pris_en_charge("ncs.cdb.TwoPhaseSubscriber.register")

    def run(self):
        """Corps du fil de l'abonne.

        Statut : squelette. Exigence : NSO-PYAPI-CDB-01. Voir fiche `ncs.cdb`, methode `TwoPhaseSubscriber.run`.
        """
        raise _non_pris_en_charge("ncs.cdb.TwoPhaseSubscriber.run")

    def start(self):
        """Demarrer l'abonne.

        Statut : squelette. Exigence : NSO-PYAPI-CDB-01. Voir fiche `ncs.cdb`, methode `TwoPhaseSubscriber.start`.
        """
        raise _non_pris_en_charge("ncs.cdb.TwoPhaseSubscriber.start")

    def stop(self):
        """Arreter l'abonne.

        Statut : squelette. Exigence : NSO-PYAPI-CDB-01. Voir fiche `ncs.cdb`, methode `TwoPhaseSubscriber.stop`.
        """
        raise _non_pris_en_charge("ncs.cdb.TwoPhaseSubscriber.stop")
