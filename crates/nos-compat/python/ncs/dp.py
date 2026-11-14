"""Fournisseurs de donnees, actions et validations : squelette DEFINITIF (aucun WP de code n'y touche).

Reproduit les noms publics de `ncs.dp` pour que `import ncs.dp` reussisse (un paquet client
l'importe souvent en tete de fichier ; BRIEF-JUR-4, texte ecrit par le projet). Toute
utilisation leve `NotImplementedError` avec un message se terminant par `non pris en charge par
NOS`. Seuls les decorateurs de classe (`Action.action`, `Action.rpc`,
`ValidationPoint.validate`, `ValidationPoint.validate_with_trans`) rendent la fonction telle
quelle : le module du client s'importe, et l'echec a lieu a l'enregistrement ou a la
construction.

Statut : squelette. Exigence : NSO-PYAPI-DP-01 a NSO-PYAPI-DP-04, NSO-PYAPI-ACTION-01 a NSO-PYAPI-ACTION-04.
"""

import threading as _threading

__all__ = [
    "Action",
    "Daemon",
    "TransValidateCallback",
    "TransactionCallback",
    "ValidationError",
    "ValidationPoint",
]


def _non_pris_en_charge(nom):
    return NotImplementedError("%s : non pris en charge par NOS" % nom)


class ValidationError(Exception):
    """Exception a lever dans une validation pour signaler son echec, avec un message.

    Attribut `message`. Definie completement : le code client peut la lever et l'attraper.

    Statut : squelette (classe complete). Exigence : NSO-PYAPI-DP-04. Voir fiche `ncs.dp`, classe `ValidationError`.
    """

    def __init__(self, message=""):
        Exception.__init__(self, message)
        self.message = message

    def __str__(self):
        return self.message


class Action(object):
    """Classe de base d'une action.

    Statut : squelette. Exigence : NSO-PYAPI-ACTION-01, NSO-PYAPI-ACTION-04. Voir fiche `ncs.dp`, classe `Action`.
    """

    def __init__(self, daemon=None, actionpoint=None, log=None, init_args=None):
        raise _non_pris_en_charge("ncs.dp.Action")

    @staticmethod
    def action(fn):
        """Decorateur de `cb_action` (signature documentee : self, uinfo, name, kp, input, output, trans) : rend `fn` inchangee.

        Statut : squelette. Exigence : NSO-PYAPI-ACTION-02. Voir fiche `ncs.dp`, methode `Action.action`.
        """
        return fn

    @staticmethod
    def rpc(fn):
        """Decorateur de `cb_action` d'un RPC (self, uinfo, name, input, output) : rend `fn` inchangee.

        Statut : squelette. Exigence : NSO-PYAPI-ACTION-03. Voir fiche `ncs.dp`, methode `Action.rpc`.
        """
        return fn

    def cb_init(self, uinfo):
        """Associer un socket de travail a l'action.

        Statut : squelette. Exigence : NSO-PYAPI-ACTION-04. Voir fiche `ncs.dp`, methode `Action.cb_init`.
        """
        raise _non_pris_en_charge("ncs.dp.Action.cb_init")

    def init(self, init_args):
        """Recevoir les arguments d'enregistrement.

        Statut : squelette. Exigence : NSO-PYAPI-ACTION-04. Voir fiche `ncs.dp`, methode `Action.init`.
        """
        raise _non_pris_en_charge("ncs.dp.Action.init")

    def start(self):
        """Demarrage de l'action.

        Statut : squelette. Exigence : NSO-PYAPI-ACTION-04. Voir fiche `ncs.dp`, methode `Action.start`.
        """
        raise _non_pris_en_charge("ncs.dp.Action.start")

    def stop(self):
        """Arret de l'action.

        Statut : squelette. Exigence : NSO-PYAPI-ACTION-04. Voir fiche `ncs.dp`, methode `Action.stop`.
        """
        raise _non_pris_en_charge("ncs.dp.Action.stop")


class ValidationPoint(object):
    """Classe de base d'un point de validation.

    Statut : squelette. Exigence : NSO-PYAPI-DP-04. Voir fiche `ncs.dp`, classe `ValidationPoint`.
    """

    def __init__(self, daemon=None, validationpoint=None, log=None, init_args=None):
        raise _non_pris_en_charge("ncs.dp.ValidationPoint")

    @staticmethod
    def validate(fn):
        """Decorateur de `cb_validate(self, tctx, keypath, value, validationpoint)` : rend `fn` inchangee.

        Statut : squelette. Exigence : NSO-PYAPI-DP-04. Voir fiche `ncs.dp`, methode `ValidationPoint.validate`.
        """
        return fn

    @staticmethod
    def validate_with_trans(fn):
        """Decorateur de `cb_validate(self, tctx, root, kp, value, validationpoint)` : rend `fn` inchangee.

        Statut : squelette. Exigence : NSO-PYAPI-DP-04. Voir fiche `ncs.dp`, methode `ValidationPoint.validate_with_trans`.
        """
        return fn

    def init(self, init_args):
        """Recevoir les arguments d'enregistrement.

        Statut : squelette. Exigence : NSO-PYAPI-DP-04. Voir fiche `ncs.dp`, methode `ValidationPoint.init`.
        """
        raise _non_pris_en_charge("ncs.dp.ValidationPoint.init")

    def start(self):
        """Demarrage du point de validation.

        Statut : squelette. Exigence : NSO-PYAPI-DP-04. Voir fiche `ncs.dp`, methode `ValidationPoint.start`.
        """
        raise _non_pris_en_charge("ncs.dp.ValidationPoint.start")

    def stop(self):
        """Arret du point de validation.

        Statut : squelette. Exigence : NSO-PYAPI-DP-04. Voir fiche `ncs.dp`, methode `ValidationPoint.stop`.
        """
        raise _non_pris_en_charge("ncs.dp.ValidationPoint.stop")


class TransactionCallback(object):
    """Rappels de transaction par defaut d'un demon.

    Statut : squelette. Exigence : NSO-PYAPI-DP-03. Voir fiche `ncs.dp`, classe `TransactionCallback`.
    """

    def __init__(self, state=None):
        raise _non_pris_en_charge("ncs.dp.TransactionCallback")

    def cb_init(self, tctx):
        """Associer un socket de travail a la transaction.

        Statut : squelette. Exigence : NSO-PYAPI-DP-03. Voir fiche `ncs.dp`, methode `TransactionCallback.cb_init`.
        """
        raise _non_pris_en_charge("ncs.dp.TransactionCallback.cb_init")

    def cb_finish(self, tctx):
        """Rendre le socket de travail.

        Statut : squelette. Exigence : NSO-PYAPI-DP-03. Voir fiche `ncs.dp`, methode `TransactionCallback.cb_finish`.
        """
        raise _non_pris_en_charge("ncs.dp.TransactionCallback.cb_finish")


class TransValidateCallback(object):
    """Rappels de validation de transaction par defaut d'un demon.

    Statut : squelette. Exigence : NSO-PYAPI-DP-03. Voir fiche `ncs.dp`, classe `TransValidateCallback`.
    """

    def __init__(self, state=None):
        raise _non_pris_en_charge("ncs.dp.TransValidateCallback")

    def cb_init(self, tctx):
        """Allouer un fil de travail et des sockets.

        Statut : squelette. Exigence : NSO-PYAPI-DP-03. Voir fiche `ncs.dp`, methode `TransValidateCallback.cb_init`.
        """
        raise _non_pris_en_charge("ncs.dp.TransValidateCallback.cb_init")

    def cb_stop(self, tctx):
        """Rendre les ressources au groupe.

        Statut : squelette. Exigence : NSO-PYAPI-DP-03. Voir fiche `ncs.dp`, methode `TransValidateCallback.cb_stop`.
        """
        raise _non_pris_en_charge("ncs.dp.TransValidateCallback.cb_stop")


class Daemon(_threading.Thread):
    """Connexion d'un fournisseur de donnees vers le serveur (fil d'execution).

    Statut : squelette. Exigence : NSO-PYAPI-DP-01, NSO-PYAPI-DP-02. Voir fiche `ncs.dp`, classe `Daemon`.
    """

    def __init__(self, name=None, log=None, ip="127.0.0.1", port=None, path="/tmp/nso/nso-ipc", state_mgr=None):
        raise _non_pris_en_charge("ncs.dp.Daemon")

    def start(self):
        """Demarrer le demon.

        Statut : squelette. Exigence : NSO-PYAPI-DP-01. Voir fiche `ncs.dp`, methode `Daemon.start`.
        """
        raise _non_pris_en_charge("ncs.dp.Daemon.start")

    def run(self):
        """Corps du fil du demon.

        Statut : squelette. Exigence : NSO-PYAPI-DP-01. Voir fiche `ncs.dp`, methode `Daemon.run`.
        """
        raise _non_pris_en_charge("ncs.dp.Daemon.run")

    def finish(self):
        """Arreter le fil du demon.

        Statut : squelette. Exigence : NSO-PYAPI-DP-01. Voir fiche `ncs.dp`, methode `Daemon.finish`.
        """
        raise _non_pris_en_charge("ncs.dp.Daemon.finish")

    def register_trans_cb(self, trans_cb_cls=TransactionCallback):
        """Enregistrer une classe de rappels de transaction.

        Statut : squelette. Exigence : NSO-PYAPI-DP-02. Voir fiche `ncs.dp`, methode `Daemon.register_trans_cb`.
        """
        raise _non_pris_en_charge("ncs.dp.Daemon.register_trans_cb")

    def register_trans_validate_cb(self, trans_validate_cb_cls=TransValidateCallback):
        """Enregistrer une classe de rappels de validation de transaction.

        Statut : squelette. Exigence : NSO-PYAPI-DP-02. Voir fiche `ncs.dp`, methode `Daemon.register_trans_validate_cb`.
        """
        raise _non_pris_en_charge("ncs.dp.Daemon.register_trans_validate_cb")

    def load_schemas(self):
        """Charger les schemas.

        Statut : squelette. Exigence : NSO-PYAPI-DP-01. Voir fiche `ncs.dp`, methode `Daemon.load_schemas`.
        """
        raise _non_pris_en_charge("ncs.dp.Daemon.load_schemas")


class StateManager(object):
    """Gestionnaire d'etat d'un demon (redemarrage automatique).

    Statut : squelette. Exigence : NSO-PYAPI-DP-01. Voir fiche `ncs.dp`, classe `StateManager`.
    """

    def __init__(self, log=None):
        raise _non_pris_en_charge("ncs.dp.StateManager")


def take_worker_socket(state, name, key=None):
    """Prendre un socket de travail.

    Statut : squelette. Exigence : NSO-PYAPI-DP-03. Voir fiche `ncs.dp`, fonction `take_worker_socket`.
    """
    raise _non_pris_en_charge("ncs.dp.take_worker_socket")


def return_worker_socket(state, key):
    """Rendre un socket de travail.

    Statut : squelette. Exigence : NSO-PYAPI-DP-03. Voir fiche `ncs.dp`, fonction `return_worker_socket`.
    """
    raise _non_pris_en_charge("ncs.dp.return_worker_socket")
