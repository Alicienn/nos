"""Journalisation compatible, reliee au journal du serveur par le pont (appel `Journal`).

Reproduit les noms publics de `ncs.log` pour la compatibilite avec les paquets NSO
(BRIEF-JUR-4) ; tout le texte est ecrit par le projet.

Contrat de WP602 ; corps ecrits par WP615. Les noms marques `squelette` levent
`NotImplementedError` avec un message se terminant par `non pris en charge par NOS`.
"""

from ncs import _pont

__all__ = ["Log", "init_logging", "reopen_logs", "set_log_level"]


class Log(object):
    """Enveloppe un objet de journal et accepte plusieurs arguments, assembles en un message.

    L'objet enveloppe offre au moins `debug`, `info`, `warning`, `error` ou `critical`. Avec
    `add_timestamp=True`, une date precede le message. `fatal` appelle `critical` ; `exception`
    journalise le message de l'exception en cours.

    Statut : J6 (WP615). Exigence : NSO-PYAPI-LOG-02, NSO-PYAPI-LOG-01. Voir fiche `ncs.log`, classe `Log`.
    """

    def __init__(self, logobject, add_timestamp=False):
        raise NotImplementedError("WP615")

    def debug(self, *args):
        """Journalise au niveau debug.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-LOG-02. Voir fiche `ncs.log`, methode `Log.debug`.
        """
        raise NotImplementedError("WP615")

    def info(self, *args):
        """Journalise au niveau info.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-LOG-02. Voir fiche `ncs.log`, methode `Log.info`.
        """
        raise NotImplementedError("WP615")

    def warning(self, *args):
        """Journalise au niveau avertissement.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-LOG-02. Voir fiche `ncs.log`, methode `Log.warning`.
        """
        raise NotImplementedError("WP615")

    def error(self, *args):
        """Journalise au niveau erreur.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-LOG-02. Voir fiche `ncs.log`, methode `Log.error`.
        """
        raise NotImplementedError("WP615")

    def critical(self, *args):
        """Journalise au niveau critique.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-LOG-02. Voir fiche `ncs.log`, methode `Log.critical`.
        """
        raise NotImplementedError("WP615")

    def fatal(self, *args):
        """Synonyme de `critical`.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-LOG-03. Voir fiche `ncs.log`, methode `Log.fatal`.
        """
        raise NotImplementedError("WP615")

    def exception(self, *args):
        """Journalise un message avec l'exception en cours.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-LOG-03. Voir fiche `ncs.log`, methode `Log.exception`.
        """
        raise NotImplementedError("WP615")


def init_logging(vmid, log_file, log_level):
    """Initialiser la journalisation d'une VM.

    Statut : squelette. Exigence : NSO-PYAPI-LOG-04. Voir fiche `ncs.log`, fonction `init_logging`.
    """
    raise _pont.non_pris_en_charge("ncs.log.init_logging")


def set_log_level(vmid, log_level):
    """Regler le niveau de journalisation d'une VM.

    Statut : squelette. Exigence : NSO-PYAPI-LOG-04. Voir fiche `ncs.log`, fonction `set_log_level`.
    """
    raise _pont.non_pris_en_charge("ncs.log.set_log_level")


def reopen_logs():
    """Rouvrir les fichiers de journal.

    Statut : squelette. Exigence : NSO-PYAPI-LOG-04. Voir fiche `ncs.log`, fonction `reopen_logs`.
    """
    raise _pont.non_pris_en_charge("ncs.log.reopen_logs")


def log_file():
    """Acces au fichier de journal.

    Statut : squelette. Exigence : NSO-PYAPI-LOG-04. Voir fiche `ncs.log`, fonction `log_file`.
    """
    raise _pont.non_pris_en_charge("ncs.log.log_file")


def log_format():
    """Acces au format de journal.

    Statut : squelette. Exigence : NSO-PYAPI-LOG-04. Voir fiche `ncs.log`, fonction `log_format`.
    """
    raise _pont.non_pris_en_charge("ncs.log.log_format")


def log_datefmt():
    """Acces au format de date du journal.

    Statut : squelette. Exigence : NSO-PYAPI-LOG-04. Voir fiche `ncs.log`, fonction `log_datefmt`.
    """
    raise _pont.non_pris_en_charge("ncs.log.log_datefmt")


def log_handler():
    """Acces au gestionnaire de journal.

    Statut : squelette. Exigence : NSO-PYAPI-LOG-04. Voir fiche `ncs.log`, fonction `log_handler`.
    """
    raise _pont.non_pris_en_charge("ncs.log.log_handler")


def mk_log_formatter():
    """Fabriquer le formateur de journal.

    Statut : squelette. Exigence : NSO-PYAPI-LOG-04. Voir fiche `ncs.log`, fonction `mk_log_formatter`.
    """
    raise _pont.non_pris_en_charge("ncs.log.mk_log_formatter")
