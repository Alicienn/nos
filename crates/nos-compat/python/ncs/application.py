"""Applications d'un paquet : classe de composant, points de service, assistants d'equipement.

Reproduit les noms publics de `ncs.application` pour la compatibilite avec les paquets NSO
(BRIEF-JUR-4) ; tout le texte est ecrit par le projet. Une machine virtuelle Python du projet
demarre par `_demarrer_vm()`, qui parle au serveur par le pont gRPC.

Contrat de WP602 ; corps ecrits par WP615. Les noms marques `squelette` levent
`NotImplementedError` avec un message se terminant par `non pris en charge par NOS`.
"""

import threading as _threading

from ncs import _pont

__all__ = [
    "Application",
    "NanoService",
    "PlanComponent",
    "Service",
    "get_device",
    "get_ned_id",
]


def _demarrer_vm():
    """Point d'entree de la VM : `python3 -s -B -c "import ncs.application as a; a._demarrer_vm()"`.

    Ordre : (1) lit `NOS_PONT_ADRESSE` et `NOS_VM_NOM`, lit le jeton `NOS_PONT_JETON` et le
    retire de `os.environ` (`ncs._pont.lire_jeton`), avant tout import de code de paquet ;
    (2) appelle `Bonjour` ; (3) lance la surveillance du parent avec la periode donnee par
    `BonjourReponse.periode_surveillance_parent_ms` ; (4) ouvre le flux `Rappels` (premier message
    `OuvertureFlux`) dans le delai `delai_ouverture_flux_ms` ; (5) importe et instancie les
    composants de `BonjourReponse.composants` dans l'ordre recu (paquet, composant, classe, phase),
    appelle `setup()`, signale l'etat de chaque composant ; (6) sert le flux jusqu'a la demande
    d'arret (`teardown()`, sortie propre). Le modele de rappel demande (`modele_rappel_demande`)
    est journalise ; seul le modele effectif (`threading` en J6) est applique. Une exception dans
    un rappel devient une reponse d'erreur : la VM continue. La VM SORT d'elle-meme (`teardown()`
    dans `delai_arret_ms`, puis `os._exit(0)`) quand le flux `Rappels` se ferme ou que
    `os.getppid()` change : sans cela, la mort brutale du serveur laisserait une VM orpheline.
    Pas de `-I` (le mode isole ignorerait `PYTHONPATH`) ; pas de `python3 -m ncs.application`.

    Statut : J6 (WP615). Exigence : NSO-PYAPI-VM-04, NSO-PYAPI-VM-07, NSO-PYAPI-VM-06. Voir fiche `ncs.application`, classe `Application`.
    """
    raise NotImplementedError("WP615")


class Application(_threading.Thread):
    """Classe de base d'un composant d'application : on la derive, NOS l'instancie.

    Elle ne s'instancie pas directement. Le composant tourne dans un fil d'execution (le « fil de
    composant »). La classe de base ouvre la communication avec le serveur (le pont), appelle
    `setup()` au demarrage et `teardown()` a l'arret. L'attribut `log` est un `ncs.log.Log`.
    `APP_WORKER_STOP_TIMEOUT_S` : delai, en secondes, accorde a l'arret d'un travailleur.

    Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-01, NSO-PYAPI-VM-04, NSO-PYAPI-DELAI-04. Voir fiche `ncs.application`, classe `Application`.
    """

    APP_WORKER_STOP_TIMEOUT_S = 1

    log = None

    def __init__(self, *args, **kwds):
        raise NotImplementedError("WP615")

    def setup(self):
        """A surcharger : enregistre les rappels (`register_service`) et fait l'initialisation.

        Si elle leve une exception, `teardown()` est appelee aussitot et l'erreur est signalee au
        serveur. La version de base ne fait rien.

        Statut : J6 (WP602, complet). Exigence : NSO-PYAPI-APPLICATION-02. Voir fiche `ncs.application`, methode `Application.setup`.
        """

    def teardown(self):
        """A surcharger : libere les ressources prises dans `setup()`. La version de base ne fait rien.

        Appelee a l'arret du serveur, au rechargement des paquets et apres une erreur.

        Statut : J6 (WP602, complet). Exigence : NSO-PYAPI-APPLICATION-03. Voir fiche `ncs.application`, methode `Application.teardown`.
        """

    def register_service(self, servicepoint, service_cls, init_args=None):
        """Enregistre une classe derivee de `Service` pour un point de service.

        `init_args`, s'il est fourni, est passe a `init()` de la classe a sa construction.
        Appel `EnregistrerPoint` du pont.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-04, NSO-PYAPI-APPLICATION-09. Voir fiche `ncs.application`, methode `Application.register_service`.
        """
        raise NotImplementedError("WP615")

    def debug(self, line):
        """Journalise une ligne de niveau debug (via `self.log`).

        Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. Voir fiche `ncs.application`, methode `Application.debug`.
        """
        raise NotImplementedError("WP615")

    def info(self, line):
        """Journalise une ligne de niveau info.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. Voir fiche `ncs.application`, methode `Application.info`.
        """
        raise NotImplementedError("WP615")

    def warning(self, line):
        """Journalise une ligne de niveau avertissement.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. Voir fiche `ncs.application`, methode `Application.warning`.
        """
        raise NotImplementedError("WP615")

    def error(self, line):
        """Journalise une ligne de niveau erreur.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. Voir fiche `ncs.application`, methode `Application.error`.
        """
        raise NotImplementedError("WP615")

    def critical(self, line):
        """Journalise une ligne de niveau critique.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. Voir fiche `ncs.application`, methode `Application.critical`.
        """
        raise NotImplementedError("WP615")

    def exception(self, line):
        """Journalise une ligne avec l'exception en cours.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. Voir fiche `ncs.application`, methode `Application.exception`.
        """
        raise NotImplementedError("WP615")

    def register_nano_service(self, servicepoint, componenttype, state, nano_service_cls, init_args=None):
        """Enregistrer un nano-service.

        Statut : squelette. Exigence : NSO-PYAPI-APPLICATION-05. Voir fiche `ncs.application`, methode `Application.register_nano_service`.
        """
        raise _pont.non_pris_en_charge("ncs.application.Application.register_nano_service")

    def register_action(self, actionpoint, action_cls, init_args=None):
        """Enregistrer une action.

        Statut : squelette. Exigence : NSO-PYAPI-APPLICATION-06. Voir fiche `ncs.application`, methode `Application.register_action`.
        """
        raise _pont.non_pris_en_charge("ncs.application.Application.register_action")

    def register_validation(self, validationpoint, validation_cls, init_args=None):
        """Enregistrer une validation.

        Statut : squelette. Exigence : NSO-PYAPI-APPLICATION-06. Voir fiche `ncs.application`, methode `Application.register_validation`.
        """
        raise _pont.non_pris_en_charge("ncs.application.Application.register_validation")

    def register_trans_cb(self, trans_cb_cls):
        """Enregistrer des rappels de transaction.

        Statut : squelette. Exigence : NSO-PYAPI-APPLICATION-07. Voir fiche `ncs.application`, methode `Application.register_trans_cb`.
        """
        raise _pont.non_pris_en_charge("ncs.application.Application.register_trans_cb")

    def register_fun(self, start_fun, stop_fun):
        """Enregistrer des fonctions de demarrage et d'arret.

        Statut : squelette. Exigence : NSO-PYAPI-APPLICATION-07. Voir fiche `ncs.application`, methode `Application.register_fun`.
        """
        raise _pont.non_pris_en_charge("ncs.application.Application.register_fun")

    def set_log_level(self, log_level):
        """Regler le niveau de journalisation de tous les travailleurs.

        Statut : squelette. Exigence : NSO-PYAPI-APPLICATION-10. Voir fiche `ncs.application`, methode `Application.set_log_level`.
        """
        raise _pont.non_pris_en_charge("ncs.application.Application.set_log_level")

    def set_self_assign_warning(self, warning):
        """Regler l'alerte d'auto-affectation (a verifier sur 6.1.21).

        Statut : squelette. Exigence : NSO-PYAPI-APPLICATION-10. Voir fiche `ncs.application`, methode `Application.set_self_assign_warning`.
        """
        raise _pont.non_pris_en_charge("ncs.application.Application.set_self_assign_warning")

    def create_daemon(self, name=None):
        """Creer l'objet demon sous-jacent (deconseille).

        Statut : squelette. Exigence : NSO-PYAPI-APPLICATION-11. Voir fiche `ncs.application`, methode `Application.create_daemon`.
        """
        raise _pont.non_pris_en_charge("ncs.application.Application.create_daemon")

    def add_running_thread(self, class_name):
        """Suivre un fil d'execution.

        Statut : squelette. Exigence : NSO-PYAPI-APPLICATION-11. Voir fiche `ncs.application`, methode `Application.add_running_thread`.
        """
        raise _pont.non_pris_en_charge("ncs.application.Application.add_running_thread")

    def del_running_thread(self, class_name):
        """Ne plus suivre un fil d'execution.

        Statut : squelette. Exigence : NSO-PYAPI-APPLICATION-11. Voir fiche `ncs.application`, methode `Application.del_running_thread`.
        """
        raise _pont.non_pris_en_charge("ncs.application.Application.del_running_thread")

    def reg_finish(self, cbfun):
        """Enregistrer une fonction de fin.

        Statut : squelette. Exigence : NSO-PYAPI-APPLICATION-11. Voir fiche `ncs.application`, methode `Application.reg_finish`.
        """
        raise _pont.non_pris_en_charge("ncs.application.Application.reg_finish")

    def unreg_finish(self, cbfun):
        """Retirer une fonction de fin.

        Statut : squelette. Exigence : NSO-PYAPI-APPLICATION-11. Voir fiche `ncs.application`, methode `Application.unreg_finish`.
        """
        raise _pont.non_pris_en_charge("ncs.application.Application.unreg_finish")


class Service(object):
    """Classe de base d'un service : on la derive et on decore ses rappels.

    ```
    class MonService(Service):
        @Service.create
        def cb_create(self, tctx, root, service, proplist): ...
    ```

    Une instance par point de service enregistre ; `init(init_args)` est appelee a la
    construction. La propriete `maapi` (lecture seule) rend l'objet de la transaction courante.

    Statut : J6 (WP615). Exigence : NSO-PYAPI-CBCREATE-01, NSO-PYAPI-CBCREATE-05. Voir fiche `ncs.application`, classe `Service`.
    """

    def __init__(self, daemon, servicepoint, log=None, init_args=None):
        raise NotImplementedError("WP615")

    @staticmethod
    def create(fn):
        """Decorateur du rappel de creation : `cb_create(self, tctx, root, service, proplist)`.

        `root` et `service` sont des noeuds `maagic` attaches a la transaction du service ;
        rendre `proplist` modifiee la met a jour.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-CBCREATE-01, NSO-PYAPI-CBCREATE-02. Voir fiche `ncs.application`, methode `Service.create`.
        """
        raise NotImplementedError("WP615")

    @staticmethod
    def pre_modification(fn):
        """Decorateur de `cb_pre_modification(self, tctx, op, kp, root, proplist)`, hors cycle de service.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-CBCREATE-03. Voir fiche `ncs.application`, methode `Service.pre_modification`.
        """
        raise NotImplementedError("WP615")

    @staticmethod
    def post_modification(fn):
        """Decorateur de `cb_post_modification(self, tctx, op, kp, root, proplist)`, hors cycle de service.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-CBCREATE-03. Voir fiche `ncs.application`, methode `Service.post_modification`.
        """
        raise NotImplementedError("WP615")

    def init(self, init_args):
        """A surcharger : recoit les `init_args` de `register_service`. La version de base ne fait rien.

        Statut : J6 (WP602, complet). Exigence : NSO-PYAPI-APPLICATION-09. Voir fiche `ncs.application`, methode `Service.init`.
        """

    def start(self):
        """A surcharger : appelee au demarrage de la VM. La version de base ne fait rien.

        Statut : J6 (WP602, complet). Exigence : NSO-PYAPI-CBCREATE-05. Voir fiche `ncs.application`, methode `Service.start`.
        """

    def stop(self):
        """A surcharger : appelee a l'arret de la VM. La version de base ne fait rien.

        Statut : J6 (WP602, complet). Exigence : NSO-PYAPI-CBCREATE-05. Voir fiche `ncs.application`, methode `Service.stop`.
        """

    @property
    def maapi(self):
        """Objet `Maapi` de la transaction courante du rappel ; lecture seule.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-CBCREATE-05. Voir fiche `ncs.application`, classe `Service`.
        """
        raise NotImplementedError("WP615")


class NanoService(object):
    """Classe de base d'un nano-service. Les decorateurs rendent la fonction telle quelle (le
    module du client s'importe) ; l'instanciation et l'enregistrement echouent.

    Statut : squelette. Exigence : NSO-PYAPI-CBCREATE-04. Voir fiche `ncs.application`, classe `NanoService`.
    """

    def __init__(self, daemon=None, servicepoint=None, componenttype=None, state=None, log=None, init_args=None):
        raise _pont.non_pris_en_charge("ncs.application.NanoService")

    @staticmethod
    def create(fn):
        """Decorateur de `cb_nano_create` : rend `fn` inchangee (squelette).

        Statut : squelette. Exigence : NSO-PYAPI-CBCREATE-04. Voir fiche `ncs.application`, methode `NanoService.create`.
        """
        return fn

    @staticmethod
    def delete(fn):
        """Decorateur de `cb_nano_delete` : rend `fn` inchangee (squelette).

        Statut : squelette. Exigence : NSO-PYAPI-CBCREATE-04. Voir fiche `ncs.application`, methode `NanoService.delete`.
        """
        return fn

    def init(self, init_args):
        """Recevoir les arguments d'enregistrement.

        Statut : squelette. Exigence : NSO-PYAPI-APPLICATION-09. Voir fiche `ncs.application`, methode `NanoService.init`.
        """
        raise _pont.non_pris_en_charge("ncs.application.NanoService.init")

    def start(self):
        """Demarrage.

        Statut : squelette. Exigence : NSO-PYAPI-CBCREATE-05. Voir fiche `ncs.application`, methode `NanoService.start`.
        """
        raise _pont.non_pris_en_charge("ncs.application.NanoService.start")

    def stop(self):
        """Arret.

        Statut : squelette. Exigence : NSO-PYAPI-CBCREATE-05. Voir fiche `ncs.application`, methode `NanoService.stop`.
        """
        raise _pont.non_pris_en_charge("ncs.application.NanoService.stop")

    @property
    def maapi(self):
        """Objet `Maapi` du rappel.

        Statut : squelette. Exigence : NSO-PYAPI-CBCREATE-05. Voir fiche `ncs.application`, classe `NanoService`.
        """
        raise _pont.non_pris_en_charge("ncs.application.NanoService.maapi")


class PlanComponent(object):
    """Composant du plan d'un service reactif.

    Statut : squelette. Exigence : NSO-PYAPI-CBCREATE-06. Voir fiche `ncs.application`, classe `PlanComponent`.
    """

    def __init__(self, planpath=None, name=None, component_type=None):
        raise _pont.non_pris_en_charge("ncs.application.PlanComponent")

    def append_state(self, state_name):
        """Ajouter un etat.

        Statut : squelette. Exigence : NSO-PYAPI-CBCREATE-06. Voir fiche `ncs.application`, methode `PlanComponent.append_state`.
        """
        raise _pont.non_pris_en_charge("ncs.application.PlanComponent.append_state")

    def set_failed(self, state_name):
        """Marquer un etat en echec.

        Statut : squelette. Exigence : NSO-PYAPI-CBCREATE-06. Voir fiche `ncs.application`, methode `PlanComponent.set_failed`.
        """
        raise _pont.non_pris_en_charge("ncs.application.PlanComponent.set_failed")

    def set_reached(self, state_name):
        """Marquer un etat atteint.

        Statut : squelette. Exigence : NSO-PYAPI-CBCREATE-06. Voir fiche `ncs.application`, methode `PlanComponent.set_reached`.
        """
        raise _pont.non_pris_en_charge("ncs.application.PlanComponent.set_reached")

    def set_status(self, state_name, status):
        """Fixer le statut d'un etat.

        Statut : squelette. Exigence : NSO-PYAPI-CBCREATE-06. Voir fiche `ncs.application`, methode `PlanComponent.set_status`.
        """
        raise _pont.non_pris_en_charge("ncs.application.PlanComponent.set_status")


def get_device(node, name):
    """Rend le noeud `maagic` de l'equipement `name`, depuis un noeud ou une transaction.

    Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-08. Voir fiche `ncs.application`, fonction `get_device`.
    """
    raise NotImplementedError("WP615")


def get_ned_id(device):
    """Rend l'identifiant de NED de l'equipement (texte), ou `None` s'il est introuvable.

    Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-08. Voir fiche `ncs.application`, fonction `get_ned_id`.
    """
    raise NotImplementedError("WP615")
