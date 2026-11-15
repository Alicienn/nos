"""Applications d'un paquet : classe de composant, points de service, assistants d'equipement.

Reproduit les noms publics de `ncs.application` pour la compatibilite avec les paquets NSO
(BRIEF-JUR-4) ; tout le texte est ecrit par le projet. Une machine virtuelle Python du projet
demarre par `_demarrer_vm()`, qui parle au serveur par le pont gRPC.

Contrat de WP602 ; corps ecrits par WP615. Les noms marques `squelette` levent
`NotImplementedError` avec un message se terminant par `non pris en charge par NOS`.
"""

import threading as _threading
import concurrent.futures as _futures
import importlib as _importlib
import os as _os
import queue as _queue
import traceback as _traceback
import time as _time

from ncs import _pont

__all__ = [
    "Application",
    "NanoService",
    "PlanComponent",
    "Service",
    "get_device",
    "get_ned_id",
]

_JOURNAL_LEVELS = {"debug": 0, "info": 1, "warning": 2, "error": 3, "critical": 4}
_JOURNAL_MIN = 1
_MAX_COMPONENTS = 256
_MAX_NAME = 512
_VM_SERVICES = {}


def _journal(message, niveau, composant):
    """Envoie une ligne au serveur ; le jeton reste dans le client prive."""
    if _JOURNAL_LEVELS[niveau] < _JOURNAL_MIN:
        return
    from ncs._proto import pont_python_pb2 as _pb
    client = _pont.client()
    levels = {"debug": _pb.NIVEAU_DEBUG, "info": _pb.NIVEAU_INFO,
              "warning": _pb.NIVEAU_AVERTISSEMENT, "error": _pb.NIVEAU_ERREUR,
              "critical": _pb.NIVEAU_CRITIQUE}
    client.appeler("Journal", _pb.JournalDemande(
        contexte=client.contexte(), niveau=levels[niveau], composant=str(composant) or "application",
        message=str(message)))


class _JournalApplication:
    """Adaptateur de journal associé à un composant ou à un rappel."""

    def __init__(self, nom):
        self._nom = nom or "application"

    def _ecrire(self, niveau, args):
        _journal("".join(str(arg) for arg in args), niveau, self._nom)

    def debug(self, *args): self._ecrire("debug", args)
    def info(self, *args): self._ecrire("info", args)
    def warning(self, *args): self._ecrire("warning", args)
    def error(self, *args): self._ecrire("error", args)
    def critical(self, *args): self._ecrire("critical", args)
    def exception(self, *args):
        import sys
        exc = sys.exc_info()[1]
        self._ecrire("error", (*args, " " + str(exc) if exc is not None else ""))


def _service_callback(kind):
    def decorate(fn):
        setattr(fn, "_ncs_callback", kind)
        return fn
    return decorate


def _safe_class_name(name):
    if not isinstance(name, str) or len(name) > _MAX_NAME:
        raise ValueError("nom de classe de composant invalide ou trop long")
    pieces = name.split(".")
    if len(pieces) < 2 or any(not p.isidentifier() for p in pieces):
        raise ValueError("nom de classe de composant invalide")
    return pieces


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
    from ncs._proto import pont_python_pb2 as _pb
    from ncs import log as _log
    from ncs.maapi import Maapi, Transaction
    from ncs.maagic import get_node, get_root

    client = _pont.client()
    vm = _os.environ.get(_pont.VARIABLE_VM, "")
    _pont.lire_jeton()
    hello = client.appeler("Bonjour", _pb.BonjourDemande(version_protocole=1, vm=vm))
    if hello.modele_rappel_demande == _pb.MODELE_RAPPEL_MULTIPROCESSING:
        _journal("callpoint-model multiprocessing exécuté en fils d'exécution", "warning", "ncs.application")
    if len(hello.composants) > _MAX_COMPONENTS:
        raise ValueError("Bonjour : trop de composants à démarrer")

    _VM_SERVICES.clear()
    services = _VM_SERVICES
    actifs = []
    erreur_setup = None
    for description in hello.composants:
        try:
            pieces = _safe_class_name(description.classe)
            module = _importlib.import_module(".".join(pieces[:-1]))
            classe = getattr(module, pieces[-1])
            instance = classe()
            if not isinstance(instance, Application):
                raise TypeError("la classe annoncée ne dérive pas de Application")
            instance._vm_component = description.composant
            instance.log = _log.Log(_JournalApplication(description.composant))
            try:
                instance.setup()
            except BaseException as exc:
                try:
                    instance.teardown()
                finally:
                    _etat_composant(client, _pb, description, _pb.STATUT_COMPOSANT_EN_ECHEC, exc)
                continue
            actifs.append((description, instance))
            _etat_composant(client, _pb, description, _pb.STATUT_COMPOSANT_DEMARRE)
        except BaseException as exc:
            erreur_setup = exc
            _etat_composant(client, _pb, description, _pb.STATUT_COMPOSANT_EN_ECHEC, exc)

    sortants = _queue.Queue()
    arret_flux = object()
    parent_arrete = _threading.Event()
    flux_reference = []

    def parent_perdu():
        parent_arrete.set()
        if flux_reference:
            flux_reference[0].cancel()

    surveillance_parent = _pont.surveiller_parent(hello.periode_surveillance_parent_ms, parent_perdu)
    def messages_vm():
        yield _pb.MessageVm(ouverture=_pb.OuvertureFlux(vm=vm))
        while True:
            message = sortants.get()
            if message is arret_flux:
                return
            yield message

    pool = _futures.ThreadPoolExecutor(max_workers=max(1, min(int(hello.rappels_simultanes_max or 8), 64)),
                                       thread_name_prefix="ncs-rappel")
    rappels_en_cours = []
    fermer = _threading.Event()
    services_lock = _threading.RLock()

    def traiter(message):
        request = message.create if message.WhichOneof("corps") == "create" else message.modification
        try:
            point = request.point
            with services_lock:
                service = services.get(point)
            if service is None:
                raise KeyError("aucun service enregistré pour le point %s" % point)
            context = request.contexte
            _pont.poser_traceparent(context.traceparent or None)
            transaction = Transaction(service._maapi_owner, th=context.transaction)
            service._current_trans = transaction
            service._current_maapi = transaction.maapi
            service.log = _log.Log(_JournalApplication(service._servicepoint))
            root = get_root(transaction, shared=True)
            proprietes = [(p.nom, p.valeur) for p in request.proprietes]
            kind = message.WhichOneof("corps")
            if kind == "create":
                node = get_node(transaction, request.chemin_service, shared=True)
                callback = getattr(service, "_ncs_create", None)
                if callback is None:
                    raise NotImplementedError("cb_create absent pour %s" % point)
                result = callback(context, root, node, proprietes)
            else:
                is_pre = request.phase == _pb.PHASE_PRE_MODIFICATION
                callback = getattr(service, "_ncs_pre" if is_pre else "_ncs_post", None)
                if callback is None:
                    result = None
                else:
                    op = { _pb.OPERATION_CREATION: 0, _pb.OPERATION_MODIFICATION: 1,
                           _pb.OPERATION_SUPPRESSION: 2}.get(request.operation, 0)
                    result = callback(context, op, request.chemin_service, root, proprietes)
            if result is not None:
                proprietes = result
            success = _pb.SuccesRappel()
            for name, value in proprietes:
                success.proprietes.add(nom=str(name), valeur=str(value))
            reply = _pb.ReponseRappel(id_demande=message.id_demande, succes=success)
        except BaseException as exc:
            reply = _pb.ReponseRappel(id_demande=message.id_demande,
                erreur=_pb.ErreurPont(code=_pb.CODE_ERREUR_EXCEPTION,
                    classe=exc.__class__.__module__ + "." + exc.__class__.__qualname__,
                    message=str(exc), trace=_traceback.format_exc()))
        finally:
            _pont.poser_traceparent(None)
            if 'service' in locals():
                service._current_trans = None
                service._current_maapi = None
        sortants.put(_pb.MessageVm(reponse=reply))

    try:
        stream = client.ouvrir_rappels(messages_vm())
        flux_reference.append(stream)
        for message in stream:
            kind = message.WhichOneof("corps")
            if kind == "arret":
                fermer.set()
                break
            if kind in ("create", "modification"):
                rappels_en_cours.append(pool.submit(traiter, message))
    except BaseException as exc:
        erreur_setup = exc
    finally:
        fermer.set()
        if parent_arrete.is_set() and flux_reference:
            flux_reference[0].cancel()
        _futures.wait(rappels_en_cours, timeout=max(0, min(hello.delai_arret_ms, 30000)) / 1000.0)
        pool.shutdown(wait=False, cancel_futures=True)
        _stop_services(services)
        _teardown_components(actifs, hello.delai_arret_ms)
        sortants.put(arret_flux)
        surveillance_parent.set()
    return None


def _etat_composant(client, pb, description, statut, exception=None):
    erreur = None
    if exception is not None:
        erreur = pb.ErreurPont(code=pb.CODE_ERREUR_EXCEPTION,
            classe=exception.__class__.__module__ + "." + exception.__class__.__qualname__,
            message=str(exception), trace="".join(_traceback.format_exception(type(exception), exception,
                                                              exception.__traceback__)))
    client.appeler("EtatComposant", pb.EtatComposantDemande(
        contexte=client.contexte(), paquet=description.paquet, composant=description.composant,
        classe=description.classe, statut=statut, derniere_erreur=erreur))


def _stop_services(services):
    deja = set()
    for service in services.values():
        if id(service) not in deja:
            deja.add(id(service))
            try:
                service.stop()
            except BaseException:
                pass


def _teardown_components(components, timeout_ms):
    deadline = _time.monotonic() + max(0, min(timeout_ms, 30000)) / 1000.0
    for _, component in reversed(components):
        worker = _threading.Thread(target=_quiet_teardown, args=(component,), daemon=True)
        worker.start()
        worker.join(max(0.0, deadline - _time.monotonic()))


def _quiet_teardown(component):
    try:
        component.teardown()
    except BaseException:
        pass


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
        super().__init__(*args, **kwds)
        self.log = __import__("ncs.log", fromlist=["Log"]).Log(_JournalApplication(self.__class__.__name__))
        self._services = {}
        self._vm_component = self.__class__.__name__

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
        if not isinstance(servicepoint, str) or not servicepoint or len(servicepoint) > 512:
            raise ValueError("register_service : point de service invalide")
        if not isinstance(service_cls, type) or not issubclass(service_cls, Service):
            raise TypeError("register_service : service_cls doit dériver de Service")
        instance = service_cls(self, servicepoint, _JournalApplication(servicepoint), init_args)
        instance._maapi_owner = __import__("ncs.maapi", fromlist=["Maapi"]).Maapi()
        if init_args is not None:
            instance.init(init_args)
        instance.start()
        instance._ncs_create = _callback(instance, "create")
        instance._ncs_pre = _callback(instance, "pre_modification")
        instance._ncs_post = _callback(instance, "post_modification")
        from ncs._proto import pont_python_pb2 as _pb
        client = _pont.client()
        client.appeler("EnregistrerPoint", _pb.EnregistrerPointDemande(
            contexte=client.contexte(), point=servicepoint,
            classe=service_cls.__module__ + "." + service_cls.__qualname__,
            pre_modification=instance._ncs_pre is not None,
            post_modification=instance._ncs_post is not None))
        self._services[servicepoint] = instance
        _VM_SERVICES[servicepoint] = instance

    def debug(self, line):
        """Journalise une ligne de niveau debug (via `self.log`).

        Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. Voir fiche `ncs.application`, methode `Application.debug`.
        """
        self.log.debug(line)

    def info(self, line):
        """Journalise une ligne de niveau info.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. Voir fiche `ncs.application`, methode `Application.info`.
        """
        self.log.info(line)

    def warning(self, line):
        """Journalise une ligne de niveau avertissement.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. Voir fiche `ncs.application`, methode `Application.warning`.
        """
        self.log.warning(line)

    def error(self, line):
        """Journalise une ligne de niveau erreur.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. Voir fiche `ncs.application`, methode `Application.error`.
        """
        self.log.error(line)

    def critical(self, line):
        """Journalise une ligne de niveau critique.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. Voir fiche `ncs.application`, methode `Application.critical`.
        """
        self.log.critical(line)

    def exception(self, line):
        """Journalise une ligne avec l'exception en cours.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. Voir fiche `ncs.application`, methode `Application.exception`.
        """
        self.log.exception(line)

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
        self.daemon = daemon
        self.servicepoint = servicepoint
        self._servicepoint = servicepoint or "service"
        self.log = __import__("ncs.log", fromlist=["Log"]).Log(log or _JournalApplication(self._servicepoint))
        self._current_trans = None
        self._current_maapi = None

    @staticmethod
    def create(fn):
        """Decorateur du rappel de creation : `cb_create(self, tctx, root, service, proplist)`.

        `root` et `service` sont des noeuds `maagic` attaches a la transaction du service ;
        rendre `proplist` modifiee la met a jour.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-CBCREATE-01, NSO-PYAPI-CBCREATE-02. Voir fiche `ncs.application`, methode `Service.create`.
        """
        return _service_callback("create")(fn)

    @staticmethod
    def pre_modification(fn):
        """Decorateur de `cb_pre_modification(self, tctx, op, kp, root, proplist)`, hors cycle de service.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-CBCREATE-03. Voir fiche `ncs.application`, methode `Service.pre_modification`.
        """
        return _service_callback("pre_modification")(fn)

    @staticmethod
    def post_modification(fn):
        """Decorateur de `cb_post_modification(self, tctx, op, kp, root, proplist)`, hors cycle de service.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-CBCREATE-03. Voir fiche `ncs.application`, methode `Service.post_modification`.
        """
        return _service_callback("post_modification")(fn)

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
        return self._current_maapi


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
    from ncs.maagic import Node, get_node, get_root
    from ncs.maapi import Transaction

    if isinstance(node, Node):
        _invalidate_schema_generation(node._backend)
        root = get_root(node._backend)
        return root.devices.device[name]
    if isinstance(node, Transaction):
        _invalidate_schema_generation(node)
        return get_node(node, "/ncs:devices/device{%s}" % str(name))
    raise TypeError("get_device : node doit être une racine maagic ou une transaction")


def get_ned_id(device):
    """Rend l'identifiant de NED de l'equipement (texte), ou `None` s'il est introuvable.

    Statut : J6 (WP615). Exigence : NSO-PYAPI-APPLICATION-08. Voir fiche `ncs.application`, fonction `get_ned_id`.
    """
    from ncs.maagic import Node

    if not isinstance(device, Node):
        raise TypeError("get_ned_id : device doit être un noeud maagic")
    paths = ("device-type/cli/ned-id", "device-type/netconf/ned-id",
             "device-type/generic/ned-id", "device-type/snmp/ned-id")
    for path in paths:
        try:
            value = device
            for part in path.split("/"):
                value = getattr(value, part.replace("-", "_"))
            if value is not None and str(value):
                return str(value)
        except (AttributeError, KeyError):
            continue
    return None


def _invalidate_schema_generation(backend):
    """Isole les caches de schéma lorsqu'un appel passe d'un client à l'autre."""
    maapi = backend.maapi if hasattr(backend, "th") else backend
    client = getattr(maapi, "_client", None)
    if client is None:
        return
    generation = max(getattr(maapi, "_schema_generation", 0),
                     getattr(client, "_schema_generation", 0)) + 1
    maapi._schema_generation = generation
    client._schema_generation = generation


def _callback(service, kind):
    for name in dir(type(service)):
        value = getattr(type(service), name, None)
        if getattr(value, "_ncs_callback", None) == kind:
            return getattr(service, name)
    return None
