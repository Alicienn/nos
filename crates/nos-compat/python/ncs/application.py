"""Applications of a package: component class, service points, device helpers.

Reproduces the public names of `ncs.application` for compatibility with NSO packages
(BRIEF-JUR-4); all text is written by the project. A Python virtual machine of the
project starts through `_demarrer_vm()`, which talks to the server over the gRPC bridge.

Contract of WP602; bodies written by WP615. The names marked `squelette` raise
`NotImplementedError` with a message ending with `non pris en charge par NOS`."""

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

_LOG_LEVELS = {"debug": 0, "info": 1, "warning": 2, "error": 3, "critical": 4}
_LOG_MIN = 1
_MAX_COMPONENTS = 256
_MAX_NAME = 512
_VM_SERVICES = {}
_VM_ACTIONS = {}
_VM_VALIDATIONS = {}
_VM_NANO_SERVICES = {}
_VM_SUBSCRIBERS = []


def _log(message, level, component):
    """Sends a line to the server; the token stays in the private client."""
    if _LOG_LEVELS[level] < _LOG_MIN:
        return
    from ncs._proto import pont_python_pb2 as _problem
    client = _pont.client()
    levels = {"debug": _problem.LEVEL_DEBUG, "info": _problem.LEVEL_INFO,
              "warning": _problem.LEVEL_WARNING, "error": _problem.LEVEL_ERROR,
              "critical": _problem.LEVEL_CRITICAL}
    client.call("Log", _problem.JournalDemande(
        context=client.context(), level=levels[level], component=str(component) or "application",
        message=str(message)))


class _JournalApplication:
    """Log adapter associated with a component or a callback."""

    def __init__(self, name):
        self._name = name or "application"

    def _write(self, level, args):
        _log("".join(str(arg) for arg in args), level, self._name)

    def debug(self, *args): self._write("debug", args)
    def info(self, *args): self._write("info", args)
    def warning(self, *args): self._write("warning", args)
    def error(self, *args): self._write("error", args)
    def critical(self, *args): self._write("critical", args)
    def exception(self, *args):
        import sys
        exc = sys.exc_info()[1]
        joined = "".join(str(arg) for arg in args)
        if exc is not None and str(exc) and str(exc) not in joined:
            joined = (joined + " " if joined else "") + str(exc)
        self._write("error", (joined,))


def _service_callback(kind):
    def decorate(fn):
        setattr(fn, "_ncs_callback", kind)
        return fn
    return decorate


def _safe_class_name(name):
    if not isinstance(name, str) or len(name) > _MAX_NAME:
        raise ValueError("invalid or too long component class name")
    parts = name.split(".")
    if len(parts) < 2 or any(not p.isidentifier() for p in parts):
        raise ValueError("invalid component class name")
    return parts


def _start_vm():
    """Entry point of the VM: `python3 -s -B -c "import ncs.application as a; a._demarrer_vm()"`.

    Order: (1) reads `NOS_PONT_ADRESSE` and `NOS_VM_NOM`, reads the token `NOS_PONT_JETON` and
    removes it from `os.environ` (`ncs._pont.lire_jeton`), before any import of package code;
    (2) calls `Bonjour`; (3) starts the parent watch with the period given by
    `BonjourReponse.periode_surveillance_parent_ms`; (4) opens the `Rappels` stream (first message
    `OuvertureFlux`) within the timeout `delai_ouverture_flux_ms`; (5) imports and instantiates the
    components of `BonjourReponse.composants` in the order received (package, component, class, phase),
    calls `setup()`, reports the state of each component; (6) serves the stream until the
    stop request (`teardown()`, clean exit). The requested callback model (`modele_rappel_demande`)
    is logged; only the effective model (`threading` in J6) is applied. An exception in
    a callback becomes an error response: the VM continues. The VM EXITS on its own (`teardown()`
    in `delai_arret_ms`, then `os._exit(0)`) when the `Rappels` stream closes or
    `os.getppid()` changes: without this, the abrupt death of the server would leave an orphan VM.
    No `-I` (isolated mode would ignore `PYTHONPATH`); no `python3 -m ncs.application`.

    Status: J6 (WP615). Requirement: NSO-PYAPI-VM-04, NSO-PYAPI-VM-07, NSO-PYAPI-VM-06. See sheet `ncs.application`, class `Application`."""
    from ncs._proto import pont_python_pb2 as _problem
    from ncs import log as _log_mod
    from ncs.maapi import Maapi, Transaction
    from ncs.maagic import get_node, get_root

    client = _pont.client()
    vm = _os.environ.get(_pont.VARIABLE_VM, "")
    _pont.read_token()
    hello = client.call("Hello", _problem.BonjourDemande(version_protocole=1, vm=vm))
    if hello.modele_rappel_demande == _problem.CALLBACK_MODEL_MULTIPROCESSING:
        _log("callpoint-model multiprocessing run in a thread", "warning", "ncs.application")
    if len(hello.components) > _MAX_COMPONENTS:
        raise ValueError("Bonjour : trop de composants à démarrer")

    _VM_SERVICES.clear()
    _VM_ACTIONS.clear()
    _VM_VALIDATIONS.clear()
    _VM_NANO_SERVICES.clear()
    _VM_SUBSCRIBERS.clear()
    services = _VM_SERVICES
    actions = _VM_ACTIONS
    validations = _VM_VALIDATIONS
    nano_services = _VM_NANO_SERVICES
    active_items = []
    setup_error = None
    for description in hello.components:
        try:
            parts = _safe_class_name(description.class_name)
            module = _importlib.import_module(".".join(parts[:-1]))
            class_name = getattr(module, parts[-1])
            instance = class_name()
            if not isinstance(instance, Application):
                raise TypeError("the announced class does not derive from Application")
            instance._vm_component = description.component
            instance.log = _log_mod.Log(_JournalApplication(description.component))
            try:
                instance.setup()
            except BaseException as exc:
                try:
                    instance.teardown()
                finally:
                    _component_state(client, _problem, description, _problem.COMPONENT_STATUS_IN_FAILURE, exc)
                continue
            active_items.append((description, instance))
            _component_state(client, _problem, description, _problem.COMPONENT_STATUS_STARTS)
        except BaseException as exc:
            setup_error = exc
            _component_state(client, _problem, description, _problem.COMPONENT_STATUS_IN_FAILURE, exc)

    outgoing = _queue.Queue()
    stop_flow = object()
    parent_stopped = _threading.Event()
    reference_flow = []

    def parent_lost():
        parent_stopped.set()
        if reference_flow:
            reference_flow[0].cancel()

    parent_watch = _pont.watch_parent(hello.periode_surveillance_parent_ms, parent_lost)
    def messages_vm():
        yield _problem.MessageVm(opening=_problem.OuvertureFlux(vm=vm))
        while True:
            message = outgoing.get()
            if message is stop_flow:
                return
            yield message

    pool = _futures.ThreadPoolExecutor(max_workers=max(1, min(int(hello.max_simultaneous_callbacks or 8), 64)),
                                       thread_name_prefix="ncs-rappel")
    callbacks_in_progress = set()
    callbacks_lock = _threading.Lock()
    cdb_dispatch_lock = _threading.Lock()
    close = _threading.Event()
    services_lock = _threading.RLock()
    active_actions = {}
    active_actions_lock = _threading.RLock()

    def _submit_callback(fn, message):
        fut = pool.submit(fn, message)
        with callbacks_lock:
            callbacks_in_progress.add(fut)
        def _cleanup(done_fut):
            with callbacks_lock:
                callbacks_in_progress.discard(done_fut)
        fut.add_done_callback(_cleanup)
        return fut

    def _trigger_abort(req_id, point, uinfo):
        entry = None
        with active_actions_lock:
            if req_id and req_id in active_actions:
                entry = active_actions[req_id]
            elif point:
                for candidate in active_actions.values():
                    if candidate["point"] == point:
                        entry = candidate
                        break
        if entry is not None:
            if not entry["aborted"].is_set():
                entry["aborted"].set()
                try:
                    entry["action"].cb_abort(entry["uinfo"])
                except BaseException:
                    pass
            return
        with services_lock:
            action = actions.get(point)
        if action is not None:
            try:
                action.cb_abort(uinfo)
            except BaseException:
                pass

    def process_service(message):
        from ncs.dp import (
            NCS_SERVICE_CREATE,
            NCS_SERVICE_DELETE,
            NCS_SERVICE_UPDATE,
            TransCtx,
        )
        kind = message.WhichOneof("body")
        request = message.create if kind == "create" else message.modification
        service = None
        try:
            point = request.point
            with services_lock:
                service = services.get(point)
            if service is None:
                raise KeyError("no service registered for point %s" % point)
            context = request.context
            _pont.set_traceparent(context.traceparent or None)
            tctx = TransCtx(th=context.transaction, vm=context.vm, traceparent=context.traceparent)
            transaction = Transaction(service._maapi_owner, th=context.transaction)
            service._current_trans = transaction
            service._current_maapi = transaction.maapi
            service._local.log = _log_mod.Log(_JournalApplication(service._servicepoint))
            root = get_root(transaction, shared=True)
            properties = [(p.name, p.value) for p in request.properties]
            if kind == "create":
                node = get_node(transaction, request.service_path, shared=True)
                callback = getattr(service, "_ncs_create", None)
                if callback is None:
                    raise NotImplementedError("cb_create missing for %s" % point)
                result = callback(tctx, root, node, properties)
            else:
                is_pre = request.phase == _problem.PHASE_PRE_MODIFICATION
                callback = getattr(service, "_ncs_pre" if is_pre else "_ncs_post", None)
                if callback is None:
                    result = None
                else:
                    op = {
                        _problem.OPERATION_CREATION: NCS_SERVICE_CREATE,
                        _problem.OPERATION_MODIFICATION: NCS_SERVICE_UPDATE,
                        _problem.OPERATION_DELETION: NCS_SERVICE_DELETE,
                    }.get(request.operation, NCS_SERVICE_CREATE)
                    result = callback(tctx, op, request.service_path, root, properties)
            if result is not None:
                properties = result
            success = _problem.SuccesRappel()
            for name, value in properties:
                success.properties.add(name=str(name), value=str(value))
            reply = _problem.ReponseRappel(id_demande=message.id_demande, success=success)
        except BaseException as exc:
            err_code = _problem.CODE_ERREUR_NOT_SUPPORTED if isinstance(exc, NotImplementedError) and str(exc).endswith(_pont.SUFFIX_UNSUPPORTED) else _problem.CODE_ERREUR_EXCEPTION
            reply = _problem.ReponseRappel(id_demande=message.id_demande,
                error=_problem.ErreurPont(code=err_code,
                    class_name=exc.__class__.__module__ + "." + exc.__class__.__qualname__,
                    message=str(exc), trace=_traceback.format_exc()))
        finally:
            _pont.set_traceparent(None)
            if service is not None:
                service._current_trans = None
                service._current_maapi = None
                service._local.log = None
        outgoing.put(_problem.MessageVm(response=reply))

    def process_action(message):
        from ncs.dp import ActionParams, UserInfo
        request = message.action
        timer = None
        req_id = message.id_demande
        try:
            point = request.point
            with services_lock:
                action = actions.get(point)
            if action is None:
                raise KeyError("no action registered for point %s" % point)
            context = request.context
            _pont.set_traceparent(context.traceparent or None)
            uinfo = UserInfo(
                username=request.username,
                usid=request.usid,
                context=request.user_context or "system",
                actx_thandle=context.transaction,
            )
            aborted = _threading.Event()
            with active_actions_lock:
                active_actions[req_id] = {"action": action, "uinfo": uinfo, "aborted": aborted, "point": point}
            if request.timeout_ms > 0:
                def _on_timeout():
                    _trigger_abort(req_id, point, uinfo)
                timer = _threading.Timer(request.timeout_ms / 1000.0, _on_timeout)
                timer.daemon = True
                timer.start()
            action.cb_init(uinfo)
            inp = ActionParams.from_proto(request.inputs)
            out = ActionParams(is_output=True)
            trans = Transaction(action._maapi_owner, th=context.transaction) if context.transaction else None
            action._dispatch_action(uinfo, request.name, request.keypath, inp, out, trans)
            success = _problem.SuccesRappel(outputs=out._to_proto(_problem))
            reply = _problem.ReponseRappel(id_demande=req_id, success=success)
        except BaseException as exc:
            reply = _problem.ReponseRappel(id_demande=req_id,
                error=_problem.ErreurPont(code=_problem.CODE_ERREUR_EXCEPTION,
                    class_name=exc.__class__.__module__ + "." + exc.__class__.__qualname__,
                    message=str(exc), trace=_traceback.format_exc()))
        finally:
            if timer is not None:
                timer.cancel()
            with active_actions_lock:
                active_actions.pop(req_id, None)
            _pont.set_traceparent(None)
        outgoing.put(_problem.MessageVm(response=reply))

    def process_validation(message):
        from ncs.dp import CONFD_OK, TransCtx, ValidationError
        request = message.validation
        try:
            point = request.point
            with services_lock:
                validator = validations.get(point)
            if validator is None:
                raise KeyError("no validation registered for point %s" % point)
            context = request.context
            _pont.set_traceparent(context.traceparent or None)
            tctx = TransCtx(th=context.transaction, vm=context.vm, traceparent=context.traceparent)
            root = None
            if context.transaction:
                transaction = Transaction(validator._maapi_owner, th=context.transaction)
                root = get_root(transaction)
            status = validator._dispatch_validate(tctx, request.keypath, request.value, point, root=root)
            if status != CONFD_OK:
                raise ValidationError("validation returned status %s" % status)
            reply = _problem.ReponseRappel(
                id_demande=message.id_demande,
                success=_problem.SuccesRappel(validation_code=CONFD_OK),
            )
        except BaseException as exc:
            reply = _problem.ReponseRappel(id_demande=message.id_demande,
                error=_problem.ErreurPont(code=_problem.CODE_ERREUR_EXCEPTION,
                    class_name=exc.__class__.__module__ + "." + exc.__class__.__qualname__,
                    message=str(exc), trace=_traceback.format_exc()))
        finally:
            _pont.set_traceparent(None)
        outgoing.put(_problem.MessageVm(response=reply))

    def process_cdb_changes(message):
        from ncs import MOP_CREATED, MOP_DELETED, MOP_MODIFIED, MOP_VALUE_SET
        try:
            with cdb_dispatch_lock:
                changes = []
                for change in message.cdb_changes.changes:
                    operation = {1: MOP_CREATED, 2: MOP_DELETED, 3: MOP_MODIFIED, 4: MOP_VALUE_SET}.get(change.operation)
                    if operation is None:
                        continue
                    changes.append((change.keypath, operation,
                                    change.old_value if change.has_old_value else None,
                                    change.new_value if change.has_new_value else None))
                ordered = sorted(_VM_SUBSCRIBERS,
                                 key=lambda sub: min((r["priority"] for r in sub._registrations), default=0))
                transaction = message.cdb_changes.context.transaction if message.cdb_changes.HasField("context") else 0
                for subscriber in ordered:
                    if (subscriber.subtype == 4) != message.cdb_changes.operational:
                        continue
                    subscriber._dispatch(changes, transaction=transaction)
            reply = _problem.ReponseRappel(
                id_demande=message.id_demande,
                success=_problem.SuccesRappel(),
            )
        except BaseException as exc:
            reply = _problem.ReponseRappel(
                id_demande=message.id_demande,
                error=_problem.ErreurPont(
                    code=_problem.CODE_ERREUR_EXCEPTION,
                    class_name=exc.__class__.__module__ + "." + exc.__class__.__qualname__,
                    message=str(exc),
                    trace=_traceback.format_exc(),
                ),
            )
        outgoing.put(_problem.MessageVm(response=reply))

    def process_nano(message):
        from ncs.dp import TransCtx
        request = message.nano
        service = None
        try:
            key = (request.point, request.componenttype, request.state)
            with services_lock:
                service = nano_services.get(key)
                if service is None:
                    service = _find_nano_service_instance(
                        nano_services, request.point, request.componenttype, request.state
                    )
            if service is None:
                raise KeyError(
                    "no nano-service registered for (%s, %s, %s)" % key
                )
            context = request.context
            _pont.set_traceparent(context.traceparent or None)
            tctx = TransCtx(th=context.transaction, vm=context.vm, traceparent=context.traceparent)
            transaction = Transaction(service._maapi_owner, th=context.transaction)
            service._current_trans = transaction
            service._current_maapi = transaction.maapi
            service._local.log = _log_mod.Log(_JournalApplication(service._servicepoint))
            root = get_root(transaction, shared=True)
            try:
                node = get_node(transaction, request.service_path, shared=True)
            except KeyError:
                if request.is_delete:
                    node = None
                else:
                    raise
            plan = _NanoPlanView(transaction, request.service_path)
            proplist = [(p.name, p.value) for p in request.properties]
            component_proplist = [(p.name, p.value) for p in request.component_properties]
            if request.is_delete:
                callback = getattr(service, "_ncs_nano_delete", None)
                if callback is None:
                    result = None
                else:
                    result = callback(
                        tctx,
                        root,
                        node,
                        plan,
                        request.component,
                        request.state,
                        proplist,
                        component_proplist,
                    )
            else:
                callback = getattr(service, "_ncs_nano_create", None)
                if callback is None:
                    raise NotImplementedError(
                        "cb_nano_create missing for (%s, %s, %s)" % key
                    )
                result = callback(
                    tctx,
                    root,
                    node,
                    plan,
                    request.component,
                    request.state,
                    proplist,
                    component_proplist,
                )
            if result is not None:
                proplist = result
            success = _problem.SuccesRappel()
            for name, value in proplist:
                success.properties.add(name=str(name), value=str(value))
            for name, value in component_proplist:
                success.component_properties.add(name=str(name), value=str(value))
            reply = _problem.ReponseRappel(id_demande=message.id_demande, success=success)
        except BaseException as exc:
            err_code = (
                _problem.CODE_ERREUR_NOT_SUPPORTED
                if isinstance(exc, NotImplementedError) and str(exc).endswith(_pont.SUFFIX_UNSUPPORTED)
                else _problem.CODE_ERREUR_EXCEPTION
            )
            reply = _problem.ReponseRappel(
                id_demande=message.id_demande,
                error=_problem.ErreurPont(
                    code=err_code,
                    class_name=exc.__class__.__module__ + "." + exc.__class__.__qualname__,
                    message=str(exc),
                    trace=_traceback.format_exc(),
                ),
            )
        finally:
            _pont.set_traceparent(None)
            if service is not None:
                service._current_trans = None
                service._current_maapi = None
                service._local.log = None
        outgoing.put(_problem.MessageVm(response=reply))

    try:
        stream = client.open_callbacks(messages_vm())
        reference_flow.append(stream)
        for message in stream:
            kind = message.WhichOneof("body")
            if kind == "stop":
                close.set()
                break
            if kind in ("create", "modification"):
                _submit_callback(process_service, message)
            elif kind == "nano":
                _submit_callback(process_nano, message)
            elif kind == "action":
                _submit_callback(process_action, message)
            elif kind == "abort_action":
                from ncs.dp import UserInfo
                ab = message.abort_action
                uinfo = UserInfo(username=ab.username, usid=ab.usid, context=ab.user_context or "system")
                _threading.Thread(
                    target=_trigger_abort,
                    args=(ab.target_id_demande, ab.point, uinfo),
                    daemon=True,
                ).start()
            elif kind == "validation":
                _submit_callback(process_validation, message)
            elif kind == "cdb_changes":
                _submit_callback(process_cdb_changes, message)
    except BaseException as exc:
        setup_error = exc
    finally:
        close.set()
        if parent_stopped.is_set() and reference_flow:
            reference_flow[0].cancel()
        with callbacks_lock:
            pending_callbacks = list(callbacks_in_progress)
        _futures.wait(pending_callbacks, timeout=max(0, min(hello.delai_arret_ms, 30000)) / 1000.0)
        pool.shutdown(wait=False, cancel_futures=True)
        _stop_services(services)
        _stop_services(nano_services)
        _stop_services(actions)
        _stop_services(validations)
        for _, component in active_items:
            _stop_services(component._subscribers)
        _teardown_components(active_items, hello.delai_arret_ms)
        outgoing.put(stop_flow)
        parent_watch.set()
    return None


def _component_state(client, problem, description, status, exception=None):
    error = None
    if exception is not None:
        error = problem.ErreurPont(code=problem.CODE_ERREUR_EXCEPTION,
            class_name=exception.__class__.__module__ + "." + exception.__class__.__qualname__,
            message=str(exception), trace="".join(_traceback.format_exception(type(exception), exception,
                                                              exception.__traceback__)))
    client.call("ComponentState", problem.EtatComposantDemande(
        context=client.context(), package=description.package, component=description.component,
        class_name=description.class_name, status=status, last_error=error))


def _stop_services(services):
    already = set()
    items = services.values() if hasattr(services, "values") else services
    for service in items:
        if id(service) not in already:
            already.add(id(service))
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
    """Base class of an application component: you derive from it, NOS instantiates it.

    It is not instantiated directly. The component runs in a thread (the "component
    thread"). The base class opens the communication with the server (the bridge), calls
    `setup()` at startup and `teardown()` at shutdown. The attribute `log` is a `ncs.log.Log`.
    `APP_WORKER_STOP_TIMEOUT_S`: timeout, in seconds, granted to a worker at shutdown.

    Status: J6 (WP615). Requirement: NSO-PYAPI-APPLICATION-01, NSO-PYAPI-VM-04, NSO-PYAPI-DELAI-04. See sheet `ncs.application`, class `Application`."""

    APP_WORKER_STOP_TIMEOUT_S = 1

    log = None

    def __init__(self, *args, **kwds):
        super().__init__(*args, **kwds)
        self.log = __import__("ncs.log", fromlist=["Log"]).Log(_JournalApplication(self.__class__.__name__))
        self._services = {}
        self._actions = {}
        self._validations = {}
        self._nano_services = {}
        self._subscribers = []
        self._cdb_registrations = []
        self._vm_component = self.__class__.__name__

    def setup(self):
        """To override: registers the callbacks (`register_service`) and does the initialization.

        If it raises an exception, `teardown()` is called immediately and the error is reported to the
        server. The base version does nothing.

        Status: J6 (WP602, complete). Requirement: NSO-PYAPI-APPLICATION-02. See sheet `ncs.application`, method `Application.setup`."""

    def teardown(self):
        """To override: releases the resources taken in `setup()`. The base version does nothing.

        Called at server shutdown, at package reload and after an error.

        Status: J6 (WP602, complete). Requirement: NSO-PYAPI-APPLICATION-03. See sheet `ncs.application`, method `Application.teardown`."""

    def register_service(self, servicepoint, service_cls, init_args=None):
        """Registers a class derived from `Service` for a service point.

        `init_args`, if provided, is passed to `init()` of the class at its construction.
        Call `EnregistrerPoint` of the bridge.

        Status: J6 (WP615). Requirement: NSO-PYAPI-APPLICATION-04, NSO-PYAPI-APPLICATION-09. See sheet `ncs.application`, method `Application.register_service`."""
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
        from ncs._proto import pont_python_pb2 as _problem
        client = _pont.client()
        client.call("RecordPoint", _problem.EnregistrerPointDemande(
            context=client.context(), point=servicepoint,
            class_name=service_cls.__module__ + "." + service_cls.__qualname__,
            pre_modification=instance._ncs_pre is not None,
            post_modification=instance._ncs_post is not None))
        self._services[servicepoint] = instance
        _VM_SERVICES[servicepoint] = instance

    def register_subscriber(self, subscriber):
        """Starts a CDB subscriber registered by this application component."""
        from ncs.cdb import Subscriber
        if not isinstance(subscriber, Subscriber):
            raise TypeError("register_subscriber: subscriber must be an ncs.cdb.Subscriber")
        if subscriber.app not in (None, self):
            raise ValueError("register_subscriber: subscriber belongs to another application")
        subscriber.app = self
        if subscriber.log is None:
            subscriber.log = self.log
        for registration in subscriber._registrations:
            self._register_cdb_subscriber(subscriber, registration)
        subscriber.start()
        self._subscribers.append(subscriber)
        _VM_SUBSCRIBERS.append(subscriber)

    def _register_cdb_subscriber(self, subscriber, registration):
        """Registers one subscription point with the bridge and retains it locally."""
        if not any(item[0] is subscriber and item[1] is registration for item in self._cdb_registrations):
            self._cdb_registrations.append((subscriber, registration))
            from ncs._proto import pont_python_pb2 as _problem
            client = _pont.client()
            client.call("RecordCdbSubscriber", _problem.DemandeAbonnementCdb(
                context=client.context(), keypath=registration["path"],
                class_name=subscriber.__class__.__module__ + "." + subscriber.__class__.__qualname__,
                priority=registration["priority"], operational=subscriber.subtype == 4))

    def debug(self, *args):
        """Logs a line at debug level (via `self.log`)."""
        self.log.debug(*args)

    def info(self, *args):
        """Logs a line at info level."""
        self.log.info(*args)

    def warning(self, *args):
        """Logs a line at warning level."""
        self.log.warning(*args)

    def error(self, *args):
        """Logs a line at error level."""
        self.log.error(*args)

    def critical(self, *args):
        """Logs a line at critical level."""
        self.log.critical(*args)

    def exception(self, *args):
        """Logs a line with the current exception."""
        self.log.exception(*args)

    def register_nano_service(self, servicepoint, componenttype, state, nano_service_cls, init_args=None):
        """Registers a `NanoService` subclass for `(servicepoint, componenttype, state)`."""
        if not isinstance(servicepoint, str) or not servicepoint or len(servicepoint) > 512:
            raise ValueError("register_nano_service: invalid servicepoint")
        if not isinstance(componenttype, str) or not componenttype or len(componenttype) > 512:
            raise ValueError("register_nano_service: invalid componenttype")
        if not isinstance(state, str) or not state or len(state) > 512:
            raise ValueError("register_nano_service: invalid state")
        if not isinstance(nano_service_cls, type) or not issubclass(nano_service_cls, NanoService):
            raise TypeError("register_nano_service: nano_service_cls must derive from NanoService")
        instance = nano_service_cls(
            self, servicepoint, componenttype, state, _JournalApplication(servicepoint), init_args
        )
        instance._maapi_owner = __import__("ncs.maapi", fromlist=["Maapi"]).Maapi()
        if init_args is not None:
            instance.init(init_args)
        instance.start()
        instance._ncs_nano_create = _callback(instance, "nano_create")
        instance._ncs_nano_delete = _callback(instance, "nano_delete")
        from ncs._proto import pont_python_pb2 as _problem
        client = _pont.client()
        client.call(
            "RecordNanoService",
            _problem.EnregistrerNanoDemande(
                context=client.context(),
                point=servicepoint,
                componenttype=componenttype,
                state=state,
                class_name=nano_service_cls.__module__ + "." + nano_service_cls.__qualname__,
                has_create=instance._ncs_nano_create is not None,
                has_delete=instance._ncs_nano_delete is not None,
            ),
        )
        key = (servicepoint, componenttype, state)
        self._nano_services[key] = instance
        _VM_NANO_SERVICES[key] = instance

    def register_action(self, actionpoint, action_cls, init_args=None):
        """Registers an `ncs.dp.Action` subclass for an action point."""
        from ncs.dp import Action
        if not isinstance(actionpoint, str) or not actionpoint or len(actionpoint) > 512:
            raise ValueError("register_action: invalid actionpoint")
        if not isinstance(action_cls, type) or not issubclass(action_cls, Action):
            raise TypeError("register_action: action_cls must derive from ncs.dp.Action")
        instance = action_cls(self, actionpoint, _JournalApplication(actionpoint), init_args)
        instance._maapi_owner = __import__("ncs.maapi", fromlist=["Maapi"]).Maapi()
        if init_args is not None:
            instance.init(init_args)
        instance.start()
        from ncs._proto import pont_python_pb2 as _problem
        client = _pont.client()
        client.call("RecordAction", _problem.EnregistrerActionDemande(
            context=client.context(), point=actionpoint,
            class_name=action_cls.__module__ + "." + action_cls.__qualname__))
        self._actions[actionpoint] = instance
        _VM_ACTIONS[actionpoint] = instance

    def register_validation(self, validationpoint, validation_cls, init_args=None):
        """Registers an `ncs.dp.ValidationPoint` subclass for a validation point."""
        from ncs.dp import ValidationPoint
        if not isinstance(validationpoint, str) or not validationpoint or len(validationpoint) > 512:
            raise ValueError("register_validation: invalid validationpoint")
        if not isinstance(validation_cls, type) or not issubclass(validation_cls, ValidationPoint):
            raise TypeError("register_validation: validation_cls must derive from ncs.dp.ValidationPoint")
        instance = validation_cls(self, validationpoint, _JournalApplication(validationpoint), init_args)
        instance._maapi_owner = __import__("ncs.maapi", fromlist=["Maapi"]).Maapi()
        if init_args is not None:
            instance.init(init_args)
        instance.start()
        from ncs._proto import pont_python_pb2 as _problem
        client = _pont.client()
        client.call("RecordValidation", _problem.EnregistrerValidationDemande(
            context=client.context(), point=validationpoint,
            class_name=validation_cls.__module__ + "." + validation_cls.__qualname__))
        self._validations[validationpoint] = instance
        _VM_VALIDATIONS[validationpoint] = instance

    def register_trans_cb(self, trans_cb_cls):
        """Register transaction callbacks.

        Status: skeleton. Requirement: NSO-PYAPI-APPLICATION-07. See sheet `ncs.application`, method `Application.register_trans_cb`."""
        raise _pont.unsupported("ncs.application.Application.register_trans_cb")

    def register_fun(self, start_fun, stop_fun):
        """Register start and stop functions.

        Status: skeleton. Requirement: NSO-PYAPI-APPLICATION-07. See sheet `ncs.application`, method `Application.register_fun`."""
        raise _pont.unsupported("ncs.application.Application.register_fun")

    def set_log_level(self, log_level):
        """Set the log level of all workers.

        Status: skeleton. Requirement: NSO-PYAPI-APPLICATION-10. See sheet `ncs.application`, method `Application.set_log_level`."""
        raise _pont.unsupported("ncs.application.Application.set_log_level")

    def set_self_assign_warning(self, warning):
        """Set the self-assignment warning (to be checked on 6.1.21).

        Status: skeleton. Requirement: NSO-PYAPI-APPLICATION-10. See sheet `ncs.application`, method `Application.set_self_assign_warning`."""
        raise _pont.unsupported("ncs.application.Application.set_self_assign_warning")

    def create_daemon(self, name=None):
        """Create the underlying daemon object (discouraged).

        Status: skeleton. Requirement: NSO-PYAPI-APPLICATION-11. See sheet `ncs.application`, method `Application.create_daemon`."""
        raise _pont.unsupported("ncs.application.Application.create_daemon")

    def add_running_thread(self, class_name):
        """Track a thread.

        Status: skeleton. Requirement: NSO-PYAPI-APPLICATION-11. See sheet `ncs.application`, method `Application.add_running_thread`."""
        raise _pont.unsupported("ncs.application.Application.add_running_thread")

    def del_running_thread(self, class_name):
        """Stop tracking a thread.

        Status: skeleton. Requirement: NSO-PYAPI-APPLICATION-11. See sheet `ncs.application`, method `Application.del_running_thread`."""
        raise _pont.unsupported("ncs.application.Application.del_running_thread")

    def reg_finish(self, cbfun):
        """Register a finish function.

        Status: skeleton. Requirement: NSO-PYAPI-APPLICATION-11. See sheet `ncs.application`, method `Application.reg_finish`."""
        raise _pont.unsupported("ncs.application.Application.reg_finish")

    def unreg_finish(self, cbfun):
        """Remove a finish function.

        Status: skeleton. Requirement: NSO-PYAPI-APPLICATION-11. See sheet `ncs.application`, method `Application.unreg_finish`."""
        raise _pont.unsupported("ncs.application.Application.unreg_finish")


class Service(object):
    """Base class of a service: you derive from it and decorate its callbacks.

    ```
    class MonService(Service):
        @Service.create
        def cb_create(self, tctx, root, service, proplist): ...
    ```

    One instance per registered service point; `init(init_args)` is called at
    construction. The read-only property `maapi` returns the object of the current transaction.

    Status: J6 (WP615). Requirement: NSO-PYAPI-CBCREATE-01, NSO-PYAPI-CBCREATE-05. See sheet `ncs.application`, class `Service`."""

    def __init__(self, daemon, servicepoint, log=None, init_args=None):
        self.daemon = daemon
        self.servicepoint = servicepoint
        self._servicepoint = servicepoint or "service"
        # One instance serves up to `max_simultaneous_callbacks` threads: the per-callback state
        # (transaction, maapi, log) lives in a thread-local so concurrent callbacks never see each other.
        self._local = _threading.local()
        self._default_log = __import__("ncs.log", fromlist=["Log"]).Log(log or _JournalApplication(self._servicepoint))

    @property
    def log(self):
        """Logger of the current callback (per thread); the default logger outside a callback."""
        return getattr(self._local, "log", None) or self._default_log

    @log.setter
    def log(self, value):
        self._default_log = value

    @property
    def _current_trans(self):
        return getattr(self._local, "trans", None)

    @_current_trans.setter
    def _current_trans(self, value):
        self._local.trans = value

    @property
    def _current_maapi(self):
        return getattr(self._local, "maapi", None)

    @_current_maapi.setter
    def _current_maapi(self, value):
        self._local.maapi = value

    @staticmethod
    def create(fn):
        """Decorator of the create callback: `cb_create(self, tctx, root, service, proplist)`.

        `root` and `service` are `maagic` nodes attached to the transaction of the service;
        returning `proplist` modified updates it.

        Status: J6 (WP615). Requirement: NSO-PYAPI-CBCREATE-01, NSO-PYAPI-CBCREATE-02. See sheet `ncs.application`, method `Service.create`."""
        return _service_callback("create")(fn)

    @staticmethod
    def pre_modification(fn):
        """Decorator of `cb_pre_modification(self, tctx, op, kp, root, proplist)`, outside the service cycle.

        Status: J6 (WP615). Requirement: NSO-PYAPI-CBCREATE-03. See sheet `ncs.application`, method `Service.pre_modification`."""
        return _service_callback("pre_modification")(fn)

    @staticmethod
    def post_modification(fn):
        """Decorator of `cb_post_modification(self, tctx, op, kp, root, proplist)`, outside the service cycle.

        Status: J6 (WP615). Requirement: NSO-PYAPI-CBCREATE-03. See sheet `ncs.application`, method `Service.post_modification`."""
        return _service_callback("post_modification")(fn)

    def init(self, init_args):
        """To override: receives the `init_args` of `register_service`. The base version does nothing.

        Status: J6 (WP602, complete). Requirement: NSO-PYAPI-APPLICATION-09. See sheet `ncs.application`, method `Service.init`."""

    def start(self):
        """To override: called at VM startup. The base version does nothing.

        Status: J6 (WP602, complete). Requirement: NSO-PYAPI-CBCREATE-05. See sheet `ncs.application`, method `Service.start`."""

    def stop(self):
        """To override: called at VM shutdown. The base version does nothing.

        Status: J6 (WP602, complete). Requirement: NSO-PYAPI-CBCREATE-05. See sheet `ncs.application`, method `Service.stop`."""

    @property
    def maapi(self):
        """Object `Maapi` of the current callback transaction; read-only.

        Status: J6 (WP615). Requirement: NSO-PYAPI-CBCREATE-05. See sheet `ncs.application`, class `Service`."""
        return self._current_maapi


class NanoService(object):
    """Base class for a nano-service state callback.

    ```
    class MyNano(NanoService):
        @NanoService.create
        def cb_nano_create(self, tctx, root, service, plan, component, state, proplist, component_proplist):
            ...

        @NanoService.delete
        def cb_nano_delete(self, tctx, root, service, plan, component, state, proplist, component_proplist):
            ...
    ```
    """

    def __init__(self, daemon=None, servicepoint=None, componenttype=None, state=None, log=None, init_args=None):
        self.daemon = daemon
        self.servicepoint = servicepoint
        self.componenttype = componenttype
        self.state = state
        self._servicepoint = servicepoint or "nano-service"
        self._local = _threading.local()
        self._default_log = __import__("ncs.log", fromlist=["Log"]).Log(
            log or _JournalApplication(self._servicepoint)
        )

    @property
    def log(self):
        """Logger of the current callback (per thread); the default logger outside a callback."""
        return getattr(self._local, "log", None) or self._default_log

    @log.setter
    def log(self, value):
        self._default_log = value

    @property
    def _current_trans(self):
        return getattr(self._local, "trans", None)

    @_current_trans.setter
    def _current_trans(self, value):
        self._local.trans = value

    @property
    def _current_maapi(self):
        return getattr(self._local, "maapi", None)

    @_current_maapi.setter
    def _current_maapi(self, value):
        self._local.maapi = value

    @staticmethod
    def create(fn):
        """Decorator for `cb_nano_create(self, tctx, root, service, plan, component, state, proplist, component_proplist)`."""
        return _service_callback("nano_create")(fn)

    @staticmethod
    def delete(fn):
        """Decorator for `cb_nano_delete(self, tctx, root, service, plan, component, state, proplist, component_proplist)`."""
        return _service_callback("nano_delete")(fn)

    def init(self, init_args):
        """To override: receives `init_args` from `register_nano_service`."""

    def start(self):
        """To override: called when the nano-service is started."""

    def stop(self):
        """To override: called when the VM shuts down."""

    @property
    def maapi(self):
        """Object `Maapi` of the current callback transaction; read-only."""
        return self._current_maapi


_PLAN_STATUS_MAP = {
    0: "not-reached",
    1: "reached",
    2: "failed",
    "not-reached": "not-reached",
    "reached": "reached",
    "failed": "failed",
    "ncs:not-reached": "not-reached",
    "ncs:reached": "reached",
    "ncs:failed": "failed",
}


class _NanoPlanView(object):
    """Lightweight operational plan view passed as `plan` to `cb_nano_create` / `cb_nano_delete`."""

    def __init__(self, trans, service_path):
        self._trans = trans
        self._service_path = service_path
        self._path = service_path.rstrip("/") + "/plan"
        self.component = {}

    def get_component(self, component_type, name):
        return self.component.get((component_type, name))


class PlanComponent(object):
    """Plan component helper (`ncs.application.PlanComponent(service, name, type)`).

    Maintains component states (`append_state`, `set_reached`, `set_failed`, `set_status`)
    both locally and, when bound to a `maagic` node or transaction, in the datastore's
    `plan/component{type name}/state{state}` subtree.
    """

    def __init__(self, service, name, component_type):
        if not isinstance(name, str) or not name:
            raise ValueError("PlanComponent: name must be a non-empty string")
        if not isinstance(component_type, str) or not component_type:
            raise ValueError("PlanComponent: component_type must be a non-empty string")
        self._service = service
        self.name = name
        self.type = component_type
        self._states = {}
        if isinstance(service, _NanoPlanView):
            service.component[(component_type, name)] = self
        self._trans = None
        self._base_path = None
        if hasattr(service, "_backend") and hasattr(service, "_path"):
            self._trans = service._backend
            base = str(service._path).rstrip("/")
            self._base_path = base if base.endswith("/plan") else base + "/plan"
        elif isinstance(service, _NanoPlanView):
            self._trans = service._trans
            self._base_path = service._path
        elif isinstance(service, str) and service.startswith("/"):
            base = service.rstrip("/")
            self._base_path = base if base.endswith("/plan") else base + "/plan"

    def _state_path(self, state_name):
        if self._base_path is None:
            return None
        from ncs.maapi import Key
        return "%s/component%s/state%s" % (
            self._base_path,
            Key((self.type, self.name)),
            Key(state_name),
        )

    def _sync_to_backend(self, state_name, status, when=None):
        if self._trans is None:
            return
        state_path = self._state_path(state_name)
        if state_path is None:
            return
        try:
            if not self._trans.exists(state_path):
                self._trans.create(state_path)
            self._trans.set_elem(status, state_path + "/status")
            if when is not None:
                self._trans.set_elem(when, state_path + "/when")
        except Exception:
            # Operational plan nodes may be read-only in config transactions; keep local mirror.
            pass

    def append_state(self, state_name):
        """Appends a state to this component with initial status `not-reached`."""
        if not isinstance(state_name, str) or not state_name:
            raise ValueError("PlanComponent.append_state: state_name must be a non-empty string")
        if state_name not in self._states:
            self._states[state_name] = {"status": "not-reached", "when": None}
        self._sync_to_backend(state_name, self._states[state_name]["status"])

    def set_status(self, state_name, status):
        """Sets the status (`not-reached`, `reached`, `failed`) of `state_name`."""
        if status not in _PLAN_STATUS_MAP:
            raise ValueError("PlanComponent.set_status: invalid status %r" % (status,))
        norm = _PLAN_STATUS_MAP[status]
        when = _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime()) if norm != "not-reached" else None
        self._states[state_name] = {"status": norm, "when": when}
        self._sync_to_backend(state_name, norm, when)

    def set_reached(self, state_name):
        """Marks `state_name` as `reached`."""
        self.set_status(state_name, "reached")

    def set_failed(self, state_name):
        """Marks `state_name` as `failed`."""
        self.set_status(state_name, "failed")

    def get_status(self, state_name):
        """Returns the status string of `state_name`, or `None` if absent."""
        entry = self._states.get(state_name)
        return entry["status"] if entry is not None else None


def get_device(node, name):
    """Returns the node `maagic` of the device `name`, from a node or a transaction.

    Status: J6 (WP615). Requirement: NSO-PYAPI-APPLICATION-08. See sheet `ncs.application`, function `get_device`."""
    from ncs.maagic import Node, get_node, get_root
    from ncs.maapi import Transaction

    if isinstance(node, Node):
        _invalidate_schema_generation(node._backend)
        root = get_root(node._backend)
        return root.devices.device[name]
    if isinstance(node, Transaction):
        from ncs.maapi import Key
        _invalidate_schema_generation(node)
        return get_node(node, "/ncs:devices/device" + str(Key(name)))
    raise TypeError("get_device : node doit être une racine maagic ou une transaction")


def get_ned_id(device):
    """Returns the NED identifier of the device (text), or `None` if it is not found.

    Status: J6 (WP615). Requirement: NSO-PYAPI-APPLICATION-08. See sheet `ncs.application`, function `get_ned_id`."""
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
    """Isolates the schema caches when a call switches from one client to another."""
    maapi = backend.maapi if hasattr(backend, "th") else backend
    client = getattr(maapi, "_client", None)
    if client is None:
        return
    generation = max(getattr(maapi, "_schema_generation", 0),
                     getattr(client, "_schema_generation", 0)) + 1
    maapi._schema_generation = generation
    client._schema_generation = generation


def _find_nano_service(nano_services, servicepoint):
    for key in nano_services:
        if key[0] == servicepoint:
            return key
    return None


def _identity_local(name):
    return name.split(":", 1)[1] if ":" in name else name


def _find_nano_service_instance(nano_services, servicepoint, componenttype, state):
    want_ct = _identity_local(componenttype)
    want_st = _identity_local(state)
    for (sp, ct, st), inst in nano_services.items():
        if sp == servicepoint and _identity_local(ct) == want_ct and _identity_local(st) == want_st:
            return inst
    return None


def _callback(service, kind):
    for name in dir(type(service)):
        value = getattr(type(service), name, None)
        if getattr(value, "_ncs_callback", None) == kind:
            return getattr(service, name)
    return None
