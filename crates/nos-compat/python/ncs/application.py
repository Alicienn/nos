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
        self._write("error", (*args, " " + str(exc) if exc is not None else ""))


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
    services = _VM_SERVICES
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
    callbacks_in_progress = []
    close = _threading.Event()
    services_lock = _threading.RLock()

    def process(message):
        request = message.create if message.WhichOneof("body") == "create" else message.modification
        try:
            point = request.point
            with services_lock:
                service = services.get(point)
            if service is None:
                raise KeyError("no service registered for point %s" % point)
            context = request.context
            _pont.set_traceparent(context.traceparent or None)
            transaction = Transaction(service._maapi_owner, th=context.transaction)
            service._current_trans = transaction
            service._current_maapi = transaction.maapi
            service._local.log = _log_mod.Log(_JournalApplication(service._servicepoint))
            root = get_root(transaction, shared=True)
            properties = [(p.name, p.value) for p in request.properties]
            kind = message.WhichOneof("body")
            if kind == "create":
                node = get_node(transaction, request.service_path, shared=True)
                callback = getattr(service, "_ncs_create", None)
                if callback is None:
                    raise NotImplementedError("cb_create missing for %s" % point)
                result = callback(context, root, node, properties)
            else:
                is_pre = request.phase == _problem.PHASE_PRE_MODIFICATION
                callback = getattr(service, "_ncs_pre" if is_pre else "_ncs_post", None)
                if callback is None:
                    result = None
                else:
                    op = { _problem.OPERATION_CREATION: 0, _problem.OPERATION_MODIFICATION: 1,
                           _problem.OPERATION_DELETION: 2}.get(request.operation, 0)
                    result = callback(context, op, request.service_path, root, properties)
            if result is not None:
                properties = result
            success = _problem.SuccesRappel()
            for name, value in properties:
                success.properties.add(name=str(name), value=str(value))
            reply = _problem.ReponseRappel(id_demande=message.id_demande, success=success)
        except BaseException as exc:
            reply = _problem.ReponseRappel(id_demande=message.id_demande,
                error=_problem.ErreurPont(code=_problem.CODE_ERREUR_EXCEPTION,
                    class_name=exc.__class__.__module__ + "." + exc.__class__.__qualname__,
                    message=str(exc), trace=_traceback.format_exc()))
        finally:
            _pont.set_traceparent(None)
            if 'service' in locals():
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
                callbacks_in_progress.append(pool.submit(process, message))
    except BaseException as exc:
        setup_error = exc
    finally:
        close.set()
        if parent_stopped.is_set() and reference_flow:
            reference_flow[0].cancel()
        _futures.wait(callbacks_in_progress, timeout=max(0, min(hello.delai_arret_ms, 30000)) / 1000.0)
        pool.shutdown(wait=False, cancel_futures=True)
        _stop_services(services)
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
    for service in services.values():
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

    def debug(self, line):
        """Logs a line at debug level (via `self.log`).

        Status: J6 (WP615). Requirement: NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. See sheet `ncs.application`, method `Application.debug`."""
        self.log.debug(line)

    def info(self, line):
        """Logs a line at info level.

        Status: J6 (WP615). Requirement: NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. See sheet `ncs.application`, method `Application.info`."""
        self.log.info(line)

    def warning(self, line):
        """Logs a line at warning level.

        Status: J6 (WP615). Requirement: NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. See sheet `ncs.application`, method `Application.warning`."""
        self.log.warning(line)

    def error(self, line):
        """Logs a line at error level.

        Status: J6 (WP615). Requirement: NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. See sheet `ncs.application`, method `Application.error`."""
        self.log.error(line)

    def critical(self, line):
        """Logs a line at critical level.

        Status: J6 (WP615). Requirement: NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. See sheet `ncs.application`, method `Application.critical`."""
        self.log.critical(line)

    def exception(self, line):
        """Logs a line with the current exception.

        Status: J6 (WP615). Requirement: NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01. See sheet `ncs.application`, method `Application.exception`."""
        self.log.exception(line)

    def register_nano_service(self, servicepoint, componenttype, state, nano_service_cls, init_args=None):
        """Register a nano-service.

        Status: skeleton. Requirement: NSO-PYAPI-APPLICATION-05. See sheet `ncs.application`, method `Application.register_nano_service`."""
        raise _pont.unsupported("ncs.application.Application.register_nano_service")

    def register_action(self, actionpoint, action_cls, init_args=None):
        """Register an action.

        Status: skeleton. Requirement: NSO-PYAPI-APPLICATION-06. See sheet `ncs.application`, method `Application.register_action`."""
        raise _pont.unsupported("ncs.application.Application.register_action")

    def register_validation(self, validationpoint, validation_cls, init_args=None):
        """Register a validation.

        Status: skeleton. Requirement: NSO-PYAPI-APPLICATION-06. See sheet `ncs.application`, method `Application.register_validation`."""
        raise _pont.unsupported("ncs.application.Application.register_validation")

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
    """Base class of a nano-service. The decorators return the function as is (the
    client module can be imported); instantiation and registration fail.

    Status: skeleton. Requirement: NSO-PYAPI-CBCREATE-04. See sheet `ncs.application`, class `NanoService`."""

    def __init__(self, daemon=None, servicepoint=None, componenttype=None, state=None, log=None, init_args=None):
        raise _pont.unsupported("ncs.application.NanoService")

    @staticmethod
    def create(fn):
        """Decorator of `cb_nano_create`: returns `fn` unchanged (skeleton).

        Status: skeleton. Requirement: NSO-PYAPI-CBCREATE-04. See sheet `ncs.application`, method `NanoService.create`."""
        return fn

    @staticmethod
    def delete(fn):
        """Decorator of `cb_nano_delete`: returns `fn` unchanged (skeleton).

        Status: skeleton. Requirement: NSO-PYAPI-CBCREATE-04. See sheet `ncs.application`, method `NanoService.delete`."""
        return fn

    def init(self, init_args):
        """Receive the registration arguments.

        Status: skeleton. Requirement: NSO-PYAPI-APPLICATION-09. See sheet `ncs.application`, method `NanoService.init`."""
        raise _pont.unsupported("ncs.application.NanoService.init")

    def start(self):
        """Start.

        Status: skeleton. Requirement: NSO-PYAPI-CBCREATE-05. See sheet `ncs.application`, method `NanoService.start`."""
        raise _pont.unsupported("ncs.application.NanoService.start")

    def stop(self):
        """Stop.

        Status: skeleton. Requirement: NSO-PYAPI-CBCREATE-05. See sheet `ncs.application`, method `NanoService.stop`."""
        raise _pont.unsupported("ncs.application.NanoService.stop")

    @property
    def maapi(self):
        """Object `Maapi` of the callback.

        Status: skeleton. Requirement: NSO-PYAPI-CBCREATE-05. See sheet `ncs.application`, class `NanoService`."""
        raise _pont.unsupported("ncs.application.NanoService.maapi")


class PlanComponent(object):
    """Component of the plan of a reactive service.

    Status: skeleton. Requirement: NSO-PYAPI-CBCREATE-06. See sheet `ncs.application`, class `PlanComponent`."""

    def __init__(self, planpath=None, name=None, component_type=None):
        raise _pont.unsupported("ncs.application.PlanComponent")

    def append_state(self, state_name):
        """Add a state.

        Status: skeleton. Requirement: NSO-PYAPI-CBCREATE-06. See sheet `ncs.application`, method `PlanComponent.append_state`."""
        raise _pont.unsupported("ncs.application.PlanComponent.append_state")

    def set_failed(self, state_name):
        """Mark a state as failed.

        Status: skeleton. Requirement: NSO-PYAPI-CBCREATE-06. See sheet `ncs.application`, method `PlanComponent.set_failed`."""
        raise _pont.unsupported("ncs.application.PlanComponent.set_failed")

    def set_reached(self, state_name):
        """Mark a state as reached.

        Status: skeleton. Requirement: NSO-PYAPI-CBCREATE-06. See sheet `ncs.application`, method `PlanComponent.set_reached`."""
        raise _pont.unsupported("ncs.application.PlanComponent.set_reached")

    def set_status(self, state_name, status):
        """Set the status of a state.

        Status: skeleton. Requirement: NSO-PYAPI-CBCREATE-06. See sheet `ncs.application`, method `PlanComponent.set_status`."""
        raise _pont.unsupported("ncs.application.PlanComponent.set_status")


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
        _invalidate_schema_generation(node)
        return get_node(node, "/ncs:devices/device{%s}" % str(name))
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


def _callback(service, kind):
    for name in dir(type(service)):
        value = getattr(type(service), name, None)
        if getattr(value, "_ncs_callback", None) == kind:
            return getattr(service, name)
    return None
