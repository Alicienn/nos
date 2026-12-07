"""Private client of the gRPC bridge between the Python VM and the server."""

import os as _os
import threading as _threading
import uuid as _uuid

VARIABLE_ADDRESS = "NOS_PONT_ADRESSE"
VARIABLE_TOKEN = "NOS_PONT_JETON"
VARIABLE_VM = "NOS_VM_NOM"
VARIABLE_TRACEPARENT = "TRACEPARENT"
TOKEN_METADATA = "nos-jeton"
VERSION_PROTOCOL = 1
SUFFIX_UNSUPPORTED = "non pris en charge par NOS"

_lock = _threading.RLock()
_instance = None
_token = None
_trace = _threading.local()
_transaction = _threading.local()
_process_trace = None


def unsupported(name):
    """Builds the normalized error for an API outside the scope."""
    return NotImplementedError("%s : %s" % (name, SUFFIX_UNSUPPORTED))


class ErreurPont(Exception):
    """Private business error returned by the server."""

    CODE_UNKNOWN = 0
    CODE_DATA = 1
    CODE_CONFLICT = 2
    CODE_TIMEOUT = 3
    CODE_UNSUPPORTED = 4
    CODE_INTERNAL = 5
    CODE_EXCEPTION = 6
    CODE_RESOURCE_EXHAUSTED = 9

    def __init__(self, code=0, class_name="", message="", trace=""):
        super().__init__(message)
        self.code = code
        self.class_name = class_name
        self.message = message
        self.trace = trace

    def __str__(self):
        return self.message or self.class_name or "bridge error"


def bridge_address():
    """Reads and normalizes the socket address defined by the server."""
    address = _os.environ.get(VARIABLE_ADDRESS)
    if not address:
        from ncs.maagic import Error
        raise Error("variable NOS_PONT_ADRESSE missing")
    return address if address.startswith("unix:") else "unix:" + address


def read_token():
    """Reads the token once, removes it from the environment and keeps it private."""
    global _token
    with _lock:
        if _token is None:
            value = _os.environ.pop(VARIABLE_TOKEN, None)
            if not value:
                from ncs.maagic import Error
                raise Error("variable NOS_PONT_JETON missing")
            _token = value
        return _token


def watch_parent(period_ms, at_exit):
    """Watches the parent process; a zero period disables the thread."""
    stop = _threading.Event()
    if not period_ms:
        return stop
    parent = _os.getppid()

    def _watch():
        while not stop.wait(max(1, period_ms) / 1000.0):
            if _os.getppid() != parent:
                at_exit()
                return

    _threading.Thread(target=_watch, name="ncs-parent", daemon=True).start()
    return stop


def traceparent():
    """Returns the trace of the thread or a stable W3C trace for the process."""
    local = getattr(_trace, "value", None)
    if local:
        return local
    global _process_trace
    with _lock:
        if _process_trace is None:
            _process_trace = _os.environ.get(VARIABLE_TRACEPARENT)
            if not _process_trace:
                _process_trace = "00-%s-%s-01" % (_uuid.uuid4().hex, _uuid.uuid4().hex[:16])
        return _process_trace


def set_traceparent(value):
    """Sets the trace context of the current thread; None removes the local context."""
    if value is None:
        if hasattr(_trace, "value"):
            del _trace.value
    else:
        _trace.value = value


def set_transaction(value):
    """Sets the read-only transaction attached to the current callback thread."""
    if value:
        _transaction.value = int(value)
    elif hasattr(_transaction, "value"):
        del _transaction.value


def _infer_data_errno(message):
    """Infers a ConfD/NSO error number from a bridge data error message."""
    from ncs import error as _err
    low = message.lower()
    if any(tok in low for tok in ("n'existe pas", "absent", "not found", "noexists", "no such", "inconnu")):
        return _err.ERR_NOEXISTS
    if any(tok in low for tok in ("existe deja", "existe déjà", "already exists")):
        return _err.ERR_ALREADY_EXISTS
    if any(tok in low for tok in ("lecture", "read-only", "operationnelle", "opérationnelle", "not writable")):
        return _err.ERR_NOT_WRITABLE
    if any(tok in low for tok in ("invalide", "invalid", "type", "hors limites", "hors enumeration")):
        return _err.ERR_BADTYPE
    return _err.ERR_EXTERNAL


def convert_error(error):
    """Converts a business error into an exception of the Python API."""
    if error is None:
        return None
    code = getattr(error, "code", 0)
    if code == 0 and not getattr(error, "message", "") and not getattr(error, "class_name", ""):
        return None
    message = getattr(error, "message", "") or getattr(error, "class_name", "") or "bridge error"
    class_name = getattr(error, "class_name", "") or ""
    if class_name == "PoolExhaustedError" or code == 9:
        from ncs.resource_manager import PoolExhaustedError
        return PoolExhaustedError(message)
    if class_name == "PoolNotFoundError":
        from ncs.resource_manager import PoolNotFoundError
        return PoolNotFoundError(message)
    if class_name == "AllocationConflictError":
        from ncs.resource_manager import AllocationConflictError
        return AllocationConflictError(message)
    if class_name == "ResourceError":
        from ncs.resource_manager import ResourceError
        return ResourceError(message)
    from ncs import error as _err
    from ncs.maagic import Error
    if code == 2:
        from ncs.maapi import ConflictError
        return ConflictError(message)
    if code == 3:
        return TimeoutError(message)
    if code == 4:
        return unsupported(message)
    if code in (5, 0):
        return Error("erreur interne du serveur : " + message, code=code, confd_errno=_err.ERR_INTERNAL)
    if code == 6:
        return Error(message, code=code, confd_errno=_err.ERR_EXTERNAL)
    path = None
    if message.startswith("/") and " : " in message:
        path = message.split(" : ", 1)[0]
    return Error(message, path=path, code=code, confd_errno=_infer_data_errno(message))


class ClientPont(object):
    """Singleton gRPC channel with private metadata and error conversion."""

    def __init__(self, address, jeton, vm):
        import grpc
        from ncs._proto import pont_python_pb2_grpc
        self._grpc = grpc
        self._channel = grpc.insecure_channel(
            address, options=(("grpc.default_authority", "localhost"),)
        )
        self._stub = pont_python_pb2_grpc.ServerStub(self._channel)
        self._token = jeton
        self._vm = vm

    def context(self, transaction=None):
        """Builds the context bound to the VM and the current transaction."""
        from ncs._proto import pont_python_pb2 as problem
        current = getattr(_transaction, "value", 0) if transaction is None else transaction
        return problem.Context(vm=self._vm, transaction=current, traceparent=traceparent())

    def call(self, rpc, request):
        """Sends an RPC with a bounded timeout, without exposing the token in the errors."""
        appel = getattr(self._stub, rpc)
        try:
            timeout = 30 if rpc == "OpenSession" else 120
            response = appel(request, timeout=timeout, metadata=((TOKEN_METADATA, self._token),))
        except self._grpc.RpcError as error:
            code = error.code()
            details = "bridge call failed"
            if code == self._grpc.StatusCode.UNAVAILABLE:
                raise ConnectionError(details) from None
            if code == self._grpc.StatusCode.DEADLINE_EXCEEDED:
                raise TimeoutError(details) from None
            from ncs.maagic import Error
            if code == self._grpc.StatusCode.UNAUTHENTICATED:
                raise Error("token refused by the server") from None
            raise Error("bridge call refused (%s)" % getattr(code, "name", "protocole")) from None
        business = convert_error(getattr(response, "error", None))
        if business is not None:
            raise business
        return response

    def open_callbacks(self, messages_vm):
        """Opens the bidirectional callback stream."""
        return self._stub.Callbacks(messages_vm, metadata=((TOKEN_METADATA, self._token),))

    def close(self):
        """Closes the gRPC channel."""
        self._channel.close()


def client():
    """Returns the single client of the process and removes the token from the environment."""
    global _instance
    with _lock:
        if _instance is None:
            address = bridge_address()
            jeton = read_token()
            vm = _os.environ.get(VARIABLE_VM, "")
            _instance = ClientPont(address, jeton, vm)
        return _instance


def reset():
    """Closes and forgets the client and the private values, for tests."""
    global _instance, _token, _process_trace
    with _lock:
        if _instance is not None:
            _instance.close()
        _instance = None
        _token = None
        _process_trace = None
        set_traceparent(None)
        try:
            from ncs import maagic
            with maagic._SCHEMA_CACHE_LOCK:
                maagic._SCHEMA_CACHE.clear()
                maagic._SCHEMA_CACHE_GENERATION = None
        except Exception:
            pass
