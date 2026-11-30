"""Data providers, actions, validations and service operation constants for `ncs.dp`.

Implements the public names and behaviors defined by the project's compatibility contract."""

import inspect as _inspect
import threading as _threading

from ncs import CONFD_ERR, CONFD_OK  # noqa: F401

__all__ = [
    "Action",
    "ActionParams",
    "CONFD_ERR",
    "CONFD_OK",
    "Daemon",
    "NCS_SERVICE_CREATE",
    "NCS_SERVICE_DELETE",
    "NCS_SERVICE_UPDATE",
    "StateManager",
    "TransCtx",
    "TransValidateCallback",
    "TransactionCallback",
    "UserInfo",
    "ValidationError",
    "ValidationPoint",
    "return_worker_socket",
    "take_worker_socket",
]

# Service modification operation constants defined by the project contract.
NCS_SERVICE_CREATE = 0
NCS_SERVICE_UPDATE = 1
NCS_SERVICE_DELETE = 2


def _unsupported(name):
    return NotImplementedError("%s : non pris en charge par NOS" % name)


class ValidationError(Exception):
    """Exception to raise in a validation to signal its failure, with a message.

    Attribute `message`. Fully defined: client code can raise it and catch it."""

    def __init__(self, message=""):
        Exception.__init__(self, message)
        self.message = message

    def __str__(self):
        return self.message


class UserInfo(object):
    """User session context passed as `uinfo` to `Action.cb_action` and `Action.cb_abort`."""

    def __init__(self, username="", usid=0, context="system", actx_thandle=0, addr="127.0.0.1", prot=1):
        self.username = username
        self.usid = usid
        self.context = context
        self.actx_thandle = actx_thandle
        self.addr = addr
        self.prot = prot


class TransCtx(object):
    """Transaction context passed as `tctx` to service and validation callbacks."""

    def __init__(self, th=0, vm="", traceparent="", username="", usid=0, context="system"):
        self.th = th
        self.transaction = th
        self.vm = vm
        self.traceparent = traceparent
        self.username = username
        self.usid = usid
        self.context = context


def _yang_name(name):
    return name.replace("_", "-")


def _format_scalar(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


class ActionParams(object):
    """Container for action `input` or `output` parameters.

    Supports attribute access (with underscore-to-dash mapping), bracket access with raw YANG names,
    nested containers, scalar leaves, and leaf-lists (Python lists)."""

    def __init__(self, is_output=False):
        object.__setattr__(self, "_is_output", bool(is_output))
        object.__setattr__(self, "_values", {})
        object.__setattr__(self, "_leaf_lists", set())
        object.__setattr__(self, "_children", {})

    def _resolve_key(self, name):
        values = object.__getattribute__(self, "_values")
        children = object.__getattribute__(self, "_children")
        if name in values or name in children:
            return name
        dashed = _yang_name(name)
        if dashed in values or dashed in children:
            return dashed
        return dashed

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        key = self._resolve_key(name)
        values = object.__getattribute__(self, "_values")
        children = object.__getattribute__(self, "_children")
        if key in values:
            return values[key]
        if key in children:
            return children[key]
        if object.__getattribute__(self, "_is_output"):
            child = ActionParams(is_output=True)
            children[key] = child
            return child
        return None

    def __setattr__(self, name, value):
        if name.startswith("_"):
            object.__setattr__(self, name, value)
            return
        self._set_entry(_yang_name(name), value)

    def __getitem__(self, name):
        key = self._resolve_key(str(name))
        values = object.__getattribute__(self, "_values")
        children = object.__getattribute__(self, "_children")
        if key in values:
            return values[key]
        if key in children:
            return children[key]
        if object.__getattribute__(self, "_is_output"):
            child = ActionParams(is_output=True)
            children[key] = child
            return child
        return None

    def __setitem__(self, name, value):
        self._set_entry(str(name), value)

    def __contains__(self, name):
        key = self._resolve_key(str(name))
        values = object.__getattribute__(self, "_values")
        children = object.__getattribute__(self, "_children")
        return key in values or key in children

    def _set_entry(self, key, value):
        values = object.__getattribute__(self, "_values")
        children = object.__getattribute__(self, "_children")
        leaf_lists = object.__getattribute__(self, "_leaf_lists")
        children.pop(key, None)
        if isinstance(value, (list, tuple)):
            values[key] = list(value)
            leaf_lists.add(key)
        else:
            values[key] = value
            leaf_lists.discard(key)

    def _to_pairs(self, prefix=""):
        """Flattens assigned output values into `(path, value_or_list, is_leaf_list)` tuples."""
        result = []
        values = object.__getattribute__(self, "_values")
        leaf_lists = object.__getattribute__(self, "_leaf_lists")
        children = object.__getattribute__(self, "_children")
        for key, value in values.items():
            full = (prefix + "/" + key) if prefix else key
            if key in leaf_lists:
                result.append((full, [_format_scalar(v) for v in value], True))
            elif value is not None:
                result.append((full, _format_scalar(value), False))
        for key, child in children.items():
            full = (prefix + "/" + key) if prefix else key
            result.extend(child._to_pairs(full))
        return result

    def _to_proto(self, pb):
        """Serializes assigned output values into `pb.ActionParam` messages."""
        params = []
        for path, val, is_ll in self._to_pairs():
            if is_ll:
                params.append(pb.ActionParam(path=path, values=val, is_leaf_list=True))
            else:
                params.append(pb.ActionParam(path=path, value=val, is_leaf_list=False))
        return params

    @classmethod
    def from_proto(cls, items):
        """Rebuilds a nested `ActionParams` tree from protobuf `ActionParam` entries."""
        root = cls(is_output=False)
        for item in items:
            parts = [p for p in str(item.path).split("/") if p]
            if not parts:
                continue
            current = root
            for part in parts[:-1]:
                children = object.__getattribute__(current, "_children")
                if part not in children:
                    children[part] = cls(is_output=False)
                current = children[part]
            leaf = parts[-1]
            if item.is_leaf_list:
                current._set_entry(leaf, list(item.values))
            else:
                current._set_entry(leaf, item.value)
        return root


def _accepts_six_args(fn):
    """Returns True if `cb_action` accepts the 6-arg form `(self, uinfo, name, kp, input, output, trans)`."""
    try:
        sig = _inspect.signature(fn)
    except (TypeError, ValueError):
        return True
    positional = 0
    for param in sig.parameters.values():
        if param.kind == _inspect.Parameter.VAR_POSITIONAL:
            return True
        if param.kind in (_inspect.Parameter.POSITIONAL_ONLY, _inspect.Parameter.POSITIONAL_OR_KEYWORD):
            positional += 1
    # Unbound method includes `self` (6 args -> 7 params, 5 args -> 6 params).
    # Bound method excludes `self` (6 args -> 6 params, 5 args -> 5 params).
    if _inspect.ismethod(fn):
        return positional >= 6
    return positional >= 7


class Action(object):
    """Base class of an action callback (`ncs.dp.Action`)."""

    def __init__(self, daemon=None, actionpoint=None, log=None, init_args=None):
        self.daemon = daemon
        self.actionpoint = actionpoint
        self._init_args = init_args
        if log is not None:
            from ncs.log import Log
            self.log = log if isinstance(log, Log) else Log(log)
        else:
            self.log = None

    @staticmethod
    def action(fn):
        """Decorator for `cb_action(self, uinfo, name, kp, input, output, trans)` (also supports 5-arg legacy form)."""
        setattr(fn, "_ncs_action", "action")
        return fn

    @staticmethod
    def rpc(fn):
        """Decorator for `cb_action` on a YANG RPC `(self, uinfo, name, input, output)`."""
        setattr(fn, "_ncs_action", "rpc")
        return fn

    def _dispatch_action(self, uinfo, name, kp, inp, out, trans=None):
        """Dispatches to the decorated action callback, supporting 6-arg and legacy 5-arg signatures."""
        callback = None
        kind = None
        for attr_name in dir(type(self)):
            raw = getattr(type(self), attr_name, None)
            tag = getattr(raw, "_ncs_action", None)
            if tag in ("action", "rpc"):
                callback = getattr(self, attr_name)
                kind = tag
                break
        if callback is None:
            callback = getattr(self, "cb_action", None)
            kind = "action"
        if callback is None:
            raise NotImplementedError("cb_action missing for %s" % self.actionpoint)
        if kind == "rpc":
            return callback(uinfo, name, inp, out)
        if _accepts_six_args(callback):
            return callback(uinfo, name, kp, inp, out, trans)
        return callback(uinfo, name, kp, inp, out)

    def cb_init(self, uinfo):
        """Called before invoking the action; overridable."""

    def cb_abort(self, uinfo):
        """Called when the action is aborted (e.g., on timeout); overridable."""

    def init(self, init_args):
        """Receive the registration arguments; overridable."""

    def start(self):
        """Start of the action; overridable."""

    def stop(self):
        """Stop of the action; overridable."""


class ValidationPoint(object):
    """Base class of a validation point (`ncs.dp.ValidationPoint`)."""

    def __init__(self, daemon=None, validationpoint=None, log=None, init_args=None):
        self.daemon = daemon
        self.validationpoint = validationpoint
        self._init_args = init_args
        if log is not None:
            from ncs.log import Log
            self.log = log if isinstance(log, Log) else Log(log)
        else:
            self.log = None

    @staticmethod
    def validate(fn):
        """Decorator of `cb_validate(self, tctx, keypath, value, validationpoint)`."""
        setattr(fn, "_ncs_validate", "validate")
        return fn

    @staticmethod
    def validate_with_trans(fn):
        """Decorator of `cb_validate(self, tctx, root, kp, value, validationpoint)`."""
        setattr(fn, "_ncs_validate", "validate_with_trans")
        return fn

    def _dispatch_validate(self, tctx, keypath, value, validationpoint, root=None):
        """Dispatches to the decorated validation callback and normalizes return status."""
        callback = None
        kind = None
        for attr_name in dir(type(self)):
            raw = getattr(type(self), attr_name, None)
            tag = getattr(raw, "_ncs_validate", None)
            if tag in ("validate", "validate_with_trans"):
                callback = getattr(self, attr_name)
                kind = tag
                break
        if callback is None:
            callback = getattr(self, "cb_validate", None)
            kind = "validate"
        if callback is None:
            raise NotImplementedError("cb_validate missing for %s" % validationpoint)
        if kind == "validate_with_trans":
            res = callback(tctx, root, keypath, value, validationpoint)
        else:
            res = callback(tctx, keypath, value, validationpoint)
        if res is None:
            return CONFD_OK
        return int(res)

    def init(self, init_args):
        """Receive the registration arguments; overridable."""

    def start(self):
        """Start of the validation point; overridable."""

    def stop(self):
        """Stop of the validation point; overridable."""


class TransactionCallback(object):
    """Default transaction callbacks of a daemon.

    Status: skeleton. Requirement: NSO-PYAPI-DP-03. See sheet `ncs.dp`, class `TransactionCallback`."""

    def __init__(self, state=None):
        raise _unsupported("ncs.dp.TransactionCallback")

    def cb_init(self, tctx):
        """Associate a worker socket with the transaction."""
        raise _unsupported("ncs.dp.TransactionCallback.cb_init")

    def cb_finish(self, tctx):
        """Release the worker socket."""
        raise _unsupported("ncs.dp.TransactionCallback.cb_finish")


class TransValidateCallback(object):
    """Default transaction validation callbacks of a daemon.

    Status: skeleton. Requirement: NSO-PYAPI-DP-03. See sheet `ncs.dp`, class `TransValidateCallback`."""

    def __init__(self, state=None):
        raise _unsupported("ncs.dp.TransValidateCallback")

    def cb_init(self, tctx):
        """Allocate a worker thread and sockets."""
        raise _unsupported("ncs.dp.TransValidateCallback.cb_init")

    def cb_stop(self, tctx):
        """Return the resources to the group."""
        raise _unsupported("ncs.dp.TransValidateCallback.cb_stop")


class Daemon(_threading.Thread):
    """Connection of a data provider to the server (thread).

    Status: skeleton. Requirement: NSO-PYAPI-DP-01, NSO-PYAPI-DP-02. See sheet `ncs.dp`, class `Daemon`."""

    def __init__(self, name=None, log=None, ip="127.0.0.1", port=None, path="/tmp/nso/nso-ipc", state_mgr=None):
        raise _unsupported("ncs.dp.Daemon")

    def start(self):
        """Start the daemon."""
        raise _unsupported("ncs.dp.Daemon.start")

    def run(self):
        """Body of the daemon thread."""
        raise _unsupported("ncs.dp.Daemon.run")

    def finish(self):
        """Stop the daemon thread."""
        raise _unsupported("ncs.dp.Daemon.finish")

    def register_trans_cb(self, trans_cb_cls=TransactionCallback):
        """Register a class of transaction callbacks."""
        raise _unsupported("ncs.dp.Daemon.register_trans_cb")

    def register_trans_validate_cb(self, trans_validate_cb_cls=TransValidateCallback):
        """Register a transaction validation callback class."""
        raise _unsupported("ncs.dp.Daemon.register_trans_validate_cb")

    def load_schemas(self):
        """Load the schemas."""
        raise _unsupported("ncs.dp.Daemon.load_schemas")


class StateManager(object):
    """Daemon state manager (automatic restart).

    Status: stub. Exigence : NSO-PYAPI-DP-01. See entry `ncs.dp`, class `StateManager`."""

    def __init__(self, log=None):
        raise _unsupported("ncs.dp.StateManager")


def take_worker_socket(state, name, key=None):
    """Take a worker socket."""
    raise _unsupported("ncs.dp.take_worker_socket")


def return_worker_socket(state, key):
    """Return a worker socket."""
    raise _unsupported("ncs.dp.return_worker_socket")
