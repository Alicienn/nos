"""Data providers, actions and validations: FINAL skeleton (no code WP touches it).

Reproduces the public names of `ncs.dp` so that `import ncs.dp` succeeds (a client package
often imports it at the top of the file; BRIEF-JUR-4, text written by the project). Any
use raises `NotImplementedError` with a message ending with `not supported by
NOS`. Seuls les decorateurs de classe (`Action.action`, `Action.rpc`,
`ValidationPoint.validate`, `ValidationPoint.validate_with_trans`) return the function as is: the client module can be imported, and the
failure occurs at registration or at construction.

Status: skeleton. Requirement: NSO-PYAPI-DP-01 to NSO-PYAPI-DP-04, NSO-PYAPI-ACTION-01 to NSO-PYAPI-ACTION-04."""

import threading as _threading

__all__ = [
    "Action",
    "Daemon",
    "TransValidateCallback",
    "TransactionCallback",
    "ValidationError",
    "ValidationPoint",
]


def _unsupported(name):
    return NotImplementedError("%s : non pris en charge par NOS" % name)


class ValidationError(Exception):
    """Exception to raise in a validation to signal its failure, with a message.

    Attribute `message`. Fully defined: client code can raise it and catch it.

    Status: skeleton (complete class). Requirement: NSO-PYAPI-DP-04. See sheet `ncs.dp`, class `ValidationError`."""

    def __init__(self, message=""):
        Exception.__init__(self, message)
        self.message = message

    def __str__(self):
        return self.message


class Action(object):
    """Base class of an action.

    Status: skeleton. Requirement: NSO-PYAPI-ACTION-01, NSO-PYAPI-ACTION-04. See sheet `ncs.dp`, class `Action`."""

    def __init__(self, daemon=None, actionpoint=None, log=None, init_args=None):
        raise _unsupported("ncs.dp.Action")

    @staticmethod
    def action(fn):
        """Decorator of `cb_action` (documented signature: self, uinfo, name, kp, input, output, trans): returns `fn` unchanged.

        Status: skeleton. Requirement: NSO-PYAPI-ACTION-02. See sheet `ncs.dp`, method `Action.action`."""
        return fn

    @staticmethod
    def rpc(fn):
        """Decorator of `cb_action` for an RPC (self, uinfo, name, input, output): returns `fn` unchanged.

        Status: skeleton. Requirement: NSO-PYAPI-ACTION-03. See sheet `ncs.dp`, method `Action.rpc`."""
        return fn

    def cb_init(self, uinfo):
        """Associate a worker socket with the action.

        Status: skeleton. Requirement: NSO-PYAPI-ACTION-04. See sheet `ncs.dp`, method `Action.cb_init`."""
        raise _unsupported("ncs.dp.Action.cb_init")

    def init(self, init_args):
        """Receive the registration arguments.

        Status: skeleton. Requirement: NSO-PYAPI-ACTION-04. See sheet `ncs.dp`, method `Action.init`."""
        raise _unsupported("ncs.dp.Action.init")

    def start(self):
        """Start of the action.

        Status: skeleton. Requirement: NSO-PYAPI-ACTION-04. See sheet `ncs.dp`, method `Action.start`."""
        raise _unsupported("ncs.dp.Action.start")

    def stop(self):
        """Stop of the action.

        Status: skeleton. Requirement: NSO-PYAPI-ACTION-04. See sheet `ncs.dp`, method `Action.stop`."""
        raise _unsupported("ncs.dp.Action.stop")


class ValidationPoint(object):
    """Base class of a validation point.

    Status: skeleton. Requirement: NSO-PYAPI-DP-04. See sheet `ncs.dp`, class `ValidationPoint`."""

    def __init__(self, daemon=None, validationpoint=None, log=None, init_args=None):
        raise _unsupported("ncs.dp.ValidationPoint")

    @staticmethod
    def validate(fn):
        """Decorator of `cb_validate(self, tctx, keypath, value, validationpoint)`: returns `fn` unchanged.

        Status: skeleton. Requirement: NSO-PYAPI-DP-04. See sheet `ncs.dp`, method `ValidationPoint.validate`."""
        return fn

    @staticmethod
    def validate_with_trans(fn):
        """Decorator of `cb_validate(self, tctx, root, kp, value, validationpoint)`: returns `fn` unchanged.

        Status: skeleton. Requirement: NSO-PYAPI-DP-04. See sheet `ncs.dp`, method `ValidationPoint.validate_with_trans`."""
        return fn

    def init(self, init_args):
        """Receive the registration arguments.

        Status: skeleton. Requirement: NSO-PYAPI-DP-04. See sheet `ncs.dp`, method `ValidationPoint.init`."""
        raise _unsupported("ncs.dp.ValidationPoint.init")

    def start(self):
        """Start of the validation point.

        Status: skeleton. Requirement: NSO-PYAPI-DP-04. See sheet `ncs.dp`, method `ValidationPoint.start`."""
        raise _unsupported("ncs.dp.ValidationPoint.start")

    def stop(self):
        """Stop of the validation point.

        Status: skeleton. Requirement: NSO-PYAPI-DP-04. See sheet `ncs.dp`, method `ValidationPoint.stop`."""
        raise _unsupported("ncs.dp.ValidationPoint.stop")


class TransactionCallback(object):
    """Default transaction callbacks of a daemon.

    Status: skeleton. Requirement: NSO-PYAPI-DP-03. See sheet `ncs.dp`, class `TransactionCallback`."""

    def __init__(self, state=None):
        raise _unsupported("ncs.dp.TransactionCallback")

    def cb_init(self, tctx):
        """Associate a worker socket with the transaction.

        Status: skeleton. Requirement: NSO-PYAPI-DP-03. See sheet `ncs.dp`, method `TransactionCallback.cb_init`."""
        raise _unsupported("ncs.dp.TransactionCallback.cb_init")

    def cb_finish(self, tctx):
        """Release the worker socket.

        Status: skeleton. Requirement: NSO-PYAPI-DP-03. See sheet `ncs.dp`, method `TransactionCallback.cb_finish`."""
        raise _unsupported("ncs.dp.TransactionCallback.cb_finish")


class TransValidateCallback(object):
    """Default transaction validation callbacks of a daemon.

    Status: skeleton. Requirement: NSO-PYAPI-DP-03. See sheet `ncs.dp`, class `TransValidateCallback`."""

    def __init__(self, state=None):
        raise _unsupported("ncs.dp.TransValidateCallback")

    def cb_init(self, tctx):
        """Allocate a worker thread and sockets.

        Status: skeleton. Requirement: NSO-PYAPI-DP-03. See sheet `ncs.dp`, method `TransValidateCallback.cb_init`."""
        raise _unsupported("ncs.dp.TransValidateCallback.cb_init")

    def cb_stop(self, tctx):
        """Return the resources to the group.

        Status: skeleton. Requirement: NSO-PYAPI-DP-03. See sheet `ncs.dp`, method `TransValidateCallback.cb_stop`."""
        raise _unsupported("ncs.dp.TransValidateCallback.cb_stop")


class Daemon(_threading.Thread):
    """Connection of a data provider to the server (thread).

    Status: skeleton. Requirement: NSO-PYAPI-DP-01, NSO-PYAPI-DP-02. See sheet `ncs.dp`, class `Daemon`."""

    def __init__(self, name=None, log=None, ip="127.0.0.1", port=None, path="/tmp/nso/nso-ipc", state_mgr=None):
        raise _unsupported("ncs.dp.Daemon")

    def start(self):
        """Start the daemon.

        Status: skeleton. Requirement: NSO-PYAPI-DP-01. See sheet `ncs.dp`, method `Daemon.start`."""
        raise _unsupported("ncs.dp.Daemon.start")

    def run(self):
        """Body of the daemon thread.

        Status: skeleton. Requirement: NSO-PYAPI-DP-01. See sheet `ncs.dp`, method `Daemon.run`."""
        raise _unsupported("ncs.dp.Daemon.run")

    def finish(self):
        """Stop the daemon thread.

        Status: skeleton. Requirement: NSO-PYAPI-DP-01. See sheet `ncs.dp`, method `Daemon.finish`."""
        raise _unsupported("ncs.dp.Daemon.finish")

    def register_trans_cb(self, trans_cb_cls=TransactionCallback):
        """Register a class of transaction callbacks.

        Status: skeleton. Requirement: NSO-PYAPI-DP-02. See sheet `ncs.dp`, method `Daemon.register_trans_cb`."""
        raise _unsupported("ncs.dp.Daemon.register_trans_cb")

    def register_trans_validate_cb(self, trans_validate_cb_cls=TransValidateCallback):
        """Register a transaction validation callback class.

        Status: stub. Exigence : NSO-PYAPI-DP-02. See entry `ncs.dp`, method `Daemon.register_trans_validate_cb`."""
        raise _unsupported("ncs.dp.Daemon.register_trans_validate_cb")

    def load_schemas(self):
        """Load the schemas.

        Status: stub. Exigence : NSO-PYAPI-DP-01. See entry `ncs.dp`, method `Daemon.load_schemas`."""
        raise _unsupported("ncs.dp.Daemon.load_schemas")


class StateManager(object):
    """Daemon state manager (automatic restart).

    Status: stub. Exigence : NSO-PYAPI-DP-01. See entry `ncs.dp`, class `StateManager`."""

    def __init__(self, log=None):
        raise _unsupported("ncs.dp.StateManager")


def take_worker_socket(state, name, key=None):
    """Take a worker socket.

    Status: stub. Exigence : NSO-PYAPI-DP-03. See entry `ncs.dp`, function `take_worker_socket`."""
    raise _unsupported("ncs.dp.take_worker_socket")


def return_worker_socket(state, key):
    """Return a worker socket.

    Status: stub. Exigence : NSO-PYAPI-DP-03. See entry `ncs.dp`, function `return_worker_socket`."""
    raise _unsupported("ncs.dp.return_worker_socket")
