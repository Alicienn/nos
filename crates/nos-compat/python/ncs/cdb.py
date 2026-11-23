"""CDB change subscriptions: FINAL skeleton (no code WP touches it).

Reproduces the public names of `ncs.cdb` so that `import ncs.cdb` succeeds (BRIEF-JUR-4, text
written by the project). Any construction or use raises `NotImplementedError` with a
message ending with `non pris en charge par NOS`. Subscribers are threads:
the base class is `threading.Thread`, which lets a client module define
subclasses at import.

Status: skeleton. Requirement: NSO-PYAPI-CDB-01, NSO-PYAPI-CDB-02, NSO-PYAPI-CDB-03."""

import threading as _threading

__all__ = [
    "OperSubscriber",
    "Subscriber",
    "TwoPhaseSubscriber",
    "connect",
    "end_session",
    "start_session",
]


def _unsupported(name):
    return NotImplementedError("%s : non pris en charge par NOS" % name)


def connect(*args, **kwargs):
    """Stub for `ncs.cdb.connect`."""
    raise _unsupported("ncs.cdb.connect")


def start_session(*args, **kwargs):
    """Stub for `ncs.cdb.start_session`."""
    raise _unsupported("ncs.cdb.start_session")


def end_session(*args, **kwargs):
    """Stub for `ncs.cdb.end_session`."""
    raise _unsupported("ncs.cdb.end_session")



class Subscriber(_threading.Thread):
    """Subscriber to configuration changes.

    Status: skeleton. Requirement: NSO-PYAPI-CDB-01. See sheet `ncs.cdb`, class `Subscriber`."""

    def __init__(self, app=None, log=None, host="127.0.0.1", port=None, subtype=1, name="", path="/tmp/nso/nso-ipc"):
        raise _unsupported("ncs.cdb.Subscriber")

    def init(self):
        """Initialize the subscriber.

        Status: skeleton. Requirement: NSO-PYAPI-CDB-01. See sheet `ncs.cdb`, method `Subscriber.init`."""
        raise _unsupported("ncs.cdb.Subscriber.init")

    def register(self, path, iterate_object=None, iter_flags=1, priority=0, flags=0, subtype=None):
        """Register a subscription point.

        Status: skeleton. Requirement: NSO-PYAPI-CDB-01. See sheet `ncs.cdb`, method `Subscriber.register`."""
        raise _unsupported("ncs.cdb.Subscriber.register")

    def run(self):
        """Body of the subscriber thread.

        Status: skeleton. Requirement: NSO-PYAPI-CDB-01. See sheet `ncs.cdb`, method `Subscriber.run`."""
        raise _unsupported("ncs.cdb.Subscriber.run")

    def start(self):
        """Start the subscriber.

        Status: skeleton. Requirement: NSO-PYAPI-CDB-01. See sheet `ncs.cdb`, method `Subscriber.start`."""
        raise _unsupported("ncs.cdb.Subscriber.start")

    def stop(self):
        """Stop the subscriber.

        Status: skeleton. Requirement: NSO-PYAPI-CDB-01. See sheet `ncs.cdb`, method `Subscriber.stop`."""
        raise _unsupported("ncs.cdb.Subscriber.stop")



class OperSubscriber(_threading.Thread):
    """Subscriber to operational data.

    Status: skeleton. Requirement: NSO-PYAPI-CDB-03. See sheet `ncs.cdb`, class `OperSubscriber`."""

    def __init__(self, app=None, log=None, host="127.0.0.1", port=None, path="/tmp/nso/nso-ipc"):
        raise _unsupported("ncs.cdb.OperSubscriber")

    def init(self):
        """Initialize the subscriber.

        Status: skeleton. Requirement: NSO-PYAPI-CDB-01. See sheet `ncs.cdb`, method `OperSubscriber.init`."""
        raise _unsupported("ncs.cdb.OperSubscriber.init")

    def register(self, path, iterate_object=None, iter_flags=1, priority=0, flags=0, subtype=None):
        """Register a subscription point.

        Status: skeleton. Requirement: NSO-PYAPI-CDB-01. See sheet `ncs.cdb`, method `OperSubscriber.register`."""
        raise _unsupported("ncs.cdb.OperSubscriber.register")

    def run(self):
        """Body of the subscriber thread.

        Status: skeleton. Requirement: NSO-PYAPI-CDB-01. See sheet `ncs.cdb`, method `OperSubscriber.run`."""
        raise _unsupported("ncs.cdb.OperSubscriber.run")

    def start(self):
        """Start the subscriber.

        Status: skeleton. Requirement: NSO-PYAPI-CDB-01. See sheet `ncs.cdb`, method `OperSubscriber.start`."""
        raise _unsupported("ncs.cdb.OperSubscriber.start")

    def stop(self):
        """Stop the subscriber.

        Status: skeleton. Requirement: NSO-PYAPI-CDB-01. See sheet `ncs.cdb`, method `OperSubscriber.stop`."""
        raise _unsupported("ncs.cdb.OperSubscriber.stop")



class TwoPhaseSubscriber(_threading.Thread):
    """Two-phase subscriber.

    Status: skeleton. Requirement: NSO-PYAPI-CDB-03. See sheet `ncs.cdb`, class `TwoPhaseSubscriber`."""

    def __init__(self, name=None, app=None, log=None, host="127.0.0.1", port=None, path="/tmp/nso/nso-ipc"):
        raise _unsupported("ncs.cdb.TwoPhaseSubscriber")

    def init(self):
        """Initialize the subscriber.

        Status: skeleton. Requirement: NSO-PYAPI-CDB-01. See sheet `ncs.cdb`, method `TwoPhaseSubscriber.init`."""
        raise _unsupported("ncs.cdb.TwoPhaseSubscriber.init")

    def register(self, path, iterate_object=None, iter_flags=1, priority=0, flags=0, subtype=None):
        """Register a subscription point.

        Status: skeleton. Requirement: NSO-PYAPI-CDB-01. See sheet `ncs.cdb`, method `TwoPhaseSubscriber.register`."""
        raise _unsupported("ncs.cdb.TwoPhaseSubscriber.register")

    def run(self):
        """Body of the subscriber thread.

        Status: skeleton. Requirement: NSO-PYAPI-CDB-01. See sheet `ncs.cdb`, method `TwoPhaseSubscriber.run`."""
        raise _unsupported("ncs.cdb.TwoPhaseSubscriber.run")

    def start(self):
        """Start the subscriber.

        Status: skeleton. Requirement: NSO-PYAPI-CDB-01. See sheet `ncs.cdb`, method `TwoPhaseSubscriber.start`."""
        raise _unsupported("ncs.cdb.TwoPhaseSubscriber.start")

    def stop(self):
        """Stop the subscriber.

        Status: skeleton. Requirement: NSO-PYAPI-CDB-01. See sheet `ncs.cdb`, method `TwoPhaseSubscriber.stop`."""
        raise _unsupported("ncs.cdb.TwoPhaseSubscriber.stop")
