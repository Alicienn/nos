"""High-level experimental helpers: importable stubs with explicit unsupported messages.

Allows packages that import `ncs.experimental` at module load time to start cleanly; using
any stub raises `NotImplementedError` naming the API."""

from ncs import _pont

__all__ = [
    "Action",
    "DataCallbacks",
    "Query",
    "Subscriber",
]


class DataCallbacks(object):
    """Stub for `ncs.experimental.DataCallbacks`."""

    def __init__(self, *args, **kwargs):
        raise _pont.unsupported("ncs.experimental.DataCallbacks")

    def register(self, *args, **kwargs):
        raise _pont.unsupported("ncs.experimental.DataCallbacks.register")


class Query(object):
    """Stub for `ncs.experimental.Query`."""

    def __init__(self, *args, **kwargs):
        raise _pont.unsupported("ncs.experimental.Query")

    def __enter__(self):
        raise _pont.unsupported("ncs.experimental.Query")

    def __exit__(self, exc_type, exc_value, traceback):
        return False


class Subscriber(object):
    """Stub for `ncs.experimental.Subscriber`."""

    def __init__(self, *args, **kwargs):
        raise _pont.unsupported("ncs.experimental.Subscriber")


class Action(object):
    """Stub for `ncs.experimental.Action`."""

    def __init__(self, *args, **kwargs):
        raise _pont.unsupported("ncs.experimental.Action")
