"""CDB subscribers for configuration and operational changes."""

import queue as _queue
import threading as _threading

import ncs as _ncs

__all__ = ["OperSubscriber", "Subscriber", "TwoPhaseSubscriber", "connect", "end_session", "start_session"]


def _unsupported(name):
    return NotImplementedError("%s : non pris en charge par NOS" % name)


def connect(*args, **kwargs):
    raise _unsupported("ncs.cdb.connect")


def start_session(*args, **kwargs):
    raise _unsupported("ncs.cdb.start_session")


def end_session(*args, **kwargs):
    raise _unsupported("ncs.cdb.end_session")


class Subscriber(_threading.Thread):
    """Collect matching commit changes and process them in the subscriber thread."""

    def __init__(self, app=None, log=None, host="127.0.0.1", port=None, subtype=1, name="", path=None):
        super().__init__(name=name or self.__class__.__name__, daemon=True)
        self.app = app
        self.log = log or getattr(app, "log", None)
        self.subtype = subtype
        self._registrations = []
        self._queue = _queue.Queue()
        self._stopping = _threading.Event()
        self.th = 0

    def init(self):
        """Hook for subscriber-specific initialization."""

    def register(self, path, iter_obj=None, iter_flags=1, priority=0, flags=0, subtype=None):
        if not isinstance(path, str) or not path.startswith("/"):
            raise ValueError("subscriber path must be an absolute XPath")
        handler = self if iter_obj is None else iter_obj
        if not callable(getattr(handler, "iterate", None)):
            raise TypeError("subscriber iterator must define iterate()")
        registration = {
            "path": path.rstrip("/") or "/", "handler": handler,
            "iter_flags": iter_flags, "priority": int(priority), "flags": flags,
            "subtype": self.subtype if subtype is None else subtype,
        }
        self._registrations.append(registration)
        if self.app is not None:
            self.app._register_cdb_subscriber(self, registration)
        return len(self._registrations)

    def run(self):
        try:
            self.init()
        except BaseException as exc:
            self._log_error("CDB subscriber init failed", exc)
            return
        while not self._stopping.is_set():
            item = self._queue.get()
            if item is None:
                return
            changes, completed, transaction = item
            self.th = transaction
            from ncs import _pont
            _pont.set_transaction(transaction)
            try:
                self._process(changes)
            except BaseException as exc:
                self._log_error("CDB subscriber failed", exc)
            finally:
                _pont.set_transaction(0)
                self.th = 0
                completed.set()

    def _dispatch(self, changes, transaction=0, timeout=30):
        """Queue a committed change batch and wait until this subscriber has finished."""
        if not self._stopping.is_set():
            completed = _threading.Event()
            self._queue.put((tuple(changes), completed, transaction))
            if not completed.wait(timeout):
                self._log_error("CDB subscriber timed out", TimeoutError("subscriber callback timeout"))

    def _process(self, changes):
        handlers = []
        for registration in self._registrations:
            handler = registration["handler"]
            if handler not in handlers:
                handlers.append(handler)
        states = {}
        active = set()
        for handler in handlers:
            try:
                should = getattr(handler, "should_iterate", None)
                if should is not None and not should():
                    continue
                pre = getattr(handler, "pre_iterate", None)
                states[handler] = pre() if pre is not None else None
                active.add(handler)
            except BaseException as exc:
                self._log_error("CDB subscriber pre_iterate failed", exc)

        stopped = set()
        failed = set()
        for registration in sorted(self._registrations, key=lambda item: item["priority"]):
            handler = registration["handler"]
            if handler not in active or handler in stopped:
                continue
            skipped_subtrees = []
            for change in changes:
                kp, op, oldv, newv = change
                if not _path_matches(registration["path"], kp) or any(
                    _path_matches(parent, kp) for parent in skipped_subtrees
                ):
                    continue
                try:
                    result = handler.iterate(kp, op, oldv, newv, states[handler])
                except BaseException as exc:
                    self._log_error("CDB subscriber iterate failed", exc)
                    stopped.add(handler)
                    failed.add(handler)
                    break
                if result == _ncs.ITER_STOP:
                    stopped.add(handler)
                    break
                if result == _ncs.ITER_CONTINUE:
                    skipped_subtrees.append(kp)

        for handler in handlers:
            if handler not in active or handler in failed:
                continue
            try:
                should_post = getattr(handler, "should_post_iterate", None)
                if should_post is None or should_post(states[handler]):
                    post = getattr(handler, "post_iterate", None)
                    if post is not None:
                        post(states[handler])
            except BaseException as exc:
                self._log_error("CDB subscriber post_iterate failed", exc)

    def _log_error(self, message, exc):
        logger = self.log
        if logger is not None:
            try:
                logger.error("%s: %s" % (message, exc))
            except BaseException:
                pass

    def stop(self):
        self._stopping.set()
        self._queue.put(None)


class OperSubscriber(Subscriber):
    """Subscriber for operational data (`config false`) changes."""

    def __init__(self, app=None, log=None, host="127.0.0.1", port=None, path=None):
        super().__init__(app=app, log=log, host=host, port=port, subtype=4, path=path)


class TwoPhaseSubscriber(Subscriber):
    """Compatibility name for two-phase CDB subscribers."""

    def __init__(self, name=None, app=None, log=None, host="127.0.0.1", port=None, path=None):
        super().__init__(app=app, log=log, host=host, port=port, name=name or "", path=path)


def _normalize_cdb_prefix(prefix):
    if not prefix:
        return None
    if prefix in ("ncs", "tailf-ncs"):
        return "ncs"
    return prefix


def _parse_cdb_steps(path):
    from ncs.maagic import _PREDICATE, _SEGMENT, _parse_brace_keys, _split_path_segments, _unescape_double_quoted

    raw = str(path).strip()
    if not raw or raw == "/":
        return []
    steps = []
    for seg in _split_path_segments(raw):
        match = _SEGMENT.match(seg)
        if not match:
            steps.append((None, seg, None))
            continue
        name, key_text = match.groups()
        if ":" in name:
            pref, local = name.split(":", 1)
            norm_pref = _normalize_cdb_prefix(pref)
        else:
            norm_pref, local = None, name
        keys = None
        if key_text is not None:
            if key_text.startswith("{"):
                keys = _parse_brace_keys(key_text[1:-1])
            else:
                vals = []
                for m in _PREDICATE.finditer(key_text):
                    vals.append(
                        m.group(2) if m.group(2) is not None else _unescape_double_quoted(m.group(3) or "")
                    )
                keys = tuple(vals)
        steps.append((norm_pref, local, keys))
    return steps


def _path_matches(subscription, changed):
    sub_steps = _parse_cdb_steps(subscription)
    if not sub_steps:
        return str(changed).startswith("/")
    chg_steps = _parse_cdb_steps(changed)
    if len(sub_steps) > len(chg_steps):
        return False
    for (s_pref, s_local, s_keys), (c_pref, c_local, c_keys) in zip(sub_steps, chg_steps):
        if s_local != c_local:
            return False
        if s_pref is not None and c_pref is not None and s_pref != c_pref:
            return False
        if s_keys is not None and s_keys != c_keys:
            return False
    return True
