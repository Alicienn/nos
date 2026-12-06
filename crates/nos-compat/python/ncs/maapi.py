"""High-level interface to open sessions and transactions on the server.

Reproduces the public names of `ncs.maapi` for compatibility with NSO packages
(BRIEF-JUR-4); all text is written by the project. Here, a connection is not a socket
to a daemon: it is a gRPC call to the bridge (address in `NOS_PONT_ADRESSE`). The
parameters `ip`, `port` and `path` are accepted and ignored.

Contract of WP602; bodies written by WP613. Names marked `squelette` raise
`NotImplementedError` with a message ending in `non pris en charge par NOS`."""

from ncs import _pont
from ncs import error as _error
from ncs._proto import pont_python_pb2 as _problem


def _build(type_message, **fields):
    """Builds a protobuf request without exposing the details to the methods."""
    return getattr(_problem, type_message)(**fields)


def _rpc(rpc_name, type_message, transaction=0, **fields):
    """Sends an RPC with the context of the given transaction."""
    client = _pont.client()
    fields["context"] = client.context() if transaction == 0 else client.context(transaction)
    return client.call(rpc_name, _build(type_message, **fields))


def _value_text(value):
    """Read value comparable to a string, keeping the canonical text."""
    class Valeur(str):
        def as_pyval(self):
            """Returns the canonical text of the value."""
            return str(self)
    return Valeur(value)

__all__ = [
    "ConflictError",
    "CommitParams",
    "Key",
    "Maapi",
    "Session",
    "Transaction",
    "connect",
    "retry_on_conflict",
    "single_read_trans",
    "single_write_trans",
]

# Interface constants (interoperability facts). Outside `__all__`: they do not count among the
# valid public names, but a client package can read them (`ncs.maapi.MOVE_FIRST`).
LOAD_SCHEMAS_LOAD = True
LOAD_SCHEMAS_SKIP = False
LOAD_SCHEMAS_RELOAD = 2

FLAG_HINT_BULK = 1
FLAG_NO_DEFAULTS = 2
FLAG_CONFIG_ONLY = 4
FLAG_HIDE_INACTIVE = 8
FLAG_NO_CONFIG_CACHE = 16
FLAG_CONFIG_CACHE_ONLY = 32
FLAG_DELAYED_WHEN = 64
FLAG_HIDE_ALL_HIDEGROUPS = 256
FLAG_SKIP_SUBSCRIBERS = 512

MOVE_FIRST = 1
MOVE_BEFORE = 2
MOVE_AFTER = 3
MOVE_LAST = 4


class ConflictError(_error.Error):
    """Raised when the server refuses a transaction because of a conflict with another one.

    Derives from `ncs.error.Error` with `confd_errno = ERR_TRANSACTION_CONFLICT` (70).

    Status: J6 (WP602, complete). Exigence : NSO-PYAPI-MAAPI-06. See entry `ncs.maapi`, function `retry_on_conflict`."""

    def __init__(self, message="conflit de transaction", path=None):
        _error.Error.__init__(
            self,
            message,
            confd_errno=_error.ERR_TRANSACTION_CONFLICT,
            path=path,
            code=2,
        )


def _single_trans(writing, user, context, groups, db, ip, port, path, src_ip, src_port, proto, vendor, product, version, client_id, load_schemas, flags):
    maapi = Maapi(ip=ip, port=port, path=path, load_schemas=load_schemas)
    try:
        maapi.start_user_session(user, context, groups, src_ip, src_port, proto, vendor, product, version, client_id, path)
        transaction = maapi.start_write_trans(db=db, flags=flags, vendor=vendor, product=product, version=version, client_id=client_id) if writing else maapi.start_read_trans(db=db, flags=flags, vendor=vendor, product=product, version=version, client_id=client_id)
        return _TransactionContext(maapi, transaction)
    except BaseException:
        maapi.close()
        raise


class _TransactionContext(object):
    """Nested context manager that always closes the transaction, then the session."""
    def __init__(self, maapi, transaction):
        self.maapi, self.transaction = maapi, transaction
    def __enter__(self):
        return self.transaction
    def __exit__(self, exc_type, exc_value, traceback):
        try:
            self.transaction.__exit__(exc_type, exc_value, traceback)
        finally:
            self.maapi.close()
        return False


def connect(ip="127.0.0.1", port=None, path="/tmp/nso/nso-ipc"):
    """Opens the connection to the bridge and returns an opaque connection object.

    The three parameters are accepted for compatibility and have no effect: the address
    comes from `NOS_PONT_ADRESSE`. The returned object is accepted by `Maapi(msock=...)`.

    Status: J6 (WP613). Exigence : NSO-PYAPI-MAAPI-01. See entry `ncs.maapi`, function `connect`."""
    return _pont.client()


def retry_on_conflict(retries=10, log=None):
    """Decorator: re-runs the decorated function if it fails on a transaction conflict.

    The function must open its own transaction on each call. After `retries` retries, the last `ConflictError` is raised; any other exception is raised immediately. `log`, if provided, receives one line per conflict.

    Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-06. See sheet `ncs.maapi`, function `retry_on_conflict`."""
    def decorateur(function):
        def envelope(*args, **kwargs):
            attempts = 0
            while True:
                try:
                    return function(*args, **kwargs)
                except ConflictError as error:
                    if attempts >= retries:
                        raise
                    attempts += 1
                    if log is not None:
                        log("conflit de transaction, nouvelle tentative %d" % attempts)
        envelope.__name__ = getattr(function, "__name__", "envelope")
        envelope.__doc__ = getattr(function, "__doc__", None)
        return envelope
    return decorateur


def single_read_trans(user, context, groups=[], db=2, ip="127.0.0.1", port=None, path="/tmp/nso/nso-ipc", src_ip="127.0.0.1", src_port=0, proto=1, vendor=None, product=None, version=None, client_id=None, load_schemas=True, flags=0):
    """Context manager: connection, session and read transaction in one step.

    Returns the `Transaction` object; on exit from the `with` block, the transaction and then the session are closed. Any write in this transaction is refused. The list `groups` must never be modified.

    Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-03. See sheet `ncs.maapi`, function `single_read_trans`."""
    return _single_trans(False, user, context, groups, db, ip, port, path, src_ip, src_port, proto, vendor, product, version, client_id, load_schemas, flags)


def single_write_trans(user, context, groups=[], db=2, ip="127.0.0.1", port=None, path="/tmp/nso/nso-ipc", src_ip="127.0.0.1", src_port=0, proto=1, vendor=None, product=None, version=None, client_id=None, load_schemas=True, flags=0):
    """Context manager: connection, session and read-write transaction in one step.

    Returns the `Transaction` object; the caller must call `apply()` to validate; on exit from the `with` block, the transaction and then the session are closed (without `apply`, nothing is kept).

    Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-03. See sheet `ncs.maapi`, function `single_write_trans`."""
    return _single_trans(True, user, context, groups, db, ip, port, path, src_ip, src_port, proto, vendor, product, version, client_id, load_schemas, flags)


class Key(object):
    """Formatting helper that turns a list key into path text.

    Accepts a string or a sequence of strings (one per key); `str()` returns the path form `{a b}` (value in double quotes if it contains a space or a brace).

    Status: J6 (WP613). Requirement: NSO-PYAPI-MAAGIC-09. See sheet `ncs.maapi`, class `Key`."""

    def __init__(self, key, enum_cs_nodes=None):
        if isinstance(key, str):
            values = (key,)
        else:
            try:
                values = tuple(key)
            except TypeError as exc:
                raise TypeError("Key attend une chaine ou une suite de cles") from exc
        self.key = values

    def __str__(self):
        """Returns the key as a path segment.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAGIC-09. See sheet `ncs.maapi`, class `Key`."""
        def _format(value):
            texte = str(value)
            if (
                texte == ""
                or any(c.isspace() for c in texte)
                or any(c in '{}[]"\\/' for c in texte)
            ):
                escaped = texte.replace("\\", "\\\\").replace('"', '\\"')
                return '"' + escaped + '"'
            return texte
        return "{" + " ".join(_format(v) for v in self.key) + "}"


class CommitParams(object):
    """Parameters of a commit, set by chainable methods, then passed to `apply_params`.

    The bridge passes the dry-run (native, xml, cli formats), the comment, the label (`label`), the absence of validation and `no_networking` (fields of `ParametresCommit`). The client sends them as they are, without warning or refusal on its part: it is the server that decides. If the server cannot do `no_networking`, it refuses with the code "non supporte" and the error becomes `NotImplementedError`; it never pushes to devices anyway.
    An option that the bridge does not pass (the commit queue options, for example) remains a stub. The read methods return what was set.

    Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, class `CommitParams`."""

    def __init__(self, result=None):
        self._dry_run = False
        self._format = None
        self._no_networking = False
        self._comment = None
        self._label = None
        self._without_validation = False
        self.result = result

    def comment(self, comment):
        """Sets the commit comment; returns the object.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.comment`."""
        self._comment = comment
        return self

    def label(self, label):
        """Sets the commit label; returns the object; passed to the server (`ParametresCommit.label`).

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.label`."""
        self._label = label
        return self

    def dry_run_native(self):
        """Requests a dry-run in the device's native format; returns the object.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.dry_run_native`."""
        self._dry_run, self._format = True, "native"
        return self

    def dry_run_xml(self):
        """Requests a dry-run in XML format; returns the object.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.dry_run_xml`."""
        self._dry_run, self._format = True, "xml"
        return self

    def dry_run_cli(self):
        """Requests a dry-run in CLI format; returns the object.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.dry_run_cli`."""
        self._dry_run, self._format = True, "cli"
        return self

    def no_networking(self):
        """Requests that devices not be touched; returns the object; passed to the server (`ParametresCommit.no_networking`), which refuses it if it cannot honour it.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.no_networking`."""
        self._no_networking = True
        return self

    def is_dry_run(self):
        """Says whether a dry-run was requested.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.is_dry_run`."""
        return self._dry_run

    def is_no_networking(self):
        """Says whether `no_networking` was requested.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.is_no_networking`."""
        return self._no_networking

    def get_dry_run_outformat(self):
        """Returns the dry-run format that was set, or `None`.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.get_dry_run_outformat`."""
        return self._format

    def get_comment(self):
        """Returns the comment that was set, or `None`.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.get_comment`."""
        return self._comment

    def get_label(self):
        """Returns the label that was set, or `None`.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.get_label`."""
        return self._label

    # Settings and reads with no effect in J6: stubs.

    def commit_queue_async(self):
        """Asynchronous commit queue.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.commit_queue_async`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.commit_queue_async")

    def commit_queue_atomic(self):
        """Atomic commit queue.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.commit_queue_atomic`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.commit_queue_atomic")

    def commit_queue_block_others(self):
        """Commit queue that blocks the others.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.commit_queue_block_others`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.commit_queue_block_others")

    def commit_queue_bypass(self):
        """Bypass of the commit queue.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.commit_queue_bypass`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.commit_queue_bypass")

    def commit_queue_error_option(self, error_option):
        """Error option of the commit queue.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.commit_queue_error_option`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.commit_queue_error_option")

    def commit_queue_lock(self):
        """Lock of the commit queue.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.commit_queue_lock`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.commit_queue_lock")

    def commit_queue_non_atomic(self):
        """Non-atomic commit queue.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.commit_queue_non_atomic`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.commit_queue_non_atomic")

    def commit_queue_sync(self, timeout=None):
        """Synchronous commit queue.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.commit_queue_sync`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.commit_queue_sync")

    def confirm_network_state(self):
        """Network state confirmation.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.confirm_network_state`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.confirm_network_state")

    def confirm_network_state_mode(self, mode):
        """Network state confirmation mode.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.confirm_network_state_mode`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.confirm_network_state_mode")

    def confirm_network_state_re_deploy_all(self):
        """Confirmation with full redeployment.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.confirm_network_state_re_deploy_all`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.confirm_network_state_re_deploy_all")

    def confirm_network_state_re_evaluate_policies(self):
        """Confirmation with policy re-evaluation.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.confirm_network_state_re_evaluate_policies`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.confirm_network_state_re_evaluate_policies")

    def confirm_network_state_scope(self, scope):
        """Scope of the network state confirmation.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.confirm_network_state_scope`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.confirm_network_state_scope")

    def dry_run_cli_c(self):
        """Dry-run in C-style CLI format.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.dry_run_cli_c`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.dry_run_cli_c")

    def dry_run_cli_c_reverse(self):
        """Reverse dry-run in C-style CLI format.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.dry_run_cli_c_reverse`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.dry_run_cli_c_reverse")

    def dry_run_native_reverse(self):
        """Reverse dry-run in native format.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.dry_run_native_reverse`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.dry_run_native_reverse")

    def no_deploy(self):
        """Do not deploy services.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.no_deploy`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.no_deploy")

    def no_lsa(self):
        """Do not use the LSA architecture.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.no_lsa`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.no_lsa")

    def no_out_of_sync_check(self):
        """Do not check device sync.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.no_out_of_sync_check`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.no_out_of_sync_check")

    def no_overwrite(self, scope):
        """Refuse to overwrite concurrent changes.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.no_overwrite`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.no_overwrite")

    def no_revision_drop(self):
        """Do not drop module revisions.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.no_revision_drop`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.no_revision_drop")

    def reconcile_attach_non_service_config(self):
        """Reconciliation: attach non-service configuration.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.reconcile_attach_non_service_config`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.reconcile_attach_non_service_config")

    def reconcile_detach_non_service_config(self):
        """Reconciliation: detach non-service configuration.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.reconcile_detach_non_service_config`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.reconcile_detach_non_service_config")

    def reconcile_discard_non_service_config(self):
        """Reconciliation: discard non-service configuration.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.reconcile_discard_non_service_config`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.reconcile_discard_non_service_config")

    def reconcile_keep_non_service_config(self):
        """Reconciliation: keep non-service configuration.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.reconcile_keep_non_service_config`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.reconcile_keep_non_service_config")

    def set_dry_run_outformat(self, outformat):
        """Sets the dry-run format by an enumeration value.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.set_dry_run_outformat`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.set_dry_run_outformat")

    def set_reconcile_exclude_paths(self, xpaths):
        """Paths excluded from reconciliation.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.set_reconcile_exclude_paths`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.set_reconcile_exclude_paths")

    def set_reconcile_include_paths(self, xpaths):
        """Paths included in reconciliation.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.set_reconcile_include_paths`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.set_reconcile_include_paths")

    def trace_id(self, trace_id):
        """Commit trace identifier.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.trace_id`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.trace_id")

    def use_lsa(self):
        """Use the LSA architecture.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.use_lsa`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.use_lsa")

    def with_service_meta_data(self):
        """Include service metadata.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.with_service_meta_data`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.with_service_meta_data")

    def get_commit_queue_error_option(self):
        """Read: commit queue error option.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.get_commit_queue_error_option`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.get_commit_queue_error_option")

    def get_commit_queue_sync_timeout(self):
        """Read: synchronous commit queue timeout.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.get_commit_queue_sync_timeout`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.get_commit_queue_sync_timeout")

    def get_confirm_network_state_mode(self):
        """Read: network state confirmation mode.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.get_confirm_network_state_mode`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.get_confirm_network_state_mode")

    def get_confirm_network_state_scope(self):
        """Read: network state confirmation scope.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.get_confirm_network_state_scope`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.get_confirm_network_state_scope")

    def get_no_overwrite_scope(self):
        """Read: scope of `no_overwrite`.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.get_no_overwrite_scope`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.get_no_overwrite_scope")

    def get_tagvalues(self):
        """Read: tagged values of the result.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.get_tagvalues`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.get_tagvalues")

    def get_trace_id(self):
        """Read: commit trace identifier.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `CommitParams.get_trace_id`."""
        raise _pont.unsupported("ncs.maapi.CommitParams.get_trace_id")


class Session(object):
    """User session opened on a `Maapi` connection; context manager.

    The constructor opens the session (`OuvrirSession` call); `close()` or exit from the `with` block closes it. Attribute `usid`: session identifier returned by the server.

    Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-02. See sheet `ncs.maapi`, class `Session`."""

    def __init__(self, maapi, user, context, groups=[], src_ip="127.0.0.1", src_port=0, proto=1, vendor=None, product=None, version=None, client_id=None, path="/tmp/nso/nso-ipc"):
        self.maapi = maapi
        self.user = user
        self.context = context
        response = _rpc("OpenSession", "OuvrirSessionDemande", user=user,
                       nom_contexte=context, groups=list(groups))
        self.usid = response.session
        self._is_open = True
        maapi._sessions.add(self)
        maapi._active_session_id = self.usid

    def close(self):
        """Closes the user session.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-02. See sheet `ncs.maapi`, method `Session.close`."""
        if self._is_open:
            _rpc("CloseSession", "FermerSessionDemande", session=self.usid)
            self._is_open = False
            self.maapi._sessions.discard(self)
            if self.maapi._active_session_id == self.usid:
                remaining_items = [session.usid for session in self.maapi._sessions if session._is_open]
                self.maapi._active_session_id = remaining_items[-1] if remaining_items else 0

    def __enter__(self):
        """Entry into the `with` block: returns the session.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-02. See sheet `ncs.maapi`, class `Session`."""
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        """Exit from the `with` block: closes the session without masking the exception.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-02. See sheet `ncs.maapi`, class `Session`."""
        self.close()
        return False


class Transaction(object):
    """A transaction open on the server; context manager (`finish()` on exit).

    Attributes `maapi` (the `Maapi` object) and `th` (transaction identifier). Without `th`, a new transaction is opened on the `db` database; `rw` is `ncs.READ` or `ncs.READ_WRITE`.
    A transaction attached to that of a service callback can be neither applied nor aborted in J6 (the server controls it).

    Status: J6 (WP613). Requirements: NSO-PYAPI-MAAPI-04, NSO-PYAPI-MAAPI-05. See sheet `ncs.maapi`, class `Transaction`."""

    def __init__(self, maapi, th=None, rw=None, db=2, vendor=None, product=None, version=None, client_id=None):
        import ncs
        self.maapi = maapi
        self.rw = rw
        import ncs
        self._writable = rw != ncs.READ
        self._is_open = True
        self._applied_one = False
        if th is None:
            base = {
                2: _problem.BASE_RUNNING,
                1: _problem.BASE_CANDIDATE,
                3: _problem.BASE_STARTUP,
                4: _problem.BASE_OPERATIONAL,
            }.get(db, db)
            mode = _problem.MODE_LECTURE if rw == ncs.READ else _problem.MODE_ECRITURE
            response = _rpc("OpenTransaction", "OuvrirTransactionDemande", session=maapi._session_id(), base=base, mode=mode)
            self.th = response.transaction
        else:
            self.th = th
        maapi._transactions.add(self)

    def get_elem(self, path):
        """Reads a value; the path is passed as is; returns an object compatible with `str`.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.get_elem`."""
        return self.maapi.get_elem(self.th, path)

    def set_elem(self, value, path):
        """Writes a value (converted to text) at a path.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.set_elem`."""
        self._require_write()
        return self.maapi.set_elem(self.th, value, path)

    def _require_write(self):
        """Locally refuses a write in a read transaction."""
        if not self._writable:
            from ncs.maagic import Error
            raise Error(
                "ecriture interdite dans une transaction de lecture",
                confd_errno=_error.ERR_NOT_WRITABLE,
            )

    def set_elem2(self, strval, path):
        """Writes a value already in text form at a path.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.set_elem2`."""
        self._require_write()
        return self.maapi.set_elem2(self.th, strval, path)

    def create(self, path):
        """Creates an element (list entry, presence container); error if it already exists.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.create`."""
        self._require_write()
        return self.maapi.create(self.th, path)

    def delete(self, path):
        """Deletes an element; error if it does not exist.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.delete`."""
        self._require_write()
        return self.maapi.delete(self.th, path)

    def exists(self, path):
        """Returns `True` if the path exists, otherwise `False`.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-07. See sheet `ncs.maapi`, method `Maapi.exists`."""
        return self.maapi.exists(self.th, path)

    def safe_create(self, path):
        """Creates the element only if it does not exist; no error otherwise.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-07. See sheet `ncs.maapi`, method `Maapi.safe_create`."""
        self._require_write()
        return self.maapi.safe_create(self.th, path)

    def safe_delete(self, path):
        """Deletes the element only if it exists; no error otherwise.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-07. See sheet `ncs.maapi`, method `Maapi.safe_delete`."""
        self._require_write()
        return self.maapi.safe_delete(self.th, path)

    def safe_get_elem(self, path):
        """Reads a value; returns `None` when it does not exist.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-07. See sheet `ncs.maapi`, method `Maapi.safe_get_elem`."""
        return self.maapi.safe_get_elem(self.th, path)

    def apply_template(self, name, path, vars=None, flags=0):
        """Applies template `name` to the given path (variables: `ncs.template.Variables`).

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-09. See sheet `ncs.maapi`, method `Maapi.apply_template`."""
        self._require_write()
        return self.maapi.apply_template(self.th, name, path, vars, flags)

    def copy_tree(self, from_path, to_path):
        """Copies a configuration subtree from `from_path` to `to_path` in this transaction."""
        self._require_write()
        return self.maapi.copy_tree(self.th, from_path, to_path)

    def shared_create(self, path, flags=0):
        """FASTMAP reference-counted variant of `create` for service code."""
        self._require_write()
        return self.maapi.shared_create(self.th, path, flags)

    def shared_set_elem(self, value, path, flags=0):
        """FASTMAP reference-counted variant of `set_elem` for service code."""
        self._require_write()
        return self.maapi.shared_set_elem(self.th, value, path, flags)

    def shared_set_elem2(self, strval, path, flags=0):
        """FASTMAP reference-counted variant of `set_elem2` for service code."""
        self._require_write()
        return self.maapi.shared_set_elem2(self.th, strval, path, flags)

    def shared_set_values(self, values, path, flags=0):
        """FASTMAP reference-counted variant of `set_values` for service code."""
        self._require_write()
        return self.maapi.shared_set_values(self.th, values, path, flags)

    def shared_apply_template(self, name, path, vars=None, flags=0):
        """FASTMAP reference-counted variant of `apply_template` for service code."""
        self._require_write()
        return self.maapi.shared_apply_template(self.th, name, path, vars, flags)

    def shared_copy_tree(self, from_path, to_path, flags=0):
        """FASTMAP reference-counted variant of `copy_tree` for service code."""
        self._require_write()
        return self.maapi.shared_copy_tree(self.th, from_path, to_path, flags)

    def shared_insert(self, path, flags=0):
        """FASTMAP reference-counted list/leaf-list entry insertion for service code."""
        self._require_write()
        return self.maapi.shared_insert(self.th, path, flags)

    def apply(self, keep_open=True, flags=0):
        """Validates, then applies the transaction; on a validation error, it stays open.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-05. See sheet `ncs.maapi`, method `Transaction.apply`."""
        return self.apply_params(keep_open, self.get_params())

    def apply_params(self, keep_open=True, params=None):
        """As `apply`, with a `CommitParams` object; returns a dictionary for a dry-run.

        Accepts both `apply_params(keep_open, params)` and `apply_params(params)`.

        Status: J6 (WP613). Requirements: NSO-PYAPI-MAAPI-05, NSO-PYAPI-MAAPI-14. See sheet `ncs.maapi`, method `Transaction.apply_params`."""
        if isinstance(keep_open, CommitParams) and params is None:
            params = keep_open
            keep_open = True
        if params is None:
            params = CommitParams()
        response = _rpc("Apply", "AppliquerDemande", self.th,
                        parameters=_problem.ParametresCommit(dry_run=params._dry_run,
                            format_dry_run=params._format or "", sans_validation=params._without_validation,
                            comment=params._comment or "", label=params._label or "",
                            no_networking=params._no_networking))
        if params._dry_run:
            return {"dry-run": response.outcome}
        self._applied_one = True
        if not keep_open:
            self.finish()
        return None

    def get_params(self):
        """Returns a new `CommitParams` object, ready to be set.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-05. See sheet `ncs.maapi`, method `Transaction.get_params`."""
        return CommitParams()

    def validate(self, unlock, forcevalidation=False):
        """Validates the transaction without applying it; raises an error if validation fails.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-05. See sheet `ncs.maapi`, method `Transaction.validate`."""
        _rpc("Validate", "ValiderDemande", self.th)
        return True

    def prepare(self, flags=0):
        """Prepares the transaction (first phase of the two-phase commit).

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-05. See sheet `ncs.maapi`, method `Transaction.prepare`."""
        self.validate(False)
        return True

    def commit(self):
        """Completes a prepared commit (second phase).

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-05. See sheet `ncs.maapi`, method `Transaction.commit`."""
        return self.apply()

    def finish(self):
        """Closes the transaction without applying anything further (`FermerTransaction` call).

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-05. See sheet `ncs.maapi`, method `Transaction.finish`."""
        if self._is_open:
            _rpc("CloseTransaction", "FermerTransactionDemande", self.th)
            self._is_open = False
            self.maapi._transactions.discard(self)

    def abort(self):
        """Discards the transaction's changes.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-05. See sheet `ncs.maapi`, method `Transaction.abort`."""
        if self._is_open:
            _rpc("Abandon", "AbandonnerDemande", self.th)
            self._is_open = False
            self.maapi._transactions.discard(self)

    def __enter__(self):
        """Entry into the `with` block: returns the transaction.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-02. See sheet `ncs.maapi`, class `Transaction`."""
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        """Exit from the `with` block: calls `finish()` without masking the exception.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-02. See sheet `ncs.maapi`, class `Transaction`."""
        if exc_type is not None and self._is_open and not self._applied_one:
            try:
                self.abort()
            except Exception:
                try:
                    self.finish()
                except Exception:
                    pass
        elif exc_type is not None:
            try:
                self.finish()
            except Exception:
                pass
        else:
            self.finish()
        return False

    def hide_group(self, group_name):
        """Hides a hiding group.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-05. See sheet `ncs.maapi`, method `Transaction.hide_group`."""
        raise _pont.unsupported("ncs.maapi.Transaction.hide_group")

    def unhide_group(self, group_name):
        """Shows a hiding group.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-05. See sheet `ncs.maapi`, method `Transaction.unhide_group`."""
        raise _pont.unsupported("ncs.maapi.Transaction.unhide_group")

    def start_progress_span(self, msg, verbosity=0, attrs=None, links=None, path=None):
        """Opens a progress span.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-15. See sheet `ncs.maapi`, method `Transaction.start_progress_span`."""
        raise _pont.unsupported("ncs.maapi.Transaction.start_progress_span")

    def end_progress_span(self, *args):
        """Closes a progress span.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-15. See sheet `ncs.maapi`, method `Transaction.end_progress_span`."""
        raise _pont.unsupported("ncs.maapi.Transaction.end_progress_span")

    def progress_info(self, msg, verbosity=0, attrs=None, links=None, path=None):
        """Emits a progress event.

        Status: stub. Requirement: NSO-PYAPI-MAAPI-15. See sheet `ncs.maapi`, method `Transaction.progress_info`."""
        raise _pont.unsupported("ncs.maapi.Transaction.progress_info")


class Maapi(object):
    """Connection to the server (here: the gRPC bridge); context manager.

    `ip`, `port` and `path` are accepted and have no effect; `msock` accepts the object returned by `connect()`. `load_schemas` is `LOAD_SCHEMAS_LOAD`, `LOAD_SCHEMAS_SKIP` or
    `LOAD_SCHEMAS_RELOAD`; a reload invalidates the `maagic` objects already built. Without
    `NOS_PONT_ADRESSE`, the error names the variable.

    Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-01. See sheet `ncs.maapi`, class `Maapi`."""

    def __init__(self, ip="127.0.0.1", port=None, path="/tmp/nso/nso-ipc", load_schemas=True, msock=None):
        self._client = msock if msock is not None else _pont.client()
        self._sessions = set()
        self._default_session = None
        self._active_session_id = 0
        self._transactions = set()
        self._closed = False
        self._load_schemas = load_schemas
        self._schema_generation = getattr(self._client, "_schema_generation", 0)
        if load_schemas == LOAD_SCHEMAS_RELOAD:
            self._schema_generation += 1
            self._client._schema_generation = self._schema_generation

    def _session_id(self):
        """Returns the identifier of the active session, or a useful error."""
        if self._active_session_id:
            return self._active_session_id
        from ncs.maagic import Error
        raise Error("no user session is open")

    def _require_write(self, th):
        """Refuses a write if the identifier belongs to a read transaction."""
        for transaction in self._transactions:
            if transaction.th == th and not transaction._writable:
                from ncs.maagic import Error
                raise Error(
                    "ecriture interdite dans une transaction de lecture",
                    confd_errno=_error.ERR_NOT_WRITABLE,
                )

    def __enter__(self):
        """Entry into the `with` block: returns the connection.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-02. See sheet `ncs.maapi`, class `Maapi`."""
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        """Exit from the `with` block: calls `close()`.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-02. See sheet `ncs.maapi`, class `Maapi`."""
        self.close()
        return False

    def close(self):
        """Ends the current session and closes the connection.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-02. See sheet `ncs.maapi`, method `Maapi.close`."""
        first_exc = None
        for transaction in list(getattr(self, "_transactions", ())):
            try:
                transaction.finish()
            except Exception as exc:
                if first_exc is None:
                    first_exc = exc
        for session in list(getattr(self, "_sessions", ())):
            try:
                session.close()
            except Exception as exc:
                if first_exc is None:
                    first_exc = exc
        self._closed = True
        if first_exc is not None:
            raise first_exc

    def start_user_session(self, user, context, groups=[], src_ip="127.0.0.1", src_port=0, proto=1, vendor=None, product=None, version=None, client_id=None, path="/tmp/nso/nso-ipc"):
        """Opens a user session (`OuvrirSession` call); returns its identifier.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-02. See sheet `ncs.maapi`, method `Maapi.start_user_session`."""
        session = Session(self, user, context, groups, src_ip, src_port, proto, vendor, product, version, client_id, path)
        self._default_session = session
        return session.usid

    def end_user_session(self):
        """Closes the current user session.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-02. See sheet `ncs.maapi`, class `Session`."""
        if self._default_session is not None:
            self._default_session.close()
            self._default_session = None

    def start_trans(self, rw, db=2, usid=0, flags=0, vendor=None, product=None, version=None, client_id=None):
        """Opens a transaction on a database; returns a `Transaction` object.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.start_trans`."""
        return Transaction(self, rw=rw, db=db)

    def start_read_trans(self, db=2, usid=0, flags=0, vendor=None, product=None, version=None, client_id=None):
        """Shortcut for `start_trans` for a read transaction.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.start_read_trans`."""
        import ncs
        return self.start_trans(ncs.READ, db, usid, flags, vendor, product, version, client_id)

    def start_write_trans(self, db=2, usid=0, flags=0, vendor=None, product=None, version=None, client_id=None):
        """Shortcut for `start_trans` for a read-write transaction.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.start_write_trans`."""
        import ncs
        return self.start_trans(ncs.READ_WRITE, db, usid, flags, vendor, product, version, client_id)

    def run_with_retry(self, fun, max_num_retries=10, commit_params=None, usid=0, flags=0, vendor=None, product=None, version=None, client_id=None):
        """Runs `fun(transaction)` in a new transaction, replayed only on conflict.

        Validates if `fun` returns `True`, aborts otherwise; returns a boolean. An exception from `fun`
        propagates without retry; beyond `max_num_retries`, the last conflict is raised.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-06. See sheet `ncs.maapi`, method `Maapi.run_with_retry`."""
        attempts = 0
        while True:
            transaction = self.start_write_trans(usid=usid, flags=flags, vendor=vendor, product=product, version=version, client_id=client_id)
            try:
                outcome = fun(transaction)
                if outcome:
                    transaction.apply_params(False, commit_params or CommitParams())
                else:
                    transaction.abort()
                return bool(outcome)
            except ConflictError:
                transaction.finish()
                if attempts >= max_num_retries:
                    raise
                attempts += 1
            except BaseException:
                transaction.finish()
                raise

    def get_elem(self, th, path):
        """Reads a value in the transaction `th`; returns an object compatible with `str`.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.get_elem`."""
        response = _rpc("Read", "LireDemande", th, path=path)
        if not response.present:
            from ncs.maagic import Error
            raise Error(
                "donnee absente : " + path,
                path=path,
                confd_errno=_error.ERR_NOEXISTS,
            )
        return _value_text(response.value)

    def set_elem(self, th, value, path):
        """Writes a value (converted to text) in the transaction `th`.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.set_elem`."""
        return self.set_elem2(th, str(value), path)

    def set_elem2(self, th, strval, path):
        """Writes a value already in text form in the transaction `th`.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.set_elem2`."""
        self._require_write(th)
        _rpc("Write", "EcrireDemande", th, path=path, value=str(strval))
        return None

    def create(self, th, path):
        """Creates an element in the transaction `th`.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.create`."""
        self._require_write(th)
        _rpc("Create", "CreerDemande", th, path=path)
        return None

    def delete(self, th, path):
        """Deletes an element in the transaction `th`.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.delete`."""
        self._require_write(th)
        _rpc("Delete", "SupprimerDemande", th, path=path)
        return None

    def exists(self, th, path):
        """Returns `True` if the path exists in the transaction `th`.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-07. See sheet `ncs.maapi`, method `Maapi.exists`."""
        return bool(_rpc("Exists", "ExisteDemande", th, path=path).exists)

    def safe_create(self, th, path):
        """Creates the element only if it does not exist.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-07. See sheet `ncs.maapi`, method `Maapi.safe_create`."""
        self._require_write(th)
        if not self.exists(th, path):
            return self.create(th, path)
        return None

    def safe_delete(self, th, path):
        """Deletes the item only if it exists.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-07. See sheet `ncs.maapi`, method `Maapi.safe_delete`."""
        self._require_write(th)
        if self.exists(th, path):
            return self.delete(th, path)
        return None

    def safe_get_elem(self, th, path):
        """Reads a value; returns `None` when it does not exist.

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-07. See sheet `ncs.maapi`, method `Maapi.safe_get_elem`."""
        try:
            return self.get_elem(th, path)
        except Exception as exc:
            from ncs.maagic import Error
            if isinstance(exc, Error) and (
                exc.path == path
                or exc.confd_errno == _error.ERR_NOEXISTS
                or "absente" in str(exc)
            ):
                return None
            raise

    def apply_template(self, th, name, path, vars=None, flags=0):
        """Applies template `name` to path `path` (call `AppliquerTemplate`).

        `vars` is a `ncs.template.Variables`; `flags` is passed through as is (direction to be observed).

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-09. See sheet `ncs.maapi`, method `Maapi.apply_template`."""
        self._require_write(th)
        variables = [] if vars is None else vars
        properties = [_problem.Propriete(name=str(name), value=str(value)) for name, value in variables]
        return _rpc("ApplyTemplate", "AppliquerTemplateDemande", th,
                    name=name, context_path=path, variables=properties, flags=flags)

    def _list_keys_raw(self, th, path):
        """Reads all key tuples of a list or leaf-list in batches."""
        keys = []
        since = None
        while True:
            fields = {"path": path, "batch_size": 100}
            if since is not None:
                fields["since"] = _problem.Key(values=list(since))
            response = _rpc("ListKeys", "ListerClesDemande", th, **fields)
            for k in response.keys:
                keys.append(tuple(k.values))
            if not response.sequence:
                break
            since = tuple(response.resumption.values)
        return keys

    def copy_tree(self, th, from_path, to_path):
        """Recursively copies a subtree from `from_path` to `to_path` in transaction `th`."""
        self._require_write(th)
        if not self.exists(th, from_path):
            from ncs.maagic import Error
            raise Error(
                "source path does not exist: " + from_path,
                path=from_path,
                confd_errno=_error.ERR_NOEXISTS,
            )
        try:
            node = _rpc("Schema", "SchemaDemande", th, path=from_path).node
        except Exception:
            node = None
        if node is None or (node.kind == _problem.NODE_KIND_OTHER and not node.children):
            value = self.safe_get_elem(th, from_path)
            if value is not None:
                if value == "":
                    self.safe_create(th, to_path)
                else:
                    self.set_elem2(th, str(value), to_path)
            return None
        if node.kind == _problem.NODE_KIND_LEAF:
            if node.type_yang == "empty":
                self.safe_create(th, to_path)
            else:
                value = self.safe_get_elem(th, from_path)
                if value is not None:
                    self.set_elem2(th, str(value), to_path)
            return None
        if node.kind == _problem.NODE_KIND_LEAF_LIST:
            for key_vals in self._list_keys_raw(th, from_path):
                self.safe_create(th, to_path + str(Key(key_vals)))
            return None
        if node.kind == _problem.NODE_KIND_LIST:
            if from_path.rstrip().endswith("}"):
                self.safe_create(th, to_path)
                key_names = set(node.keys)
                for child_name in node.children:
                    local = child_name.split(":", 1)[-1]
                    if local in key_names:
                        continue
                    src_child = from_path.rstrip("/") + "/" + child_name
                    if self.exists(th, src_child):
                        dst_child = to_path.rstrip("/") + "/" + child_name
                        self.copy_tree(th, src_child, dst_child)
            else:
                for key_vals in self._list_keys_raw(th, from_path):
                    suffix = str(Key(key_vals))
                    self.copy_tree(th, from_path + suffix, to_path + suffix)
            return None
        # Container (with or without presence)
        if node.presence:
            self.safe_create(th, to_path)
        for child_name in node.children:
            src_child = from_path.rstrip("/") + "/" + child_name
            try:
                child_schema = _rpc("Schema", "SchemaDemande", th, path=src_child).node
                if child_schema.type_yang in ("choice", "case"):
                    continue
            except Exception:
                pass
            if self.exists(th, src_child):
                dst_child = to_path.rstrip("/") + "/" + child_name
                self.copy_tree(th, src_child, dst_child)
        return None

    def shared_apply_template(self, th, name, path, vars=None, flags=0):
        """Variant of `apply_template` for service code (FASTMAP reference counting).

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-09. See sheet `ncs.maapi`, method `Maapi.shared_apply_template`."""
        self._require_write(th)
        return self.apply_template(th, name, path, vars, flags)

    def shared_create(self, th, path, flags=0):
        """Variant of `create` for service code (FASTMAP reference counting).

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-09. See sheet `ncs.maapi`, method `Maapi.shared_create`."""
        return self.create(th, path)

    def shared_set_elem(self, th, value, path, flags=0):
        """Variant of `set_elem` for service code (FASTMAP reference counting).

        Status: J6 (WP613). Requirement: NSO-PYAPI-MAAPI-09. See sheet `ncs.maapi`, method `Maapi.shared_set_elem`."""
        return self.set_elem(th, value, path)

    def shared_set_elem2(self, th, strval, path, flags=0):
        """Variant of `set_elem2` for service code (FASTMAP reference counting)."""
        return self.set_elem2(th, strval, path)

    def shared_copy_tree(self, th, from_path, to_path, flags=0):
        """Copy a tree (FASTMAP reference-counted service variant)."""
        return self.copy_tree(th, from_path, to_path)

    def shared_insert(self, th, path, flags=0):
        """Insert a list or leaf-list entry (FASTMAP reference-counted service variant)."""
        self._require_write(th)
        return self.safe_create(th, path)

    def shared_set_values(self, th, values, path, flags=0):
        """Write several relative values under `path` (FASTMAP reference-counted service variant)."""
        self._require_write(th)
        base = path.rstrip("/")
        entries = values.items() if isinstance(values, dict) else values
        for entry in entries:
            if isinstance(entry, tuple) and len(entry) == 2:
                rel, val = entry
            elif hasattr(entry, "tag") and (hasattr(entry, "v") or hasattr(entry, "value")):
                rel = str(entry.tag)
                val = getattr(entry, "v", getattr(entry, "value", None))
            else:
                raise TypeError("shared_set_values expects (path, value) pairs, a dict, or TagValue items")
            target = base + "/" + str(rel).lstrip("/")
            if val is None:
                self.safe_create(th, target)
            elif isinstance(val, bool):
                self.set_elem2(th, "true" if val else "false", target)
            else:
                self.set_elem(th, val, target)
        return None

    # Stubs: the whole suite raises `NotImplementedError` ... "not supported by NOS".

    def attach(self, ctx_or_th, hashed_ns=0, usid=0):
        """Attach to an existing transaction.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-10. See sheet `ncs.maapi`, method `Maapi.attach`."""
        raise _pont.unsupported("ncs.maapi.Maapi.attach")

    def attach_init(self):
        """Attach to the init transaction.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-10. See sheet `ncs.maapi`, method `Maapi.attach_init`."""
        raise _pont.unsupported("ncs.maapi.Maapi.attach_init")

    def detach(self, ctx_or_th):
        """Detach from a transaction.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-10. See sheet `ncs.maapi`, method `Maapi.detach`."""
        raise _pont.unsupported("ncs.maapi.Maapi.detach")

    def authenticate(self, user, password, n, src_addr=None, src_port=None, context=None, prot=None):
        """Authenticate a user.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-11. See sheet `ncs.maapi`, method `Maapi.authenticate`."""
        raise _pont.unsupported("ncs.maapi.Maapi.authenticate")

    def clear_read_intent(self, th):
        """Clear the read intents.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-12. See sheet `ncs.maapi`, method `Maapi.clear_read_intent`."""
        raise _pont.unsupported("ncs.maapi.Maapi.clear_read_intent")

    def get_read_intent(self, th):
        """Read the read intents.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-12. See sheet `ncs.maapi`, method `Maapi.get_read_intent`."""
        raise _pont.unsupported("ncs.maapi.Maapi.get_read_intent")

    def set_read_intent(self, th, xpath_or_xpaths):
        """Declare read intents.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-12. See sheet `ncs.maapi`, method `Maapi.set_read_intent`."""
        raise _pont.unsupported("ncs.maapi.Maapi.set_read_intent")

    def cursor(self, th, path, enum_cs_nodes=None, want_values=False, secondary_index=None, xpath_expr=None):
        """List cursor.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-08. See sheet `ncs.maapi`, method `Maapi.cursor`."""
        raise _pont.unsupported("ncs.maapi.Maapi.cursor")

    def destroy_cursor(self, mc):
        """Release a cursor.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-08. See sheet `ncs.maapi`, method `Maapi.destroy_cursor`."""
        raise _pont.unsupported("ncs.maapi.Maapi.destroy_cursor")

    def find_next(self, mc, type, inkeys):
        """Start a cursor at an arbitrary entry.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-08. See sheet `ncs.maapi`, method `Maapi.find_next`."""
        raise _pont.unsupported("ncs.maapi.Maapi.find_next")

    def get_next(self, mc):
        """Next entry of a cursor.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-08. See sheet `ncs.maapi`, method `Maapi.get_next`."""
        raise _pont.unsupported("ncs.maapi.Maapi.get_next")

    def get_objects(self, mc, n, nobj):
        """Read objects through a cursor.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-08. See sheet `ncs.maapi`, method `Maapi.get_objects`."""
        raise _pont.unsupported("ncs.maapi.Maapi.get_objects")

    def query_free_result(self, qrs):
        """Release a query result.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-08. See sheet `ncs.maapi`, method `Maapi.query_free_result`."""
        raise _pont.unsupported("ncs.maapi.Maapi.query_free_result")

    def do_display(self, th, path):
        """Display test of a path.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.do_display`."""
        raise _pont.unsupported("ncs.maapi.Maapi.do_display")

    def get_running_db_status(self):
        """State of the running database.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.get_running_db_status`."""
        raise _pont.unsupported("ncs.maapi.Maapi.get_running_db_status")

    def get_template_variables(self, name, type_enum):
        """Variables of a template.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-09. See sheet `ncs.maapi`, method `Maapi.get_template_variables`."""
        raise _pont.unsupported("ncs.maapi.Maapi.get_template_variables")

    def get_trans_mode(self, th):
        """Mode (read or write) of a transaction.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.get_trans_mode`."""
        raise _pont.unsupported("ncs.maapi.Maapi.get_trans_mode")

    def load_schemas(self, use_maapi_socket=False):
        """Load or reload the schemas.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-01. See sheet `ncs.maapi`, method `Maapi.load_schemas`."""
        raise _pont.unsupported("ncs.maapi.Maapi.load_schemas")

    def netconf_ssh_call_home(self, host, port=4334):
        """NETCONF SSH call home call.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.netconf_ssh_call_home`."""
        raise _pont.unsupported("ncs.maapi.Maapi.netconf_ssh_call_home")

    def netconf_ssh_call_home_opaque(self, host, opaque, port=4334):
        """NETCONF SSH call home call with opaque data.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-04. See sheet `ncs.maapi`, method `Maapi.netconf_ssh_call_home_opaque`."""
        raise _pont.unsupported("ncs.maapi.Maapi.netconf_ssh_call_home_opaque")

    def progress_info(self, msg, verbosity=0, attrs=None, links=None, path=None):
        """Progress event.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-15. See sheet `ncs.maapi`, method `Maapi.progress_info`."""
        raise _pont.unsupported("ncs.maapi.Maapi.progress_info")

    def start_progress_span(self, msg, verbosity=0, attrs=None, links=None, path=None):
        """Open a progress span.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-15. See sheet `ncs.maapi`, method `Maapi.start_progress_span`."""
        raise _pont.unsupported("ncs.maapi.Maapi.start_progress_span")

    def end_progress_span(self, *args):
        """Close a progress span.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-15. See sheet `ncs.maapi`, method `Maapi.end_progress_span`."""
        raise _pont.unsupported("ncs.maapi.Maapi.end_progress_span")

    def report_progress(self, th, verbosity, msg, package=None):
        """Progress report.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-15. See sheet `ncs.maapi`, method `Maapi.report_progress`."""
        raise _pont.unsupported("ncs.maapi.Maapi.report_progress")

    def report_progress_start(self, th, verbosity, msg, package=None):
        """Start of a progress report.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-15. See sheet `ncs.maapi`, method `Maapi.report_progress_start`."""
        raise _pont.unsupported("ncs.maapi.Maapi.report_progress_start")

    def report_progress_stop(self, th, progress, annotation=None):
        """End of a progress report.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-15. See sheet `ncs.maapi`, method `Maapi.report_progress_stop`."""
        raise _pont.unsupported("ncs.maapi.Maapi.report_progress_stop")

    def report_service_progress(self, th, verbosity, msg, path, package=None):
        """Service progress report.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-15. See sheet `ncs.maapi`, method `Maapi.report_service_progress`."""
        raise _pont.unsupported("ncs.maapi.Maapi.report_service_progress")

    def report_service_progress_start(self, th, verbosity, msg, path, package=None):
        """Start of a service progress report.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-15. See sheet `ncs.maapi`, method `Maapi.report_service_progress_start`."""
        raise _pont.unsupported("ncs.maapi.Maapi.report_service_progress_start")

    def report_service_progress_stop(self, th, progress, annotation=None):
        """End of a service progress report.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-15. See sheet `ncs.maapi`, method `Maapi.report_service_progress_stop`."""
        raise _pont.unsupported("ncs.maapi.Maapi.report_service_progress_stop")

    def safe_get_object(self, th, n, path):
        """Read a list object without error if it is absent.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-07. See sheet `ncs.maapi`, method `Maapi.safe_get_object`."""
        raise _pont.unsupported("ncs.maapi.Maapi.safe_get_object")

    def start_trans_in_trans(self, th, readwrite, usid=0):
        """Open a transaction whose backing store is another transaction.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-13. See sheet `ncs.maapi`, method `Maapi.start_trans_in_trans`."""
        raise _pont.unsupported("ncs.maapi.Maapi.start_trans_in_trans")

    def write_service_log_entry(self, path, msg, type, level):
        """Write an entry to the service log.

        Status: skeleton. Requirement: NSO-PYAPI-MAAPI-15. See sheet `ncs.maapi`, method `Maapi.write_service_log_entry`."""
        raise _pont.unsupported("ncs.maapi.Maapi.write_service_log_entry")
