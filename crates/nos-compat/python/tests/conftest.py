"""Common fixtures of the Python tests of `ncs` (WP613T; reused unchanged by WP614T and WP615T).

`faux_serveur`: a REAL gRPC server (grpcio) that implements the service `Serveur` of the `.proto` of the
bridge, on a Unix socket in a temporary folder (no network port). It keeps data
in memory, records every call received and can inject errors. It serves as the test bridge: the
Python code of `ncs` connects to it as it would connect to the Rust server.

`environnement_pont`: sets `NOS_PONT_ADRESSE`, `NOS_PONT_JETON`, `NOS_VM_NOM` and resets the
single client of `ncs._pont` before and after each test.

Written by the project: no code or text coming from NSO."""

import functools
import itertools
import os
import queue
import re
import secrets
import shutil
import sys
import tempfile
import threading
import time
from concurrent import futures
from pathlib import Path

import grpc
import pytest

# The package `ncs` is in `crates/nos-compat/python` (parent folder of `tests`).
_PYTHON_ROOT = str(Path(__file__).resolve().parent.parent)
if _PYTHON_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_ROOT)

from google.protobuf import json_format  # noqa: E402

from ncs._proto import pont_python_pb2 as problem  # noqa: E402

_SERVICE = "nos.pont.v1.Server"
_TOKEN_METADATA = "nos-jeton"

# Calls that must cite the identifier of an open transaction.
_TRANSACTION_CALLS = frozenset(
    ["CloseTransaction", "Read", "Write", "Create", "Delete", "Exists", "ListKeys", "Schema",
     "ApplyTemplate", "Validate", "Apply", "Abandon"]
)

_KINDS = {
    "autre": problem.NODE_KIND_OTHER,
    "conteneur": problem.NODE_KIND_CONTAINER,
    "liste": problem.NODE_KIND_LIST,
    "feuille": problem.NODE_KIND_LEAF,
    "liste_de_feuilles": problem.NODE_KIND_LEAF_LIST,
}

_KEY_IN_BRACES = re.compile(r'\{(?:"[^"]*"|[^}])*\}')


def _is_repeated(champ):
    est = getattr(champ, "is_repeated", None)
    if est is not None:
        return bool(est)
    return champ.label == champ.LABEL_REPEATED


def _simple_value(champ, value):
    if champ.enum_type is not None:
        return champ.enum_type.values_by_number[value].name
    return value


def as_dict(message):
    """Returns the fields of a bridge message as a dictionary (names of the `.proto`).

    Enumerations are returned by their name; an absent sub-message is not returned; a
    member of `oneof` that is not set is not returned; scalar fields keep their default value."""
    res = {}
    for champ in message.DESCRIPTOR.fields:
        name = champ.name
        if champ.containing_oneof is not None and message.WhichOneof(champ.containing_oneof.name) != name:
            continue
        value = getattr(message, name)
        if _is_repeated(champ):
            if champ.message_type is not None:
                res[name] = [as_dict(x) for x in value]
            else:
                res[name] = [_simple_value(champ, x) for x in value]
        elif champ.message_type is not None:
            if message.HasField(name):
                res[name] = as_dict(value)
        else:
            res[name] = _simple_value(champ, value)
    return res


def _serialize(response):
    if isinstance(response, (bytes, bytearray)):
        return bytes(response)
    return response.SerializeToString()


_ERROR_ALIASES = {
    "DONNEES": "DATA",
    "CONFLIT": "CONFLICT",
    "DELAI": "TIMEOUT",
    "NON_SUPPORTE": "NOT_SUPPORTED",
    "INTERNE": "INTERNAL",
    "VERSION_PROTOCOLE": "PROTOCOL_VERSION",
    "VERSION_PROTOCOL": "PROTOCOL_VERSION",
    "IDENTITE": "IDENTITY",
    "INCONNU": "UNKNOWN",
}


def _resolve_error_code(code):
    if isinstance(code, str):
        return problem.CodeErreur.Value("CODE_ERREUR_" + _ERROR_ALIASES.get(code, code))
    return code


class FauxServeur(object):
    """Test gRPC server of the bridge. See the module header.

    Attributes and methods of the interface fixed by WP613T:
      adresse, jeton, appels, donnees, charger_modele(schema), injecter_erreur(rpc, code, message,
      fois=1), retarder(rpc, secondes), envoyer_rappel(genre, **champs), reponses_rappels,
      attendre_appel(nom, delai=5).
    Additions: vm, noms(), champs(nom), compter(nom), ids_sessions, ids_transactions,
    sessions_ouvertes, transactions_ouvertes, commits, refus, resultat_dry_run, injecter_octets(),
    arreter()."""

    def __init__(self, folder):
        self.folder = folder
        self.path = os.path.join(folder, "p.sock")
        # `NOS_PONT_ADRESSE`: the path of the Unix socket (without prefix).
        self.address = self.path
        self.jeton = secrets.token_hex(32)  # 64 hexadecimal characters, like the real token
        self.vm = "vm-test"
        self.appels = []  # pairs (RPC name, request fields)
        self.metadata = []  # metadata of each call, same order as `appels`
        self.data = {}  # path -> text value
        self.refus = 0  # calls refused for a wrong or missing token (not counted in `appels`)
        self.commits = 0  # Appliquer without dry-run
        self.dry_run_result = "ce0 : set leaf 7"
        self.warnings = []
        self.callback_responses = []
        self.ids_sessions = []
        self.ids_transactions = []
        self._sessions = {}
        self._transactions = {}
        self._pending_cdb_changes = []
        self._abandonnees = set()
        self._model = {}
        self._injections = {}
        self._delays = {}
        self._consumed = {}
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._session_counter = itertools.count(101)
        self._transaction_counter = itertools.count(7001)
        self._request_counter = itertools.count(1)
        self._callback_queue = queue.Queue()
        self._stopped = False
        self._server = grpc.server(futures.ThreadPoolExecutor(max_workers=16))
        self._server.add_generic_rpc_handlers((self._gestionnaires(),))
        if self._server.add_insecure_port("unix:" + self.path) == 0:
            raise RuntimeError("le faux serveur n'a pas pu ouvrir sa socket Unix")

    # ------------------------------------------------------------------ life cycle

    def start(self):
        self._server.start()

    def stop(self):
        """Stops the server; the following client calls fail (UNAVAILABLE)."""
        self._stopped = True
        self._callback_queue.put(None)
        self._server.stop(0).wait(5)

    # ------------------------------------------------------------------ test interface

    @property
    def sessions_open(self):
        with self._lock:
            return dict(self._sessions)

    @property
    def open_transactions(self):
        with self._lock:
            return dict(self._transactions)

    def names(self, since=0):
        """Names of the RPCs received, in order (starting from index `depuis`)."""
        with self._lock:
            return [n for n, _ in self.appels[since:]]

    def fields(self, name, since=0):
        """Fields of the requests received for RPC `nom`, in order."""
        with self._lock:
            return [c for n, c in self.appels[since:] if n == name]

    def count_items(self, name):
        return len(self.fields(name))

    def load_model(self, schema):
        """Loads a schema: dictionary `chemin sans cles -> description`.

        A description has the keys: `nom`, `espace_de_noms`, `genre` (`autre`, `conteneur`,
        `liste`, `feuille`, `liste_de_feuilles`), `type_yang`, `cles`, `enfants`, `presence`, `config`."""
        with self._lock:
            self._model = dict(schema)

    def inject_error(self, rpc, code, message, times=1):
        """Makes the next `fois` calls of RPC `rpc` fail.

        `code`: either a `grpc.StatusCode` (protocol fault, gRPC status); or a name of
        `CodeErreur` without prefix (`"DONNEES"`, `"CONFLIT"`, `"DELAI"`, `"NON_SUPPORTE"`,
        `"INTERNE"`...) or its integer (business error returned in the field `erreur`)."""
        with self._lock:
            self._injections.setdefault(rpc, []).append(
                {"code": code, "message": message, "octets": None, "restant": times})

    def inject_bytes(self, rpc, octets, times=1):
        """Makes `octets` (a malformed message) the reply to the next `fois` calls of `rpc`."""
        with self._lock:
            self._injections.setdefault(rpc, []).append(
                {"code": None, "message": "", "octets": bytes(octets), "restant": times})

    def retarder(self, rpc, seconds):
        """Makes `secondes` wait before replying to each call of `rpc`."""
        with self._lock:
            self._delays[rpc] = seconds

    def wait_call(self, name, timeout=5):
        """Waits for a call `nom` not yet returned; returns its fields; `AssertionError` on timeout."""
        fin = time.monotonic() + timeout
        with self._cond:
            while True:
                seen_items = self._consumed.get(name, 0)
                found_all = [c for n, c in self.appels if n == name]
                if len(found_all) > seen_items:
                    self._consumed[name] = seen_items + 1
                    return found_all[seen_items]
                reste = fin - time.monotonic()
                if reste <= 0:
                    raise AssertionError("aucun appel %s recu en %s s" % (name, timeout))
                self._cond.wait(reste)

    def send_callback(self, kind, **fields):
        """Sends to the VM, on stream `Rappels`, a request `create`, `modification` or `arret`.

        `champs`: message fields (names of the `.proto`, enumerations by their name). Returns `id_demande`."""
        message = problem.MessageServeur()
        message.id_demande = next(self._request_counter)
        sous = getattr(message, kind)
        sous.SetInParent()
        json_format.ParseDict(fields, sous)
        self._callback_queue.put(message)
        return message.id_demande

    # ------------------------------------------------------------------ service

    def _gestionnaires(self):
        service = problem.DESCRIPTOR.services_by_name["Server"]
        gestionnaires = {}
        for method in service.methods:
            request = getattr(problem, method.input_type.name)
            if method.client_streaming or method.server_streaming:
                gestionnaires[method.name] = grpc.stream_stream_rpc_method_handler(
                    self._flow, request_deserializer=request.FromString, response_serializer=_serialize)
            else:
                gestionnaires[method.name] = grpc.unary_unary_rpc_method_handler(
                    functools.partial(self._process, method.name),
                    request_deserializer=request.FromString, response_serializer=_serialize)
        return grpc.method_handlers_generic_handler(_SERVICE, gestionnaires)

    def _valid_token(self, context):
        meta = dict((m[0], m[1]) for m in context.invocation_metadata())
        return meta.get(_TOKEN_METADATA) == self.jeton, meta

    def _take_injection(self, name):
        with self._lock:
            for inj in self._injections.get(name, []):
                if inj["restant"] > 0:
                    inj["restant"] -= 1
                    return inj
        return None

    def _process(self, name, request, context):
        valid, meta = self._valid_token(context)
        if not valid:
            with self._lock:
                self.refus += 1
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "jeton refuse")
        with self._cond:
            self.appels.append((name, as_dict(request)))
            self.metadata.append(meta)
            self._cond.notify_all()
        delay = self._delays.get(name)
        if delay:
            time.sleep(delay)
        injection = self._take_injection(name)
        if injection is not None:
            if injection["octets"] is not None:
                return injection["octets"]
            if isinstance(injection["code"], grpc.StatusCode):
                context.abort(injection["code"], injection["message"])
            response = getattr(problem, self._response_class(name))()
            if "error" in response.DESCRIPTOR.fields_by_name:
                response.error.code = _resolve_error_code(injection["code"])
                response.error.class_name = "ErreurFaux"
                response.error.message = injection["message"]
            return response
        if getattr(request, "context", None) is not None and request.context.vm != self.vm:
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "vm differente de celle du jeton")
        if name in _TRANSACTION_CALLS:
            transaction = request.context.transaction
            with self._lock:
                known_entry = transaction in self._transactions or (
                    name == "CloseTransaction" and transaction in self._abandonnees)
            if not known_entry:
                context.abort(grpc.StatusCode.FAILED_PRECONDITION, "transaction inconnue")
        with self._lock:
            function = getattr(self, "_rpc_" + name, None)
            if function is None:
                return getattr(problem, self._response_class(name))()
            return function(request, context)

    @staticmethod
    def _response_class(name):
        service = problem.DESCRIPTOR.services_by_name["Server"]
        return service.methods_by_name[name].output_type.name

    @staticmethod
    def _error(response, code, message):
        response.error.code = _resolve_error_code(code)
        response.error.class_name = "ErreurFaux"
        response.error.message = message
        return response

    # -- sessions and transactions

    def _rpc_Hello(self, request, context):
        response = problem.BonjourReponse(version_protocole=1, emulated_ncs_version="6.1.21")
        if request.version_protocole != 1:
            self._error(response, "PROTOCOL_VERSION", "version refusee")
        return response

    def _rpc_OpenSession(self, request, context):
        identifiant = next(self._session_counter)
        self._sessions[identifiant] = {"user": request.user, "context": request.nom_contexte}
        self.ids_sessions.append(identifiant)
        return problem.OuvrirSessionReponse(session=identifiant)

    def _rpc_CloseSession(self, request, context):
        response = problem.FermerSessionReponse()
        if request.session not in self._sessions:
            return self._error(response, "DATA", "session inconnue")
        del self._sessions[request.session]
        return response

    def _rpc_OpenTransaction(self, request, context):
        if request.session not in self._sessions:
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, "session inconnue")
        identifiant = next(self._transaction_counter)
        target = request.WhichOneof("target")
        self._transactions[identifiant] = {
            "session": request.session,
            "mode": request.mode,
            "base": request.base if target == "base" else None,
        }
        self.ids_transactions.append(identifiant)
        return problem.OuvrirTransactionReponse(transaction=identifiant)

    def _rpc_CloseTransaction(self, request, context):
        self._transactions.pop(request.context.transaction, None)
        self._abandonnees.discard(request.context.transaction)
        return problem.FermerTransactionReponse()

    def _rpc_Abandon(self, request, context):
        identifiant = request.context.transaction
        self._transactions.pop(identifiant, None)
        self._abandonnees.add(identifiant)
        return problem.AbandonnerReponse()

    # -- data

    def _exists(self, path):
        return path in self.data or any(
            key.startswith(path + "/") for key in self.data)

    def _rpc_Read(self, request, context):
        if request.path in self.data:
            return problem.LireReponse(present=True, value=self.data[request.path])
        return problem.LireReponse(present=False)

    def _rpc_Write(self, request, context):
        response = problem.EcrireReponse()
        transaction = self._transactions[request.context.transaction]
        if transaction["mode"] != problem.MODE_ECRITURE:
            return self._error(response, "DONNEES", "transaction de lecture")
        previous = self.data.get(request.path)
        self.data[request.path] = request.value
        self._pending_cdb_changes.append({
            "keypath": request.path, "operation": 4,
            "old_value": previous or "", "new_value": request.value,
            "has_old_value": previous is not None, "has_new_value": True,
        })
        return response

    def _rpc_Create(self, request, context):
        response = problem.CreerReponse()
        if self._exists(request.path):
            return self._error(response, "DONNEES", "l'element existe deja")
        self.data[request.path] = ""
        self._pending_cdb_changes.append({"keypath": request.path, "operation": 1})
        return response

    def _rpc_Delete(self, request, context):
        response = problem.SupprimerReponse()
        if not self._exists(request.path):
            return self._error(response, "DONNEES", "l'element n'existe pas")
        for key in [c for c in self.data if c == request.path or c.startswith(request.path + "/")]:
            del self.data[key]
        self._pending_cdb_changes.append({"keypath": request.path, "operation": 2})
        return response

    def _rpc_Exists(self, request, context):
        return problem.ExisteReponse(exists=self._exists(request.path))

    def _rpc_Schema(self, request, context):
        response = problem.SchemaReponse()
        without_keys = _KEY_IN_BRACES.sub("", request.path)
        description = self._model.get(without_keys)
        if description is None:
            return self._error(response, "DONNEES", "noeud inconnu")
        node = response.node
        node.name = description.get("name", without_keys.rsplit("/", 1)[-1])
        node.namespace = description.get("namespace", "")
        node.kind = _KINDS[description.get("kind", "autre")]
        node.type_yang = description.get("type_yang", "")
        node.keys.extend(description.get("keys", []))
        node.children.extend(description.get("children", []))
        node.presence = bool(description.get("presence", False))
        node.config = bool(description.get("config", True))
        return response

    def _rpc_Validate(self, request, context):
        return problem.ValiderReponse(warnings=list(self.warnings))

    def _rpc_Apply(self, request, context):
        if request.parameters.dry_run:
            return problem.AppliquerReponse(outcome=self.dry_run_result)
        self.commits += 1
        if self._pending_cdb_changes:
            changes = self._pending_cdb_changes
            self._pending_cdb_changes = []
            self.send_callback(
                "cdb_changes",
                context={"vm": self.vm, "transaction": 0, "traceparent": ""},
                changes=changes,
            )
        return problem.AppliquerReponse()

    def _rpc_RecordCdbSubscriber(self, request, context):
        return problem.ReponseAbonnementCdb()

    # ------------------------------------------------------------------ Callbacks flow

    def _flow(self, iterateur, context):
        valid, _ = self._valid_token(context)
        if not valid:
            with self._lock:
                self.refus += 1
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "jeton refuse")
        premier = next(iterateur, None)
        with self._cond:
            self.appels.append(("Callbacks", as_dict(premier) if premier is not None else {}))
            self.metadata.append({})
            self._cond.notify_all()
        finished = threading.Event()

        def read():
            try:
                for message in iterateur:
                    if message.WhichOneof("body") == "response":
                        with self._cond:
                            self.callback_responses.append(as_dict(message.response))
                            self._cond.notify_all()
            except Exception:  # the stream closes: nothing to report
                pass
            finally:
                finished.set()

        threading.Thread(target=read, daemon=True).start()
        while not finished.is_set() and context.is_active() and not self._stopped:
            try:
                message = self._callback_queue.get(timeout=0.1)
            except queue.Empty:
                continue
            if message is None:
                return
            yield message


@pytest.fixture
def fake_server(tmp_path_factory):
    """A fake bridge server, started, on a temporary Unix socket; stopped at the end of the test."""
    folder = str(tmp_path_factory.mktemp("s"))
    if len(os.path.join(folder, "p.sock")) > 100:  # limit of Unix socket names (108 bytes)
        folder = tempfile.mkdtemp(prefix="nos")
    serveur = FauxServeur(folder)
    serveur.start()
    try:
        yield serveur
    finally:
        serveur.stop()
        shutil.rmtree(folder, ignore_errors=True)


def _reset_bridge():
    import ncs._pont as pont

    try:
        pont.reset()
    except NotImplementedError:
        # WP602 stub: nothing to reset; the test will fail on the real call.
        pass


@pytest.fixture
def bridge_environment(fake_server, monkeypatch):
    """Sets the environment that the server gives the VM and resets the single client."""
    monkeypatch.setenv("NOS_PONT_ADRESSE", fake_server.address)
    monkeypatch.setenv("NOS_PONT_JETON", fake_server.jeton)
    monkeypatch.setenv("NOS_VM_NOM", fake_server.vm)
    monkeypatch.delenv("TRACEPARENT", raising=False)
    _reset_bridge()
    yield fake_server
    _reset_bridge()
