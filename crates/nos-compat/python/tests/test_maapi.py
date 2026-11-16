"""Tests verrouilles de `ncs.maapi` et du client du pont (WP613T).

Chaque test parle a un vrai serveur gRPC de test (fixture `faux_serveur`, socket Unix) et verifie
les appels RECUS par lui : ordre, contenu, identifiant de transaction. Ils sont rouges tant que
WP613 n'a pas ecrit les corps (`NotImplementedError`). Donnees et exemples inventes par le projet.
"""

import re
import threading

import grpc
import pytest

import ncs
import ncs._pont as _pont
import ncs.maagic
import ncs.maapi

SUFFIX = "non pris en charge par NOS"
TRACE_W3C = re.compile(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")


class _Failure(Exception):
    """Exception de test, jamais levee par `ncs`."""


def _resume(faux, monkeypatch):
    """Repose l'environnement du pont (le jeton lu est retire de l'environnement) et repart a zero."""
    monkeypatch.setenv("NOS_PONT_ADRESSE", faux.address)
    monkeypatch.setenv("NOS_PONT_JETON", faux.jeton)
    monkeypatch.setenv("NOS_VM_NOM", faux.vm)
    _pont.reset()


def _parameters(fields):
    """Le message `ParametresCommit` d'un `Appliquer`, avec les valeurs par defaut si absent."""
    default_value = {"dry_run": False, "format_dry_run": "", "sans_validation": False,
              "comment": "", "label": "", "no_networking": False}
    res = dict(default_value)
    res.update(fields.get("parameters", {}))
    return res


# exigence: NSO-PYAPI-MAAPI-03
def test_single_write_trans_call_order(fake_server, bridge_environment):
    with ncs.maapi.single_write_trans("admin", "python") as t:
        t.set_elem("x", "/ex:top/leaf")
        t.apply()

    assert fake_server.names() == [
        "OpenSession", "OpenTransaction", "Write", "Apply", "CloseTransaction", "CloseSession"]
    session, transaction, write, apply, close_transaction, close_session = [c for _, c in fake_server.appels]
    sid = fake_server.ids_sessions[0]
    tid = fake_server.ids_transactions[0]
    assert session["user"] == "admin"
    assert session["nom_contexte"] == "python"
    assert session["context"]["vm"] == fake_server.vm
    assert transaction["base"] == "BASE_RUNNING"
    assert transaction["mode"] == "MODE_ECRITURE"
    assert transaction["session"] == sid
    assert write["path"] == "/ex:top/leaf"
    assert write["value"] == "x"
    assert write["context"]["transaction"] == tid
    assert apply["context"]["transaction"] == tid
    assert _parameters(apply)["dry_run"] is False
    assert close_transaction["context"]["transaction"] == tid
    assert close_session["session"] == sid
    assert fake_server.open_transactions == {}


# exigence: NSO-PYAPI-MAAPI-02, NSO-PYAPI-MAAPI-03
def test_exception_in_with_abandons_transaction(fake_server, bridge_environment):
    failure = _Failure("panne volontaire")
    with pytest.raises(_Failure) as info:
        with ncs.maapi.single_write_trans("admin", "python") as t:
            t.set_elem("x", "/ex:top/leaf")
            raise failure

    assert info.value is failure
    names = fake_server.names()
    assert "Write" in names
    assert "Apply" not in names
    assert "Abandon" in names or "CloseTransaction" in names
    assert names[-1] == "CloseSession"
    assert fake_server.sessions_open == {}
    assert fake_server.open_transactions == {}


# exigence: NSO-PYAPI-MAAPI-03
def test_single_read_trans_refuses_write(fake_server, bridge_environment):
    with ncs.maapi.single_read_trans("admin", "python") as t:
        with pytest.raises(Exception) as info:
            t.set_elem("x", "/ex:top/leaf")
        assert not isinstance(info.value, NotImplementedError)
        with pytest.raises(Exception) as info2:
            t.set_elem2("x", "/ex:top/leaf")
        assert not isinstance(info2.value, NotImplementedError)

    assert fake_server.fields("OpenTransaction")[0]["mode"] == "MODE_LECTURE"
    assert fake_server.count_items("Write") == 0
    assert fake_server.data == {}


# exigence: NSO-PYAPI-MAAPI-02, NSO-PYAPI-MAAPI-04
def test_session_and_two_read_transactions(fake_server, bridge_environment):
    with ncs.maapi.Maapi() as m:
        with ncs.maapi.Session(m, "admin", "python") as s:
            assert s.usid == fake_server.ids_sessions[0]
            t1 = m.start_read_trans()
            th1 = t1.th
            assert t1.maapi is m
            t1.finish()
            t2 = m.start_read_trans()
            th2 = t2.th
            t2.finish()
            assert th1 != th2
        assert fake_server.sessions_open == {}

    assert fake_server.names() == [
        "OpenSession", "OpenTransaction", "CloseTransaction",
        "OpenTransaction", "CloseTransaction", "CloseSession"]
    assert len(fake_server.ids_sessions) == 1
    assert [c["session"] for c in fake_server.fields("OpenTransaction")] == fake_server.ids_sessions * 2
    assert [c["mode"] for c in fake_server.fields("OpenTransaction")] == ["MODE_LECTURE"] * 2
    assert _pont.client() is _pont.client()


# exigence: NSO-PYAPI-MAAPI-04
def test_get_elem_path_passed_and_str_value(fake_server, bridge_environment):
    path = "/ncs:devices/device{ce0}/address"
    fake_server.data[path] = "192.0.2.10"
    with ncs.maapi.single_read_trans("admin", "python") as t:
        value = t.get_elem(path)
        assert str(value) == "192.0.2.10"
        assert value == "192.0.2.10"
        valeur2 = t.maapi.get_elem(t.th, path)
        assert str(valeur2) == "192.0.2.10"

    tid = fake_server.ids_transactions[0]
    reads = fake_server.fields("Read")
    assert [c["path"] for c in reads] == [path, path]
    assert [c["context"]["transaction"] for c in reads] == [tid, tid]


# exigence: NSO-PYAPI-MAAPI-04
def test_paths_with_multiple_keys_and_special_chars(fake_server, bridge_environment):
    chemins = [
        "/ex:top/link{r1 eth0}/metric",
        '/ex:top/name{"x y"}/leaf',
        '/ex:top/tag{"a}b"}/leaf',
        '/ex:top/link{r1 "e t h"}/other:metric',
        "/ex:top/plain{k1}/sub{k2}/leaf",
    ]
    with ncs.maapi.single_write_trans("admin", "python") as t:
        for i, path in enumerate(chemins):
            t.set_elem(str(i), path)
        for i, path in enumerate(chemins):
            assert str(t.get_elem(path)) == str(i)
            assert t.exists(path) is True

    assert [c["path"] for c in fake_server.fields("Write")] == chemins
    assert [c["path"] for c in fake_server.fields("Read")] == chemins
    assert [c["path"] for c in fake_server.fields("Exists")] == chemins


# exigence: NSO-PYAPI-MAAPI-04, NSO-PYAPI-MAAPI-07
def test_create_delete_exists(fake_server, bridge_environment):
    path = "/ex:top/item{k1}"
    with ncs.maapi.single_write_trans("admin", "python") as t:
        assert t.exists(path) is False
        t.create(path)
        assert t.exists(path) is True
        t.delete(path)
        assert t.exists(path) is False
        assert t.maapi.exists(t.th, path) is False

    names = fake_server.names()
    assert names[2:-2] == ["Exists", "Create", "Exists", "Delete", "Exists", "Exists"]
    assert fake_server.fields("Create")[0]["path"] == path
    assert fake_server.fields("Delete")[0]["path"] == path
    tid = fake_server.ids_transactions[0]
    assert fake_server.fields("Create")[0]["context"]["transaction"] == tid


# exigence: NSO-PYAPI-MAAPI-05
def test_apply_validation_error_open_transaction(fake_server, bridge_environment):
    fake_server.inject_error("Apply", "DONNEES", "/ex:top/leaf : valeur hors limites")
    with ncs.maapi.single_write_trans("admin", "python") as t:
        t.set_elem("999", "/ex:top/leaf")
        with pytest.raises(ncs.maagic.Error) as info:
            t.apply()
        texte = str(info.value)
        assert "/ex:top/leaf" in texte
        assert "valeur hors limites" in texte
        # La transaction reste ouverte et utilisable.
        assert len(fake_server.open_transactions) == 1
        assert "CloseTransaction" not in fake_server.names()
        assert str(t.get_elem("/ex:top/leaf")) == "999"
        t.apply()

    assert fake_server.count_items("Apply") == 2
    assert fake_server.commits == 1
    assert fake_server.open_transactions == {}


# exigence: NSO-PYAPI-MAAPI-05, NSO-PYAPI-MAAPI-14
def test_apply_params_dry_run_native(fake_server, bridge_environment):
    fake_server.dry_run_result = "ce0 : set leaf 7"
    with ncs.maapi.single_write_trans("admin", "python") as t:
        t.set_elem("7", "/ex:top/leaf")
        params = t.get_params()
        assert params.dry_run_native() is params
        outcome = t.apply_params(True, params)
        assert isinstance(outcome, dict)
        assert "dry-run" in outcome
        assert "ce0 : set leaf 7" in repr(outcome)

    appel = fake_server.fields("Apply")[0]
    parameters = _parameters(appel)
    assert parameters["dry_run"] is True
    assert parameters["format_dry_run"] == "native"
    assert parameters["sans_validation"] is False
    assert appel["context"]["transaction"] == fake_server.ids_transactions[0]
    assert fake_server.commits == 0


# exigence: NSO-PYAPI-MAAPI-06
def test_retry_on_conflict_retries_then_propagates(fake_server, bridge_environment):
    attempts = []

    @ncs.maapi.retry_on_conflict()
    def work():
        with ncs.maapi.single_write_trans("admin", "python") as t:
            attempts.append(t.th)
            t.set_elem("1", "/ex:top/leaf")
            t.apply()
        return "fait"

    fake_server.inject_error("Apply", "CONFLIT", "conflit simule", times=2)
    assert work() == "fait"
    assert len(attempts) == 3
    assert len(set(attempts)) == 3  # chaque essai dans une transaction neuve
    assert fake_server.count_items("OpenTransaction") == 3
    assert fake_server.count_items("Apply") == 3
    assert fake_server.commits == 1
    assert fake_server.open_transactions == {}

    # Une seule reprise autorisee : deux essais, puis le conflit remonte.
    attempts.clear()
    start = len(fake_server.appels)

    @ncs.maapi.retry_on_conflict(retries=1)
    def work_resumption():
        with ncs.maapi.single_write_trans("admin", "python") as t:
            attempts.append(t.th)
            t.apply()

    fake_server.inject_error("Apply", "CONFLIT", "conflit persistant", times=2)
    with pytest.raises(ncs.maapi.ConflictError) as info:
        work_resumption()
    assert "conflit persistant" in str(info.value)
    assert len(attempts) == 2
    assert fake_server.names(start).count("Apply") == 2
    assert fake_server.open_transactions == {}

    # Une autre exception remonte aussitot, sans reprise.
    attempts.clear()

    @ncs.maapi.retry_on_conflict()
    def work_failed():
        attempts.append(1)
        raise _Failure("pas un conflit")

    with pytest.raises(_Failure):
        work_failed()
    assert attempts == [1]


# exigence: NSO-PYAPI-MAAPI-06
def test_run_with_retry_method(fake_server, bridge_environment):
    with ncs.maapi.Maapi() as m:
        with ncs.maapi.Session(m, "admin", "python"):
            # fun rend True : transaction appliquee.
            views = []

            def func_true(t):
                assert isinstance(t, ncs.maapi.Transaction)
                views.append(t.th)
                t.set_elem("1", "/ex:top/leaf")
                return True

            start = len(fake_server.appels)
            assert m.run_with_retry(func_true, max_num_retries=10) is True
            names = fake_server.names(start)
            assert names[0] == "OpenTransaction"
            assert names.index("Write") < names.index("Apply")
            assert names.count("Apply") == 1
            assert fake_server.fields("OpenTransaction", start)[0]["mode"] == "MODE_ECRITURE"
            assert fake_server.fields("OpenTransaction", start)[0]["base"] == "BASE_RUNNING"
            assert fake_server.commits == 1
            assert fake_server.open_transactions == {}

            # fun rend False : transaction abandonnee, rien d'applique.
            start = len(fake_server.appels)
            assert m.run_with_retry(lambda t: False) is False
            names = fake_server.names(start)
            assert "Apply" not in names
            assert "Abandon" in names or "CloseTransaction" in names
            assert fake_server.commits == 1
            assert fake_server.open_transactions == {}

            # fun leve une exception : elle remonte, sans reprise.
            failure = _Failure("panne de fun")
            count = []

            def func_failing(t):
                count.append(1)
                raise failure

            start = len(fake_server.appels)
            with pytest.raises(_Failure) as info:
                m.run_with_retry(func_failing)
            assert info.value is failure
            assert count == [1]
            assert fake_server.names(start).count("OpenTransaction") == 1
            assert "Apply" not in fake_server.names(start)
            assert fake_server.open_transactions == {}

            # conflit a l'application : rejoue dans une transaction neuve a chaque fois.
            count.clear()

            def func_counted(t):
                count.append(t.th)
                return True

            fake_server.inject_error("Apply", "CONFLIT", "conflit simule", times=2)
            assert m.run_with_retry(func_counted, max_num_retries=10) is True
            assert len(count) == 3
            assert len(set(count)) == 3

            # conflit levé par fun elle-meme : rejoue aussi.
            count.clear()

            def func_conflict_then_true(t):
                count.append(1)
                if len(count) == 1:
                    raise ncs.maapi.ConflictError("conflit de fun")
                return True

            assert m.run_with_retry(func_conflict_then_true) is True
            assert len(count) == 2

            # trop de conflits : la derniere erreur de conflit est levee (une reprise = deux essais).
            count.clear()
            fake_server.inject_error("Apply", "CONFLIT", "conflit sans fin", times=2)
            with pytest.raises(ncs.maapi.ConflictError):
                m.run_with_retry(func_counted, max_num_retries=1)
            assert len(count) == 2
            assert fake_server.open_transactions == {}


# exigence: NSO-PYAPI-MAAPI-01, BRIEF-PROD-1, BRIEF-TEST-1
def test_connection_parameters_and_bridge_address(fake_server, bridge_environment, monkeypatch):
    # Les parametres ip, port et path sont acceptes ; la connexion passe par NOS_PONT_ADRESSE.
    with ncs.maapi.Maapi(ip="127.0.0.1", port=4569, path="/x") as m:
        number_value = m.start_user_session("admin", "python")
        assert number_value == fake_server.ids_sessions[0]
        m.end_user_session()
    assert fake_server.names() == ["OpenSession", "CloseSession"]
    assert all(c["context"]["vm"] == fake_server.vm for c in fake_server.fields("OpenSession"))

    # Sans adresse : erreur claire qui nomme la variable, jamais le jeton ; aucun appel.
    monkeypatch.delenv("NOS_PONT_ADRESSE")
    monkeypatch.setenv("NOS_PONT_JETON", fake_server.jeton)
    _pont.reset()
    avant = len(fake_server.appels)
    with pytest.raises(ncs.maagic.Error) as info:
        with ncs.maapi.Maapi() as m:
            m.start_user_session("admin", "python")
    assert "NOS_PONT_ADRESSE" in str(info.value)
    assert fake_server.jeton not in str(info.value)
    assert len(fake_server.appels) == avant


# exigence: BRIEF-SEC-1
def test_invalid_token_connection_refused(fake_server, bridge_environment, monkeypatch):
    # Jeton faux : refuse par le serveur, exception claire, aucune donnee servie.
    fake_server.data["/ex:top/leaf"] = "secret-de-test"
    false_token = "ab" * 32
    monkeypatch.setenv("NOS_PONT_JETON", false_token)
    _pont.reset()
    with pytest.raises(ncs.maagic.Error) as info:
        with ncs.maapi.single_read_trans("admin", "python") as t:
            t.get_elem("/ex:top/leaf")
    texte = str(info.value) + repr(info.value)
    assert false_token not in texte
    assert fake_server.jeton not in texte
    assert "secret-de-test" not in texte
    assert fake_server.refus >= 1
    assert fake_server.appels == []

    # Jeton absent : l'erreur nomme la variable (ou le jeton), aucun appel n'est servi.
    monkeypatch.delenv("NOS_PONT_JETON", raising=False)
    _pont.reset()
    refus = fake_server.refus
    with pytest.raises(Exception) as info2:
        with ncs.maapi.single_read_trans("admin", "python") as t:
            t.get_elem("/ex:top/leaf")
    assert not isinstance(info2.value, NotImplementedError)
    assert "NOS_PONT_JETON" in str(info2.value) or "jeton" in str(info2.value).lower()
    assert fake_server.appels == []
    assert fake_server.refus >= refus

    # Le bon jeton est lu une fois, puis retire de l'environnement (et de lui seul).
    import os
    _resume(fake_server, monkeypatch)
    assert _pont.read_token() == fake_server.jeton
    assert "NOS_PONT_JETON" not in os.environ
    assert "NOS_PONT_ADRESSE" in os.environ
    assert _pont.read_token() == fake_server.jeton


# exigence: BRIEF-JUR-4
def test_unsupported_method_names_api(fake_server, bridge_environment):
    m = ncs.maapi.Maapi()
    case = [
        ("netconf_ssh_call_home", ("hote-de-test",)),
        ("cursor", (1, "/ex:top/item")),
        ("start_trans_in_trans", (1, 1)),
        ("attach", (1,)),
        ("authenticate", ("admin", "mot-de-passe-de-test", 1)),
    ]
    for name, arguments in case:
        with pytest.raises(NotImplementedError) as info:
            getattr(m, name)(*arguments)
        message = str(info.value)
        assert "ncs.maapi.Maapi." + name in message
        assert message.endswith(SUFFIX)
    assert fake_server.appels == []


# exigence: NSO-PYAPI-MAAGIC-09
def test_key_formats_keys(bridge_environment):
    assert str(ncs.maapi.Key(("a", "b"))) == "{a b}"
    assert str(ncs.maapi.Key(["a", "b"])) == "{a b}"
    assert str(ncs.maapi.Key("a")) == "{a}"
    assert str(ncs.maapi.Key("x y")) == '{"x y"}'
    assert str(ncs.maapi.Key(("r 1", "e"))) == '{"r 1" e}'
    assert str(ncs.maapi.Key("a}b")) == '{"a}b"}'
    assert str(ncs.maapi.Key("a{b")) == '{"a{b"}'


# exigence: NSO-PYAPI-MAAPI-02
def test_two_threads_two_transactions(fake_server, bridge_environment):
    barrier = threading.Barrier(2, timeout=5)
    results = {"a": {}, "b": {}}

    def work(name):
        res = results[name]
        path = "/ex:top/leaf-" + name
        try:
            with ncs.maapi.single_write_trans("admin", "python") as t:
                res["th"] = t.th
                barrier.wait()  # les deux transactions sont ouvertes en meme temps
                t.set_elem("v-" + name, path)
                barrier.wait()
                res["exists"] = t.exists(path)
                res["value"] = str(t.get_elem(path))
                t.apply()
        except BaseException as error:  # rapporte dans le fil principal
            res["error"] = error
            barrier.abort()

    son = [threading.Thread(target=work, args=(name,), daemon=True) for name in ("a", "b")]
    for thread in son:
        thread.start()
    for thread in son:
        thread.join(20)
    assert not any(thread.is_alive() for thread in son)
    assert "error" not in results["a"] and "error" not in results["b"], results
    assert results["a"]["th"] != results["b"]["th"]
    assert results["a"]["exists"] is True and results["b"]["exists"] is True
    assert results["a"]["value"] == "v-a" and results["b"]["value"] == "v-b"

    def transaction_of(name, rpc):
        suffix = "-" + name
        found_all = [c["context"]["transaction"] for c in fake_server.fields(rpc)
                   if c["path"].endswith(suffix)]
        assert len(found_all) == 1, (rpc, name, found_all)
        return found_all[0]

    tid_a = transaction_of("a", "Write")
    tid_b = transaction_of("b", "Write")
    assert tid_a != tid_b
    assert {tid_a, tid_b} == set(fake_server.ids_transactions)
    assert transaction_of("a", "Exists") == tid_a and transaction_of("b", "Exists") == tid_b
    assert transaction_of("a", "Read") == tid_a and transaction_of("b", "Read") == tid_b
    assert sorted(c["context"]["transaction"] for c in fake_server.fields("Apply")) == sorted([tid_a, tid_b])
    assert fake_server.open_transactions == {}
    assert fake_server.sessions_open == {}


# exigence: NSO-PYAPI-MAAPI-02
def test_close_without_remaining_session_or_transaction(fake_server, bridge_environment):
    def nothing_open():
        assert fake_server.sessions_open == {}
        assert fake_server.open_transactions == {}

    # a : sortie normale.
    with ncs.maapi.single_read_trans("admin", "python") as t:
        t.exists("/ex:top")
    nothing_open()

    # b : exception du client dans le bloc.
    with pytest.raises(_Failure):
        with ncs.maapi.single_write_trans("admin", "python") as t:
            t.exists("/ex:top")
            raise _Failure("b")
    nothing_open()

    # c : Maapi, Session et transaction imbriquees, exception au plus profond.
    with pytest.raises(_Failure):
        with ncs.maapi.Maapi() as m:
            with ncs.maapi.Session(m, "admin", "python"):
                with m.start_write_trans() as t:
                    t.exists("/ex:top")
                    raise _Failure("c")
    nothing_open()

    # d : erreur du serveur dans le bloc.
    fake_server.inject_error("Write", "DONNEES", "refus simule")
    with pytest.raises(ncs.maagic.Error):
        with ncs.maapi.single_write_trans("admin", "python") as t:
            t.set_elem("1", "/ex:top/leaf")
    nothing_open()

    assert len(fake_server.ids_sessions) == 4
    assert len(fake_server.ids_transactions) == 4
    assert fake_server.count_items("OpenSession") == fake_server.count_items("CloseSession")


# exigence: BRIEF-SIG-4
def test_traceparent_passed_each_call(fake_server, bridge_environment, monkeypatch):
    # Variable TRACEPARENT posee avant le premier appel : tous les appels la portent.
    value = "00-1234567890abcdef1234567890abcdef-1122334455667788-01"
    monkeypatch.setenv("TRACEPARENT", value)
    _resume(fake_server, monkeypatch)
    with ncs.maapi.single_write_trans("admin", "python") as t:
        t.set_elem("1", "/ex:top/leaf")
        t.exists("/ex:top/leaf")
        t.apply()
    assert len(fake_server.appels) == 7
    assert [c["context"]["traceparent"] for _, c in fake_server.appels] == [value] * 7

    # Variable absente : un identifiant W3C est cree, le meme pour tous les appels du processus.
    monkeypatch.delenv("TRACEPARENT")
    _resume(fake_server, monkeypatch)
    start = len(fake_server.appels)
    with ncs.maapi.single_read_trans("admin", "python") as t:
        t.exists("/ex:top/leaf")
    with ncs.maapi.single_read_trans("admin", "python") as t:
        t.exists("/ex:top/leaf")
    sequence = [c["context"]["traceparent"] for _, c in fake_server.appels[start:]]
    assert len(sequence) == 10
    assert TRACE_W3C.match(sequence[0])
    assert set(sequence) == {sequence[0]}
    assert sequence[0] != value


# exigence: NSO-PYAPI-MAAPI-07
def test_safe_create_safe_delete_safe_get_elem(fake_server, bridge_environment):
    path = "/ex:top/item{k1}"
    fake_server.data[path] = ""
    with ncs.maapi.single_write_trans("admin", "python") as t:
        # safe_create sur un element existant : rien d'envoye a creer, aucune erreur.
        t.safe_create(path)
        assert fake_server.count_items("Create") == 0
        # puis sur un element absent : cree.
        del fake_server.data[path]
        t.safe_create(path)
        assert fake_server.count_items("Create") == 1
        assert path in fake_server.data
        # safe_delete present : supprime ; absent : aucune erreur, rien d'envoye a supprimer.
        t.safe_delete(path)
        assert fake_server.count_items("Delete") == 1
        assert path not in fake_server.data
        t.safe_delete(path)
        assert fake_server.count_items("Delete") == 1
        # safe_get_elem : None si absent, la valeur sinon.
        feuille = "/ex:top/leaf"
        assert t.safe_get_elem(feuille) is None
        fake_server.data[feuille] = "12"
        assert str(t.safe_get_elem(feuille)) == "12"
        # formes de Maapi (avec th).
        m = t.maapi
        m.safe_create(t.th, path)
        assert path in fake_server.data
        m.safe_create(t.th, path)
        assert fake_server.count_items("Create") == 2
        m.safe_delete(t.th, path)
        assert path not in fake_server.data
        del fake_server.data[feuille]
        assert m.safe_get_elem(t.th, feuille) is None


# exigence: NSO-PYAPI-MAAPI-09
def test_apply_template_passes_variable_name_and_path(fake_server, bridge_environment):
    variables = [("NOM", "'valeur un'"), ("N", "3"), ("DEUX", '"it\'s"')]
    with ncs.maapi.single_write_trans("admin", "python") as t:
        t.maapi.apply_template(t.th, "mon-template", "/ex:svc{1}", variables, flags=0)
        t.maapi.apply_template(t.th, "autre", "/ex:svc{2}", None, flags=3)
        t.apply_template("mon-template", "/ex:svc{3}", variables)

    tid = fake_server.ids_transactions[0]
    un, deux, three = fake_server.fields("ApplyTemplate")
    assert un["name"] == "mon-template"
    assert un["context_path"] == "/ex:svc{1}"
    assert un["variables"] == [{"name": "NOM", "value": "'valeur un'"}, {"name": "N", "value": "3"},
                               {"name": "DEUX", "value": '"it\'s"'}]
    assert un["flags"] == 0
    assert un["context"]["transaction"] == tid
    assert deux["name"] == "autre"
    assert deux["variables"] == []
    assert deux["flags"] == 3
    assert three["context_path"] == "/ex:svc{3}"
    assert [v["name"] for v in three["variables"]] == ["NOM", "N", "DEUX"]


# exigence: NSO-PYAPI-MAAPI-14
def test_commit_params_j6_options(fake_server, bridge_environment):
    new = ncs.maapi.CommitParams()
    assert new.is_dry_run() is False
    assert new.is_no_networking() is False
    assert new.get_dry_run_outformat() is None
    assert new.get_comment() is None
    assert new.get_label() is None

    with ncs.maapi.single_write_trans("admin", "python") as t:
        p = t.get_params()
        assert p.dry_run_native() is p
        assert p.no_networking() is p
        assert p.comment("un commentaire") is p
        assert p.label("une-etiquette") is p
        assert p.is_dry_run() is True
        assert p.is_no_networking() is True
        assert p.get_comment() == "un commentaire"
        assert p.get_label() == "une-etiquette"
        native = p.get_dry_run_outformat()
        assert native is not None
        t.apply_params(True, p)

        px = t.get_params().dry_run_xml()
        pc = t.get_params().dry_run_cli()
        assert px.get_dry_run_outformat() is not None
        assert len({repr(native), repr(px.get_dry_run_outformat()), repr(pc.get_dry_run_outformat())}) == 3
        t.apply_params(True, px)
        t.apply_params(True, pc)
        t.apply_params(True, t.get_params().comment("seul"))
        t.apply()

    base = {"dry_run": False, "format_dry_run": "", "sans_validation": False,
            "comment": "", "label": "", "no_networking": False}
    appels = [_parameters(c) for c in fake_server.fields("Apply")]
    assert appels[0] == dict(base, dry_run=True, format_dry_run="native", no_networking=True,
                             comment="un commentaire", label="une-etiquette")
    assert appels[1] == dict(base, dry_run=True, format_dry_run="xml")
    assert appels[2] == dict(base, dry_run=True, format_dry_run="cli")
    assert appels[3] == dict(base, comment="seul")
    assert appels[4] == base

    # Une option que le pont ne transmet pas reste un squelette nomme.
    with pytest.raises(NotImplementedError) as info:
        ncs.maapi.CommitParams().commit_queue_async()
    assert str(info.value).endswith(SUFFIX)


# exigence: NSO-PYAPI-MAAPI-01
def test_load_schemas_and_msock(fake_server, bridge_environment):
    values = [ncs.maapi.LOAD_SCHEMAS_LOAD, ncs.maapi.LOAD_SCHEMAS_SKIP, ncs.maapi.LOAD_SCHEMAS_RELOAD, True]
    for value in values:
        with ncs.maapi.Maapi(load_schemas=value) as m:
            number_value = m.start_user_session("admin", "python")
            assert number_value == fake_server.ids_sessions[-1]
            m.end_user_session()
    assert fake_server.sessions_open == {}
    assert fake_server.count_items("OpenSession") == len(values)

    # msock : l'objet de connect() est accepte ; ip, port et path restent sans effet.
    msock = ncs.maapi.connect(ip="127.0.0.1", port=4569, path="/x")
    with ncs.maapi.Maapi(ip="198.51.100.7", port=1, path="/inexistant/nso-ipc", msock=msock) as m:
        number_value = m.start_user_session("admin", "python")
        assert number_value == fake_server.ids_sessions[-1]
        m.end_user_session()
    assert fake_server.count_items("OpenSession") == len(values) + 1
    assert fake_server.sessions_open == {}
    # Ce que la doc dit d'un rechargement de schema (objets `maagic` invalides) est verifie par WP614T.


# exigence: BRIEF-SEC-5
def test_bridge_errors_converted_without_token(fake_server, bridge_environment):
    def verify_text(exc):
        texte = str(exc) + repr(exc) + " ".join(str(a) for a in exc.args)
        assert fake_server.jeton not in texte
        assert fake_server.address not in texte
        assert not isinstance(exc, grpc.RpcError)

    def tenter():
        with pytest.raises(Exception) as info:
            with ncs.maapi.Maapi() as m:
                m.start_user_session("admin", "python")
        return info.value

    servies = 0

    # Fautes de protocole (statut gRPC) : exceptions Python typees.
    for code, expected in [
        (grpc.StatusCode.UNAVAILABLE, ConnectionError),
        (grpc.StatusCode.DEADLINE_EXCEEDED, TimeoutError),
        (grpc.StatusCode.PERMISSION_DENIED, (ncs.maagic.Error, PermissionError)),
    ]:
        fake_server.inject_error("OpenSession", code, "refus simule")
        exc = tenter()
        servies += 1
        assert fake_server.count_items("OpenSession") == servies
        assert isinstance(exc, expected), (code, exc)
        verify_text(exc)

    # Message mal forme.
    fake_server.inject_bytes("OpenSession", b"\xff\xff\xff\xff")
    exc = tenter()
    servies += 1
    assert fake_server.count_items("OpenSession") == servies
    assert not isinstance(exc, NotImplementedError)
    verify_text(exc)

    # Erreurs metier rendues dans la reponse.
    for code, expected in [
        ("TIMEOUT", TimeoutError),
        ("NON_SUPPORTE", NotImplementedError),
        ("INTERNE", ncs.maagic.Error),
        ("INCONNU", ncs.maagic.Error),
        ("DONNEES", ncs.maagic.Error),
    ]:
        fake_server.inject_error("OpenSession", code, "echec simule " + code)
        exc = tenter()
        servies += 1
        assert fake_server.count_items("OpenSession") == servies
        assert isinstance(exc, expected), (code, exc)
        if code == "NON_SUPPORTE":
            assert str(exc).endswith(SUFFIX)
        if code == "INTERNE":
            assert "erreur interne du serveur" in str(exc)
        verify_text(exc)

    # Serveur arrete : la faute vient de la bibliotheque gRPC, dont le texte nomme la socket.
    fake_server.stop()
    outcome = {}

    def appel():
        try:
            with ncs.maapi.Maapi() as m:
                m.start_user_session("admin", "python")
        except BaseException as error:
            outcome["exc"] = error

    thread = threading.Thread(target=appel, daemon=True)
    thread.start()
    thread.join(20)
    assert not thread.is_alive()
    exc = outcome["exc"]
    assert isinstance(exc, (ConnectionError, TimeoutError)), exc
    verify_text(exc)
