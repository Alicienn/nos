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

SUFFIXE = "non pris en charge par NOS"
TRACE_W3C = re.compile(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")


class _Panne(Exception):
    """Exception de test, jamais levee par `ncs`."""


def _reprendre(faux, monkeypatch):
    """Repose l'environnement du pont (le jeton lu est retire de l'environnement) et repart a zero."""
    monkeypatch.setenv("NOS_PONT_ADRESSE", faux.adresse)
    monkeypatch.setenv("NOS_PONT_JETON", faux.jeton)
    monkeypatch.setenv("NOS_VM_NOM", faux.vm)
    _pont.reinitialiser()


def _parametres(champs):
    """Le message `ParametresCommit` d'un `Appliquer`, avec les valeurs par defaut si absent."""
    defaut = {"dry_run": False, "format_dry_run": "", "sans_validation": False,
              "commentaire": "", "label": "", "no_networking": False}
    res = dict(defaut)
    res.update(champs.get("parametres", {}))
    return res


# exigence: NSO-PYAPI-MAAPI-03
def test_single_write_trans_ordre_des_appels(faux_serveur, environnement_pont):
    with ncs.maapi.single_write_trans("admin", "python") as t:
        t.set_elem("x", "/ex:top/leaf")
        t.apply()

    assert faux_serveur.noms() == [
        "OuvrirSession", "OuvrirTransaction", "Ecrire", "Appliquer", "FermerTransaction", "FermerSession"]
    session, transaction, ecrire, appliquer, fermer_t, fermer_s = [c for _, c in faux_serveur.appels]
    sid = faux_serveur.ids_sessions[0]
    tid = faux_serveur.ids_transactions[0]
    assert session["utilisateur"] == "admin"
    assert session["nom_contexte"] == "python"
    assert session["contexte"]["vm"] == faux_serveur.vm
    assert transaction["base"] == "BASE_RUNNING"
    assert transaction["mode"] == "MODE_ECRITURE"
    assert transaction["session"] == sid
    assert ecrire["chemin"] == "/ex:top/leaf"
    assert ecrire["valeur"] == "x"
    assert ecrire["contexte"]["transaction"] == tid
    assert appliquer["contexte"]["transaction"] == tid
    assert _parametres(appliquer)["dry_run"] is False
    assert fermer_t["contexte"]["transaction"] == tid
    assert fermer_s["session"] == sid
    assert faux_serveur.transactions_ouvertes == {}


# exigence: NSO-PYAPI-MAAPI-02, NSO-PYAPI-MAAPI-03
def test_exception_dans_with_abandonne_la_transaction(faux_serveur, environnement_pont):
    panne = _Panne("panne volontaire")
    with pytest.raises(_Panne) as info:
        with ncs.maapi.single_write_trans("admin", "python") as t:
            t.set_elem("x", "/ex:top/leaf")
            raise panne

    assert info.value is panne
    noms = faux_serveur.noms()
    assert "Ecrire" in noms
    assert "Appliquer" not in noms
    assert "Abandonner" in noms or "FermerTransaction" in noms
    assert noms[-1] == "FermerSession"
    assert faux_serveur.sessions_ouvertes == {}
    assert faux_serveur.transactions_ouvertes == {}


# exigence: NSO-PYAPI-MAAPI-03
def test_single_read_trans_refuse_l_ecriture(faux_serveur, environnement_pont):
    with ncs.maapi.single_read_trans("admin", "python") as t:
        with pytest.raises(Exception) as info:
            t.set_elem("x", "/ex:top/leaf")
        assert not isinstance(info.value, NotImplementedError)
        with pytest.raises(Exception) as info2:
            t.set_elem2("x", "/ex:top/leaf")
        assert not isinstance(info2.value, NotImplementedError)

    assert faux_serveur.champs("OuvrirTransaction")[0]["mode"] == "MODE_LECTURE"
    assert faux_serveur.compter("Ecrire") == 0
    assert faux_serveur.donnees == {}


# exigence: NSO-PYAPI-MAAPI-02, NSO-PYAPI-MAAPI-04
def test_session_et_deux_transactions_de_lecture(faux_serveur, environnement_pont):
    with ncs.maapi.Maapi() as m:
        with ncs.maapi.Session(m, "admin", "python") as s:
            assert s.usid == faux_serveur.ids_sessions[0]
            t1 = m.start_read_trans()
            th1 = t1.th
            assert t1.maapi is m
            t1.finish()
            t2 = m.start_read_trans()
            th2 = t2.th
            t2.finish()
            assert th1 != th2
        assert faux_serveur.sessions_ouvertes == {}

    assert faux_serveur.noms() == [
        "OuvrirSession", "OuvrirTransaction", "FermerTransaction",
        "OuvrirTransaction", "FermerTransaction", "FermerSession"]
    assert len(faux_serveur.ids_sessions) == 1
    assert [c["session"] for c in faux_serveur.champs("OuvrirTransaction")] == faux_serveur.ids_sessions * 2
    assert [c["mode"] for c in faux_serveur.champs("OuvrirTransaction")] == ["MODE_LECTURE"] * 2
    assert _pont.client() is _pont.client()


# exigence: NSO-PYAPI-MAAPI-04
def test_get_elem_chemin_transmis_et_valeur_str(faux_serveur, environnement_pont):
    chemin = "/ncs:devices/device{ce0}/address"
    faux_serveur.donnees[chemin] = "192.0.2.10"
    with ncs.maapi.single_read_trans("admin", "python") as t:
        valeur = t.get_elem(chemin)
        assert str(valeur) == "192.0.2.10"
        assert valeur == "192.0.2.10"
        valeur2 = t.maapi.get_elem(t.th, chemin)
        assert str(valeur2) == "192.0.2.10"

    tid = faux_serveur.ids_transactions[0]
    lectures = faux_serveur.champs("Lire")
    assert [c["chemin"] for c in lectures] == [chemin, chemin]
    assert [c["contexte"]["transaction"] for c in lectures] == [tid, tid]


# exigence: NSO-PYAPI-MAAPI-04
def test_chemins_a_cles_multiples_et_caracteres_speciaux(faux_serveur, environnement_pont):
    chemins = [
        "/ex:top/link{r1 eth0}/metric",
        '/ex:top/name{"x y"}/leaf',
        '/ex:top/tag{"a}b"}/leaf',
        '/ex:top/link{r1 "e t h"}/other:metric',
        "/ex:top/plain{k1}/sub{k2}/leaf",
    ]
    with ncs.maapi.single_write_trans("admin", "python") as t:
        for i, chemin in enumerate(chemins):
            t.set_elem(str(i), chemin)
        for i, chemin in enumerate(chemins):
            assert str(t.get_elem(chemin)) == str(i)
            assert t.exists(chemin) is True

    assert [c["chemin"] for c in faux_serveur.champs("Ecrire")] == chemins
    assert [c["chemin"] for c in faux_serveur.champs("Lire")] == chemins
    assert [c["chemin"] for c in faux_serveur.champs("Existe")] == chemins


# exigence: NSO-PYAPI-MAAPI-04, NSO-PYAPI-MAAPI-07
def test_create_delete_exists(faux_serveur, environnement_pont):
    chemin = "/ex:top/item{k1}"
    with ncs.maapi.single_write_trans("admin", "python") as t:
        assert t.exists(chemin) is False
        t.create(chemin)
        assert t.exists(chemin) is True
        t.delete(chemin)
        assert t.exists(chemin) is False
        assert t.maapi.exists(t.th, chemin) is False

    noms = faux_serveur.noms()
    assert noms[2:-2] == ["Existe", "Creer", "Existe", "Supprimer", "Existe", "Existe"]
    assert faux_serveur.champs("Creer")[0]["chemin"] == chemin
    assert faux_serveur.champs("Supprimer")[0]["chemin"] == chemin
    tid = faux_serveur.ids_transactions[0]
    assert faux_serveur.champs("Creer")[0]["contexte"]["transaction"] == tid


# exigence: NSO-PYAPI-MAAPI-05
def test_apply_erreur_de_validation_transaction_ouverte(faux_serveur, environnement_pont):
    faux_serveur.injecter_erreur("Appliquer", "DONNEES", "/ex:top/leaf : valeur hors limites")
    with ncs.maapi.single_write_trans("admin", "python") as t:
        t.set_elem("999", "/ex:top/leaf")
        with pytest.raises(ncs.maagic.Error) as info:
            t.apply()
        texte = str(info.value)
        assert "/ex:top/leaf" in texte
        assert "valeur hors limites" in texte
        # La transaction reste ouverte et utilisable.
        assert len(faux_serveur.transactions_ouvertes) == 1
        assert "FermerTransaction" not in faux_serveur.noms()
        assert str(t.get_elem("/ex:top/leaf")) == "999"
        t.apply()

    assert faux_serveur.compter("Appliquer") == 2
    assert faux_serveur.commits == 1
    assert faux_serveur.transactions_ouvertes == {}


# exigence: NSO-PYAPI-MAAPI-05, NSO-PYAPI-MAAPI-14
def test_apply_params_dry_run_native(faux_serveur, environnement_pont):
    faux_serveur.resultat_dry_run = "ce0 : set leaf 7"
    with ncs.maapi.single_write_trans("admin", "python") as t:
        t.set_elem("7", "/ex:top/leaf")
        params = t.get_params()
        assert params.dry_run_native() is params
        resultat = t.apply_params(True, params)
        assert isinstance(resultat, dict)
        assert "dry-run" in resultat
        assert "ce0 : set leaf 7" in repr(resultat)

    appel = faux_serveur.champs("Appliquer")[0]
    parametres = _parametres(appel)
    assert parametres["dry_run"] is True
    assert parametres["format_dry_run"] == "native"
    assert parametres["sans_validation"] is False
    assert appel["contexte"]["transaction"] == faux_serveur.ids_transactions[0]
    assert faux_serveur.commits == 0


# exigence: NSO-PYAPI-MAAPI-06
def test_retry_on_conflict_reessaie_puis_remonte(faux_serveur, environnement_pont):
    essais = []

    @ncs.maapi.retry_on_conflict()
    def travail():
        with ncs.maapi.single_write_trans("admin", "python") as t:
            essais.append(t.th)
            t.set_elem("1", "/ex:top/leaf")
            t.apply()
        return "fait"

    faux_serveur.injecter_erreur("Appliquer", "CONFLIT", "conflit simule", fois=2)
    assert travail() == "fait"
    assert len(essais) == 3
    assert len(set(essais)) == 3  # chaque essai dans une transaction neuve
    assert faux_serveur.compter("OuvrirTransaction") == 3
    assert faux_serveur.compter("Appliquer") == 3
    assert faux_serveur.commits == 1
    assert faux_serveur.transactions_ouvertes == {}

    # Une seule reprise autorisee : deux essais, puis le conflit remonte.
    essais.clear()
    debut = len(faux_serveur.appels)

    @ncs.maapi.retry_on_conflict(retries=1)
    def travail_une_reprise():
        with ncs.maapi.single_write_trans("admin", "python") as t:
            essais.append(t.th)
            t.apply()

    faux_serveur.injecter_erreur("Appliquer", "CONFLIT", "conflit persistant", fois=2)
    with pytest.raises(ncs.maapi.ConflictError) as info:
        travail_une_reprise()
    assert "conflit persistant" in str(info.value)
    assert len(essais) == 2
    assert faux_serveur.noms(debut).count("Appliquer") == 2
    assert faux_serveur.transactions_ouvertes == {}

    # Une autre exception remonte aussitot, sans reprise.
    essais.clear()

    @ncs.maapi.retry_on_conflict()
    def travail_en_panne():
        essais.append(1)
        raise _Panne("pas un conflit")

    with pytest.raises(_Panne):
        travail_en_panne()
    assert essais == [1]


# exigence: NSO-PYAPI-MAAPI-06
def test_run_with_retry_methode(faux_serveur, environnement_pont):
    with ncs.maapi.Maapi() as m:
        with ncs.maapi.Session(m, "admin", "python"):
            # fun rend True : transaction appliquee.
            vues = []

            def fun_vrai(t):
                assert isinstance(t, ncs.maapi.Transaction)
                vues.append(t.th)
                t.set_elem("1", "/ex:top/leaf")
                return True

            debut = len(faux_serveur.appels)
            assert m.run_with_retry(fun_vrai, max_num_retries=10) is True
            noms = faux_serveur.noms(debut)
            assert noms[0] == "OuvrirTransaction"
            assert noms.index("Ecrire") < noms.index("Appliquer")
            assert noms.count("Appliquer") == 1
            assert faux_serveur.champs("OuvrirTransaction", debut)[0]["mode"] == "MODE_ECRITURE"
            assert faux_serveur.champs("OuvrirTransaction", debut)[0]["base"] == "BASE_RUNNING"
            assert faux_serveur.commits == 1
            assert faux_serveur.transactions_ouvertes == {}

            # fun rend False : transaction abandonnee, rien d'applique.
            debut = len(faux_serveur.appels)
            assert m.run_with_retry(lambda t: False) is False
            noms = faux_serveur.noms(debut)
            assert "Appliquer" not in noms
            assert "Abandonner" in noms or "FermerTransaction" in noms
            assert faux_serveur.commits == 1
            assert faux_serveur.transactions_ouvertes == {}

            # fun leve une exception : elle remonte, sans reprise.
            panne = _Panne("panne de fun")
            compte = []

            def fun_en_panne(t):
                compte.append(1)
                raise panne

            debut = len(faux_serveur.appels)
            with pytest.raises(_Panne) as info:
                m.run_with_retry(fun_en_panne)
            assert info.value is panne
            assert compte == [1]
            assert faux_serveur.noms(debut).count("OuvrirTransaction") == 1
            assert "Appliquer" not in faux_serveur.noms(debut)
            assert faux_serveur.transactions_ouvertes == {}

            # conflit a l'application : rejoue dans une transaction neuve a chaque fois.
            compte.clear()

            def fun_comptee(t):
                compte.append(t.th)
                return True

            faux_serveur.injecter_erreur("Appliquer", "CONFLIT", "conflit simule", fois=2)
            assert m.run_with_retry(fun_comptee, max_num_retries=10) is True
            assert len(compte) == 3
            assert len(set(compte)) == 3

            # conflit levé par fun elle-meme : rejoue aussi.
            compte.clear()

            def fun_conflit_puis_vrai(t):
                compte.append(1)
                if len(compte) == 1:
                    raise ncs.maapi.ConflictError("conflit de fun")
                return True

            assert m.run_with_retry(fun_conflit_puis_vrai) is True
            assert len(compte) == 2

            # trop de conflits : la derniere erreur de conflit est levee (une reprise = deux essais).
            compte.clear()
            faux_serveur.injecter_erreur("Appliquer", "CONFLIT", "conflit sans fin", fois=2)
            with pytest.raises(ncs.maapi.ConflictError):
                m.run_with_retry(fun_comptee, max_num_retries=1)
            assert len(compte) == 2
            assert faux_serveur.transactions_ouvertes == {}


# exigence: NSO-PYAPI-MAAPI-01, BRIEF-PROD-1, BRIEF-TEST-1
def test_parametres_de_connexion_et_adresse_du_pont(faux_serveur, environnement_pont, monkeypatch):
    # Les parametres ip, port et path sont acceptes ; la connexion passe par NOS_PONT_ADRESSE.
    with ncs.maapi.Maapi(ip="127.0.0.1", port=4569, path="/x") as m:
        numero = m.start_user_session("admin", "python")
        assert numero == faux_serveur.ids_sessions[0]
        m.end_user_session()
    assert faux_serveur.noms() == ["OuvrirSession", "FermerSession"]
    assert all(c["contexte"]["vm"] == faux_serveur.vm for c in faux_serveur.champs("OuvrirSession"))

    # Sans adresse : erreur claire qui nomme la variable, jamais le jeton ; aucun appel.
    monkeypatch.delenv("NOS_PONT_ADRESSE")
    monkeypatch.setenv("NOS_PONT_JETON", faux_serveur.jeton)
    _pont.reinitialiser()
    avant = len(faux_serveur.appels)
    with pytest.raises(ncs.maagic.Error) as info:
        with ncs.maapi.Maapi() as m:
            m.start_user_session("admin", "python")
    assert "NOS_PONT_ADRESSE" in str(info.value)
    assert faux_serveur.jeton not in str(info.value)
    assert len(faux_serveur.appels) == avant


# exigence: BRIEF-SEC-1
def test_jeton_invalide_connexion_refusee(faux_serveur, environnement_pont, monkeypatch):
    # Jeton faux : refuse par le serveur, exception claire, aucune donnee servie.
    faux_serveur.donnees["/ex:top/leaf"] = "secret-de-test"
    faux_jeton = "ab" * 32
    monkeypatch.setenv("NOS_PONT_JETON", faux_jeton)
    _pont.reinitialiser()
    with pytest.raises(ncs.maagic.Error) as info:
        with ncs.maapi.single_read_trans("admin", "python") as t:
            t.get_elem("/ex:top/leaf")
    texte = str(info.value) + repr(info.value)
    assert faux_jeton not in texte
    assert faux_serveur.jeton not in texte
    assert "secret-de-test" not in texte
    assert faux_serveur.refus >= 1
    assert faux_serveur.appels == []

    # Jeton absent : l'erreur nomme la variable (ou le jeton), aucun appel n'est servi.
    monkeypatch.delenv("NOS_PONT_JETON", raising=False)
    _pont.reinitialiser()
    refus = faux_serveur.refus
    with pytest.raises(Exception) as info2:
        with ncs.maapi.single_read_trans("admin", "python") as t:
            t.get_elem("/ex:top/leaf")
    assert not isinstance(info2.value, NotImplementedError)
    assert "NOS_PONT_JETON" in str(info2.value) or "jeton" in str(info2.value).lower()
    assert faux_serveur.appels == []
    assert faux_serveur.refus >= refus

    # Le bon jeton est lu une fois, puis retire de l'environnement (et de lui seul).
    import os
    _reprendre(faux_serveur, monkeypatch)
    assert _pont.lire_jeton() == faux_serveur.jeton
    assert "NOS_PONT_JETON" not in os.environ
    assert "NOS_PONT_ADRESSE" in os.environ
    assert _pont.lire_jeton() == faux_serveur.jeton


# exigence: BRIEF-JUR-4
def test_methode_non_prise_en_charge_nomme_l_api(faux_serveur, environnement_pont):
    m = ncs.maapi.Maapi()
    cas = [
        ("netconf_ssh_call_home", ("hote-de-test",)),
        ("cursor", (1, "/ex:top/item")),
        ("start_trans_in_trans", (1, 1)),
        ("attach", (1,)),
        ("authenticate", ("admin", "mot-de-passe-de-test", 1)),
    ]
    for nom, arguments in cas:
        with pytest.raises(NotImplementedError) as info:
            getattr(m, nom)(*arguments)
        message = str(info.value)
        assert "ncs.maapi.Maapi." + nom in message
        assert message.endswith(SUFFIXE)
    assert faux_serveur.appels == []


# exigence: NSO-PYAPI-MAAGIC-09
def test_key_formate_les_cles(environnement_pont):
    assert str(ncs.maapi.Key(("a", "b"))) == "{a b}"
    assert str(ncs.maapi.Key(["a", "b"])) == "{a b}"
    assert str(ncs.maapi.Key("a")) == "{a}"
    assert str(ncs.maapi.Key("x y")) == '{"x y"}'
    assert str(ncs.maapi.Key(("r 1", "e"))) == '{"r 1" e}'
    assert str(ncs.maapi.Key("a}b")) == '{"a}b"}'
    assert str(ncs.maapi.Key("a{b")) == '{"a{b"}'


# exigence: NSO-PYAPI-MAAPI-02
def test_deux_fils_deux_transactions(faux_serveur, environnement_pont):
    barriere = threading.Barrier(2, timeout=5)
    resultats = {"a": {}, "b": {}}

    def travail(nom):
        res = resultats[nom]
        chemin = "/ex:top/leaf-" + nom
        try:
            with ncs.maapi.single_write_trans("admin", "python") as t:
                res["th"] = t.th
                barriere.wait()  # les deux transactions sont ouvertes en meme temps
                t.set_elem("v-" + nom, chemin)
                barriere.wait()
                res["existe"] = t.exists(chemin)
                res["valeur"] = str(t.get_elem(chemin))
                t.apply()
        except BaseException as erreur:  # rapporte dans le fil principal
            res["erreur"] = erreur
            barriere.abort()

    fils = [threading.Thread(target=travail, args=(nom,), daemon=True) for nom in ("a", "b")]
    for fil in fils:
        fil.start()
    for fil in fils:
        fil.join(20)
    assert not any(fil.is_alive() for fil in fils)
    assert "erreur" not in resultats["a"] and "erreur" not in resultats["b"], resultats
    assert resultats["a"]["th"] != resultats["b"]["th"]
    assert resultats["a"]["existe"] is True and resultats["b"]["existe"] is True
    assert resultats["a"]["valeur"] == "v-a" and resultats["b"]["valeur"] == "v-b"

    def transaction_de(nom, rpc):
        suffixe = "-" + nom
        trouves = [c["contexte"]["transaction"] for c in faux_serveur.champs(rpc)
                   if c["chemin"].endswith(suffixe)]
        assert len(trouves) == 1, (rpc, nom, trouves)
        return trouves[0]

    tid_a = transaction_de("a", "Ecrire")
    tid_b = transaction_de("b", "Ecrire")
    assert tid_a != tid_b
    assert {tid_a, tid_b} == set(faux_serveur.ids_transactions)
    assert transaction_de("a", "Existe") == tid_a and transaction_de("b", "Existe") == tid_b
    assert transaction_de("a", "Lire") == tid_a and transaction_de("b", "Lire") == tid_b
    assert sorted(c["contexte"]["transaction"] for c in faux_serveur.champs("Appliquer")) == sorted([tid_a, tid_b])
    assert faux_serveur.transactions_ouvertes == {}
    assert faux_serveur.sessions_ouvertes == {}


# exigence: NSO-PYAPI-MAAPI-02
def test_fermeture_sans_session_ni_transaction_restante(faux_serveur, environnement_pont):
    def rien_ouvert():
        assert faux_serveur.sessions_ouvertes == {}
        assert faux_serveur.transactions_ouvertes == {}

    # a : sortie normale.
    with ncs.maapi.single_read_trans("admin", "python") as t:
        t.exists("/ex:top")
    rien_ouvert()

    # b : exception du client dans le bloc.
    with pytest.raises(_Panne):
        with ncs.maapi.single_write_trans("admin", "python") as t:
            t.exists("/ex:top")
            raise _Panne("b")
    rien_ouvert()

    # c : Maapi, Session et transaction imbriquees, exception au plus profond.
    with pytest.raises(_Panne):
        with ncs.maapi.Maapi() as m:
            with ncs.maapi.Session(m, "admin", "python"):
                with m.start_write_trans() as t:
                    t.exists("/ex:top")
                    raise _Panne("c")
    rien_ouvert()

    # d : erreur du serveur dans le bloc.
    faux_serveur.injecter_erreur("Ecrire", "DONNEES", "refus simule")
    with pytest.raises(ncs.maagic.Error):
        with ncs.maapi.single_write_trans("admin", "python") as t:
            t.set_elem("1", "/ex:top/leaf")
    rien_ouvert()

    assert len(faux_serveur.ids_sessions) == 4
    assert len(faux_serveur.ids_transactions) == 4
    assert faux_serveur.compter("OuvrirSession") == faux_serveur.compter("FermerSession")


# exigence: BRIEF-SIG-4
def test_traceparent_transmis_a_chaque_appel(faux_serveur, environnement_pont, monkeypatch):
    # Variable TRACEPARENT posee avant le premier appel : tous les appels la portent.
    valeur = "00-1234567890abcdef1234567890abcdef-1122334455667788-01"
    monkeypatch.setenv("TRACEPARENT", valeur)
    _reprendre(faux_serveur, monkeypatch)
    with ncs.maapi.single_write_trans("admin", "python") as t:
        t.set_elem("1", "/ex:top/leaf")
        t.exists("/ex:top/leaf")
        t.apply()
    assert len(faux_serveur.appels) == 7
    assert [c["contexte"]["traceparent"] for _, c in faux_serveur.appels] == [valeur] * 7

    # Variable absente : un identifiant W3C est cree, le meme pour tous les appels du processus.
    monkeypatch.delenv("TRACEPARENT")
    _reprendre(faux_serveur, monkeypatch)
    debut = len(faux_serveur.appels)
    with ncs.maapi.single_read_trans("admin", "python") as t:
        t.exists("/ex:top/leaf")
    with ncs.maapi.single_read_trans("admin", "python") as t:
        t.exists("/ex:top/leaf")
    suite = [c["contexte"]["traceparent"] for _, c in faux_serveur.appels[debut:]]
    assert len(suite) == 10
    assert TRACE_W3C.match(suite[0])
    assert set(suite) == {suite[0]}
    assert suite[0] != valeur


# exigence: NSO-PYAPI-MAAPI-07
def test_safe_create_safe_delete_safe_get_elem(faux_serveur, environnement_pont):
    chemin = "/ex:top/item{k1}"
    faux_serveur.donnees[chemin] = ""
    with ncs.maapi.single_write_trans("admin", "python") as t:
        # safe_create sur un element existant : rien d'envoye a creer, aucune erreur.
        t.safe_create(chemin)
        assert faux_serveur.compter("Creer") == 0
        # puis sur un element absent : cree.
        del faux_serveur.donnees[chemin]
        t.safe_create(chemin)
        assert faux_serveur.compter("Creer") == 1
        assert chemin in faux_serveur.donnees
        # safe_delete present : supprime ; absent : aucune erreur, rien d'envoye a supprimer.
        t.safe_delete(chemin)
        assert faux_serveur.compter("Supprimer") == 1
        assert chemin not in faux_serveur.donnees
        t.safe_delete(chemin)
        assert faux_serveur.compter("Supprimer") == 1
        # safe_get_elem : None si absent, la valeur sinon.
        feuille = "/ex:top/leaf"
        assert t.safe_get_elem(feuille) is None
        faux_serveur.donnees[feuille] = "12"
        assert str(t.safe_get_elem(feuille)) == "12"
        # formes de Maapi (avec th).
        m = t.maapi
        m.safe_create(t.th, chemin)
        assert chemin in faux_serveur.donnees
        m.safe_create(t.th, chemin)
        assert faux_serveur.compter("Creer") == 2
        m.safe_delete(t.th, chemin)
        assert chemin not in faux_serveur.donnees
        del faux_serveur.donnees[feuille]
        assert m.safe_get_elem(t.th, feuille) is None


# exigence: NSO-PYAPI-MAAPI-09
def test_apply_template_transmet_nom_variables_et_chemin(faux_serveur, environnement_pont):
    variables = [("NOM", "'valeur un'"), ("N", "3"), ("DEUX", '"it\'s"')]
    with ncs.maapi.single_write_trans("admin", "python") as t:
        t.maapi.apply_template(t.th, "mon-template", "/ex:svc{1}", variables, flags=0)
        t.maapi.apply_template(t.th, "autre", "/ex:svc{2}", None, flags=3)
        t.apply_template("mon-template", "/ex:svc{3}", variables)

    tid = faux_serveur.ids_transactions[0]
    un, deux, trois = faux_serveur.champs("AppliquerTemplate")
    assert un["nom"] == "mon-template"
    assert un["chemin_contexte"] == "/ex:svc{1}"
    assert un["variables"] == [{"nom": "NOM", "valeur": "'valeur un'"}, {"nom": "N", "valeur": "3"},
                               {"nom": "DEUX", "valeur": '"it\'s"'}]
    assert un["drapeaux"] == 0
    assert un["contexte"]["transaction"] == tid
    assert deux["nom"] == "autre"
    assert deux["variables"] == []
    assert deux["drapeaux"] == 3
    assert trois["chemin_contexte"] == "/ex:svc{3}"
    assert [v["nom"] for v in trois["variables"]] == ["NOM", "N", "DEUX"]


# exigence: NSO-PYAPI-MAAPI-14
def test_commit_params_options_de_j6(faux_serveur, environnement_pont):
    neuf = ncs.maapi.CommitParams()
    assert neuf.is_dry_run() is False
    assert neuf.is_no_networking() is False
    assert neuf.get_dry_run_outformat() is None
    assert neuf.get_comment() is None
    assert neuf.get_label() is None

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
        natif = p.get_dry_run_outformat()
        assert natif is not None
        t.apply_params(True, p)

        px = t.get_params().dry_run_xml()
        pc = t.get_params().dry_run_cli()
        assert px.get_dry_run_outformat() is not None
        assert len({repr(natif), repr(px.get_dry_run_outformat()), repr(pc.get_dry_run_outformat())}) == 3
        t.apply_params(True, px)
        t.apply_params(True, pc)
        t.apply_params(True, t.get_params().comment("seul"))
        t.apply()

    base = {"dry_run": False, "format_dry_run": "", "sans_validation": False,
            "commentaire": "", "label": "", "no_networking": False}
    appels = [_parametres(c) for c in faux_serveur.champs("Appliquer")]
    assert appels[0] == dict(base, dry_run=True, format_dry_run="native", no_networking=True,
                             commentaire="un commentaire", label="une-etiquette")
    assert appels[1] == dict(base, dry_run=True, format_dry_run="xml")
    assert appels[2] == dict(base, dry_run=True, format_dry_run="cli")
    assert appels[3] == dict(base, commentaire="seul")
    assert appels[4] == base

    # Une option que le pont ne transmet pas reste un squelette nomme.
    with pytest.raises(NotImplementedError) as info:
        ncs.maapi.CommitParams().commit_queue_async()
    assert str(info.value).endswith(SUFFIXE)


# exigence: NSO-PYAPI-MAAPI-01
def test_load_schemas_et_msock(faux_serveur, environnement_pont):
    valeurs = [ncs.maapi.LOAD_SCHEMAS_LOAD, ncs.maapi.LOAD_SCHEMAS_SKIP, ncs.maapi.LOAD_SCHEMAS_RELOAD, True]
    for valeur in valeurs:
        with ncs.maapi.Maapi(load_schemas=valeur) as m:
            numero = m.start_user_session("admin", "python")
            assert numero == faux_serveur.ids_sessions[-1]
            m.end_user_session()
    assert faux_serveur.sessions_ouvertes == {}
    assert faux_serveur.compter("OuvrirSession") == len(valeurs)

    # msock : l'objet de connect() est accepte ; ip, port et path restent sans effet.
    msock = ncs.maapi.connect(ip="127.0.0.1", port=4569, path="/x")
    with ncs.maapi.Maapi(ip="198.51.100.7", port=1, path="/inexistant/nso-ipc", msock=msock) as m:
        numero = m.start_user_session("admin", "python")
        assert numero == faux_serveur.ids_sessions[-1]
        m.end_user_session()
    assert faux_serveur.compter("OuvrirSession") == len(valeurs) + 1
    assert faux_serveur.sessions_ouvertes == {}
    # Ce que la doc dit d'un rechargement de schema (objets `maagic` invalides) est verifie par WP614T.


# exigence: BRIEF-SEC-5
def test_erreurs_du_pont_converties_sans_jeton(faux_serveur, environnement_pont):
    def verifier_texte(exc):
        texte = str(exc) + repr(exc) + " ".join(str(a) for a in exc.args)
        assert faux_serveur.jeton not in texte
        assert faux_serveur.adresse not in texte
        assert not isinstance(exc, grpc.RpcError)

    def tenter():
        with pytest.raises(Exception) as info:
            with ncs.maapi.Maapi() as m:
                m.start_user_session("admin", "python")
        return info.value

    servies = 0

    # Fautes de protocole (statut gRPC) : exceptions Python typees.
    for code, attendu in [
        (grpc.StatusCode.UNAVAILABLE, ConnectionError),
        (grpc.StatusCode.DEADLINE_EXCEEDED, TimeoutError),
        (grpc.StatusCode.PERMISSION_DENIED, (ncs.maagic.Error, PermissionError)),
    ]:
        faux_serveur.injecter_erreur("OuvrirSession", code, "refus simule")
        exc = tenter()
        servies += 1
        assert faux_serveur.compter("OuvrirSession") == servies
        assert isinstance(exc, attendu), (code, exc)
        verifier_texte(exc)

    # Message mal forme.
    faux_serveur.injecter_octets("OuvrirSession", b"\xff\xff\xff\xff")
    exc = tenter()
    servies += 1
    assert faux_serveur.compter("OuvrirSession") == servies
    assert not isinstance(exc, NotImplementedError)
    verifier_texte(exc)

    # Erreurs metier rendues dans la reponse.
    for code, attendu in [
        ("DELAI", TimeoutError),
        ("NON_SUPPORTE", NotImplementedError),
        ("INTERNE", ncs.maagic.Error),
        ("INCONNU", ncs.maagic.Error),
        ("DONNEES", ncs.maagic.Error),
    ]:
        faux_serveur.injecter_erreur("OuvrirSession", code, "echec simule " + code)
        exc = tenter()
        servies += 1
        assert faux_serveur.compter("OuvrirSession") == servies
        assert isinstance(exc, attendu), (code, exc)
        if code == "NON_SUPPORTE":
            assert str(exc).endswith(SUFFIXE)
        if code == "INTERNE":
            assert "erreur interne du serveur" in str(exc)
        verifier_texte(exc)

    # Serveur arrete : la faute vient de la bibliotheque gRPC, dont le texte nomme la socket.
    faux_serveur.arreter()
    resultat = {}

    def appel():
        try:
            with ncs.maapi.Maapi() as m:
                m.start_user_session("admin", "python")
        except BaseException as erreur:
            resultat["exc"] = erreur

    fil = threading.Thread(target=appel, daemon=True)
    fil.start()
    fil.join(20)
    assert not fil.is_alive()
    exc = resultat["exc"]
    assert isinstance(exc, (ConnectionError, TimeoutError)), exc
    verifier_texte(exc)
