"""Tests verrouilles de `ncs.maagic` (WP614T).

Ils parlent au faux serveur de `conftest.py` (WP613T, non modifie) a travers une transaction
`ncs.maapi` : on verifie les appels recus (chemins, valeurs, lots de lecture) et l'etat des donnees
du faux serveur. Ils sont rouges tant que WP614 n'a pas ecrit les corps (`NotImplementedError`).

Modele d'essai : ecrit par le projet (deux modules inventes, `ex` et `ox`), donne au faux serveur
par `charger_modele`. Conventions du modele (a suivre par `maagic.py`) :
  - `Schema("/")` decrit la racine ; ses `enfants` sont qualifies (`ex:top`). Un enfant d'un autre
    noeud est qualifie (`ox:value`) seulement quand il vient d'un autre module (ajout par augment) ;
    l'ordre de `enfants` est l'ordre de chargement (le premier module l'emporte sur une collision).
  - un choix est un noeud de genre `autre` et de `type_yang` `choice` dont les `enfants` sont ses
    cas ; un cas est de genre `autre`, de `type_yang` `case`, avec ses feuilles en `enfants`. Les
    feuilles d'un cas sont aussi listees dans les `enfants` du conteneur, et le modele repond au
    chemin de donnees (`/ex:top/ip`) comme au chemin de schema (`/ex:top/mode/by-ip/ip`).
  - `type_yang` : noms de types YANG de base (`uint16`, `string`, `boolean`, `decimal64`,
    `enumeration`, `bits`, `empty`, `identityref`, `leafref`).
  - une valeur de leaf-list s'adresse comme une entree de liste (`/ex:top/tags{a}`) et la
    leaf-list se lit par `ListerCles` ; le parent d'un `..` est toujours un conteneur dans ces tests.
  - `ListerCles`, la suppression d'une liste entiere et l'exclusivite des cas sont ajoutes au faux
    serveur par `_preparer` (methodes posees sur l'instance) : aucun second faux serveur.
Les chemins que le client envoie peuvent porter le prefixe de module a chaque pas ou seulement quand
il change : le faux serveur de ces tests les ramene a une forme canonique (`_canon`) avant usage.
"""

import collections
import decimal
import re

import pytest

import ncs
import ncs.maagic
import ncs.maapi
from ncs._proto import pont_python_pb2 as pb

SUFFIXE = "non pris en charge par NOS"

# ---------------------------------------------------------------------------------------------
# Outils : formes canoniques des chemins, modele d'essai, faux serveur complete
# ---------------------------------------------------------------------------------------------

_PAS = re.compile(r'/([^/{]*)(\{(?:"[^"]*"|[^}])*\})?')
_CLES = re.compile(r'\{(?:"[^"]*"|[^}])*\}')


def _canon(chemin):
    """Forme canonique : prefixe de module a CHAQUE pas (`/ex:top/ex:lst{k}/ex:port`)."""
    if chemin in ("", "/"):
        return "/"
    sortie = []
    module = None
    for m in _PAS.finditer(chemin):
        nom = m.group(1)
        cles = m.group(2) or ""
        if ":" in nom:
            module, nom = nom.split(":", 1)
        sortie.append("/%s:%s%s" % (module, nom, cles))
    return "".join(sortie)


def _sans_cles(chemin):
    return _CLES.sub("", chemin)


class _Donnees(dict):
    """Donnees du faux serveur : toute cle est ramenee a la forme canonique."""

    def __contains__(self, chemin):
        return dict.__contains__(self, _canon(chemin))

    def __getitem__(self, chemin):
        return dict.__getitem__(self, _canon(chemin))

    def __setitem__(self, chemin, valeur):
        dict.__setitem__(self, _canon(chemin), valeur)

    def __delitem__(self, chemin):
        dict.__delitem__(self, _canon(chemin))

    def get(self, chemin, defaut=None):
        return dict.get(self, _canon(chemin), defaut)

    def pop(self, chemin, *defaut):
        return dict.pop(self, _canon(chemin), *defaut)


class _Modele(dict):
    """Schema du faux serveur : la recherche ramene le chemin demande a la forme canonique."""

    def get(self, chemin, defaut=None):
        return dict.get(self, _canon(chemin), defaut)


_NS = {"ex": "urn:nos-test:ex", "ox": "urn:nos-test:ox"}


def _modele():
    m = {}

    def n(chemin, genre, type_yang="", enfants=(), cles=(), presence=False, config=True):
        canon = _canon(chemin)
        module, nom = canon.rsplit("/", 1)[-1].split(":", 1)
        m[canon] = {"nom": nom, "espace_de_noms": _NS[module], "genre": genre, "type_yang": type_yang,
                    "cles": list(cles), "enfants": list(enfants), "presence": presence, "config": config}

    m["/"] = {"nom": "", "espace_de_noms": "", "genre": "autre", "type_yang": "", "cles": [],
              "enfants": ["ex:top"], "presence": False, "config": True}
    n("/ex:top", "conteneur", enfants=[
        "name", "listen-ports", "keep_alive", "port", "enabled", "backup", "ratio", "desc", "mtu",
        "state", "perms", "flag", "kind", "peer", "value", "ox:value", "tags", "pres", "sub", "mode",
        "ip", "host", "uptime", "lst", "link", "big", "cache"])
    for nom, type_yang in [("name", "string"), ("listen-ports", "uint16"), ("keep_alive", "string"),
                           ("port", "uint16"), ("enabled", "boolean"), ("backup", "boolean"),
                           ("ratio", "decimal64"), ("desc", "string"), ("mtu", "uint32"),
                           ("state", "enumeration"), ("perms", "bits"), ("flag", "empty"),
                           ("kind", "identityref"), ("peer", "leafref"), ("value", "string"),
                           ("ip", "string"), ("host", "string")]:
        n("/ex:top/" + nom, "feuille", type_yang)
    n("/ex:top/ox:value", "feuille", "string")
    n("/ex:top/uptime", "feuille", "uint32", config=False)
    n("/ex:top/tags", "liste_de_feuilles", "string")
    n("/ex:top/pres", "conteneur", enfants=["level"], presence=True)
    n("/ex:top/pres/level", "feuille", "uint8")
    n("/ex:top/mode", "autre", "choice", enfants=["by-ip", "by-name"])
    n("/ex:top/mode/by-ip", "autre", "case", enfants=["ip"])
    n("/ex:top/mode/by-name", "autre", "case", enfants=["host"])
    n("/ex:top/mode/by-ip/ip", "feuille", "string")
    n("/ex:top/mode/by-name/host", "feuille", "string")
    n("/ex:top/sub", "conteneur", enfants=["x", "y", "e", "st", "max-conns", "items", "oper"])
    for nom, type_yang, config in [("x", "string", True), ("y", "uint16", True), ("e", "empty", True),
                                   ("st", "enumeration", True), ("max-conns", "uint16", True),
                                   ("oper", "uint32", False)]:
        n("/ex:top/sub/" + nom, "feuille", type_yang, config=config)
    n("/ex:top/sub/items", "liste", cles=["iid"], enfants=["iid", "v"])
    n("/ex:top/sub/items/iid", "feuille", "string")
    n("/ex:top/sub/items/v", "feuille", "string")
    n("/ex:top/lst", "liste", cles=["name"], enfants=["name", "port"])
    n("/ex:top/lst/name", "feuille", "string")
    n("/ex:top/lst/port", "feuille", "uint16")
    n("/ex:top/link", "liste", cles=["a", "b"], enfants=["a", "b", "cost"])
    n("/ex:top/link/a", "feuille", "string")
    n("/ex:top/link/b", "feuille", "string")
    n("/ex:top/link/cost", "feuille", "uint16")
    n("/ex:top/big", "liste", cles=["idx"], enfants=["idx"])
    n("/ex:top/big/idx", "feuille", "string")
    # Sous-arbre lu seulement par le test du cache de schema (aucun autre test ne le touche).
    n("/ex:top/cache", "conteneur", enfants=["c1", "cl"])
    n("/ex:top/cache/c1", "feuille", "uint16")
    n("/ex:top/cache/cl", "liste", cles=["id"], enfants=["id", "port"])
    n("/ex:top/cache/cl/id", "feuille", "string")
    n("/ex:top/cache/cl/port", "feuille", "uint16")
    return m


def _cles_de(faux, chemin):
    """Cles des entrees de la liste `chemin`, dans l'ordre des donnees (listes de valeurs)."""
    base = _canon(chemin) + "{"
    fin = re.compile(r'((?:"[^"]*"|[^}])*)\}')
    vues = []
    for k in list(faux.donnees):
        if k.startswith(base):
            m = fin.match(k, len(base))
            valeurs = [a or b for a, b in re.findall(r'"([^"]*)"|(\S+)', m.group(1))]
            if valeurs not in vues:
                vues.append(valeurs)
    return vues


def _preparer(faux, donnees=None):
    """Charge le modele d'essai, complete le faux serveur (ListerCles, suppression de liste,
    exclusivite des cas) et pose les donnees. Rien ici ne definit un second faux serveur."""
    faux.charger_modele(_modele())
    faux._modele = _Modele(faux._modele)
    faux.donnees = _Donnees()
    faux.lots = []

    def existe(chemin):
        c = _canon(chemin)
        return c in faux.donnees or any(
            k.startswith(c + "/") or k.startswith(c + "{") for k in faux.donnees)

    faux._existe = existe

    def supprimer(requete, contexte):
        reponse = pb.SupprimerReponse()
        c = _canon(requete.chemin)
        if not existe(c):
            return faux._erreur(reponse, "DONNEES", "l'element n'existe pas")
        for k in [k for k in list(faux.donnees)
                  if k == c or k.startswith(c + "/") or k.startswith(c + "{")]:
            del faux.donnees[k]
        return reponse

    faux._rpc_Supprimer = supprimer

    def lister(requete, contexte):
        toutes = _cles_de(faux, requete.chemin)
        debut = 0
        depuis = None
        if requete.HasField("depuis"):
            depuis = list(requete.depuis.valeurs)
            debut = toutes.index(depuis) + 1 if depuis in toutes else len(toutes)
        lot = min(requete.taille_lot or 1000, 1000)
        morceau = toutes[debut:debut + lot]
        faux.lots.append({"chemin": _canon(requete.chemin), "depuis": depuis,
                          "taille_lot": requete.taille_lot, "rendues": len(morceau)})
        reponse = pb.ListerClesReponse(suite=debut + lot < len(toutes))
        for valeurs in morceau:
            reponse.cles.add().valeurs.extend(valeurs)
        if reponse.suite:
            reponse.reprise.valeurs.extend(morceau[-1])
        return reponse

    faux._rpc_ListerCles = lister

    exclusifs = {_canon("/ex:top/ip"): _canon("/ex:top/host"), _canon("/ex:top/host"): _canon("/ex:top/ip")}

    def avec_exclusion(nom):
        original = getattr(faux, "_rpc_" + nom)

        def appel(requete, contexte):
            autre = exclusifs.get(_canon(requete.chemin))
            if autre is not None:
                faux.donnees.pop(autre, None)  # le serveur applique l'exclusivite des cas
            return original(requete, contexte)

        setattr(faux, "_rpc_" + nom, appel)

    avec_exclusion("Ecrire")
    avec_exclusion("Creer")
    for chemin, valeur in (donnees or {}).items():
        faux.donnees[chemin] = valeur


def _transaction():
    return ncs.maapi.single_write_trans("admin", "python")


def _ecritures(faux, depuis=0):
    return [(_canon(c["chemin"]), c["valeur"]) for c in faux.champs("Ecrire", depuis)]


def _chemins(faux, rpc, depuis=0):
    return [_canon(c["chemin"]) for c in faux.champs(rpc, depuis)]


def _cle_texte(cle):
    if isinstance(cle, str):
        return cle
    if isinstance(cle, (tuple, list)):
        return " ".join(_cle_texte(x) for x in cle)
    return str(cle).strip("{}")


def _nom_du_cas(valeur):
    if valeur is None:
        return None
    if isinstance(valeur, ncs.maagic.Case):
        return valeur._name
    if hasattr(valeur, "get_value"):
        return valeur.get_value()
    return str(valeur)


# ---------------------------------------------------------------------------------------------
# Racine, navigation, noms
# ---------------------------------------------------------------------------------------------


# exigence: NSO-PYAPI-MAAGIC-01
def test_get_root_attache_a_la_transaction(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/name": "r1"})
    with _transaction() as t:
        root = ncs.maagic.get_root(t)
        assert isinstance(root, ncs.maagic.Root)
        assert ncs.maagic.get_trans(root) is t
        assert root.top.name == "r1"
    assert faux_serveur.champs("Lire")[0]["contexte"]["transaction"] == faux_serveur.ids_transactions[0]


# exigence: NSO-PYAPI-MAAGIC-01
def test_get_root_shared_transmet_le_drapeau(faux_serveur, environnement_pont):
    # Le contrat WP601 n'a aucun champ « partage » : les deux formes envoient le meme `Ecrire`
    # (le serveur deduit le partage de la transaction). On exige donc que l'ecriture partagee
    # arrive, identique, et que `shared` soit accepte par `get_root` comme par `get_node`.
    _preparer(faux_serveur)
    with _transaction() as t:
        ncs.maagic.get_root(t, shared=True).top.name = "r1"
        partagee = faux_serveur.champs("Ecrire")
        ncs.maagic.get_root(t).top.name = "r2"
        simple = faux_serveur.champs("Ecrire")[1:]
        ncs.maagic.get_node(t, "/ex:top/sub", shared=True).x = "s"
    assert len(partagee) == 1 and len(simple) == 1
    assert (_canon(partagee[0]["chemin"]), partagee[0]["valeur"]) == ("/ex:top/ex:name", "r1")
    assert (_canon(simple[0]["chemin"]), simple[0]["valeur"]) == ("/ex:top/ex:name", "r2")
    assert partagee[0]["contexte"] == simple[0]["contexte"]
    assert faux_serveur.donnees["/ex:top/sub/x"] == "s"


# exigence: NSO-PYAPI-MAAGIC-03
def test_navigation_conteneur_liste_element_feuille(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/lst{k1}/port": "8080", "/ex:top/lst{k1}/name": "k1"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert isinstance(top, ncs.maagic.Container)
        assert isinstance(top, ncs.maagic.Node)
        lst = top.lst
        assert isinstance(lst, ncs.maagic.List)
        element = lst["k1"]
        assert isinstance(element, ncs.maagic.ListElement)
        assert element.port == 8080
        assert element.name == "k1"
        assert top._name == "top"
        assert lst._name == "lst"
        assert ncs.maagic.get_root(t).ex__top.lst["k1"].port == 8080


# exigence: NSO-PYAPI-MAAGIC-03
def test_noms_avec_tirets_en_souligne(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/listen-ports": "8443", "/ex:top/keep_alive": "oui",
                             "/ex:top/sub/max-conns": "5"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert top.listen_ports == 8443
        assert top.ex__listen_ports == 8443
        assert top.keep_alive == "oui"  # un souligne YANG reste un souligne
        assert top.sub.max_conns == 5
        top.listen_ports = 9000
    assert _ecritures(faux_serveur) == [("/ex:top/ex:listen-ports", "9000")]
    assert faux_serveur.donnees["/ex:top/listen-ports"] == "9000"


# exigence: NSO-PYAPI-MAAGIC-03
def test_prefixe_module_et_collision_de_noms(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/value": "vx", "/ex:top/ox:value": "vo", "/ex:top/port": "80"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert top.value == "vx"  # sans prefixe : le module charge en premier
        assert top.ex__value == "vx"
        assert top.ox__value == "vo"  # avec prefixe : le bon module
        assert top.ex__port == 80
        with pytest.raises(AttributeError):
            top.zz__value
        top.ox__value = "o2"
    assert _ecritures(faux_serveur) == [("/ex:top/ox:value", "o2")]
    assert faux_serveur.donnees["/ex:top/value"] == "vx"
    assert faux_serveur.donnees["/ex:top/ox:value"] == "o2"


# exigence: NSO-PYAPI-MAAGIC-03
def test_nom_inconnu_attribute_error(faux_serveur, environnement_pont):
    _preparer(faux_serveur)
    with _transaction() as t:
        root = ncs.maagic.get_root(t)
        top = root.top
        with pytest.raises(AttributeError) as info:
            top.inexistant
        texte = str(info.value)
        assert "inexistant" in texte
        assert re.search(r"/(ex:)?top", texte)
        assert not hasattr(top, "inexistant")
        assert getattr(top, "inexistant", "absent") == "absent"
        with pytest.raises(AttributeError):
            root.inexistant
        with pytest.raises(AttributeError):
            top.zz__port


# ---------------------------------------------------------------------------------------------
# Lecture, ecriture, suppression des feuilles
# ---------------------------------------------------------------------------------------------


# exigence: NSO-PYAPI-MAAGIC-04
def test_lecture_feuille_types_python(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/port": "8080", "/ex:top/name": "r1", "/ex:top/enabled": "true",
                             "/ex:top/backup": "false", "/ex:top/ratio": "12.5"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert top.port == 8080
        assert type(top.port) is int
        assert top.name == "r1"
        assert type(top.name) is str
        assert top.enabled is True
        assert top.backup is False
        assert isinstance(top.ratio, (float, decimal.Decimal))
        assert float(top.ratio) == 12.5


# exigence: NSO-PYAPI-MAAGIC-04
def test_lecture_feuille_absente_donne_none(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/desc": "", "/ex:top/name": "r1"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert top.mtu is None
        assert top.enabled is None
        assert top.desc == ""  # une chaine vide presente n'est pas une feuille absente
        assert top.desc is not None


# exigence: NSO-PYAPI-MAAGIC-05
def test_ecriture_par_affectation_et_erreur_de_type(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/port": "8080"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        top.port = 42
        top.ratio = 1.5
        top.name = "r2"
        assert _ecritures(faux_serveur) == [
            ("/ex:top/ex:port", "42"), ("/ex:top/ex:ratio", "1.5"), ("/ex:top/ex:name", "r2")]
        faux_serveur.injecter_erreur("Ecrire", "DONNEES", "/ex:top/port : valeur invalide")
        with pytest.raises(ncs.maagic.Error) as info:
            top.port = "abc"
        assert isinstance(info.value, ncs.maagic.Error)
    assert faux_serveur.donnees["/ex:top/port"] == "42"  # rien d'ecrit par l'echec
    assert "abc" not in faux_serveur.donnees.values()


# exigence: NSO-PYAPI-MAAGIC-06
def test_suppression_par_del(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/port": "8080", "/ex:top/name": "r1", "/ex:top/lst{k1}/port": "1",
                             "/ex:top/lst{k2}/port": "2", "/ex:top/pres/level": "3"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        local = top.port
        del local  # ne supprime que la variable Python
        assert faux_serveur.compter("Supprimer") == 0
        assert faux_serveur.donnees["/ex:top/port"] == "8080"
        del top.port
        del top.lst["k1"]
        del top.pres
    assert sorted(_chemins(faux_serveur, "Supprimer")) == sorted(
        [_canon("/ex:top/port"), _canon("/ex:top/lst{k1}"), _canon("/ex:top/pres")])
    assert "/ex:top/port" not in faux_serveur.donnees
    assert "/ex:top/lst{k1}/port" not in faux_serveur.donnees
    assert "/ex:top/pres/level" not in faux_serveur.donnees
    assert faux_serveur.donnees["/ex:top/name"] == "r1"  # le voisin reste
    assert faux_serveur.donnees["/ex:top/lst{k2}/port"] == "2"


# ---------------------------------------------------------------------------------------------
# Listes
# ---------------------------------------------------------------------------------------------


# exigence: NSO-PYAPI-MAAGIC-09
def test_liste_acces_et_iteration_paresseuse(faux_serveur, environnement_pont):
    donnees = {"/ex:top/link{r1 eth0}/cost": "5"}
    for i in range(250):
        donnees["/ex:top/big{e%03d}" % i] = ""
    _preparer(faux_serveur, donnees)
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        big = top.big
        assert isinstance(big, ncs.maagic.List)
        assert "e007" in big
        assert "zz" not in big
        assert isinstance(big["e007"], ncs.maagic.ListElement)
        assert isinstance(top.link["r1", "eth0"], ncs.maagic.ListElement)
        assert top.link["r1", "eth0"].cost == 5
        assert len(big) == 250

        # on s'arrete apres le premier element : un seul lot lu
        faux_serveur.lots.clear()
        debut = len(faux_serveur.appels)
        for premier in big:
            break
        assert faux_serveur.noms(debut).count("ListerCles") == 1
        assert [(lot["depuis"], lot["taille_lot"]) for lot in faux_serveur.lots] == [(None, 100)]
        assert isinstance(premier, ncs.maagic.ListElement)
        assert _canon(ncs.maagic.get_node_path(premier)) == _canon("/ex:top/big{e000}")

        # iteration complete : trois lots (100, 100, 50), repris a la derniere cle du precedent
        faux_serveur.lots.clear()
        debut = len(faux_serveur.appels)
        # (pas `list(big)` : `list()` appelle d'abord `len()`, qui lit toute la liste une fois de plus)
        elements = [element for element in big]
        assert faux_serveur.noms(debut).count("ListerCles") == 3
        assert [lot["rendues"] for lot in faux_serveur.lots] == [100, 100, 50]
        assert [lot["depuis"] for lot in faux_serveur.lots] == [None, ["e099"], ["e199"]]
        assert all(lot["taille_lot"] == 100 for lot in faux_serveur.lots)
        assert len(elements) == 250
        assert _canon(ncs.maagic.get_node_path(elements[249])) == _canon("/ex:top/big{e249}")
    assert max(c["taille_lot"] for c in faux_serveur.champs("ListerCles")) == 100


# exigence: NSO-PYAPI-MAAGIC-09, NSO-PYAPI-MAAGIC-06
def test_liste_create_et_suppression(faux_serveur, environnement_pont):
    _preparer(faux_serveur)
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        element = top.lst.create("k9")
        assert isinstance(element, ncs.maagic.ListElement)
        assert "/ex:top/lst{k9}" in faux_serveur.donnees
        assert isinstance(top.link.create(("a", "b")), ncs.maagic.ListElement)
        assert isinstance(top.link.create("c", "d"), ncs.maagic.ListElement)
        assert isinstance(top.link.create(ncs.maapi.Key(("g", "h"))), ncs.maagic.ListElement)
        for cle in ("{a b}", "{c d}", "{g h}"):
            assert "/ex:top/link" + cle in faux_serveur.donnees
        assert _chemins(faux_serveur, "Creer") == [_canon(p) for p in (
            "/ex:top/lst{k9}", "/ex:top/link{a b}", "/ex:top/link{c d}", "/ex:top/link{g h}")]
        top.lst.create("k10")
        del top.lst["k9"]
        assert "/ex:top/lst{k9}" not in faux_serveur.donnees
        assert "/ex:top/lst{k10}" in faux_serveur.donnees
        top.link.delete()
    assert not [k for k in faux_serveur.donnees if "link" in k]
    assert "/ex:top/lst{k10}" in faux_serveur.donnees


# exigence: NSO-PYAPI-MAAGIC-09
def test_liste_element_absent_keyerror(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/lst{k1}/port": "1", "/ex:top/link{a b}/cost": "1"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        with pytest.raises(KeyError):
            top.lst["zz"]
        with pytest.raises(KeyError):
            top.link["a", "zz"]
        assert "zz" not in top.lst
        assert "k1" in top.lst
    assert faux_serveur.compter("Creer") == 0  # lire une entree absente ne la cree pas


# exigence: NSO-PYAPI-MAAGIC-10
def test_list_keys_et_filter_xpath(faux_serveur, environnement_pont):
    donnees = {"/ex:top/lst{k1}/port": "1", "/ex:top/lst{k2}/port": "2", "/ex:top/link{r1 eth0}/cost": "5"}
    for i in range(250):
        donnees["/ex:top/big{e%03d}" % i] = ""
    _preparer(faux_serveur, donnees)
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert [_cle_texte(k) for k in top.lst.keys()] == ["k1", "k2"]
        assert [_cle_texte(k) for k in top.link.keys()] == ["r1 eth0"]
        assert top.lst.exists("k1") is True
        assert top.lst.exists("zz") is False
        assert top.link.exists(("r1", "eth0")) is True

        # filter() sans expression : un iterateur paresseux (aucun appel avant le premier element)
        debut = len(faux_serveur.appels)
        iterateur = top.big.filter()
        assert not isinstance(iterateur, (list, tuple))
        assert faux_serveur.noms(debut).count("ListerCles") == 0
        premier = next(iter(iterateur))
        assert isinstance(premier, ncs.maagic.ListElement)
        assert faux_serveur.noms(debut).count("ListerCles") == 1

        # Le `.proto` n'a pas de champ XPath : une expression est refusee clairement, jamais
        # ignoree en rendant des entrees non filtrees.
        with pytest.raises(NotImplementedError) as info:
            top.lst.keys("port > 1")
        assert str(info.value).endswith(SUFFIXE)
        with pytest.raises(NotImplementedError) as info2:
            list(top.lst.filter("port > 1"))
        assert str(info2.value).endswith(SUFFIXE)


# exigence: NSO-PYAPI-MAAGIC-11
def test_list_move_liste_ordonnee(faux_serveur, environnement_pont):
    # Le `.proto` n'a pas d'appel de deplacement : `move` est refuse clairement (jamais simule par
    # suppression et recreation, qui perdrait des donnees) pour chacun des quatre sens.
    _preparer(faux_serveur, {"/ex:top/lst{k1}/port": "1", "/ex:top/lst{k2}/port": "2"})
    assert (ncs.maagic.MOVE_FIRST, ncs.maagic.MOVE_BEFORE, ncs.maagic.MOVE_AFTER, ncs.maagic.MOVE_LAST) == (1, 2, 3, 4)
    with _transaction() as t:
        lst = ncs.maagic.get_root(t).top.lst
        demandes = [(("k1", ncs.maagic.MOVE_BEFORE, "k2"), {}), (("k1", ncs.maagic.MOVE_AFTER), {"to": "k2"}),
                    (("k2", ncs.maagic.MOVE_FIRST), {}), (("k1", ncs.maagic.MOVE_LAST), {})]
        for args, kwargs in demandes:
            with pytest.raises(NotImplementedError) as info:
                lst.move(*args, **kwargs)
            assert str(info.value).endswith(SUFFIXE)
            assert "move" in str(info.value)
    for rpc in ("Ecrire", "Creer", "Supprimer"):
        assert faux_serveur.compter(rpc) == 0
    assert faux_serveur.donnees["/ex:top/lst{k1}/port"] == "1"
    assert faux_serveur.donnees["/ex:top/lst{k2}/port"] == "2"


# ---------------------------------------------------------------------------------------------
# Conteneurs, empty, enum, bits, leaf-list, choix
# ---------------------------------------------------------------------------------------------


# exigence: NSO-PYAPI-MAAGIC-07
def test_conteneur_de_presence(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/sub/x": "one", "/ex:top/name": "r1"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        pres = top.pres
        assert isinstance(pres, ncs.maagic.PresenceContainer)
        assert pres.exists() is False
        assert bool(pres) is False
        pres.create()
        assert "/ex:top/pres" in faux_serveur.donnees
        assert pres.exists() is True
        assert bool(pres) is True
        pres.delete()
        assert "/ex:top/pres" not in faux_serveur.donnees
        assert pres.exists() is False

        # conteneur sans presence : delete vide le contenu, le conteneur reste
        sub = top.sub
        assert isinstance(sub, ncs.maagic.Container)
        sub.delete()
        assert "/ex:top/sub/x" not in faux_serveur.donnees
        assert isinstance(top.sub, ncs.maagic.Container)
        assert top.sub.x is None
    assert faux_serveur.donnees["/ex:top/name"] == "r1"


# exigence: NSO-PYAPI-MAAGIC-07, NSO-PYAPI-MAAGIC-12
def test_feuille_empty(faux_serveur, environnement_pont):
    _preparer(faux_serveur)
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert top.flag.exists() is False
        assert ncs.maagic.as_pyval(top.flag) is False
        top.flag.create()
        assert "/ex:top/flag" in faux_serveur.donnees
        assert top.flag.exists() is True
        assert ncs.maagic.as_pyval(top.flag) is True
        top.flag.delete()
        assert "/ex:top/flag" not in faux_serveur.donnees
        assert ncs.maagic.as_pyval(top.flag) is False
    assert _chemins(faux_serveur, "Supprimer") == [_canon("/ex:top/flag")]


# exigence: NSO-PYAPI-MAAGIC-04, NSO-PYAPI-MAAGIC-05
def test_enum_et_bits(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/state": "up", "/ex:top/perms": "read write"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert top.state == "up"
        assert top.state != "down"
        assert str(top.state) == "up"
        assert set(str(top.perms).split()) == {"read", "write"}
        top.state = "down"
        top.perms = "read exec"
        top.state = ncs.maagic.Enum("up", 1)
        assert _ecritures(faux_serveur) == [
            ("/ex:top/ex:state", "down"), ("/ex:top/ex:perms", "read exec"), ("/ex:top/ex:state", "up")]
        faux_serveur.injecter_erreur("Ecrire", "DONNEES", "/ex:top/state : valeur hors enumeration")
        with pytest.raises(ncs.maagic.Error):
            top.state = "sideways"
    assert faux_serveur.donnees["/ex:top/state"] == "up"
    assert faux_serveur.donnees["/ex:top/perms"] == "read exec"


# exigence: NSO-PYAPI-MAAGIC-04, NSO-PYAPI-MAAGIC-06
def test_leaf_list(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/tags{a}": "", "/ex:top/tags{b}": ""})
    with _transaction() as t:
        tags = ncs.maagic.get_root(t).top.tags
        assert isinstance(tags, ncs.maagic.LeafList)
        assert tags.as_list() == ["a", "b"]
        assert "a" in tags
        assert "zz" not in tags
        tags.create("c")
        assert "/ex:top/tags{c}" in faux_serveur.donnees
        tags.remove("a")
        assert "/ex:top/tags{a}" not in faux_serveur.donnees
        assert tags.as_list() == ["b", "c"]
    assert faux_serveur.donnees["/ex:top/tags{b}"] == ""


# exigence: NSO-PYAPI-MAAGIC-08
def test_choice_case(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/ip": "192.0.2.1"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert _nom_du_cas(top.mode) == "by-ip"
        assert top.ip == "192.0.2.1"
        assert top.host is None
        top.host = "h1"  # ecrire dans l'autre cas change de cas
        assert _ecritures(faux_serveur) == [("/ex:top/ex:host", "h1")]
        assert _nom_du_cas(top.mode) == "by-name"
        assert top.ip is None
        assert top.host == "h1"
        del top.host
        assert _nom_du_cas(top.mode) is None
    assert "/ex:top/host" not in faux_serveur.donnees


# exigence: NSO-PYAPI-MAAGIC-04, NSO-PYAPI-MAAGIC-05
def test_identityref_et_leafref(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/kind": "ex:ethernet", "/ex:top/peer": "k1", "/ex:top/lst{k1}/port": "1"})
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert str(top.kind) == "ex:ethernet"
        assert str(top.peer) == "k1"
        top.kind = "ex:loopback"
        top.peer = "k2"
    assert _ecritures(faux_serveur) == [("/ex:top/ex:kind", "ex:loopback"), ("/ex:top/ex:peer", "k2")]
    assert faux_serveur.donnees["/ex:top/kind"] == "ex:loopback"


# exigence: NSO-PYAPI-MAAGIC-05
def test_donnees_operationnelles_en_ecriture(faux_serveur, environnement_pont):
    # Choix provisoire (S17 de WP619T) : hors rappel de service, ecrire un noeud `config false`
    # est refuse avec une erreur qui nomme le chemin ; la lecture est normale. Le refus peut venir
    # du client (il voit `config` dans le schema) ou du serveur (il sait si un rappel est en cours,
    # et dans un rappel l'ecriture est permise, voir WP615T) : le faux serveur refuse ici comme le
    # ferait le vrai, et le test accepte les deux facons.
    _preparer(faux_serveur, {"/ex:top/uptime": "5000"})
    avant = dict(faux_serveur.donnees)
    with _transaction() as t:
        top = ncs.maagic.get_root(t).top
        assert top.uptime == 5000
        assert type(top.uptime) is int
        faux_serveur.injecter_erreur("Ecrire", "DONNEES", "/ex:top/uptime : donnee operationnelle")
        with pytest.raises(ncs.maagic.Error) as info:
            top.uptime = 6000
        assert re.search(r"top.*uptime", str(info.value))
        assert top.uptime == 5000
    assert dict(faux_serveur.donnees) == avant


# ---------------------------------------------------------------------------------------------
# get_node, cd, get_node_path, get_trans, get_maapi
# ---------------------------------------------------------------------------------------------


# exigence: NSO-PYAPI-MAAGIC-02
def test_get_node_et_cd(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/lst{k1}/port": "8080", "/ex:top/lst{k2}/port": "9090",
                             "/ex:top/sub/x": "one"})
    with _transaction() as t:
        n = ncs.maagic.get_node(t, "/ex:top/lst{k1}")  # chemin absolu avec une transaction
        assert isinstance(n, ncs.maagic.ListElement)
        assert _canon(ncs.maagic.get_node_path(n)) == _canon("/ex:top/lst{k1}")
        assert n.port == 8080
        sub = ncs.maagic.get_node(t, "/ex:top/sub")
        assert isinstance(sub, ncs.maagic.Container)
        assert sub.x == "one"
        # `..` depuis un conteneur : son parent `top` (sans ambiguite)
        voisin = ncs.maagic.cd(sub, "../lst{k2}")
        assert isinstance(voisin, ncs.maagic.ListElement)
        assert _canon(ncs.maagic.get_node_path(voisin)) == _canon("/ex:top/lst{k2}")
        assert voisin.port == 9090
        assert isinstance(ncs.maagic.cd(n, "/ex:top/sub"), ncs.maagic.Container)  # absolu depuis un noeud
        top = ncs.maagic.get_node(t, "/ex:top")
        assert ncs.maagic.cd(top, "lst{k1}").port == 8080  # relatif vers un enfant
        assert ncs.maagic.get_node(sub, "../lst{k2}").port == 9090  # relatif avec un noeud
        with pytest.raises((ncs.maagic.Error, ValueError, TypeError)):
            ncs.maagic.get_node(t, "lst{k1}")  # relatif : il faut un noeud en premier argument


# exigence: NSO-PYAPI-MAAGIC-13
def test_get_node_path_et_comparaison_de_noeuds(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/lst{k1}/port": "1", "/ex:top/lst{k2}/port": "2"})
    with _transaction() as t:
        root = ncs.maagic.get_root(t)
        a = root.top.lst["k1"]
        b = ncs.maagic.get_node(t, "/ex:top/lst{k1}")
        autre = root.top.lst["k2"]
        chemin = ncs.maagic.get_node_path(a)
        assert isinstance(chemin, str)
        assert chemin == ncs.maagic.get_node_path(b)  # on ne s'appuie pas sur `==` entre noeuds
        assert _canon(chemin) == _canon("/ex:top/lst{k1}")
        assert ncs.maagic.get_node_path(autre) != chemin
        assert ncs.maagic.get_node_path(root) in (None, "/")


# exigence: NSO-PYAPI-MAAGIC-13
def test_get_node_path_comme_cle_de_dictionnaire(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/lst{k1}/port": "1", "/ex:top/lst{k2}/port": "2"})
    with _transaction() as t:
        root = ncs.maagic.get_root(t)
        vus = {}
        for noeud in (root.top.lst["k1"], root.top.lst["k2"], root.top.lst["k1"],
                      ncs.maagic.get_node(t, "/ex:top/lst{k2}")):
            chemin = ncs.maagic.get_node_path(noeud)
            vus[chemin] = vus.get(chemin, 0) + 1
        assert len(vus) == 2
        assert sorted(vus.values()) == [2, 2]
        assert vus[ncs.maagic.get_node_path(root.top.lst["k1"])] == 2


# exigence: NSO-PYAPI-MAAGIC-16
def test_get_trans_get_maapi(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {"/ex:top/lst{k1}/port": "1"})
    with _transaction() as t:
        root = ncs.maagic.get_root(t)
        element = root.top.lst["k1"]
        assert ncs.maagic.get_trans(element).th == t.th
        assert ncs.maagic.get_trans(t) is t
        assert ncs.maagic.get_maapi(root.top) is t.maapi
        with pytest.raises(ncs.maagic.BackendError):
            ncs.maagic.get_trans(object())
        with pytest.raises(ncs.maagic.BackendError):
            ncs.maagic.get_maapi(object())
    assert issubclass(ncs.maagic.BackendError, ncs.maagic.Error)
    with ncs.maapi.Maapi() as m:
        racine = ncs.maagic.get_root(m)
        assert ncs.maagic.get_maapi(racine) is m
        with pytest.raises(ncs.maagic.BackendError):
            ncs.maagic.get_trans(racine)


# ---------------------------------------------------------------------------------------------
# as_pyval
# ---------------------------------------------------------------------------------------------


# exigence: NSO-PYAPI-MAAGIC-12
def test_as_pyval_variantes(faux_serveur, environnement_pont):
    _preparer(faux_serveur, {
        "/ex:top/sub/x": "one", "/ex:top/sub/y": "7", "/ex:top/sub/e": "", "/ex:top/sub/st": "up",
        "/ex:top/sub/max-conns": "5", "/ex:top/sub/oper": "99",
        "/ex:top/sub/items{i1}/v": "a", "/ex:top/sub/items{i2}/v": "b"})
    with _transaction() as t:
        sub = ncs.maagic.get_root(t).top.sub
        defaut = ncs.maagic.as_pyval(sub)
        assert isinstance(defaut, dict)
        assert defaut["x"] == "one"
        assert defaut["y"] == 7
        assert defaut["e"] is True
        assert defaut["max_conns"] == 5
        assert defaut["st"] == "up" and type(defaut["st"]) is str
        assert defaut.get("oper") is None  # operationnel : None sans include_oper
        liste = defaut["items"]
        assert isinstance(liste, list)
        assert [element["v"] for element in liste] == ["a", "b"]
        assert ncs.maagic.as_pyval(sub.items) == liste
        assert ncs.maagic.as_pyval(sub.e) is True
        assert ncs.maagic.as_pyval(sub, include_oper=True)["oper"] == 99
        brut = ncs.maagic.as_pyval(sub, enum_as_string=False)["st"]
        assert isinstance(brut, ncs.maagic.Enum)
        assert brut == "up"
        assert ncs.maagic.NODE_NAME_PY_SHORT == 3
        assert "max_conns" in ncs.maagic.as_pyval(sub, name_type=ncs.maagic.NODE_NAME_PY_SHORT)
        assert "ex__max_conns" in ncs.maagic.as_pyval(sub, name_type=ncs.maagic.NODE_NAME_PY_FULL)
        assert "max-conns" in ncs.maagic.as_pyval(sub, name_type=ncs.maagic.NODE_NAME_SHORT)
        assert "ex:max-conns" in ncs.maagic.as_pyval(sub, name_type=ncs.maagic.NODE_NAME_FULL)
        assert "max-conns" not in ncs.maagic.as_pyval(sub)


# ---------------------------------------------------------------------------------------------
# Squelettes, cache du schema
# ---------------------------------------------------------------------------------------------


# exigence: NSO-PYAPI-MAAGIC-14, NSO-PYAPI-MAAGIC-15, NSO-PYAPI-MAAGIC-17, BRIEF-JUR-4
def test_actions_et_arbres_en_memoire_non_pris_en_charge(faux_serveur, environnement_pont):
    _preparer(faux_serveur)
    with _transaction() as t:
        root = ncs.maagic.get_root(t)  # le reste de l'API marche : seuls ces noms sont refuses
        assert root.top is not None
        appels = [
            ("get_memory_root", lambda: ncs.maagic.get_memory_root(t)),
            ("get_memory_node", lambda: ncs.maagic.get_memory_node(t, "/ex:top")),
            ("set_memory_tree", lambda: ncs.maagic.set_memory_tree(root)),
            ("shared_set_memory_tree", lambda: ncs.maagic.shared_set_memory_tree(root)),
            ("get_tagvalues", lambda: ncs.maagic.get_tagvalues(root.top)),
            ("set_values_xml", lambda: ncs.maagic.set_values_xml(root.top, "<top/>")),
            ("shared_set_values_xml", lambda: ncs.maagic.shared_set_values_xml(root.top, "<top/>")),
            ("Action.request", lambda: ncs.maagic.Action.request(object())),
            ("Action", lambda: ncs.maagic.Action(t)),
        ]
        for nom, appel in appels:
            with pytest.raises(NotImplementedError) as info:
                appel()
            texte = str(info.value)
            assert nom in texte
            assert texte.endswith(SUFFIXE)
    for rpc in ("Ecrire", "Creer", "Supprimer"):
        assert faux_serveur.compter(rpc) == 0


# exigence: BRIEF-TEST-1
def test_schema_en_cache_un_appel_par_noeud(faux_serveur, environnement_pont):
    # Le cache vaut pour tout le processus : d'autres tests ont pu y mettre `/` et `/ex:top`. Ce
    # test ne compte donc que les noeuds du sous-arbre `/ex:top/cache`, lu par lui seul.
    _preparer(faux_serveur, {"/ex:top/cache/c1": "8080", "/ex:top/cache/cl{k1}/port": "1",
                             "/ex:top/cache/cl{k2}/port": "2"})
    propres = {_canon(p) for p in ("/ex:top/cache", "/ex:top/cache/c1", "/ex:top/cache/cl",
                                   "/ex:top/cache/cl/port")}

    def par_noeud(depuis=0):
        return collections.Counter(_canon(_sans_cles(c["chemin"])) for c in faux_serveur.champs("Schema", depuis))

    with _transaction() as t:
        root = ncs.maagic.get_root(t)
        for _ in range(100):
            assert root.top.cache.c1 == 8080
        for _ in range(100):
            assert root.top.cache.cl["k1"].port == 1
        assert root.top.cache.cl["k2"].port == 2  # autre cle, meme noeud de schema
        comptes = par_noeud()
        assert propres <= set(comptes)  # chaque noeud a bien ete demande au serveur
        assert max(comptes.values()) == 1  # ... une seule fois
        assert comptes[_canon("/ex:top/cache/cl/port")] == 1
    avant = faux_serveur.compter("Schema")
    with _transaction() as t2:  # le cache vaut pour la duree du processus
        assert ncs.maagic.get_root(t2).top.cache.cl["k1"].port == 1
    assert faux_serveur.compter("Schema") == avant

    # Rechargement du schema (`LOAD_SCHEMAS_RELOAD`, NSO-PYAPI-MAAPI-01) : le cache est vide, le
    # noeud est redemande au serveur.
    debut = len(faux_serveur.appels)
    with ncs.maapi.Maapi(load_schemas=ncs.maapi.LOAD_SCHEMAS_RELOAD) as m:
        with ncs.maapi.Session(m, "admin", "python"):
            t3 = m.start_read_trans()
            assert ncs.maagic.get_root(t3).top.cache.c1 == 8080
            t3.finish()
    apres = par_noeud(debut)
    assert apres[_canon("/ex:top/cache/c1")] == 1
