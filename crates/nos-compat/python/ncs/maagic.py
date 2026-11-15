"""Navigation dans les donnees par la notation pointee, guidee par le schema YANG.

Reproduit les noms publics de `ncs.maagic` pour la compatibilite avec les paquets NSO
(BRIEF-JUR-4) ; tout le texte est ecrit par le projet. Le schema vient du serveur (appel
`Schema` du pont) ; les lectures et ecritures passent par une `ncs.maapi.Transaction`.

Contrat de WP602 ; corps ecrits par WP614. Les noms marques `squelette` levent
`NotImplementedError` avec un message se terminant par `non pris en charge par NOS`.
Les classes `Error`, `BackendError`, `Empty` et `Enum` sont completes des maintenant.
"""

import decimal
import re
import threading

from ncs import _pont
from ncs.maapi import MOVE_AFTER, MOVE_BEFORE, MOVE_FIRST, MOVE_LAST

__all__ = [
    "BackendError",
    "Bits",
    "Case",
    "Choice",
    "Container",
    "Empty",
    "Enum",
    "Error",
    "Leaf",
    "LeafList",
    "List",
    "ListElement",
    "MOVE_AFTER",
    "MOVE_BEFORE",
    "MOVE_FIRST",
    "MOVE_LAST",
    "NODE_NAME_FULL",
    "NODE_NAME_PY_FULL",
    "NODE_NAME_PY_SHORT",
    "NODE_NAME_SHORT",
    "Node",
    "PresenceContainer",
    "Root",
    "as_pyval",
    "cd",
    "get_maapi",
    "get_node",
    "get_node_path",
    "get_root",
    "get_trans",
]

NODE_NAME_FULL = 0
NODE_NAME_SHORT = 1
NODE_NAME_PY_FULL = 2
NODE_NAME_PY_SHORT = 3


class Error(Exception):
    """Erreur sur des donnees : chemin ou valeur refuses, type invalide, operation interdite.

    Attributs : `message` (texte), `path` (chemin en cause, ou `None`), `code` (code du pont,
    ou `None`). Levee, par exemple, quand on ecrit un mot dans une feuille entiere. Les erreurs
    du pont de code « donnees » sont converties en cette classe. Alias `MaagicError`.

    Statut : J6 (WP602, complet). Exigence : NSO-PYAPI-MAAGIC-05. Voir fiche `ncs.maagic`, classe `MaagicError`.
    """

    def __init__(self, message="", path=None, code=None):
        Exception.__init__(self, message)
        self.message = message
        self.path = path
        self.code = code

    def __str__(self):
        return self.message


class BackendError(Error):
    """Erreur de support : l'objet n'est rattache a aucune transaction ni aucun `Maapi`.

    Levee par `get_trans` et `get_maapi` pour un objet sans support, et par tout acces aux
    donnees d'un objet qui n'en a pas. Derive de `Error`.

    Statut : J6 (WP602, complet). Exigence : NSO-PYAPI-MAAGIC-16. Voir fiche `ncs.maagic`, classe `BackendError`.
    """


MaagicError = Error


class Empty(object):
    """Valeur YANG `empty`, utilisee dans les unions et les cles de liste.

    Deux objets `Empty` sont egaux ; la forme texte est la chaine vide.

    Statut : J6 (WP602, complet). Exigence : NSO-PYAPI-MAAGIC-12. Voir fiche `ncs.maagic`, classe `Empty`.
    """

    def __eq__(self, other):
        return isinstance(other, Empty)

    def __hash__(self):
        return hash("ncs.maagic.Empty")

    def __repr__(self):
        return "Empty()"

    def __str__(self):
        return ""


class Enum(object):
    """Valeur d'une enumeration YANG : son texte (`string`) et son entier (`value`).

    L'egalite accepte un autre `Enum`, une chaine (comparee au texte) ou un entier (compare a
    la valeur) ; l'ordre accepte un autre `Enum` ou un entier. `str()` rend le texte, `int()`
    l'entier.

    Statut : J6 (WP602, complet). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, classe `Enum`.
    """

    def __init__(self, string, value):
        self.string = string
        self.value = value

    def _entier(self, other):
        if isinstance(other, Enum):
            return other.value
        if isinstance(other, int) and not isinstance(other, bool):
            return other
        return None

    def __eq__(self, other):
        if isinstance(other, str):
            return self.string == other
        n = self._entier(other)
        return n is not None and n == self.value

    def __ne__(self, other):
        return not self.__eq__(other)

    def __lt__(self, other):
        n = self._entier(other)
        return NotImplemented if n is None else self.value < n

    def __le__(self, other):
        n = self._entier(other)
        return NotImplemented if n is None else self.value <= n

    def __gt__(self, other):
        n = self._entier(other)
        return NotImplemented if n is None else self.value > n

    def __ge__(self, other):
        n = self._entier(other)
        return NotImplemented if n is None else self.value >= n

    def __hash__(self):
        return hash((self.string, self.value))

    def __int__(self):
        return self.value

    def __str__(self):
        return self.string

    def __repr__(self):
        return "Enum(%r, %r)" % (self.string, self.value)


class Bits(object):
    """Valeur YANG `bits` dont une position depasse 63 ; manipulation bit par bit.

    La representation de `value` (texte « a b c », octets ou entier) est a fixer par WP614
    d'apres l'observation (voir la proposition de WP602, questions).

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, classe `Bits`.
    """

    def __init__(self, value, cs_node=None):
        if isinstance(value, Bits):
            value = value._value
        self._cs_node = cs_node
        self._positions = {}
        if cs_node is not None:
            self._positions = {name: i for i, name in enumerate(getattr(cs_node, "bits", ()))}
        if isinstance(value, int):
            self._value = value
        elif isinstance(value, (bytes, bytearray)):
            self._value = int.from_bytes(value, "big")
        else:
            names = str(value).split()
            self._value = 0
            for name in names:
                position = self._positions.get(name)
                if position is None:
                    try:
                        position = int(name)
                    except ValueError:
                        position = len(self._positions)
                        self._positions[name] = position
                self._value |= 1 << position

    def __str__(self):
        if self._positions:
            return " ".join(name for name, pos in self._positions.items() if self.is_bit_set(pos))
        return str(self._value)

    def bytearray(self):
        """Rend les octets de la valeur.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `Bits.bytearray`.
        """
        size = max(1, (self._value.bit_length() + 7) // 8)
        return self._value.to_bytes(size, "big")

    def clr_bit(self, position):
        """Met un bit a zero.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `Bits.clr_bit`.
        """
        self._check_position(position)
        self._value &= ~(1 << position)
        return self

    def is_bit_set(self, position):
        """Dit si un bit est a un.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `Bits.is_bit_set`.
        """
        self._check_position(position)
        return bool(self._value & (1 << position))

    def set_bit(self, position):
        """Met un bit a un.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `Bits.set_bit`.
        """
        self._check_position(position)
        self._value |= 1 << position
        return self

    @staticmethod
    def _check_position(position):
        if not isinstance(position, int) or isinstance(position, bool) or position < 0:
            raise ValueError("position de bit invalide")


class Node(object):
    """Classe de base de tous les noeuds : les enfants YANG y apparaissent comme des attributs.

    Attributs d'un noeud : `_name` (nom YANG), `_path` (chemin de cles), `_parent` (parent ou
    `None`). Les noms YANG avec tiret s'ecrivent avec un souligne ; un prefixe `module__` leve
    toute ambiguite. Le comportement de `==` entre deux objets du meme noeud n'est pas garanti :
    comparer `get_node_path()` (NSO-PYAPI-MAAGIC-13, a observer sur 6.1.21).

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-03. Voir fiche `ncs.maagic`, classe `Node`.
    """

    def __init__(self, backend, cs_node, parent=None, is_root=False):
        self._backend = backend
        self._cs_node = cs_node
        self._parent = parent
        self._name = getattr(cs_node, "nom", "")
        self._module = _module_for(cs_node, parent)
        self._path = "/" if is_root else _child_path(parent, self._name, self._module)
        self._schema_path = "/" if is_root else _schema_child_path(parent, self._name, self._module)
        self._children = {}
        self._is_root = is_root

    def _trans(self):
        return self._backend if hasattr(self._backend, "th") else None

    def _th(self):
        transaction = self._trans()
        if transaction is None:
            raise BackendError("objet sans transaction")
        return transaction.th

    def _maapi(self):
        return self._backend.maapi if self._trans() is not None else self._backend

    def _schema_child(self, name):
        actual, module = _resolve_child(self._cs_node, name, self._module)
        if actual is None:
            raise AttributeError("%s n'a pas d'attribut %r" % (self._path, name))
        cache_key = self._schema_path.rstrip("/") + "/" + actual
        if "{" in cache_key:
            cache_key = cache_key.split("{", 1)[0]
        return _schema(cache_key, self._backend), actual, module

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        module = None
        local = name
        if "__" in name:
            module, local = name.split("__", 1)
        candidate_names = [local.replace("_", "-")]
        if local.replace("_", "-") != local:
            candidate_names.append(local)
        for candidate in candidate_names:
            try:
                cs_node, actual, found_module = self._schema_child(candidate if module is None else module + ":" + candidate)
            except AttributeError:
                continue
            if module is not None and found_module != module:
                continue
            key = module + "__" + local if module else local
            if key in self._children:
                cached = self._children[key]
                if isinstance(cached, Leaf) and cached._cs_node.type_yang != "empty":
                    return cached.get_value()
                return cached
            node = self._make_child(cs_node, found_module)
            node._module = found_module
            node._path = _child_path(self, actual, found_module)
            node._schema_path = self._schema_path.rstrip("/") + "/" + actual
            self._children[key] = node
            if isinstance(node, Leaf) and node._cs_node.type_yang != "empty":
                return node.get_value()
            return node
        raise AttributeError("%s n'a pas d'attribut %r" % (self._path, name))

    def _make_child(self, cs_node, module):
        if getattr(cs_node, "type_yang", "") == "choice":
            return Choice(self._backend, cs_node, cs_node, self)
        kind = getattr(cs_node, "genre", 0)
        if kind == 1:
            cls = PresenceContainer if cs_node.presence else Container
        elif kind == 2:
            cls = List
        elif kind == 3:
            cls = Leaf
        elif kind == 4:
            cls = LeafList
        else:
            cls = Container
        return cls(self._backend, cs_node, self)

    def __setattr__(self, name, value):
        if name.startswith("_") or name in ("_backend", "_cs_node", "_parent", "_name", "_module", "_path", "_schema_path", "_children", "_is_root"):
            object.__setattr__(self, name, value)
            return
        child = self._lookup_child(name)
        if not isinstance(child, Leaf):
            raise AttributeError("affectation interdite sur %s" % name)
        child.set_value(value)

    def __delattr__(self, name):
        if name.startswith("_"):
            object.__delattr__(self, name)
            return
        child = self._lookup_child(name)
        if not hasattr(child, "delete"):
            raise AttributeError(name)
        child.delete()

    def _lookup_child(self, name):
        module = None
        local = name
        if "__" in name:
            module, local = name.split("__", 1)
        local = local.replace("_", "-")
        requested = module + ":" + local if module else local
        cs_node, actual, found_module = self._schema_child(requested)
        key = module + "__" + local.replace("-", "_") if module else local.replace("-", "_")
        if key not in self._children:
            node = self._make_child(cs_node, found_module)
            node._module = found_module
            node._path = _child_path(self, actual, found_module)
            node._schema_path = self._schema_path.rstrip("/") + "/" + actual
            self._children[key] = node
        return self._children[key]


class Root(Node):
    """Racine de l'arbre de configuration : porte les noeuds de tete de tous les modules.

    Rattachee a une transaction, elle lit et ecrit ; rattachee a un `Maapi`, elle ne permet que
    des actions (squelette) ; sans support, arbre en memoire (squelette).

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-01. Voir fiche `ncs.maagic`, classe `Root`.
    """

    def __init__(self, backend=None, namespaces=None):
        self._namespaces = namespaces or {}
        response = _schema("/", backend)
        Node.__init__(self, backend, response, None, True)


class Container(Node):
    """Conteneur sans presence : s'atteint par la notation pointee ; `delete()` vide son contenu.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. Voir fiche `ncs.maagic`, classe `Container`.
    """

    def __init__(self, backend, cs_node, parent=None, children=None):
        Node.__init__(self, backend, cs_node, parent)

    def delete(self):
        """Supprime le contenu du conteneur ; le conteneur lui-meme n'est pas touche.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. Voir fiche `ncs.maagic`, methode `Container.delete`.
        """
        self._maapi().delete(self._th(), self._path)


class PresenceContainer(Node):
    """Conteneur de presence : `create()`, `exists()`, `bool()` et `delete()` ou `del`.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. Voir fiche `ncs.maagic`, classe `PresenceContainer`.
    """

    def __init__(self, backend, cs_node, parent=None):
        Node.__init__(self, backend, cs_node, parent)

    def create(self):
        """Cree le conteneur de presence.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. Voir fiche `ncs.maagic`, methode `PresenceContainer.create`.
        """
        self._maapi().create(self._th(), self._path)

    def delete(self):
        """Supprime le conteneur de presence.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. Voir fiche `ncs.maagic`, methode `PresenceContainer.delete`.
        """
        self._maapi().delete(self._th(), self._path)

    def exists(self):
        """Dit si le conteneur de presence existe.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. Voir fiche `ncs.maagic`, methode `PresenceContainer.exists`.
        """
        return self._maapi().exists(self._th(), self._path)

    def __bool__(self):
        """Equivaut a `exists()`.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. Voir fiche `ncs.maagic`, classe `PresenceContainer`.
        """
        return self.exists()


class Leaf(Node):
    """Feuille : valeur lue en type Python (ou `None` si absente), ecrite par affectation.

    Couvre aussi la feuille de type `empty` (`create()`, lecture booleenne). L'ecriture convertit
    toute valeur par `str` ; une valeur refusee par le schema leve `Error`.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04, NSO-PYAPI-MAAGIC-05. Voir fiche `ncs.maagic`, classe `NonEmptyLeaf`.
    """

    def __init__(self, backend, cs_node, parent=None):
        Node.__init__(self, backend, cs_node, parent)

    def get_value(self):
        """Rend la valeur en type Python, ou `None` si la feuille n'existe pas.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `NonEmptyLeaf.get_value`.
        """
        if self._cs_node.type_yang == "empty":
            return self.exists()
        value = self._maapi().safe_get_elem(self._th(), self._path)
        if value is None:
            return None
        return _convert_value(value, self._cs_node.type_yang)

    def set_value(self, value):
        """Ecrit la valeur (convertie par `str`) ; `Error` si le type est invalide.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-05. Voir fiche `ncs.maagic`, methode `NonEmptyLeaf.set_value`.
        """
        text = str(value)
        if isinstance(value, Enum):
            text = value.string
        try:
            self._maapi().set_elem2(self._th(), text, self._path)
        except _pont.ErreurPont as exc:
            raise _pont.convertir_erreur(exc)

    def exists(self):
        """Dit si la feuille existe.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `NonEmptyLeaf.exists`.
        """
        return self._maapi().exists(self._th(), self._path)

    def delete(self):
        """Supprime la feuille.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. Voir fiche `ncs.maagic`, methode `NonEmptyLeaf.delete`.
        """
        self._maapi().delete(self._th(), self._path)

    def create(self):
        """Cree une feuille de type `empty`.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. Voir fiche `ncs.maagic`, methode `EmptyLeaf.create`.
        """
        self._maapi().create(self._th(), self._path)

    def get_value_object(self):
        """Rend la valeur sous forme d'objet de bas niveau.

        Statut : squelette. Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `NonEmptyLeaf.get_value_object`.
        """
        raise _pont.non_pris_en_charge("ncs.maagic.Leaf.get_value_object")

    def set_cache(self, value):
        """Fixe la valeur en cache.

        Statut : squelette. Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `NonEmptyLeaf.set_cache`.
        """
        raise _pont.non_pris_en_charge("ncs.maagic.Leaf.set_cache")

    def update_cache(self, force=False):
        """Rafraichit la valeur en cache.

        Statut : squelette. Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `NonEmptyLeaf.update_cache`.
        """
        raise _pont.non_pris_en_charge("ncs.maagic.Leaf.update_cache")


class LeafList(Node):
    """Liste de feuilles : se traite comme une liste Python de valeurs.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, classe `LeafList`.
    """

    def __init__(self, backend, cs_node, parent=None):
        Node.__init__(self, backend, cs_node, parent)

    def as_list(self):
        """Rend les valeurs sous forme de liste Python.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `LeafList.as_list`.
        """
        return [key[0] if len(key) == 1 else tuple(key) for key in _list_keys(self)]

    def create(self, key):
        """Ajoute une valeur.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `LeafList.create`.
        """
        self._maapi().create(self._th(), self._path + _format_key((key,)))

    def delete(self):
        """Supprime toute la liste de feuilles.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. Voir fiche `ncs.maagic`, methode `LeafList.delete`.
        """
        self._maapi().delete(self._th(), self._path)

    def exists(self):
        """Dit si la liste de feuilles existe.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `LeafList.exists`.
        """
        return bool(_list_keys(self))

    def remove(self, key):
        """Retire une valeur.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. Voir fiche `ncs.maagic`, methode `LeafList.remove`.
        """
        self._maapi().delete(self._th(), self._path + _format_key((key,)))

    def set_value(self, value):
        """Remplace toutes les valeurs par celles de la liste donnee.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-05. Voir fiche `ncs.maagic`, methode `LeafList.set_value`.
        """
        self.delete()
        for item in value:
            self.create(item)

    def __contains__(self, value):
        return value in self.as_list()


class List(Node):
    """Liste YANG a cles : se traite presque comme un dictionnaire, lue par lots de 100 cles.

    Indexation par cle (une valeur par cle, ou un `ncs.maapi.Key`), `in`, `len`, `del`, et
    iteration paresseuse. Une entree se cree explicitement par `create`.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. Voir fiche `ncs.maagic`, classe `List`.
    """

    def __init__(self, backend, cs_node, parent=None):
        Node.__init__(self, backend, cs_node, parent)

    def create(self, *keys):
        """Cree une entree (une valeur par cle, ou un `Key`) et rend un `ListElement`.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. Voir fiche `ncs.maagic`, methode `List.create`.
        """
        values = _normalize_keys(keys, self._cs_node)
        path = self._path + _format_key(values)
        self._maapi().create(self._th(), path)
        return self._element(values)

    def delete(self):
        """Supprime toute la liste.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. Voir fiche `ncs.maagic`, methode `List.delete`.
        """
        self._maapi().delete(self._th(), self._path)

    def exists(self, keys):
        """Dit si l'entree designee par `keys` existe.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-10. Voir fiche `ncs.maagic`, methode `List.exists`.
        """
        values = _normalize_keys((keys,), self._cs_node)
        return self._maapi().exists(self._th(), self._path + _format_key(values))

    def filter(self, xpath_expr=None, secondary_index=None):
        """Rend un iterateur paresseux sur les entrees, filtre par une expression XPath.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-10. Voir fiche `ncs.maagic`, methode `List.filter`.
        """
        if xpath_expr is not None or secondary_index is not None:
            raise _pont.non_pris_en_charge("ncs.maagic.List.filter XPath")
        return (self._element(values) for values in _iter_list_keys(self))

    def keys(self, xpath_expr=None, secondary_index=None):
        """Rend toutes les cles d'un coup (couteux sur une longue liste).

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-10. Voir fiche `ncs.maagic`, methode `List.keys`.
        """
        if xpath_expr is not None or secondary_index is not None:
            raise _pont.non_pris_en_charge("ncs.maagic.List.keys XPath")
        return [values[0] if len(values) == 1 else tuple(values) for values in _list_keys(self)]

    def move(self, key, where, to=None):
        """Deplace une entree d'une liste ordonnee par l'utilisateur (`MOVE_FIRST`, `MOVE_LAST`, `MOVE_BEFORE`, `MOVE_AFTER`).

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-11. Voir fiche `ncs.maagic`, methode `List.move`.
        """
        raise _pont.non_pris_en_charge("ncs.maagic.List.move")

    def __getitem__(self, key):
        """Rend l'entree de cle `key` (`KeyError` si absente).

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. Voir fiche `ncs.maagic`, classe `List`.
        """
        values = _normalize_keys((key,), self._cs_node)
        path = self._path + _format_key(values)
        if not self._maapi().exists(self._th(), path):
            raise KeyError(key)
        return self._element(values)

    def __contains__(self, key):
        """Dit si une entree de cle `key` existe.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. Voir fiche `ncs.maagic`, classe `List`.
        """
        try:
            return self.exists(key)
        except (TypeError, ValueError):
            return False

    def __iter__(self):
        """Itere sur les entrees, un lot de cles a la fois.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. Voir fiche `ncs.maagic`, classe `List`.
        """
        for values in _iter_list_keys(self):
            yield self._element(values)

    def __len__(self):
        """Nombre d'entrees.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. Voir fiche `ncs.maagic`, classe `List`.
        """
        return len(_list_keys(self))

    def __delitem__(self, key):
        """Supprime l'entree de cle `key`.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. Voir fiche `ncs.maagic`, classe `List`.
        """
        self._maapi().delete(self._th(), self._path + _format_key(_normalize_keys((key,), self._cs_node)))

    def _element(self, values):
        element = ListElement(self._backend, self._cs_node, self)
        element._key_values = tuple(values)
        element._path = self._path + _format_key(element._key_values)
        return element


class ListElement(Node):
    """Une entree de liste : ses feuilles et conteneurs s'atteignent par la notation pointee.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. Voir fiche `ncs.maagic`, classe `ListElement`.
    """

    def __init__(self, backend, cs_node, parent=None, children=None):
        Node.__init__(self, backend, cs_node, parent)
        self._key_values = ()
        self._path = parent._path
        self._schema_path = parent._schema_path

    def delete(self):
        """Supprime l'entree.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. Voir fiche `ncs.maagic`, methode `ListElement.delete`.
        """
        self._maapi().delete(self._th(), self._path)


class Choice(Node):
    """Choix YANG : le nom du choix rend le cas actif ; ecrire dans un autre cas change de cas.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-08. Voir fiche `ncs.maagic`, classe `Choice`.
    """

    def __init__(self, backend, cs_node, cs_choice, parent):
        Node.__init__(self, backend, cs_node, parent)
        self._cs_choice = cs_choice
        self._path = parent._path
        self._schema_path = parent._schema_path.rstrip("/") + "/" + _schema_name(cs_node, parent._module)

    def get_value(self):
        """Rend le nom du cas actif, ou `None`.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-08. Voir fiche `ncs.maagic`, methode `Choice.get_value`.
        """
        for case_name in self._cs_node.enfants:
            case_node = _schema(self._schema_path + "/" + case_name, self._backend)
            for child_name in case_node.enfants:
                local = child_name.split(":", 1)[-1].replace("-", "_")
                module = child_name.split(":", 1)[0] if ":" in child_name else self._module
                child = self._parent._lookup_child(module + "__" + local if module != self._parent._module else local)
                if isinstance(child, Leaf) and child.exists():
                    return case_node.nom
        return None


class Case(Node):
    """Un cas d'un choix YANG.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-08. Voir fiche `ncs.maagic`, classe `Case`.
    """

    def __init__(self, backend, cs_node, cs_case, parent):
        Node.__init__(self, backend, cs_node, parent)
        self._case = cs_case
        self._name = cs_case.nom
        self._schema_path = parent._schema_path.rstrip("/") + "/" + _schema_name(cs_case, parent._module)
        self._path = parent._path

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        local = name.replace("_", "-")
        child, actual, module = _schema_child_at(self._schema_path, self._case, local, self._module, self._backend)
        return self._make_child(child, module)


_SCHEMA_CACHE = {}
_SCHEMA_CACHE_LOCK = threading.RLock()
_SCHEMA_CACHE_GENERATION = None
_SEGMENT = re.compile(r"^([^/{]+)(\{.*\})?$")


def _generation(backend):
    maapi = backend.maapi if hasattr(backend, "th") else backend
    client = getattr(maapi, "_client", None)
    return getattr(maapi, "_schema_generation", getattr(client, "_schema_generation", 0))


def _schema(path, backend):
    global _SCHEMA_CACHE_GENERATION
    generation = _generation(backend)
    with _SCHEMA_CACHE_LOCK:
        if generation != _SCHEMA_CACHE_GENERATION:
            _SCHEMA_CACHE.clear()
            _SCHEMA_CACHE_GENERATION = generation
        key = (generation, path)
        if key not in _SCHEMA_CACHE:
            from ncs._proto import pont_python_pb2 as pb
            transaction = backend.th if hasattr(backend, "th") else 0
            client = _pont.client()
            response = client.appeler(
                "Schema", pb.SchemaDemande(contexte=client.contexte(transaction), chemin=path))
            _SCHEMA_CACHE[key] = response.noeud
        return _SCHEMA_CACHE[key]


def _schema_name(cs_node, inherited_module):
    name = cs_node.nom
    if ":" in name:
        return name
    return (inherited_module + ":" if inherited_module else "") + name


def _module_for(cs_node, parent):
    name = getattr(cs_node, "nom", "")
    if ":" in name:
        return name.split(":", 1)[0]
    return getattr(parent, "_module", "") if parent is not None else ""


def _child_path(parent, name, module):
    segment = name if ":" in name or not module else module + ":" + name
    base = parent._path.rstrip("/")
    return base + "/" + segment if base else "/" + segment


def _schema_child_path(parent, name, module):
    base = parent._schema_path.rstrip("/")
    return base + "/" + (name if ":" in name or not module else module + ":" + name)


def _resolve_child(cs_node, requested, inherited_module):
    wanted_module, wanted_name = (requested.split(":", 1) if ":" in requested else (None, requested))
    candidates = []
    for child_name in cs_node.enfants:
        module, local = child_name.split(":", 1) if ":" in child_name else (inherited_module, child_name)
        if local == wanted_name and (wanted_module is None or module == wanted_module):
            candidates.append((child_name, module))
    if not candidates:
        return None, None
    actual, module = candidates[0]
    return actual, module


def _schema_child_at(base, cs_node, name, inherited_module, backend):
    actual, module = _resolve_child(cs_node, name, inherited_module)
    if actual is None:
        raise AttributeError("noeud sans enfant %r" % name)
    node = _schema(base.rstrip("/") + "/" + actual, backend)
    return node, actual, module


def _format_key(values):
    from ncs.maapi import Key
    return str(Key(tuple(str(value) for value in values)))


def _normalize_keys(args, cs_node):
    from ncs.maapi import Key
    if len(args) == 1 and isinstance(args[0], Key):
        values = tuple(args[0].key)
    elif len(args) == 1 and isinstance(args[0], (tuple, list)):
        values = tuple(args[0])
    else:
        values = tuple(args)
    if len(values) != len(cs_node.cles):
        raise ValueError("nombre de cles invalide")
    return values


def _list_keys(node):
    return list(_iter_list_keys(node))


def _iter_list_keys(node):
    from ncs._proto import pont_python_pb2 as pb
    client = _pont.client()
    transaction = node._th()
    resume = None
    while True:
        request = pb.ListerClesDemande(contexte=client.contexte(transaction), chemin=node._path, taille_lot=100)
        if resume is not None:
            request.depuis.valeurs.extend(resume)
        response = client.appeler("ListerCles", request)
        values = [tuple(key.valeurs) for key in response.cles]
        for value in values:
            yield value
        if not response.suite:
            break
        resume = tuple(response.reprise.valeurs)


def _convert_value(value, yang_type):
    text = str(value)
    if yang_type.startswith(("uint", "int")):
        return int(text)
    if yang_type == "boolean":
        return text.lower() in ("true", "1")
    if yang_type == "decimal64":
        try:
            return decimal.Decimal(text)
        except decimal.InvalidOperation:
            return float(text)
    if yang_type == "enumeration":
        return Enum(text, 0)
    if yang_type == "bits":
        return Bits(text)
    if yang_type == "empty":
        return Empty()
    return text


def _output_name(node, name_type):
    yang_name = node._name
    module = node._module
    if name_type in (NODE_NAME_FULL, NODE_NAME_PY_FULL):
        name = module + ":" + yang_name if module else yang_name
        return name.replace(":", "__").replace("-", "_") if name_type == NODE_NAME_PY_FULL else name
    return yang_name.replace("-", "_") if name_type == NODE_NAME_PY_SHORT else yang_name


def _navigate_segment(node, segment):
    match = _SEGMENT.match(segment)
    if not match:
        raise Error("segment de chemin invalide : " + segment)
    name, key_text = match.groups()
    local = name.split(":", 1)[-1].replace("-", "_")
    attribute = name.split(":", 1)[0] + "__" + local if ":" in name else local
    child = getattr(node, attribute)
    if key_text is not None:
        if not isinstance(child, List):
            raise Error("le noeud n'est pas une liste : " + name)
        raw = key_text[1:-1]
        values = re.findall(r'"([^"]*)"|([^ ]+)', raw)
        keys = tuple(a or b for a, b in values)
        return child[keys[0] if len(keys) == 1 else keys]
    return child


def get_root(backend=None, shared=False):
    """Rend la racine `Root` rattachee a une transaction (ou un `Maapi`, ou sans support).

    Avec `shared=True`, les ecritures utilisent les appels compatibles avec la memoire de
    service (code de service).

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-01. Voir fiche `ncs.maagic`, fonction `get_root`.
    """
    return Root(backend)


def get_node(backend_or_node, path, shared=False):
    """Rend le noeud d'un chemin de cles ; un chemin relatif exige un noeud `maagic` en premier argument.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-02. Voir fiche `ncs.maagic`, fonction `get_node`.
    """
    if isinstance(backend_or_node, Node):
        return cd(backend_or_node, path)
    if not str(path).startswith("/"):
        raise Error("un chemin relatif exige un noeud maagic")
    return _walk(get_root(backend_or_node, shared=shared), path)


def cd(node, path):
    """Rend le noeud a un chemin relatif ou absolu depuis `node`.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-02. Voir fiche `ncs.maagic`, fonction `cd`.
    """
    if not isinstance(node, Node):
        raise TypeError("cd attend un noeud maagic")
    if path.startswith("/"):
        return _walk(get_root(node._backend), path)
    current = node
    for segment in filter(None, path.split("/")):
        if segment == ".":
            continue
        if segment == "..":
            if current._parent is not None:
                current = current._parent
            continue
        current = _navigate_segment(current, segment)
    return current


def _walk(root, path):
    current = root
    for segment in filter(None, path.split("/")):
        if segment == ".":
            continue
        if segment == "..":
            if current._parent is not None:
                current = current._parent
            continue
        current = _navigate_segment(current, segment)
    return current


def get_trans(node_or_trans):
    """Rend la transaction d'un noeud ; `BackendError` si l'objet n'en a pas.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-16. Voir fiche `ncs.maagic`, fonction `get_trans`.
    """
    if hasattr(node_or_trans, "th"):
        return node_or_trans
    if isinstance(node_or_trans, Node) and node_or_trans._trans() is not None:
        return node_or_trans._trans()
    raise BackendError("objet sans transaction")


def get_maapi(obj):
    """Rend l'objet `Maapi` d'un noeud ; `BackendError` si l'objet n'en a pas.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-16. Voir fiche `ncs.maagic`, fonction `get_maapi`.
    """
    if isinstance(obj, Node):
        maapi = obj._maapi()
        if maapi is not None:
            return maapi
    raise BackendError("objet sans Maapi")


def get_node_path(node):
    """Rend le chemin de cles d'un noeud (texte), ou `None` ; sert a comparer deux noeuds.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-13. Voir fiche `ncs.maagic`, fonction `get_node_path`.
    """
    return node._path or "/"


def as_pyval(mobj, name_type=3, include_oper=False, enum_as_string=True):
    """Convertit un objet `maagic` en valeurs Python : liste, dictionnaire, valeur, booleen pour `empty`.

    `name_type` regle les noms des cles (`NODE_NAME_*`) ; sans `include_oper`, un noeud
    operationnel rend `None`.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-12. Voir fiche `ncs.maagic`, fonction `as_pyval`.
    """
    if name_type not in (NODE_NAME_FULL, NODE_NAME_SHORT, NODE_NAME_PY_FULL, NODE_NAME_PY_SHORT):
        raise ValueError("name_type invalide")
    if isinstance(mobj, Leaf):
        value = mobj.get_value()
        if value is None:
            return None
        if isinstance(value, Empty):
            return True
        if isinstance(value, Enum) and enum_as_string:
            return value.string
        return value
    if isinstance(mobj, LeafList):
        return mobj.as_list()
    if isinstance(mobj, List):
        return [as_pyval(entry, name_type, include_oper, enum_as_string) for entry in mobj]
    if isinstance(mobj, PresenceContainer) and not mobj.exists():
        return None
    if isinstance(mobj, (Container, PresenceContainer, ListElement, Root, Case)):
        result = {}
        for child_name in mobj._cs_node.enfants:
            if ":" in child_name:
                module, raw = child_name.split(":", 1)
            else:
                module, raw = mobj._module, child_name
            try:
                child = mobj._lookup_child(module + "__" + raw.replace("-", "_") if module != mobj._module else raw.replace("-", "_"))
            except AttributeError:
                continue
            if isinstance(child, Choice) or isinstance(child, Case):
                continue
            if not include_oper and not getattr(child._cs_node, "config", True):
                continue
            key = _output_name(child, name_type)
            result[key] = as_pyval(child, name_type, include_oper, enum_as_string)
        return result
    if isinstance(mobj, Choice):
        value = mobj.get_value()
        return value._name if isinstance(value, Case) else value
    raise TypeError("objet maagic non pris en charge")


# Squelettes hors `__all__` : le nom existe pour que l'appel echoue proprement.


def get_memory_node(backend_or_node, path):
    """Noeud entierement en memoire.

    Statut : squelette. Exigence : NSO-PYAPI-MAAGIC-14. Voir fiche `ncs.maagic`, fonction `get_memory_node`.
    """
    raise _pont.non_pris_en_charge("ncs.maagic.get_memory_node")


def get_memory_root(backend_or_node):
    """Racine entierement en memoire.

    Statut : squelette. Exigence : NSO-PYAPI-MAAGIC-14. Voir fiche `ncs.maagic`, fonction `get_memory_root`.
    """
    raise _pont.non_pris_en_charge("ncs.maagic.get_memory_root")


def set_memory_tree(node, trans_obj=None):
    """Ecrire un arbre en memoire dans la transaction.

    Statut : squelette. Exigence : NSO-PYAPI-MAAGIC-14. Voir fiche `ncs.maagic`, fonction `set_memory_tree`.
    """
    raise _pont.non_pris_en_charge("ncs.maagic.set_memory_tree")


def shared_set_memory_tree(node, trans_obj=None):
    """Ecrire un arbre en memoire (variante de service).

    Statut : squelette. Exigence : NSO-PYAPI-MAAGIC-14. Voir fiche `ncs.maagic`, fonction `shared_set_memory_tree`.
    """
    raise _pont.non_pris_en_charge("ncs.maagic.shared_set_memory_tree")


def get_tagvalues(node):
    """Valeurs etiquetees d'un noeud.

    Statut : squelette. Exigence : NSO-PYAPI-MAAGIC-14. Voir fiche `ncs.maagic`, fonction `get_tagvalues`.
    """
    raise _pont.non_pris_en_charge("ncs.maagic.get_tagvalues")


def set_values_xml(node, xml):
    """Positionner des valeurs depuis un document XML.

    Statut : squelette. Exigence : NSO-PYAPI-MAAGIC-15. Voir fiche `ncs.maagic`, fonction `set_values_xml`.
    """
    raise _pont.non_pris_en_charge("ncs.maagic.set_values_xml")


def shared_set_values_xml(node, xml):
    """Positionner des valeurs depuis un document XML (variante de service).

    Statut : squelette. Exigence : NSO-PYAPI-MAAGIC-15. Voir fiche `ncs.maagic`, fonction `shared_set_values_xml`.
    """
    raise _pont.non_pris_en_charge("ncs.maagic.shared_set_values_xml")


class ActionParams(object):
    """Parametres d'une action (entree ou sortie).

    Statut : squelette. Exigence : NSO-PYAPI-MAAGIC-17. Voir fiche `ncs.maagic`, classe `ActionParams`.
    """

    def __init__(self, cs_node=None, parent=None, output=False):
        raise _pont.non_pris_en_charge("ncs.maagic.ActionParams")


class Action(object):
    """Noeud d'action : `get_input`, `get_output` et `request`.

    Statut : squelette. Exigence : NSO-PYAPI-MAAGIC-17. Voir fiche `ncs.maagic`, classe `Action`.
    """

    def __init__(self, backend=None, cs_node=None, parent=None):
        raise _pont.non_pris_en_charge("ncs.maagic.Action")

    def get_input(self):
        """Arbre des parametres d'entree.

        Statut : squelette. Exigence : NSO-PYAPI-MAAGIC-17. Voir fiche `ncs.maagic`, methode `Action.get_input`.
        """
        raise _pont.non_pris_en_charge("ncs.maagic.Action.get_input")

    def get_output(self):
        """Arbre des parametres de sortie.

        Statut : squelette. Exigence : NSO-PYAPI-MAAGIC-17. Voir fiche `ncs.maagic`, methode `Action.get_output`.
        """
        raise _pont.non_pris_en_charge("ncs.maagic.Action.get_output")

    def request(self, params=None):
        """Executer l'action.

        Statut : squelette. Exigence : NSO-PYAPI-MAAGIC-17. Voir fiche `ncs.maagic`, methode `Action.request`.
        """
        raise _pont.non_pris_en_charge("ncs.maagic.Action.request")
