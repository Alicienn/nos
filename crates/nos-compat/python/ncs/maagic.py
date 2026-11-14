"""Navigation dans les donnees par la notation pointee, guidee par le schema YANG.

Reproduit les noms publics de `ncs.maagic` pour la compatibilite avec les paquets NSO
(BRIEF-JUR-4) ; tout le texte est ecrit par le projet. Le schema vient du serveur (appel
`Schema` du pont) ; les lectures et ecritures passent par une `ncs.maapi.Transaction`.

Contrat de WP602 ; corps ecrits par WP614. Les noms marques `squelette` levent
`NotImplementedError` avec un message se terminant par `non pris en charge par NOS`.
Les classes `Error`, `BackendError`, `Empty` et `Enum` sont completes des maintenant.
"""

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
        raise NotImplementedError("WP614")

    def bytearray(self):
        """Rend les octets de la valeur.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `Bits.bytearray`.
        """
        raise NotImplementedError("WP614")

    def clr_bit(self, position):
        """Met un bit a zero.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `Bits.clr_bit`.
        """
        raise NotImplementedError("WP614")

    def is_bit_set(self, position):
        """Dit si un bit est a un.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `Bits.is_bit_set`.
        """
        raise NotImplementedError("WP614")

    def set_bit(self, position):
        """Met un bit a un.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `Bits.set_bit`.
        """
        raise NotImplementedError("WP614")


class Node(object):
    """Classe de base de tous les noeuds : les enfants YANG y apparaissent comme des attributs.

    Attributs d'un noeud : `_name` (nom YANG), `_path` (chemin de cles), `_parent` (parent ou
    `None`). Les noms YANG avec tiret s'ecrivent avec un souligne ; un prefixe `module__` leve
    toute ambiguite. Le comportement de `==` entre deux objets du meme noeud n'est pas garanti :
    comparer `get_node_path()` (NSO-PYAPI-MAAGIC-13, a observer sur 6.1.21).

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-03. Voir fiche `ncs.maagic`, classe `Node`.
    """

    def __init__(self, backend, cs_node, parent=None, is_root=False):
        raise NotImplementedError("WP614")


class Root(Node):
    """Racine de l'arbre de configuration : porte les noeuds de tete de tous les modules.

    Rattachee a une transaction, elle lit et ecrit ; rattachee a un `Maapi`, elle ne permet que
    des actions (squelette) ; sans support, arbre en memoire (squelette).

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-01. Voir fiche `ncs.maagic`, classe `Root`.
    """

    def __init__(self, backend=None, namespaces=None):
        raise NotImplementedError("WP614")


class Container(Node):
    """Conteneur sans presence : s'atteint par la notation pointee ; `delete()` vide son contenu.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. Voir fiche `ncs.maagic`, classe `Container`.
    """

    def __init__(self, backend, cs_node, parent=None, children=None):
        raise NotImplementedError("WP614")

    def delete(self):
        """Supprime le contenu du conteneur ; le conteneur lui-meme n'est pas touche.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. Voir fiche `ncs.maagic`, methode `Container.delete`.
        """
        raise NotImplementedError("WP614")


class PresenceContainer(Node):
    """Conteneur de presence : `create()`, `exists()`, `bool()` et `delete()` ou `del`.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. Voir fiche `ncs.maagic`, classe `PresenceContainer`.
    """

    def __init__(self, backend, cs_node, parent=None):
        raise NotImplementedError("WP614")

    def create(self):
        """Cree le conteneur de presence.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. Voir fiche `ncs.maagic`, methode `PresenceContainer.create`.
        """
        raise NotImplementedError("WP614")

    def delete(self):
        """Supprime le conteneur de presence.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. Voir fiche `ncs.maagic`, methode `PresenceContainer.delete`.
        """
        raise NotImplementedError("WP614")

    def exists(self):
        """Dit si le conteneur de presence existe.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. Voir fiche `ncs.maagic`, methode `PresenceContainer.exists`.
        """
        raise NotImplementedError("WP614")

    def __bool__(self):
        """Equivaut a `exists()`.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. Voir fiche `ncs.maagic`, classe `PresenceContainer`.
        """
        raise NotImplementedError("WP614")


class Leaf(Node):
    """Feuille : valeur lue en type Python (ou `None` si absente), ecrite par affectation.

    Couvre aussi la feuille de type `empty` (`create()`, lecture booleenne). L'ecriture convertit
    toute valeur par `str` ; une valeur refusee par le schema leve `Error`.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04, NSO-PYAPI-MAAGIC-05. Voir fiche `ncs.maagic`, classe `NonEmptyLeaf`.
    """

    def __init__(self, backend, cs_node, parent=None):
        raise NotImplementedError("WP614")

    def get_value(self):
        """Rend la valeur en type Python, ou `None` si la feuille n'existe pas.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `NonEmptyLeaf.get_value`.
        """
        raise NotImplementedError("WP614")

    def set_value(self, value):
        """Ecrit la valeur (convertie par `str`) ; `Error` si le type est invalide.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-05. Voir fiche `ncs.maagic`, methode `NonEmptyLeaf.set_value`.
        """
        raise NotImplementedError("WP614")

    def exists(self):
        """Dit si la feuille existe.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `NonEmptyLeaf.exists`.
        """
        raise NotImplementedError("WP614")

    def delete(self):
        """Supprime la feuille.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. Voir fiche `ncs.maagic`, methode `NonEmptyLeaf.delete`.
        """
        raise NotImplementedError("WP614")

    def create(self):
        """Cree une feuille de type `empty`.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. Voir fiche `ncs.maagic`, methode `EmptyLeaf.create`.
        """
        raise NotImplementedError("WP614")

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
        raise NotImplementedError("WP614")

    def as_list(self):
        """Rend les valeurs sous forme de liste Python.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `LeafList.as_list`.
        """
        raise NotImplementedError("WP614")

    def create(self, key):
        """Ajoute une valeur.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `LeafList.create`.
        """
        raise NotImplementedError("WP614")

    def delete(self):
        """Supprime toute la liste de feuilles.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. Voir fiche `ncs.maagic`, methode `LeafList.delete`.
        """
        raise NotImplementedError("WP614")

    def exists(self):
        """Dit si la liste de feuilles existe.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. Voir fiche `ncs.maagic`, methode `LeafList.exists`.
        """
        raise NotImplementedError("WP614")

    def remove(self, key):
        """Retire une valeur.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. Voir fiche `ncs.maagic`, methode `LeafList.remove`.
        """
        raise NotImplementedError("WP614")

    def set_value(self, value):
        """Remplace toutes les valeurs par celles de la liste donnee.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-05. Voir fiche `ncs.maagic`, methode `LeafList.set_value`.
        """
        raise NotImplementedError("WP614")


class List(Node):
    """Liste YANG a cles : se traite presque comme un dictionnaire, lue par lots de 100 cles.

    Indexation par cle (une valeur par cle, ou un `ncs.maapi.Key`), `in`, `len`, `del`, et
    iteration paresseuse. Une entree se cree explicitement par `create`.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. Voir fiche `ncs.maagic`, classe `List`.
    """

    def __init__(self, backend, cs_node, parent=None):
        raise NotImplementedError("WP614")

    def create(self, *keys):
        """Cree une entree (une valeur par cle, ou un `Key`) et rend un `ListElement`.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. Voir fiche `ncs.maagic`, methode `List.create`.
        """
        raise NotImplementedError("WP614")

    def delete(self):
        """Supprime toute la liste.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. Voir fiche `ncs.maagic`, methode `List.delete`.
        """
        raise NotImplementedError("WP614")

    def exists(self, keys):
        """Dit si l'entree designee par `keys` existe.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-10. Voir fiche `ncs.maagic`, methode `List.exists`.
        """
        raise NotImplementedError("WP614")

    def filter(self, xpath_expr=None, secondary_index=None):
        """Rend un iterateur paresseux sur les entrees, filtre par une expression XPath.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-10. Voir fiche `ncs.maagic`, methode `List.filter`.
        """
        raise NotImplementedError("WP614")

    def keys(self, xpath_expr=None, secondary_index=None):
        """Rend toutes les cles d'un coup (couteux sur une longue liste).

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-10. Voir fiche `ncs.maagic`, methode `List.keys`.
        """
        raise NotImplementedError("WP614")

    def move(self, key, where, to=None):
        """Deplace une entree d'une liste ordonnee par l'utilisateur (`MOVE_FIRST`, `MOVE_LAST`, `MOVE_BEFORE`, `MOVE_AFTER`).

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-11. Voir fiche `ncs.maagic`, methode `List.move`.
        """
        raise NotImplementedError("WP614")

    def __getitem__(self, key):
        """Rend l'entree de cle `key` (`KeyError` si absente).

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. Voir fiche `ncs.maagic`, classe `List`.
        """
        raise NotImplementedError("WP614")

    def __contains__(self, key):
        """Dit si une entree de cle `key` existe.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. Voir fiche `ncs.maagic`, classe `List`.
        """
        raise NotImplementedError("WP614")

    def __iter__(self):
        """Itere sur les entrees, un lot de cles a la fois.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. Voir fiche `ncs.maagic`, classe `List`.
        """
        raise NotImplementedError("WP614")

    def __len__(self):
        """Nombre d'entrees.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. Voir fiche `ncs.maagic`, classe `List`.
        """
        raise NotImplementedError("WP614")

    def __delitem__(self, key):
        """Supprime l'entree de cle `key`.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. Voir fiche `ncs.maagic`, classe `List`.
        """
        raise NotImplementedError("WP614")


class ListElement(Node):
    """Une entree de liste : ses feuilles et conteneurs s'atteignent par la notation pointee.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. Voir fiche `ncs.maagic`, classe `ListElement`.
    """

    def __init__(self, backend, cs_node, parent=None, children=None):
        raise NotImplementedError("WP614")

    def delete(self):
        """Supprime l'entree.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. Voir fiche `ncs.maagic`, methode `ListElement.delete`.
        """
        raise NotImplementedError("WP614")


class Choice(Node):
    """Choix YANG : le nom du choix rend le cas actif ; ecrire dans un autre cas change de cas.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-08. Voir fiche `ncs.maagic`, classe `Choice`.
    """

    def __init__(self, backend, cs_node, cs_choice, parent):
        raise NotImplementedError("WP614")

    def get_value(self):
        """Rend le nom du cas actif, ou `None`.

        Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-08. Voir fiche `ncs.maagic`, methode `Choice.get_value`.
        """
        raise NotImplementedError("WP614")


class Case(Node):
    """Un cas d'un choix YANG.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-08. Voir fiche `ncs.maagic`, classe `Case`.
    """

    def __init__(self, backend, cs_node, cs_case, parent):
        raise NotImplementedError("WP614")


def get_root(backend=None, shared=False):
    """Rend la racine `Root` rattachee a une transaction (ou un `Maapi`, ou sans support).

    Avec `shared=True`, les ecritures utilisent les appels compatibles avec la memoire de
    service (code de service).

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-01. Voir fiche `ncs.maagic`, fonction `get_root`.
    """
    raise NotImplementedError("WP614")


def get_node(backend_or_node, path, shared=False):
    """Rend le noeud d'un chemin de cles ; un chemin relatif exige un noeud `maagic` en premier argument.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-02. Voir fiche `ncs.maagic`, fonction `get_node`.
    """
    raise NotImplementedError("WP614")


def cd(node, path):
    """Rend le noeud a un chemin relatif ou absolu depuis `node`.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-02. Voir fiche `ncs.maagic`, fonction `cd`.
    """
    raise NotImplementedError("WP614")


def get_trans(node_or_trans):
    """Rend la transaction d'un noeud ; `BackendError` si l'objet n'en a pas.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-16. Voir fiche `ncs.maagic`, fonction `get_trans`.
    """
    raise NotImplementedError("WP614")


def get_maapi(obj):
    """Rend l'objet `Maapi` d'un noeud ; `BackendError` si l'objet n'en a pas.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-16. Voir fiche `ncs.maagic`, fonction `get_maapi`.
    """
    raise NotImplementedError("WP614")


def get_node_path(node):
    """Rend le chemin de cles d'un noeud (texte), ou `None` ; sert a comparer deux noeuds.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-13. Voir fiche `ncs.maagic`, fonction `get_node_path`.
    """
    raise NotImplementedError("WP614")


def as_pyval(mobj, name_type=3, include_oper=False, enum_as_string=True):
    """Convertit un objet `maagic` en valeurs Python : liste, dictionnaire, valeur, booleen pour `empty`.

    `name_type` regle les noms des cles (`NODE_NAME_*`) ; sans `include_oper`, un noeud
    operationnel rend `None`.

    Statut : J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-12. Voir fiche `ncs.maagic`, fonction `as_pyval`.
    """
    raise NotImplementedError("WP614")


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
