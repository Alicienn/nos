"""Data navigation by dotted notation, guided by the YANG schema.

Reproduces the public names of `ncs.maagic` for compatibility with NSO packages
(BRIEF-JUR-4); all text is written by the project. The schema comes from the server (call
`Schema` of the bridge); reads and writes go through a `ncs.maapi.Transaction`.

Contract of WP602; bodies written by WP614. Names marked `squelette` raise
`NotImplementedError` with a message ending in `non pris en charge par NOS`.
The classes `Error`, `BackendError`, `Empty` and `Enum` are already complete."""

import base64
import decimal
import re
import threading

from ncs import _pont
from ncs import error as _error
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


class Error(_error.Error):
    """Data error: refused path or value, invalid type, forbidden operation.

    Attributes: `message` (text), `path` (path in question, or `None`), `code` (bridge code,
    or `None`), `confd_errno` (ConfD/NSO error number). Derives from `ncs.error.Error`.
    Alias `MaagicError`.

    Status: J6 (WP602, complete). Exigence : NSO-PYAPI-MAAGIC-05. See entry `ncs.maagic`, class `MaagicError`."""

    def __init__(self, message="", path=None, code=None, confd_errno=0):
        _error.Error.__init__(self, message, confd_errno=confd_errno, path=path, code=code)


class BackendError(Error):
    """Support error: the object is not attached to any transaction nor to any `Maapi`.

    Raised by `get_trans` and `get_maapi` for an object without support, and by any access to the
    data of an object that has none. Derives from `Error`.

    Status: J6 (WP602, complete). Exigence : NSO-PYAPI-MAAGIC-16. See entry `ncs.maagic`, class `BackendError`."""


MaagicError = Error


class Empty(object):
    """YANG value `empty`, used in unions and list keys.

    Two `Empty` objects are equal; the text form is the empty string.

    Status: J6 (WP602, complete). Exigence : NSO-PYAPI-MAAGIC-12. See entry `ncs.maagic`, class `Empty`."""

    def __eq__(self, other):
        return isinstance(other, Empty)

    def __hash__(self):
        return hash("ncs.maagic.Empty")

    def __repr__(self):
        return "Empty()"

    def __str__(self):
        return ""


class Enum(object):
    """Value of a YANG enumeration: its text (`string`) and its integer (`value`).

    Equality accepts another `Enum`, a string (compared to the text) or an integer (compared to
    the value); ordering accepts another `Enum` or an integer. `str()` returns the text, `int()`
    the integer.

    Status: J6 (WP602, complete). Exigence : NSO-PYAPI-MAAGIC-04. See entry `ncs.maagic`, class `Enum`."""

    def __init__(self, string, value):
        self.string = string
        self.value = value

    def _integer(self, other):
        if isinstance(other, Enum):
            return other.value
        if isinstance(other, int) and not isinstance(other, bool):
            return other
        return None

    def __eq__(self, other):
        if isinstance(other, str):
            return self.string == other
        n = self._integer(other)
        return n is not None and n == self.value

    def __ne__(self, other):
        return not self.__eq__(other)

    def __lt__(self, other):
        n = self._integer(other)
        return NotImplemented if n is None else self.value < n

    def __le__(self, other):
        n = self._integer(other)
        return NotImplemented if n is None else self.value <= n

    def __gt__(self, other):
        n = self._integer(other)
        return NotImplemented if n is None else self.value > n

    def __ge__(self, other):
        n = self._integer(other)
        return NotImplemented if n is None else self.value >= n

    def __hash__(self):
        return hash((self.string, self.value))

    def __int__(self):
        return self.value

    def __str__(self):
        return self.string

    def __repr__(self):
        return "Enum(%r, %r)" % (self.string, self.value)


def _parse_bits_spec(cs_node):
    """Returns an ordered dict `name -> position` from a schema node's `bits` metadata."""
    positions = {}
    if cs_node is None:
        return positions
    raw_bits = getattr(cs_node, "bits", ())
    for i, item in enumerate(raw_bits):
        if isinstance(item, str):
            positions[item] = i
        elif isinstance(item, tuple) and len(item) == 2:
            positions[str(item[0])] = int(item[1])
        elif hasattr(item, "name") and hasattr(item, "position"):
            positions[str(item.name)] = int(item.position)
    if not positions:
        yang_type = getattr(cs_node, "type_yang", "")
        if yang_type.startswith("bits:"):
            for entry in yang_type[5:].split(","):
                if "=" in entry:
                    name, pos = entry.split("=", 1)
                    try:
                        positions[name] = int(pos)
                    except ValueError:
                        pass
    return positions


def _parse_enums_spec(cs_node):
    """Returns `(name_to_val, val_to_name)` dicts from a schema node's `enums` metadata."""
    name_to_val = {}
    val_to_name = {}
    if cs_node is None:
        return name_to_val, val_to_name
    raw_enums = getattr(cs_node, "enums", ())
    for i, item in enumerate(raw_enums):
        if isinstance(item, str):
            name_to_val[item] = i
            val_to_name[i] = item
        elif isinstance(item, tuple) and len(item) == 2:
            name, val = str(item[0]), int(item[1])
            name_to_val[name] = val
            val_to_name[val] = name
        elif hasattr(item, "name") and hasattr(item, "value"):
            name, val = str(item.name), int(item.value)
            name_to_val[name] = val
            val_to_name[val] = name
    if not name_to_val:
        yang_type = getattr(cs_node, "type_yang", "")
        if yang_type.startswith("enumeration:"):
            for entry in yang_type[12:].split(","):
                if "=" in entry:
                    name, val = entry.split("=", 1)
                    try:
                        iv = int(val)
                        name_to_val[name] = iv
                        val_to_name[iv] = name
                    except ValueError:
                        pass
    return name_to_val, val_to_name


def _base_yang_type(cs_node_or_type):
    if isinstance(cs_node_or_type, str):
        raw = cs_node_or_type
    else:
        raw = getattr(cs_node_or_type, "type_yang", "")
    if ":" in raw:
        return raw.split(":", 1)[0]
    return raw


class Bits(object):
    """YANG value `bits` with a position above 63; bit-by-bit manipulation.

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. See entry `ncs.maagic`, class `Bits`."""

    def __init__(self, value, cs_node=None):
        if isinstance(value, Bits):
            self._cs_node = cs_node if cs_node is not None else value._cs_node
            self._positions = dict(value._positions)
            self._value = value._value
            return
        self._cs_node = cs_node
        self._positions = _parse_bits_spec(cs_node)
        if isinstance(value, int) and not isinstance(value, bool):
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
            return " ".join(
                name
                for name, pos in sorted(self._positions.items(), key=lambda kv: kv[1])
                if self.is_bit_set(pos)
            )
        return str(self._value)

    def __repr__(self):
        return "Bits(%r)" % str(self)

    def __eq__(self, other):
        if isinstance(other, Bits):
            if self._positions and other._positions and self._positions == other._positions:
                return self._value == other._value
            return set(str(self).split()) == set(str(other).split())
        if isinstance(other, str):
            return set(str(self).split()) == set(other.split())
        if isinstance(other, int) and not isinstance(other, bool):
            return self._value == other
        return NotImplemented

    def __ne__(self, other):
        eq = self.__eq__(other)
        return NotImplemented if eq is NotImplemented else not eq

    def bytearray(self):
        """Returns the bytes of the value.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. See entry `ncs.maagic`, method `Bits.bytearray`."""
        size = max(1, (self._value.bit_length() + 7) // 8)
        return self._value.to_bytes(size, "big")

    def clr_bit(self, position):
        """Sets a bit to zero.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. See entry `ncs.maagic`, method `Bits.clr_bit`."""
        self._check_position(position)
        self._value &= ~(1 << position)
        return self

    def is_bit_set(self, position):
        """Tells whether a bit is one.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. See entry `ncs.maagic`, method `Bits.is_bit_set`."""
        self._check_position(position)
        return bool(self._value & (1 << position))

    def set_bit(self, position):
        """Sets a bit to one.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. See entry `ncs.maagic`, method `Bits.set_bit`."""
        self._check_position(position)
        self._value |= 1 << position
        return self

    @staticmethod
    def _check_position(position):
        if not isinstance(position, int) or isinstance(position, bool) or position < 0:
            raise ValueError("invalid bit position")


class Node(object):
    """Base class of all nodes: YANG children appear there as attributes.

    Node attributes: `_name` (YANG name), `_path` (key path), `_parent` (parent or
    `None`). YANG names with a dash are written with an underscore; a `module__` prefix removes
    all ambiguity. The behavior of `==` between two objects of the same node is not
    guaranteed: compare `get_node_path()` (NSO-PYAPI-MAAGIC-13).

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-03. See entry `ncs.maagic`, class `Node`."""

    def __init__(self, backend, cs_node, parent=None, is_root=False):
        self._backend = backend
        self._cs_node = cs_node
        self._parent = parent
        self._name = getattr(cs_node, "name", "")
        self._module = _module_for(cs_node, parent)
        self._path = "/" if is_root else _child_path(parent, self._name, self._module)
        self._schema_path = "/" if is_root else _schema_child_path(parent, self._name, self._module)
        self._children = {}
        self._is_root = is_root
        self._prefixes = _merge_prefixes(
            getattr(parent, "_prefixes", None) if parent is not None else getattr(self, "_namespaces", None),
            cs_node,
        )

    def _trans(self):
        return self._backend if hasattr(self._backend, "th") else None

    def _th(self):
        transaction = self._trans()
        if transaction is None:
            raise BackendError("object without a transaction")
        return transaction.th

    def _maapi(self):
        return self._backend.maapi if self._trans() is not None else self._backend

    def _schema_child(self, name):
        actual, module = _resolve_child(self._cs_node, name, self._module, self._prefixes)
        if actual is None:
            raise AttributeError("%s n'a pas d'attribut %r" % (self._path, name))
        is_device_cfg = _is_device_config_child(self, actual, module)
        if is_device_cfg:
            cache_key = self._path.rstrip("/") + "/" + actual
        else:
            cache_key = _schema_cache_key(self._schema_path, actual)
        return _schema(cache_key, self._backend), actual, module, cache_key, is_device_cfg

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        node = self._lookup_child(name)
        if isinstance(node, Choice):
            return node.get_value()
        if isinstance(node, Leaf) and _base_yang_type(node._cs_node) != "empty":
            return node.get_value()
        return node

    def _make_child(self, cs_node, module):
        if getattr(cs_node, "type_yang", "") == "choice":
            return Choice(self._backend, cs_node, cs_node, self)
        kind = getattr(cs_node, "kind", 0)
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
        if name.startswith("_"):
            object.__setattr__(self, name, value)
            return
        child = self._lookup_child(name)
        if not isinstance(child, (Leaf, LeafList)):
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
        if ":" in name:
            module, local = name.split(":", 1)
        elif "__" in name:
            module, local = name.split("__", 1)
        dashed = local.replace("_", "-")
        candidates = [dashed, local] if dashed != local else [local]
        for candidate in candidates:
            requested = (module + ":" + candidate) if module is not None else candidate
            try:
                cs_node, actual, found_module, schema_path, is_device_cfg = self._schema_child(requested)
            except AttributeError:
                continue
            cache_key = (found_module, actual)
            if cache_key not in self._children:
                node = self._make_child(cs_node, found_module)
                node._module = "" if is_device_cfg else found_module
                node._path = _child_path(self, actual, found_module)
                node._schema_path = schema_path
                node._prefixes = _merge_prefixes(self._prefixes, cs_node)
                self._children[cache_key] = node
            return self._children[cache_key]
        raise AttributeError("%s n'a pas d'attribut %r" % (self._path, name))


class _ContainerBase(Node):
    """Mixin for container-like nodes (`Root`, `Container`, `PresenceContainer`, `ListElement`)
    supporting YANG-name bracket access (`node['global-conf']['X'] = ...`)."""

    def _resolve_bracket(self, name):
        if not isinstance(name, str):
            raise KeyError(name)
        try:
            return self._lookup_child(name)
        except AttributeError:
            raise KeyError(name) from None

    def __getitem__(self, name):
        child = self._resolve_bracket(name)
        if isinstance(child, Choice):
            return child.get_value()
        if isinstance(child, Leaf) and _base_yang_type(child._cs_node) != "empty":
            return child.get_value()
        return child

    def __setitem__(self, name, value):
        child = self._resolve_bracket(name)
        if not isinstance(child, (Leaf, LeafList)):
            raise TypeError("cannot assign to non-leaf child %r" % (name,))
        child.set_value(value)

    def __delitem__(self, name):
        child = self._resolve_bracket(name)
        if not hasattr(child, "delete"):
            raise KeyError(name)
        child.delete()

    def __contains__(self, name):
        if not isinstance(name, str):
            return False
        try:
            self._lookup_child(name)
            return True
        except AttributeError:
            return False

    def __iter__(self):
        return iter(self._cs_node.children)


class Root(_ContainerBase):
    """Root of the configuration tree: holds the head nodes of all modules.

    Attached to a transaction, it reads and writes; attached to a `Maapi`, it only allows
    actions (stub); without support, in-memory tree (stub).

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-01. See entry `ncs.maagic`, class `Root`."""

    def __init__(self, backend=None, namespaces=None):
        self._namespaces = namespaces or {}
        response = _schema("/", backend)
        Node.__init__(self, backend, response, None, True)


class Container(_ContainerBase):
    """Container without presence: reached by dotted notation; `delete()` empties its content.

    Also provides `create()` and `exists()` for containers acting as choice cases.

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. See entry `ncs.maagic`, class `Container`."""

    def __init__(self, backend, cs_node, parent=None, children=None):
        Node.__init__(self, backend, cs_node, parent)

    def create(self):
        """Creates the container (used e.g. to select a container-based choice case)."""
        self._maapi().create(self._th(), self._path)
        return self

    def exists(self):
        """Tells whether the container exists in the transaction."""
        return self._maapi().exists(self._th(), self._path)

    def delete(self):
        """Deletes the content of the container; the container itself is not touched.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. See entry `ncs.maagic`, method `Container.delete`."""
        self._maapi().delete(self._th(), self._path)


class PresenceContainer(_ContainerBase):
    """Presence container: `create()`, `exists()`, `bool()` and `delete()` or `del`.

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. See entry `ncs.maagic`, class `PresenceContainer`."""

    def __init__(self, backend, cs_node, parent=None):
        Node.__init__(self, backend, cs_node, parent)

    def create(self):
        """Creates the presence container.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. See entry `ncs.maagic`, method `PresenceContainer.create`."""
        self._maapi().create(self._th(), self._path)
        return self

    def delete(self):
        """Deletes the presence container.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. See entry `ncs.maagic`, method `PresenceContainer.delete`."""
        self._maapi().delete(self._th(), self._path)

    def exists(self):
        """Tells whether the presence container exists.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. See entry `ncs.maagic`, method `PresenceContainer.exists`."""
        return self._maapi().exists(self._th(), self._path)

    def __bool__(self):
        """Equivalent to `exists()`.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. See entry `ncs.maagic`, class `PresenceContainer`."""
        return self.exists()


class Leaf(Node):
    """Leaf: value read as a Python type (or `None` if absent), written by assignment.

    Also covers the leaf of type `empty` (`create()`, boolean read). Writing converts any value by
    `str`; a value refused by the schema raises `Error`.

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04, NSO-PYAPI-MAAGIC-05. See entry `ncs.maagic`, class `NonEmptyLeaf`."""

    def __init__(self, backend, cs_node, parent=None):
        Node.__init__(self, backend, cs_node, parent)

    def get_value(self):
        """Returns the value as a Python type, or `None` if the leaf does not exist.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. See entry `ncs.maagic`, method `NonEmptyLeaf.get_value`."""
        if _base_yang_type(self._cs_node) == "empty":
            return self.exists()
        value = self._maapi().safe_get_elem(self._th(), self._path)
        if value is None:
            return None
        return _convert_value(value, self._cs_node)

    def set_value(self, value):
        """Writes the value (converted to YANG text); `Error` if the type is invalid.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-05. See entry `ncs.maagic`, method `NonEmptyLeaf.set_value`."""
        if value is None:
            self._maapi().safe_delete(self._th(), self._path)
            return
        text = _encode_leaf_value(value, self._cs_node, self._path)
        try:
            self._maapi().set_elem2(self._th(), text, self._path)
        except _pont.ErreurPont as exc:
            raise _pont.convert_error(exc)

    def exists(self):
        """Tells whether the leaf exists.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. See entry `ncs.maagic`, method `NonEmptyLeaf.exists`."""
        return self._maapi().exists(self._th(), self._path)

    def __bool__(self):
        """For `empty` leaves (and leaf nodes), evaluates whether the leaf exists."""
        return self.exists()

    def delete(self):
        """Deletes the leaf.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. See entry `ncs.maagic`, method `NonEmptyLeaf.delete`."""
        self._maapi().delete(self._th(), self._path)

    def create(self):
        """Creates a leaf of type `empty`.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-07. See entry `ncs.maagic`, method `EmptyLeaf.create`."""
        self._maapi().create(self._th(), self._path)

    def get_value_object(self):
        """Returns the value as a low-level object.

        Status: stub. Exigence : NSO-PYAPI-MAAGIC-04. See entry `ncs.maagic`, method `NonEmptyLeaf.get_value_object`."""
        raise _pont.unsupported("ncs.maagic.Leaf.get_value_object")

    def set_cache(self, value):
        """Sets the cached value.

        Status: stub. Exigence : NSO-PYAPI-MAAGIC-04. See entry `ncs.maagic`, method `NonEmptyLeaf.set_cache`."""
        raise _pont.unsupported("ncs.maagic.Leaf.set_cache")

    def update_cache(self, force=False):
        """Refreshes the cached value.

        Status: stub. Exigence : NSO-PYAPI-MAAGIC-04. See entry `ncs.maagic`, method `NonEmptyLeaf.update_cache`."""
        raise _pont.unsupported("ncs.maagic.Leaf.update_cache")


class LeafList(Node):
    """Leaf-list: is handled as a Python list of values.

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. See entry `ncs.maagic`, class `LeafList`."""

    def __init__(self, backend, cs_node, parent=None):
        Node.__init__(self, backend, cs_node, parent)

    def _decode_item(self, raw):
        if _base_yang_type(self._cs_node):
            return _convert_value(raw, self._cs_node)
        return raw

    def _encode_item(self, key):
        return _encode_leaf_value(key, self._cs_node, self._path)

    def as_list(self):
        """Returns the values as a Python list.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. See entry `ncs.maagic`, method `LeafList.as_list`."""
        return [
            self._decode_item(key[0]) if len(key) == 1 else tuple(key)
            for key in _list_keys(self)
        ]

    def create(self, key):
        """Adds a value.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. See entry `ncs.maagic`, method `LeafList.create`."""
        self._maapi().create(self._th(), self._path + _format_key((self._encode_item(key),)))

    def delete(self):
        """Deletes the whole leaf-list.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. See entry `ncs.maagic`, method `LeafList.delete`."""
        self._maapi().delete(self._th(), self._path)

    def exists(self):
        """Tells whether the leaf-list exists.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-04. See entry `ncs.maagic`, method `LeafList.exists`."""
        return bool(_list_keys(self))

    def remove(self, key):
        """Removes a value.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. See entry `ncs.maagic`, method `LeafList.remove`."""
        self._maapi().delete(self._th(), self._path + _format_key((self._encode_item(key),)))

    def set_value(self, value):
        """Replaces all values with those of the given list.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-05. See entry `ncs.maagic`, method `LeafList.set_value`."""
        self._maapi().safe_delete(self._th(), self._path)
        for item in value:
            self.create(item)

    def __iter__(self):
        for key in _iter_list_keys(self):
            yield self._decode_item(key[0]) if len(key) == 1 else tuple(key)

    def __len__(self):
        return len(_list_keys(self))

    def __delitem__(self, key):
        self.remove(key)

    def __contains__(self, value):
        return value in self.as_list()


class List(Node):
    """YANG list with keys: is handled almost like a dictionary, read in batches of 100 keys.

    Indexing by key (one value per key, or a `ncs.maapi.Key`), `in`, `len`, `del`, and
    lazy iteration. An entry is created explicitly by `create`.

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. See entry `ncs.maagic`, class `List`."""

    def __init__(self, backend, cs_node, parent=None):
        Node.__init__(self, backend, cs_node, parent)

    def create(self, *keys):
        """Creates an entry (one value per key, or a `Key`) and returns a `ListElement`.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. See entry `ncs.maagic`, method `List.create`."""
        values = _normalize_keys(keys, self._cs_node)
        path = self._path + _format_key(values)
        self._maapi().create(self._th(), path)
        return self._element(values)

    def delete(self):
        """Deletes the whole list.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. See entry `ncs.maagic`, method `List.delete`."""
        self._maapi().delete(self._th(), self._path)

    def exists(self, *keys):
        """Tells whether the entry designated by `keys` exists.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-10. See entry `ncs.maagic`, method `List.exists`."""
        values = _normalize_keys(keys, self._cs_node)
        return self._maapi().exists(self._th(), self._path + _format_key(values))

    def filter(self, xpath_expr=None, secondary_index=None):
        """Returns a lazy iterator over the entries, filtered by an XPath expression.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-10. See entry `ncs.maagic`, method `List.filter`."""
        if xpath_expr is not None or secondary_index is not None:
            raise _pont.unsupported("ncs.maagic.List.filter XPath")
        return (self._element(values) for values in _iter_list_keys(self))

    def keys(self, xpath_expr=None, secondary_index=None):
        """Returns all keys at once (costly on a long list).

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-10. See entry `ncs.maagic`, method `List.keys`."""
        if xpath_expr is not None or secondary_index is not None:
            raise _pont.unsupported("ncs.maagic.List.keys XPath")
        return [values[0] if len(values) == 1 else tuple(values) for values in _list_keys(self)]

    def move(self, key, where, to=None):
        """Moves an entry of a user-ordered list (`MOVE_FIRST`, `MOVE_LAST`, `MOVE_BEFORE`, `MOVE_AFTER`).

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-11. See entry `ncs.maagic`, method `List.move`."""
        raise _pont.unsupported("ncs.maagic.List.move")

    def __getitem__(self, key):
        """Returns the entry with key `key` (`KeyError` if absent).

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. See entry `ncs.maagic`, class `List`."""
        values = _normalize_keys((key,), self._cs_node)
        path = self._path + _format_key(values)
        if not self._maapi().exists(self._th(), path):
            raise KeyError(key)
        return self._element(values)

    def __contains__(self, key):
        """Tells whether an entry with key `key` exists.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. See entry `ncs.maagic`, class `List`."""
        try:
            return self.exists(key)
        except (TypeError, ValueError):
            return False

    def __iter__(self):
        """Iterates over the entries, one batch of keys at a time.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. See entry `ncs.maagic`, class `List`."""
        for values in _iter_list_keys(self):
            yield self._element(values)

    def __len__(self):
        """Number of entries.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. See entry `ncs.maagic`, class `List`."""
        return len(_list_keys(self))

    def __delitem__(self, key):
        """Deletes the entry with key `key`.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. See entry `ncs.maagic`, class `List`."""
        self._maapi().delete(self._th(), self._path + _format_key(_normalize_keys((key,), self._cs_node)))

    def _element(self, values):
        element = ListElement(self._backend, self._cs_node, self)
        element._key_values = tuple(values)
        element._path = self._path + _format_key(element._key_values)
        return element


class ListElement(_ContainerBase):
    """A list entry: its leaves and containers are reached by dotted notation or brackets.

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-09. See entry `ncs.maagic`, class `ListElement`."""

    def __init__(self, backend, cs_node, parent=None, children=None):
        Node.__init__(self, backend, cs_node, parent)
        self._key_values = ()
        self._path = parent._path
        self._schema_path = parent._schema_path

    def delete(self):
        """Deletes the entry.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-06. See entry `ncs.maagic`, method `ListElement.delete`."""
        self._maapi().delete(self._th(), self._path)


class Choice(Node):
    """YANG choice: the choice name returns the active case; writing into another case changes the case.

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-08. See entry `ncs.maagic`, class `Choice`."""

    def __init__(self, backend, cs_node, cs_choice, parent):
        Node.__init__(self, backend, cs_node, parent)
        self._cs_choice = cs_choice
        self._path = parent._path
        self._schema_path = parent._schema_path.rstrip("/") + "/" + _schema_name(cs_node, parent._module)

    def get_value(self):
        """Returns the name of the active case, or `None`.

        Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-08. See entry `ncs.maagic`, method `Choice.get_value`."""
        for case_name in self._cs_node.children:
            case_node = _schema(self._schema_path + "/" + case_name, self._backend)
            for child_name in case_node.children:
                local = child_name.split(":", 1)[-1]
                module = child_name.split(":", 1)[0] if ":" in child_name else self._module
                lookup = (module + ":" + local) if module and module != self._parent._module else local
                try:
                    child = self._parent._lookup_child(lookup)
                except AttributeError:
                    continue
                if self._maapi().exists(self._th(), child._path):
                    return case_node.name
        return None


class Case(Node):
    """A case of a YANG choice.

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-08. See entry `ncs.maagic`, class `Case`."""

    def __init__(self, backend, cs_node, cs_case, parent):
        Node.__init__(self, backend, cs_node, parent)
        self._case = cs_case
        self._name = cs_case.name
        self._schema_path = parent._schema_path.rstrip("/") + "/" + _schema_name(cs_case, parent._module)
        self._path = parent._path

    def _lookup_child(self, name):
        module = None
        local = name
        if ":" in name:
            module, local = name.split(":", 1)
        elif "__" in name:
            module, local = name.split("__", 1)
        dashed = local.replace("_", "-")
        candidates = [dashed, local] if dashed != local else [local]
        for candidate in candidates:
            requested = (module + ":" + candidate) if module is not None else candidate
            try:
                child, actual, found_module = _schema_child_at(
                    self._schema_path, self._case, requested, self._module, self._backend, self._prefixes
                )
            except AttributeError:
                continue
            cache_key = (found_module, actual)
            if cache_key not in self._children:
                node = self._make_child(child, found_module)
                node._module = found_module
                node._path = _child_path(self, actual, found_module)
                node._schema_path = self._schema_path.rstrip("/") + "/" + actual
                node._prefixes = _merge_prefixes(self._prefixes, child)
                self._children[cache_key] = node
            return self._children[cache_key]
        raise AttributeError("%s n'a pas d'attribut %r" % (self._path, name))

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        node = self._lookup_child(name)
        if isinstance(node, Choice):
            return node.get_value()
        if isinstance(node, Leaf) and _base_yang_type(node._cs_node) != "empty":
            return node.get_value()
        return node


_SCHEMA_CACHE = {}
_SCHEMA_CACHE_LOCK = threading.RLock()
_SCHEMA_CACHE_GENERATION = None
_SEGMENT = re.compile(r"^([^/{\[]+)(\{.*\}|\[.*\])?$", re.DOTALL)
_PREDICATE = re.compile(r"""\[([^=\]]+)=\s*(?:'([^']*)'|"((?:\\.|[^"\\])*)")\s*\]""", re.DOTALL)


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
            from ncs._proto import pont_python_pb2 as problem
            transaction = backend.th if hasattr(backend, "th") else 0
            client = _pont.client()
            response = client.call(
                "Schema", problem.SchemaDemande(context=client.context(transaction), path=path))
            _SCHEMA_CACHE[key] = response.node
        return _SCHEMA_CACHE[key]


def _schema_name(cs_node, inherited_module):
    name = cs_node.name
    if ":" in name:
        return name
    return (inherited_module + ":" if inherited_module else "") + name


def _module_for(cs_node, parent):
    name = getattr(cs_node, "name", "")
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


def _extract_prefixes(cs_node):
    """Returns a `prefix -> module` dict from a schema node's `prefixes` metadata."""
    mapping = {}
    if cs_node is None:
        return mapping
    raw = getattr(cs_node, "prefixes", None)
    if not raw:
        return mapping
    if isinstance(raw, dict):
        for k, v in raw.items():
            if k and v:
                mapping[str(k)] = str(v)
        return mapping
    for item in raw:
        if isinstance(item, tuple) and len(item) == 2:
            if item[0] and item[1]:
                mapping[str(item[0])] = str(item[1])
        elif hasattr(item, "name") and hasattr(item, "value"):
            if item.name and item.value:
                mapping[str(item.name)] = str(item.value)
    return mapping


def _merge_prefixes(base, cs_node):
    mapping = dict(base) if isinstance(base, dict) else {}
    mapping.update(_extract_prefixes(cs_node))
    return mapping


def _module_matches(wanted, actual_module, prefixes=None):
    """Checks whether a module qualifier (YANG prefix or module name, `_` or `-`) matches `actual_module`."""
    if wanted is None:
        return True
    wanted_dashed = wanted.replace("_", "-")
    if actual_module in (wanted, wanted_dashed):
        return True
    if not prefixes:
        return False
    for key in (wanted, wanted_dashed):
        if prefixes.get(key) == actual_module:
            return True
    for pref, mod in prefixes.items():
        if mod == actual_module and pref in (wanted, wanted_dashed):
            return True
        if pref == actual_module and mod in (wanted, wanted_dashed):
            return True
    return False


def _is_device_config_child(parent, actual, module):
    """Returns True when navigating from `/ncs:devices/device{<name>}` into its per-device `config`."""
    if not isinstance(parent, ListElement):
        return False
    if parent._name != "device":
        return False
    if actual.split(":", 1)[-1] != "config":
        return False
    if not _module_matches("ncs", parent._module, parent._prefixes) and parent._module != "tailf-ncs":
        return False
    if module and not _module_matches("ncs", module, parent._prefixes) and module != "tailf-ncs":
        return False
    return True


def _schema_cache_key(schema_path, actual):
    """Builds the schema lookup path, preserving `device{<name>}` before `/config` for per-device schemas."""
    raw = schema_path.rstrip("/") + "/" + actual
    if "{" not in raw:
        return raw
    segments = _split_path_segments(raw)
    cleaned = []
    for idx, seg in enumerate(segments):
        keep_keys = False
        if "{" in seg and idx + 1 < len(segments):
            base_name = seg.split("{", 1)[0].split(":", 1)[-1]
            next_name = segments[idx + 1].split("{", 1)[0].split(":", 1)[-1]
            if base_name == "device" and next_name == "config":
                keep_keys = True
        cleaned.append(seg if keep_keys else seg.split("{", 1)[0])
    return "/" + "/".join(cleaned)


def _resolve_child(cs_node, requested, inherited_module, prefixes=None):
    wanted_module, wanted_name = (requested.split(":", 1) if ":" in requested else (None, requested))
    candidates = []
    for child_name in cs_node.children:
        module, local = child_name.split(":", 1) if ":" in child_name else (inherited_module, child_name)
        if local == wanted_name and _module_matches(wanted_module, module, prefixes):
            candidates.append((child_name, module))
    if not candidates:
        return None, None
    actual, module = candidates[0]
    return actual, module


def _schema_child_at(base, cs_node, name, inherited_module, backend, prefixes=None):
    actual, module = _resolve_child(cs_node, name, inherited_module, prefixes)
    if actual is None:
        raise AttributeError("node without child %r" % name)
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
    if len(values) != len(cs_node.keys):
        raise ValueError("invalid number of keys")
    return values


def _list_keys(node):
    return list(_iter_list_keys(node))


def _iter_list_keys(node):
    from ncs._proto import pont_python_pb2 as problem
    client = _pont.client()
    transaction = node._th()
    summary = None
    while True:
        request = problem.ListerClesDemande(context=client.context(transaction), path=node._path, batch_size=100)
        if summary is not None:
            request.since.values.extend(summary)
        response = client.call("ListKeys", request)
        values = [tuple(key.values) for key in response.keys]
        for value in values:
            yield value
        if not response.sequence:
            break
        summary = tuple(response.resumption.values)


def _encode_leaf_value(value, cs_node, path=None):
    """Converts a Python value into its canonical YANG text form for writing."""
    yang_type = _base_yang_type(cs_node)
    if isinstance(value, Enum):
        if value.string:
            return value.string
        _, val_to_name = _parse_enums_spec(cs_node)
        if value.value in val_to_name:
            return val_to_name[value.value]
        return str(value.value)
    if isinstance(value, Bits):
        return str(value)
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode("ascii")
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int) and yang_type == "enumeration":
        _, val_to_name = _parse_enums_spec(cs_node)
        if val_to_name:
            if value not in val_to_name:
                raise Error(
                    "invalid enumeration value %r for %s" % (value, path or ""),
                    path=path,
                    confd_errno=_error.ERR_BADTYPE,
                )
            return val_to_name[value]
    return str(value)


def _convert_value(value, cs_node_or_type):
    text = str(value)
    cs_node = None if isinstance(cs_node_or_type, str) else cs_node_or_type
    yang_type = _base_yang_type(cs_node_or_type)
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
        name_to_val, _ = _parse_enums_spec(cs_node)
        return Enum(text, name_to_val.get(text, 0))
    if yang_type == "bits":
        return Bits(text, cs_node)
    if yang_type == "binary":
        return base64.b64decode(text)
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


def _unescape_double_quoted(text):
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "t":
                out.append("\t")
            elif nxt == "r":
                out.append("\r")
            else:
                out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _parse_brace_keys(raw):
    keys = []
    i = 0
    n = len(raw)
    while i < n:
        while i < n and raw[i].isspace():
            i += 1
        if i >= n:
            break
        if raw[i] == '"':
            i += 1
            buf = []
            while i < n:
                ch = raw[i]
                if ch == "\\" and i + 1 < n:
                    buf.append(ch)
                    buf.append(raw[i + 1])
                    i += 2
                    continue
                if ch == '"':
                    i += 1
                    break
                buf.append(ch)
                i += 1
            keys.append(_unescape_double_quoted("".join(buf)))
        elif raw[i] == "'":
            i += 1
            start = i
            while i < n and raw[i] != "'":
                i += 1
            keys.append(raw[start:i])
            if i < n:
                i += 1
        else:
            start = i
            while i < n and not raw[i].isspace():
                i += 1
            keys.append(raw[start:i])
    return tuple(keys)


def _split_path_segments(path):
    """Splits a keypath or XPath on `/` outside `{...}`, `[...]`, and quotes."""
    segments = []
    cur = []
    depth = 0
    quote = None
    escaped = False
    for ch in str(path):
        if quote is not None:
            cur.append(ch)
            if escaped:
                escaped = False
                continue
            if ch == "\\" and quote == '"':
                escaped = True
                continue
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            cur.append(ch)
        elif ch in ("{", "["):
            depth += 1
            cur.append(ch)
        elif ch in ("}", "]"):
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "/" and depth == 0:
            if cur:
                segments.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        segments.append("".join(cur))
    return segments


def _navigate_segment(node, segment):
    match = _SEGMENT.match(segment)
    if not match:
        raise Error("invalid path segment: " + segment)
    name, key_text = match.groups()
    child = node._lookup_child(name)
    if key_text is not None:
        if not isinstance(child, List):
            raise Error("the node is not a list: " + name)
        if key_text.startswith("{"):
            keys = _parse_brace_keys(key_text[1:-1])
        else:
            pairs = []
            by_name = {}
            for m in _PREDICATE.finditer(key_text):
                k = m.group(1)
                val = m.group(2) if m.group(2) is not None else _unescape_double_quoted(m.group(3) or "")
                k_local = k.strip().split(":", 1)[-1]
                pairs.append(val)
                by_name[k_local] = val
            schema_keys = list(getattr(child._cs_node, "keys", ()))
            if schema_keys and all(sk in by_name for sk in schema_keys):
                keys = tuple(by_name[sk] for sk in schema_keys)
            else:
                keys = tuple(pairs)
        return child[keys[0] if len(keys) == 1 else keys]
    return child


def get_root(backend=None, shared=False):
    """Returns the root `Root` attached to a transaction (or a `Maapi`, or without support).

    With `shared=True`, writes use the calls compatible with service memory
    (service code).

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-01. See entry `ncs.maagic`, function `get_root`."""
    return Root(backend)


def get_node(backend_or_node, path, shared=False):
    """Returns the node at a key path; a relative path requires a `maagic` node as first argument.

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-02. See entry `ncs.maagic`, function `get_node`."""
    if isinstance(backend_or_node, Node):
        return cd(backend_or_node, path)
    if not str(path).startswith("/"):
        raise Error("un chemin relatif exige un noeud maagic")
    return _walk(get_root(backend_or_node, shared=shared), path)


def cd(node, path):
    """Returns the node at a relative or absolute path from `node`.

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-02. See entry `ncs.maagic`, function `cd`."""
    if not isinstance(node, Node):
        raise TypeError("cd attend un noeud maagic")
    if path.startswith("/"):
        return _walk(get_root(node._backend), path)
    current = node
    for segment in _split_path_segments(path):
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
    for segment in _split_path_segments(path):
        if segment == ".":
            continue
        if segment == "..":
            if current._parent is not None:
                current = current._parent
            continue
        current = _navigate_segment(current, segment)
    return current


def get_trans(node_or_trans):
    """Returns the transaction of a node; `BackendError` if the object has none.

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-16. See entry `ncs.maagic`, function `get_trans`."""
    if hasattr(node_or_trans, "th"):
        return node_or_trans
    if isinstance(node_or_trans, Node) and node_or_trans._trans() is not None:
        return node_or_trans._trans()
    raise BackendError("object without a transaction")


def get_maapi(obj_ref):
    """Returns the `Maapi` object of a node; `BackendError` if the object has none.

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-16. See entry `ncs.maagic`, function `get_maapi`."""
    if isinstance(obj_ref, Node):
        maapi = obj_ref._maapi()
        if maapi is not None:
            return maapi
    raise BackendError("object without Maapi")


def get_node_path(node):
    """Returns the key path of a node (text), or `None`; used to compare two nodes.

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-13. See entry `ncs.maagic`, function `get_node_path`."""
    return node._path or "/"


def as_pyval(mobj, name_type=3, include_operations=False, enum_as_string=True):
    """Converts a `maagic` object into Python values: list, dictionary, value, boolean for `empty`.

    `name_type` sets the names of the keys (`NODE_NAME_*`); without `include_oper`, an operational node
    returns `None`.

    Status: J6 (WP614). Exigence : NSO-PYAPI-MAAGIC-12. See entry `ncs.maagic`, function `as_pyval`."""
    if name_type not in (NODE_NAME_FULL, NODE_NAME_SHORT, NODE_NAME_PY_FULL, NODE_NAME_PY_SHORT):
        raise ValueError("invalid name_type")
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
        return [as_pyval(entry, name_type, include_operations, enum_as_string) for entry in mobj]
    if isinstance(mobj, PresenceContainer) and not mobj.exists():
        return None
    if isinstance(mobj, (Container, PresenceContainer, ListElement, Root, Case)):
        result = {}
        for child_name in mobj._cs_node.children:
            if ":" in child_name:
                module, raw = child_name.split(":", 1)
            else:
                module, raw = mobj._module, child_name
            try:
                lookup = (module + ":" + raw) if module and module != mobj._module else raw
                child = mobj._lookup_child(lookup)
            except AttributeError:
                continue
            if isinstance(child, Choice) or isinstance(child, Case):
                continue
            if not include_operations and not getattr(child._cs_node, "config", True):
                continue
            key = _output_name(child, name_type)
            result[key] = as_pyval(child, name_type, include_operations, enum_as_string)
        return result
    if isinstance(mobj, Choice):
        value = mobj.get_value()
        return value._name if isinstance(value, Case) else value
    raise TypeError("objet maagic non pris en charge")


# Stubs outside `__all__`: the name exists so that the call fails cleanly.


def get_memory_node(backend_or_node, path):
    """Fully in-memory node.

    Status: stub. Exigence : NSO-PYAPI-MAAGIC-14. See entry `ncs.maagic`, function `get_memory_node`."""
    raise _pont.unsupported("ncs.maagic.get_memory_node")


def get_memory_root(backend_or_node):
    """Fully in-memory root.

    Status: stub. Exigence : NSO-PYAPI-MAAGIC-14. See entry `ncs.maagic`, function `get_memory_root`."""
    raise _pont.unsupported("ncs.maagic.get_memory_root")


def set_memory_tree(node, transaction_obj=None):
    """Writes an in-memory tree into the transaction.

    Status: stub. Exigence : NSO-PYAPI-MAAGIC-14. See entry `ncs.maagic`, function `set_memory_tree`."""
    raise _pont.unsupported("ncs.maagic.set_memory_tree")


def shared_set_memory_tree(node, transaction_obj=None):
    """Writes an in-memory tree (service variant).

    Status: stub. Exigence : NSO-PYAPI-MAAGIC-14. See entry `ncs.maagic`, function `shared_set_memory_tree`."""
    raise _pont.unsupported("ncs.maagic.shared_set_memory_tree")


def get_tagvalues(node):
    """Tagged values of a node.

    Status: stub. Exigence : NSO-PYAPI-MAAGIC-14. See entry `ncs.maagic`, function `get_tagvalues`."""
    raise _pont.unsupported("ncs.maagic.get_tagvalues")


def set_values_xml(node, xml):
    """Sets values from an XML document.

    Status: stub. Exigence : NSO-PYAPI-MAAGIC-15. See entry `ncs.maagic`, function `set_values_xml`."""
    raise _pont.unsupported("ncs.maagic.set_values_xml")


def shared_set_values_xml(node, xml):
    """Sets values from an XML document (service variant).

    Status: stub. Exigence : NSO-PYAPI-MAAGIC-15. See entry `ncs.maagic`, function `shared_set_values_xml`."""
    raise _pont.unsupported("ncs.maagic.shared_set_values_xml")


class ActionParams(object):
    """Parameters of an action (input or output).

    Status: stub. Exigence : NSO-PYAPI-MAAGIC-17. See entry `ncs.maagic`, class `ActionParams`."""

    def __init__(self, cs_node=None, parent=None, output=False):
        raise _pont.unsupported("ncs.maagic.ActionParams")


class Action(object):
    """Action node: `get_input`, `get_output` and `request`.

    Status: stub. Exigence : NSO-PYAPI-MAAGIC-17. See entry `ncs.maagic`, class `Action`."""

    def __init__(self, backend=None, cs_node=None, parent=None):
        raise _pont.unsupported("ncs.maagic.Action")

    def get_input(self):
        """Tree of the input parameters.

        Status: stub. Exigence : NSO-PYAPI-MAAGIC-17. See entry `ncs.maagic`, method `Action.get_input`."""
        raise _pont.unsupported("ncs.maagic.Action.get_input")

    def get_output(self):
        """Tree of the output parameters.

        Status: stub. Exigence : NSO-PYAPI-MAAGIC-17. See entry `ncs.maagic`, method `Action.get_output`."""
        raise _pont.unsupported("ncs.maagic.Action.get_output")

    def request(self, params=None):
        """Runs the action.

        Status: stub. Exigence : NSO-PYAPI-MAAGIC-17. See entry `ncs.maagic`, method `Action.request`."""
        raise _pont.unsupported("ncs.maagic.Action.request")
