"""Template application from a service callback.

Reproduces the public names of `ncs.template` for compatibility with NSO packages
(BRIEF-JUR-4); all the text is written by the project. Application goes through the
`AppliquerTemplate` call of the bridge.

Contract of WP602; bodies written by WP615."""

import re as _re

from ncs import _pont

__all__ = ["Template", "Variables"]


class Template(object):
    """Applies templates in the context of a service node.

    The first argument is the `service` node of a creation callback (or any `maagic` node
    attached to a transaction, except `Root`). With a `ncs.maapi.Transaction`, `path` is
    required; without it, `Error`. The application's context is the path of this node.

    Status: J6 (WP615). Requirement: NSO-PYAPI-TEMPLATE-01, NSO-TEMPLATE-API-04. See sheet `ncs.template`, class `Template`."""

    def __init__(self, service, path=None):
        from ncs.maagic import Node, Root, get_node_path, get_trans
        from ncs.maapi import Transaction

        if isinstance(service, Root):
            raise ValueError("Template : la racine ne peut pas servir de contexte")
        if isinstance(service, Transaction):
            if path is None:
                raise ValueError("Template : un chemin est requis pour une transaction")
            self._transaction = service
            self._path = str(path)
        elif isinstance(service, Node):
            self._transaction = get_trans(service)
            self._path = str(get_node_path(service))
        else:
            raise TypeError("Template : le contexte doit être un noeud maagic ou une transaction")
        if not self._path or self._path == "/":
            raise ValueError("Template : le chemin de contexte doit désigner un noeud")

    def apply(self, name, vars=None, flags=0):
        """Applies template `name` (name without `.xml`) with optional variables.

        `vars` is an object of `Variables`; `flags` is passed through as is to the server (direction to be observed).

        Status: J6 (WP615). Requirement: NSO-PYAPI-TEMPLATE-02, NSO-TEMPLATE-API-04. See sheet `ncs.template`, method `Template.apply`."""
        if not isinstance(name, str) or not name or ".xml" in name:
            raise ValueError("Template.apply : nom de template invalide")
        if not isinstance(flags, int) or isinstance(flags, bool) or flags < 0:
            raise ValueError("Template.apply : flags doit être un entier positif ou nul")
        from ncs import _pont
        from ncs import maapi

        variables = [] if vars is None else vars
        if not isinstance(variables, (list, tuple)):
            raise TypeError("Template.apply : vars doit être une liste de couples")
        transaction = self._transaction
        if transaction is None:
            raise ValueError("Template.apply : transaction absente")
        transaction.maapi.apply_template(transaction.th, name, self._path, variables, flags)


class Variables(list):
    """List of (name, value) pairs to pass to `Template.apply`; behaves like a list.

    The list methods (`append`, `extend`, `insert`, `pop`, `sort`, ...) are those of
    `list`; the order is kept on transmission.

    Status: J6 (WP615). Requirement: NSO-PYAPI-TEMPLATE-03, NSO-PYAPI-TEMPLATE-05. See sheet `ncs.template`, class `Variables`."""

    def __init__(self, init=None):
        super().__init__([] if init is None else init)

    def add(self, name, value):
        """Adds a variable (text, integer or boolean) turned into a valid XPath literal.

        Without a quote in the value: between apostrophes; with apostrophes only: between
        double quotes; with double quotes only: between apostrophes; with both: an expression
        `concat()`.

        Status: J6 (WP615). Requirement: NSO-PYAPI-TEMPLATE-03, NSO-PYAPI-TEMPLATE-04. See sheet `ncs.template`, method `Variables.add`."""
        if isinstance(value, bool):
            literal = "'true'" if value else "'false'"
        elif isinstance(value, (int, float)):
            literal = "'" + str(value) + "'"
        else:
            value = str(value)
            if "'" not in value:
                literal = "'" + value + "'"
            elif '"' not in value:
                literal = '"' + value + '"'
            else:
                parts = _re.split("(['\"])", value)
                terms = []
                for part in parts:
                    if not part:
                        continue
                    if part == "'":
                        terms.append('"\'"')
                    elif part == '"':
                        terms.append("'\"'")
                    else:
                        terms.append("'" + part + "'")
                literal = "concat(" + ", ".join(terms) + ")"
        self.append((str(name), literal))

    def add_plain(self, name, value):
        """Adds a variable as is: the caller handles the quotes.

        Status: J6 (WP615). Requirement: NSO-PYAPI-TEMPLATE-05. See sheet `ncs.template`, method `Variables.add_plain`."""
        self.append((str(name), value))
