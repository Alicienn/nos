---
rfc: 7951
section: "4. Names and Namespaces"
titre: "Names and Namespaces"
nso_version: "6.7"
---


# 4. Names and Namespaces

A JSON object member name MUST be in one of the following forms:

o  simple - identical to the identifier of the corresponding YANG
   data node.

o  namespace-qualified - the data node identifier is prefixed with
   the name of the module in which the data node is defined,
   separated from the data node identifier by the colon character
   (":").

The name of a module determines the namespace of all data node names
defined in that module.  If a data node is defined in a submodule,
then the namespace-qualified member name uses the name of the main
module to which the submodule belongs.

ABNF syntax [RFC5234] of a member name is shown in Figure 1, where
the production for "identifier" is defined in Section 14 of
[RFC7950].

        member-name = [identifier ":"] identifier

          Figure 1: ABNF Production for a JSON Member Name

A namespace-qualified member name MUST be used for all members of a
top-level JSON object and then also whenever the namespaces of the
data node and its parent node are different.  In all other cases, the
simple form of the member name MUST be used.

For example, consider the following YANG module:

module example-foomod {

  namespace "http://example.com/foomod";

  prefix "foomod";

  container top {
    leaf foo {
      type uint8;
    }
  }
}

If the data model consists only of this module, then the following is
valid JSON-encoded configuration data:

{
  "example-foomod:top": {
    "foo": 54
  }
}

Note that the member of the top-level object uses the namespace-
qualified name but the "foo" leaf doesn't because it is defined in
the same module as its parent container "top".

Now, assume that the container "top" is augmented from another
module, "example-barmod":

module example-barmod {

  namespace "http://example.com/barmod";

  prefix "barmod";

  import example-foomod {
    prefix "foomod";
  }

  augment "/foomod:top" {
    leaf bar {
      type boolean;
    }
  }
}

Valid JSON-encoded configuration data containing both leafs may then
look like this:

{
  "example-foomod:top": {
    "foo": 54,
    "example-barmod:bar": true
  }
}

The name of the "bar" leaf is prefixed with the namespace identifier
because its parent is defined in a different module.

Explicit namespace identifiers are sometimes needed when encoding
values of the "identityref" and "instance-identifier" types.  The
same form of namespace-qualified name as defined above is then used.
See Sections 6.8 and 6.11 for details.
