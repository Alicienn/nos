---
rfc: 8342
section: "2. Objectives"
titre: "Objectives"
nso_version: "6.7"
---


# 2. Objectives

Network management data objects can often take two different values:
the value configured by the user or an application (configuration)
and the value that the device is actually using (operational state).
These two values may be different for a number of reasons, e.g.,
system internal interactions with hardware, interaction with
protocols or other devices, or simply the time it takes to propagate
a configuration change to the software and hardware components of a
system.  Furthermore, configuration and operational state data
objects may have different lifetimes.

The original model of datastores required these data objects to be
modeled twice in the YANG schema -- as "config true" objects and as
"config false" objects.  The convention adopted by the interfaces
data model [RFC8343] and the IP data model [RFC8344] was to use two
separate branches rooted at the root of the data tree: one branch for
configuration data objects and one branch for operational state data
objects.

The duplication of definitions and the ad hoc separation of
operational state data from configuration data lead to a number of
problems.  Having configuration and operational state data in
separate branches in the data model is operationally complicated and
impacts the readability of module definitions.  Furthermore, the
relationship between the branches is not machine readable, and filter
expressions operating on configuration and on related operational
state are different.

With the revised architectural model of datastores defined in this
document, the data objects are defined only once in the YANG schema
but independent instantiations can appear in different datastores,
e.g., one for a configured value and another for an operationally
used value.  This provides a more elegant and simpler solution to the
problem.

The revised architectural model of datastores supports additional
datastores for systems that support more advanced processing chains
converting configuration to operational state.  For example, some
systems support configuration that is not currently used (so-called
"inactive configuration") or they support configuration templates
that are used to expand configuration data via a common template.
