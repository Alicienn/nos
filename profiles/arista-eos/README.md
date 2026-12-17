# Arista EOS profile

This profile describes the gNMI settings used by NOS for Arista EOS. It uses TLS, JSON_IETF encoding,
and OpenConfig paths for interfaces, network instances, and VLANs. The configured gNMI port is 6030.

Credentials and certificate verification are supplied by the inventory and connection configuration.
No secret or certificate is stored with the profile. The fragments in `fragments/` are project-authored
examples for the conformance kit. The profile includes no vendor YANG modules.
