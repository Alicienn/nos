---
rfc: 6020
section: "5.6.4"
titre: "Announcing Conformance Information in the <hello> Message"
nso_version: "6.7"
---
5.6.4.  Announcing Conformance Information in the <hello> Message


   The namespace URI MUST be advertised as a capability in the NETCONF
   <hello> message to indicate support for the YANG module by a NETCONF
   server.  The capability URI advertised MUST be of the form:

     capability-string   = namespace-uri [ parameter-list ]
     parameter-list      = "?" parameter *( "&" parameter )
     parameter           = revision-parameter /
                           module-parameter /
                           feature-parameter /
                           deviation-parameter
     revision-parameter  = "revision=" revision-date
     module-parameter    = "module=" module-name
     feature-parameter   = "features=" feature *( "," feature )
     deviation-parameter = "deviations=" deviation *( "," deviation )

   Where "revision-date" is the revision of the module (see
   
Section 7.1.9
) that the NETCONF server implements, "module-name" is
   the name of module as it appears in the "module" statement (see
   
Section 7.1
), "namespace-uri" is the namespace URI for the module as
   it appears in the "namespace" statement (see 
Section 7.1.3
),
   "feature" is the name of an optional feature implemented by the
   device (see 
Section 7.18.1
), and "deviation" is the name of a module
   defining device deviations (see 
Section 7.18.3
).

   In the parameter list, each named parameter MUST occur at most once.









[](https://www.rfc-editor.org/rfc/rfc6020)




