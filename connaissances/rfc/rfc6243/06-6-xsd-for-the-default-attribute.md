---
rfc: 6243
section: "6"
titre: "6. XSD for the 'default' Attribute"
nso_version: "6.7"
---

# 6. XSD for the 'default' Attribute

   The following XML Schema document [W3C.REC-xml-20081126] defines the
   'default' attribute, described within this document.  This XSD is
   only relevant if the server supports the 'report-all-tagged' defaults
   retrieval mode.

   The 'default' attribute uses the XSD data type 'boolean'.  In
   accordance with Section 3.2.2.1 of XML Schema Part 2: Datatypes, the
   allowable lexical representations for the xs:boolean datatype are the
   strings "0" and "false" for the concept of false and the strings "1"
   and "true" for the concept of true.  Implementations MUST support
   both styles of lexical representation.

<CODE BEGINS> file="defaults.xsd"

<?xml version="1.0" encoding="UTF-8"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
           xmlns="urn:ietf:params:xml:ns:netconf:default:1.0"
           targetNamespace="urn:ietf:params:xml:ns:netconf:default:1.0"
           elementFormDefault="qualified"
           attributeFormDefault="unqualified"
           xml:lang="en">

  <xs:annotation>
    <xs:documentation>
      This schema defines the syntax for the 'default' attribute
      described within this document.
    </xs:documentation>
  </xs:annotation>

  <!--
    default attribute
    -->
  <xs:attribute name="default" type="xs:boolean" default="false">
    <xs:annotation>
      <xs:documentation>
        This attribute indicates whether the data node represented
        by the XML element containing this attribute is considered
        by the server to be default data.  If set to 'true' or '1', then
        the data node is default data.  If 'false' or '0', then the
        data node is not default data.
      </xs:documentation>
    </xs:annotation>
  </xs:attribute>






Bierman & Lengyel            Standards Track                   [Page 17]


RFC 6243                      with-defaults                    June 2011


</xs:schema>

<CODE ENDS>
