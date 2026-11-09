---
rfc: 6241
section: "preambule"
titre: "Preamble"
nso_version: "6.7"
---



Internet Engineering Task Force (IETF)                      R. Enns, Ed.
Request for Comments: 6241                              Juniper Networks
Obsoletes: 
[4741](https://www.rfc-editor.org/rfc/rfc4741)
                                        M. Bjorklund, Ed.
Category: Standards Track                                 Tail-f Systems
ISSN: 2070-1721                                    J. Schoenwaelder, Ed.
                                                       Jacobs University
                                                         A. Bierman, Ed.
                                                                 Brocade
                                                               June 2011


                
Network Configuration Protocol (NETCONF)


Abstract

   The Network Configuration Protocol (NETCONF) defined in this document
   provides mechanisms to install, manipulate, and delete the
   configuration of network devices.  It uses an Extensible Markup
   Language (XML)-based data encoding for the configuration data as well
   as the protocol messages.  The NETCONF protocol operations are
   realized as remote procedure calls (RPCs).  This document obsoletes
   
[RFC 4741](https://www.rfc-editor.org/rfc/rfc4741)
.

Status of This Memo

   This is an Internet Standards Track document.

   This document is a product of the Internet Engineering Task Force
   (IETF).  It represents the consensus of the IETF community.  It has
   received public review and has been approved for publication by the
   Internet Engineering Steering Group (IESG).  Further information on
   Internet Standards is available in 
[Section 2 of RFC 5741](https://www.rfc-editor.org/rfc/rfc5741#section-2)
.

   Information about the current status of this document, any errata,
   and how to provide feedback on it may be obtained at
   
[http://www.rfc-editor.org/info/rfc6241](http://www.rfc-editor.org/info/rfc6241)
.




















[](https://www.rfc-editor.org/rfc/rfc6241)



Copyright Notice

   Copyright (c) 2011 IETF Trust and the persons identified as the
   document authors.  All rights reserved.

   This document is subject to 
[BCP 78](https://www.rfc-editor.org/bcp/bcp78)
 and the IETF Trust's Legal
   Provisions Relating to IETF Documents
   (
[http://trustee.ietf.org/license-info](http://trustee.ietf.org/license-info)
) in effect on the date of
   publication of this document.  Please review these documents
   carefully, as they describe your rights and restrictions with respect
   to this document.  Code Components extracted from this document must
   include Simplified BSD License text as described in Section 4.e of
   the Trust Legal Provisions and are provided without warranty as
   described in the Simplified BSD License.

   This document may contain material from IETF Documents or IETF
   Contributions published or made publicly available before November
   10, 2008.  The person(s) controlling the copyright in some of this
   material may not have granted the IETF Trust the right to allow
   modifications of such material outside the IETF Standards Process.
   Without obtaining an adequate license from the person(s) controlling
   the copyright in such materials, this document may not be modified
   outside the IETF Standards Process, and derivative works of it may
   not be created outside the IETF Standards Process, except to format
   it for publication as an RFC or to translate it into languages other
   than English.






























[](https://www.rfc-editor.org/rfc/rfc6241)



Table of Contents

   
[1](https://www.rfc-editor.org/rfc/rfc6241.html#section-1)
.  Introduction  . . . . . . . . . . . . . . . . . . . . . . . .   
[6](https://www.rfc-editor.org/rfc/rfc6241.html#page-6)

     
[1.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-1.1)
.  Terminology . . . . . . . . . . . . . . . . . . . . . . .   
[7](https://www.rfc-editor.org/rfc/rfc6241.html#page-7)

     
[1.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-1.2)
.  Protocol Overview . . . . . . . . . . . . . . . . . . . .   
[8](https://www.rfc-editor.org/rfc/rfc6241.html#page-8)

     
[1.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-1.3)
.  Capabilities  . . . . . . . . . . . . . . . . . . . . . .  
[10](https://www.rfc-editor.org/rfc/rfc6241.html#page-10)

     
[1.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-1.4)
.  Separation of Configuration and State Data  . . . . . . .  
[10](https://www.rfc-editor.org/rfc/rfc6241.html#page-10)

   
[2](https://www.rfc-editor.org/rfc/rfc6241.html#section-2)
.  Transport Protocol Requirements . . . . . . . . . . . . . . .  
[11](https://www.rfc-editor.org/rfc/rfc6241.html#page-11)

     
[2.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-2.1)
.  Connection-Oriented Operation . . . . . . . . . . . . . .  
[11](https://www.rfc-editor.org/rfc/rfc6241.html#page-11)

     
[2.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-2.2)
.  Authentication, Integrity, and Confidentiality  . . . . .  
[12](https://www.rfc-editor.org/rfc/rfc6241.html#page-12)

     
[2.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-2.3)
.  Mandatory Transport Protocol  . . . . . . . . . . . . . .  
[12](https://www.rfc-editor.org/rfc/rfc6241.html#page-12)

   
[3](https://www.rfc-editor.org/rfc/rfc6241.html#section-3)
.  XML Considerations  . . . . . . . . . . . . . . . . . . . . .  
[13](https://www.rfc-editor.org/rfc/rfc6241.html#page-13)

     
[3.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-3.1)
.  Namespace . . . . . . . . . . . . . . . . . . . . . . . .  
[13](https://www.rfc-editor.org/rfc/rfc6241.html#page-13)

     
[3.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-3.2)
.  Document Type Declarations  . . . . . . . . . . . . . . .  
[13](https://www.rfc-editor.org/rfc/rfc6241.html#page-13)

   
[4](https://www.rfc-editor.org/rfc/rfc6241.html#section-4)
.  RPC Model . . . . . . . . . . . . . . . . . . . . . . . . . .  
[13](https://www.rfc-editor.org/rfc/rfc6241.html#page-13)

     
[4.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-4.1)
.  <rpc> Element . . . . . . . . . . . . . . . . . . . . . .  
[13](https://www.rfc-editor.org/rfc/rfc6241.html#page-13)

     
[4.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-4.2)
.  <rpc-reply> Element . . . . . . . . . . . . . . . . . . .  
[15](https://www.rfc-editor.org/rfc/rfc6241.html#page-15)

     
[4.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-4.3)
.  <rpc-error> Element . . . . . . . . . . . . . . . . . . .  
[16](https://www.rfc-editor.org/rfc/rfc6241.html#page-16)

     
[4.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-4.4)
.  <ok> Element  . . . . . . . . . . . . . . . . . . . . . .  
[19](https://www.rfc-editor.org/rfc/rfc6241.html#page-19)

     
[4.5](https://www.rfc-editor.org/rfc/rfc6241.html#section-4.5)
.  Pipelining  . . . . . . . . . . . . . . . . . . . . . . .  
[19](https://www.rfc-editor.org/rfc/rfc6241.html#page-19)

   
[5](https://www.rfc-editor.org/rfc/rfc6241.html#section-5)
.  Configuration Model . . . . . . . . . . . . . . . . . . . . .  
[19](https://www.rfc-editor.org/rfc/rfc6241.html#page-19)

     
[5.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-5.1)
.  Configuration Datastores  . . . . . . . . . . . . . . . .  
[19](https://www.rfc-editor.org/rfc/rfc6241.html#page-19)

     
[5.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-5.2)
.  Data Modeling . . . . . . . . . . . . . . . . . . . . . .  
[20](https://www.rfc-editor.org/rfc/rfc6241.html#page-20)

   
[6](https://www.rfc-editor.org/rfc/rfc6241.html#section-6)
.  Subtree Filtering . . . . . . . . . . . . . . . . . . . . . .  
[20](https://www.rfc-editor.org/rfc/rfc6241.html#page-20)

     
[6.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.1)
.  Overview  . . . . . . . . . . . . . . . . . . . . . . . .  
[20](https://www.rfc-editor.org/rfc/rfc6241.html#page-20)

     
[6.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.2)
.  Subtree Filter Components . . . . . . . . . . . . . . . .  
[21](https://www.rfc-editor.org/rfc/rfc6241.html#page-21)

       
[6.2.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.2.1)
.  Namespace Selection . . . . . . . . . . . . . . . . .  
[21](https://www.rfc-editor.org/rfc/rfc6241.html#page-21)

       
[6.2.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.2.2)
.  Attribute Match Expressions . . . . . . . . . . . . .  
[22](https://www.rfc-editor.org/rfc/rfc6241.html#page-22)

       
[6.2.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.2.3)
.  Containment Nodes . . . . . . . . . . . . . . . . . .  
[23](https://www.rfc-editor.org/rfc/rfc6241.html#page-23)

       
[6.2.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.2.4)
.  Selection Nodes . . . . . . . . . . . . . . . . . . .  
[23](https://www.rfc-editor.org/rfc/rfc6241.html#page-23)

       
[6.2.5](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.2.5)
.  Content Match Nodes . . . . . . . . . . . . . . . . .  
[24](https://www.rfc-editor.org/rfc/rfc6241.html#page-24)

     
[6.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.3)
.  Subtree Filter Processing . . . . . . . . . . . . . . . .  
[25](https://www.rfc-editor.org/rfc/rfc6241.html#page-25)

     
[6.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.4)
.  Subtree Filtering Examples  . . . . . . . . . . . . . . .  
[26](https://www.rfc-editor.org/rfc/rfc6241.html#page-26)

       
[6.4.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.4.1)
.  No Filter . . . . . . . . . . . . . . . . . . . . . .  
[26](https://www.rfc-editor.org/rfc/rfc6241.html#page-26)

       
[6.4.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.4.2)
.  Empty Filter  . . . . . . . . . . . . . . . . . . . .  
[26](https://www.rfc-editor.org/rfc/rfc6241.html#page-26)

       
[6.4.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.4.3)
.  Select the Entire <users> Subtree . . . . . . . . . .  
[27](https://www.rfc-editor.org/rfc/rfc6241.html#page-27)

       6.4.4.  Select All <name> Elements within the <users>
               Subtree . . . . . . . . . . . . . . . . . . . . . . .  
[29](https://www.rfc-editor.org/rfc/rfc6241.html#page-29)

       
[6.4.5](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.4.5)
.  One Specific <user> Entry . . . . . . . . . . . . . .  
[30](https://www.rfc-editor.org/rfc/rfc6241.html#page-30)

       
[6.4.6](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.4.6)
.  Specific Elements from a Specific <user> Entry  . . .  
[31](https://www.rfc-editor.org/rfc/rfc6241.html#page-31)

       
[6.4.7](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.4.7)
.  Multiple Subtrees . . . . . . . . . . . . . . . . . .  
[32](https://www.rfc-editor.org/rfc/rfc6241.html#page-32)

       
[6.4.8](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.4.8)
.  Elements with Attribute Naming  . . . . . . . . . . .  
[33](https://www.rfc-editor.org/rfc/rfc6241.html#page-33)

   
[7](https://www.rfc-editor.org/rfc/rfc6241.html#section-7)
.  Protocol Operations . . . . . . . . . . . . . . . . . . . . .  
[35](https://www.rfc-editor.org/rfc/rfc6241.html#page-35)

     
[7.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-7.1)
.  <get-config>  . . . . . . . . . . . . . . . . . . . . . .  
[35](https://www.rfc-editor.org/rfc/rfc6241.html#page-35)

     
[7.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-7.2)
.  <edit-config> . . . . . . . . . . . . . . . . . . . . . .  
[37](https://www.rfc-editor.org/rfc/rfc6241.html#page-37)

     
[7.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-7.3)
.  <copy-config> . . . . . . . . . . . . . . . . . . . . . .  
[43](https://www.rfc-editor.org/rfc/rfc6241.html#page-43)

     
[7.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-7.4)
.  <delete-config> . . . . . . . . . . . . . . . . . . . . .  
[44](https://www.rfc-editor.org/rfc/rfc6241.html#page-44)

     
[7.5](https://www.rfc-editor.org/rfc/rfc6241.html#section-7.5)
.  <lock>  . . . . . . . . . . . . . . . . . . . . . . . . .  
[44](https://www.rfc-editor.org/rfc/rfc6241.html#page-44)









[](https://www.rfc-editor.org/rfc/rfc6241)



     
[7.6](https://www.rfc-editor.org/rfc/rfc6241.html#section-7.6)
.  <unlock>  . . . . . . . . . . . . . . . . . . . . . . . .  
[47](https://www.rfc-editor.org/rfc/rfc6241.html#page-47)

     
[7.7](https://www.rfc-editor.org/rfc/rfc6241.html#section-7.7)
.  <get> . . . . . . . . . . . . . . . . . . . . . . . . . .  
[48](https://www.rfc-editor.org/rfc/rfc6241.html#page-48)

     
[7.8](https://www.rfc-editor.org/rfc/rfc6241.html#section-7.8)
.  <close-session> . . . . . . . . . . . . . . . . . . . . .  
[49](https://www.rfc-editor.org/rfc/rfc6241.html#page-49)

     
[7.9](https://www.rfc-editor.org/rfc/rfc6241.html#section-7.9)
.  <kill-session>  . . . . . . . . . . . . . . . . . . . . .  
[50](https://www.rfc-editor.org/rfc/rfc6241.html#page-50)

   
[8](https://www.rfc-editor.org/rfc/rfc6241.html#section-8)
.  Capabilities  . . . . . . . . . . . . . . . . . . . . . . . .  
[51](https://www.rfc-editor.org/rfc/rfc6241.html#page-51)

     
[8.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.1)
.  Capabilities Exchange . . . . . . . . . . . . . . . . . .  
[51](https://www.rfc-editor.org/rfc/rfc6241.html#page-51)

     
[8.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.2)
.  Writable-Running Capability . . . . . . . . . . . . . . .  
[53](https://www.rfc-editor.org/rfc/rfc6241.html#page-53)

       
[8.2.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.2.1)
.  Description . . . . . . . . . . . . . . . . . . . . .  
[53](https://www.rfc-editor.org/rfc/rfc6241.html#page-53)

       
[8.2.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.2.2)
.  Dependencies  . . . . . . . . . . . . . . . . . . . .  
[53](https://www.rfc-editor.org/rfc/rfc6241.html#page-53)

       
[8.2.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.2.3)
.  Capability Identifier . . . . . . . . . . . . . . . .  
[53](https://www.rfc-editor.org/rfc/rfc6241.html#page-53)

       
[8.2.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.2.4)
.  New Operations  . . . . . . . . . . . . . . . . . . .  
[53](https://www.rfc-editor.org/rfc/rfc6241.html#page-53)

       
[8.2.5](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.2.5)
.  Modifications to Existing Operations  . . . . . . . .  
[53](https://www.rfc-editor.org/rfc/rfc6241.html#page-53)

     
[8.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.3)
.  Candidate Configuration Capability  . . . . . . . . . . .  
[53](https://www.rfc-editor.org/rfc/rfc6241.html#page-53)

       
[8.3.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.3.1)
.  Description . . . . . . . . . . . . . . . . . . . . .  
[53](https://www.rfc-editor.org/rfc/rfc6241.html#page-53)

       
[8.3.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.3.2)
.  Dependencies  . . . . . . . . . . . . . . . . . . . .  
[54](https://www.rfc-editor.org/rfc/rfc6241.html#page-54)

       
[8.3.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.3.3)
.  Capability Identifier . . . . . . . . . . . . . . . .  
[54](https://www.rfc-editor.org/rfc/rfc6241.html#page-54)

       
[8.3.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.3.4)
.  New Operations  . . . . . . . . . . . . . . . . . . .  
[54](https://www.rfc-editor.org/rfc/rfc6241.html#page-54)

       
[8.3.5](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.3.5)
.  Modifications to Existing Operations  . . . . . . . .  
[56](https://www.rfc-editor.org/rfc/rfc6241.html#page-56)

     
[8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4)
.  Confirmed Commit Capability . . . . . . . . . . . . . . .  
[57](https://www.rfc-editor.org/rfc/rfc6241.html#page-57)

       
[8.4.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4.1)
.  Description . . . . . . . . . . . . . . . . . . . . .  
[57](https://www.rfc-editor.org/rfc/rfc6241.html#page-57)

       
[8.4.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4.2)
.  Dependencies  . . . . . . . . . . . . . . . . . . . .  
[58](https://www.rfc-editor.org/rfc/rfc6241.html#page-58)

       
[8.4.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4.3)
.  Capability Identifier . . . . . . . . . . . . . . . .  
[58](https://www.rfc-editor.org/rfc/rfc6241.html#page-58)

       
[8.4.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4.4)
.  New Operations  . . . . . . . . . . . . . . . . . . .  
[59](https://www.rfc-editor.org/rfc/rfc6241.html#page-59)

       
[8.4.5](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.4.5)
.  Modifications to Existing Operations  . . . . . . . .  
[60](https://www.rfc-editor.org/rfc/rfc6241.html#page-60)

     
[8.5](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.5)
.  Rollback-on-Error Capability  . . . . . . . . . . . . . .  
[61](https://www.rfc-editor.org/rfc/rfc6241.html#page-61)

       
[8.5.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.5.1)
.  Description . . . . . . . . . . . . . . . . . . . . .  
[61](https://www.rfc-editor.org/rfc/rfc6241.html#page-61)

       
[8.5.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.5.2)
.  Dependencies  . . . . . . . . . . . . . . . . . . . .  
[62](https://www.rfc-editor.org/rfc/rfc6241.html#page-62)

       
[8.5.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.5.3)
.  Capability Identifier . . . . . . . . . . . . . . . .  
[62](https://www.rfc-editor.org/rfc/rfc6241.html#page-62)

       
[8.5.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.5.4)
.  New Operations  . . . . . . . . . . . . . . . . . . .  
[62](https://www.rfc-editor.org/rfc/rfc6241.html#page-62)

       
[8.5.5](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.5.5)
.  Modifications to Existing Operations  . . . . . . . .  
[62](https://www.rfc-editor.org/rfc/rfc6241.html#page-62)

     
[8.6](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.6)
.  Validate Capability . . . . . . . . . . . . . . . . . . .  
[63](https://www.rfc-editor.org/rfc/rfc6241.html#page-63)

       
[8.6.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.6.1)
.  Description . . . . . . . . . . . . . . . . . . . . .  
[63](https://www.rfc-editor.org/rfc/rfc6241.html#page-63)

       
[8.6.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.6.2)
.  Dependencies  . . . . . . . . . . . . . . . . . . . .  
[63](https://www.rfc-editor.org/rfc/rfc6241.html#page-63)

       
[8.6.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.6.3)
.  Capability Identifier . . . . . . . . . . . . . . . .  
[63](https://www.rfc-editor.org/rfc/rfc6241.html#page-63)

       
[8.6.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.6.4)
.  New Operations  . . . . . . . . . . . . . . . . . . .  
[63](https://www.rfc-editor.org/rfc/rfc6241.html#page-63)

       
[8.6.5](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.6.5)
.  Modifications to Existing Operations  . . . . . . . .  
[64](https://www.rfc-editor.org/rfc/rfc6241.html#page-64)

     
[8.7](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.7)
.  Distinct Startup Capability . . . . . . . . . . . . . . .  
[64](https://www.rfc-editor.org/rfc/rfc6241.html#page-64)

       
[8.7.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.7.1)
.  Description . . . . . . . . . . . . . . . . . . . . .  
[64](https://www.rfc-editor.org/rfc/rfc6241.html#page-64)

       
[8.7.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.7.2)
.  Dependencies  . . . . . . . . . . . . . . . . . . . .  
[65](https://www.rfc-editor.org/rfc/rfc6241.html#page-65)

       
[8.7.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.7.3)
.  Capability Identifier . . . . . . . . . . . . . . . .  
[65](https://www.rfc-editor.org/rfc/rfc6241.html#page-65)

       
[8.7.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.7.4)
.  New Operations  . . . . . . . . . . . . . . . . . . .  
[65](https://www.rfc-editor.org/rfc/rfc6241.html#page-65)

       
[8.7.5](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.7.5)
.  Modifications to Existing Operations  . . . . . . . .  
[65](https://www.rfc-editor.org/rfc/rfc6241.html#page-65)

     
[8.8](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.8)
.  URL Capability  . . . . . . . . . . . . . . . . . . . . .  
[66](https://www.rfc-editor.org/rfc/rfc6241.html#page-66)

       
[8.8.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.8.1)
.  Description . . . . . . . . . . . . . . . . . . . . .  
[66](https://www.rfc-editor.org/rfc/rfc6241.html#page-66)

       
[8.8.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.8.2)
.  Dependencies  . . . . . . . . . . . . . . . . . . . .  
[66](https://www.rfc-editor.org/rfc/rfc6241.html#page-66)

       
[8.8.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.8.3)
.  Capability Identifier . . . . . . . . . . . . . . . .  
[66](https://www.rfc-editor.org/rfc/rfc6241.html#page-66)

       
[8.8.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.8.4)
.  New Operations  . . . . . . . . . . . . . . . . . . .  
[66](https://www.rfc-editor.org/rfc/rfc6241.html#page-66)

       
[8.8.5](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.8.5)
.  Modifications to Existing Operations  . . . . . . . .  
[66](https://www.rfc-editor.org/rfc/rfc6241.html#page-66)









[](https://www.rfc-editor.org/rfc/rfc6241)



     
[8.9](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.9)
.  XPath Capability  . . . . . . . . . . . . . . . . . . . .  
[67](https://www.rfc-editor.org/rfc/rfc6241.html#page-67)

       
[8.9.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.9.1)
.  Description . . . . . . . . . . . . . . . . . . . . .  
[67](https://www.rfc-editor.org/rfc/rfc6241.html#page-67)

       
[8.9.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.9.2)
.  Dependencies  . . . . . . . . . . . . . . . . . . . .  
[68](https://www.rfc-editor.org/rfc/rfc6241.html#page-68)

       
[8.9.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.9.3)
.  Capability Identifier . . . . . . . . . . . . . . . .  
[68](https://www.rfc-editor.org/rfc/rfc6241.html#page-68)

       
[8.9.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.9.4)
.  New Operations  . . . . . . . . . . . . . . . . . . .  
[68](https://www.rfc-editor.org/rfc/rfc6241.html#page-68)

       
[8.9.5](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.9.5)
.  Modifications to Existing Operations  . . . . . . . .  
[68](https://www.rfc-editor.org/rfc/rfc6241.html#page-68)

   
[9](https://www.rfc-editor.org/rfc/rfc6241.html#section-9)
.  Security Considerations . . . . . . . . . . . . . . . . . . .  
[69](https://www.rfc-editor.org/rfc/rfc6241.html#page-69)

   
[10](https://www.rfc-editor.org/rfc/rfc6241.html#section-10)
. IANA Considerations . . . . . . . . . . . . . . . . . . . . .  
[71](https://www.rfc-editor.org/rfc/rfc6241.html#page-71)

     
[10.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-10.1)
. NETCONF XML Namespace . . . . . . . . . . . . . . . . . .  
[71](https://www.rfc-editor.org/rfc/rfc6241.html#page-71)

     
[10.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-10.2)
. NETCONF XML Schema  . . . . . . . . . . . . . . . . . . .  
[71](https://www.rfc-editor.org/rfc/rfc6241.html#page-71)

     
[10.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-10.3)
. NETCONF YANG Module . . . . . . . . . . . . . . . . . . .  
[72](https://www.rfc-editor.org/rfc/rfc6241.html#page-72)

     
[10.4](https://www.rfc-editor.org/rfc/rfc6241.html#section-10.4)
. NETCONF Capability URNs . . . . . . . . . . . . . . . . .  
[72](https://www.rfc-editor.org/rfc/rfc6241.html#page-72)

   
[11](https://www.rfc-editor.org/rfc/rfc6241.html#section-11)
. Contributors  . . . . . . . . . . . . . . . . . . . . . . . .  
[73](https://www.rfc-editor.org/rfc/rfc6241.html#page-73)

   
[12](https://www.rfc-editor.org/rfc/rfc6241.html#section-12)
. Acknowledgements  . . . . . . . . . . . . . . . . . . . . . .  
[73](https://www.rfc-editor.org/rfc/rfc6241.html#page-73)

   
[13](https://www.rfc-editor.org/rfc/rfc6241.html#section-13)
. References  . . . . . . . . . . . . . . . . . . . . . . . . .  
[74](https://www.rfc-editor.org/rfc/rfc6241.html#page-74)

     
[13.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-13.1)
. Normative References  . . . . . . . . . . . . . . . . . .  
[74](https://www.rfc-editor.org/rfc/rfc6241.html#page-74)

     
[13.2](https://www.rfc-editor.org/rfc/rfc6241.html#section-13.2)
. Informative References  . . . . . . . . . . . . . . . . .  
[75](https://www.rfc-editor.org/rfc/rfc6241.html#page-75)

   
[Appendix A](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-A)
.  NETCONF Error List . . . . . . . . . . . . . . . . .  
[76](https://www.rfc-editor.org/rfc/rfc6241.html#page-76)

   
[Appendix B](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-B)
.  XML Schema for NETCONF Messages Layer  . . . . . . .  
[80](https://www.rfc-editor.org/rfc/rfc6241.html#page-80)

   
[Appendix C](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-C)
.  YANG Module for NETCONF Protocol Operations  . . . .  
[85](https://www.rfc-editor.org/rfc/rfc6241.html#page-85)

   
[Appendix D](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-D)
.  Capability Template  . . . . . . . . . . . . . . . . 
[105](https://www.rfc-editor.org/rfc/rfc6241.html#page-105)

     
[D.1](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-D.1)
.  capability-name (template)  . . . . . . . . . . . . . . . 
[105](https://www.rfc-editor.org/rfc/rfc6241.html#page-105)

       
[D.1.1](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-D.1.1)
.  Overview  . . . . . . . . . . . . . . . . . . . . . . 
[105](https://www.rfc-editor.org/rfc/rfc6241.html#page-105)

       
[D.1.2](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-D.1.2)
.  Dependencies  . . . . . . . . . . . . . . . . . . . . 
[105](https://www.rfc-editor.org/rfc/rfc6241.html#page-105)

       
[D.1.3](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-D.1.3)
.  Capability Identifier . . . . . . . . . . . . . . . . 
[105](https://www.rfc-editor.org/rfc/rfc6241.html#page-105)

       
[D.1.4](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-D.1.4)
.  New Operations  . . . . . . . . . . . . . . . . . . . 
[105](https://www.rfc-editor.org/rfc/rfc6241.html#page-105)

       
[D.1.5](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-D.1.5)
.  Modifications to Existing Operations  . . . . . . . . 
[105](https://www.rfc-editor.org/rfc/rfc6241.html#page-105)

       
[D.1.6](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-D.1.6)
.  Interactions with Other Capabilities  . . . . . . . . 
[105](https://www.rfc-editor.org/rfc/rfc6241.html#page-105)

   
[Appendix E](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-E)
.  Configuring Multiple Devices with NETCONF  . . . . . 
[106](https://www.rfc-editor.org/rfc/rfc6241.html#page-106)

     
[E.1](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-E.1)
.  Operations on Individual Devices  . . . . . . . . . . . . 
[106](https://www.rfc-editor.org/rfc/rfc6241.html#page-106)

       
[E.1.1](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-E.1.1)
.  Acquiring the Configuration Lock  . . . . . . . . . . 
[106](https://www.rfc-editor.org/rfc/rfc6241.html#page-106)

       
[E.1.2](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-E.1.2)
.  Checkpointing the Running Configuration . . . . . . . 
[107](https://www.rfc-editor.org/rfc/rfc6241.html#page-107)

       
[E.1.3](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-E.1.3)
.  Loading and Validating the Incoming Configuration . . 
[108](https://www.rfc-editor.org/rfc/rfc6241.html#page-108)

       
[E.1.4](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-E.1.4)
.  Changing the Running Configuration  . . . . . . . . . 
[108](https://www.rfc-editor.org/rfc/rfc6241.html#page-108)

       
[E.1.5](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-E.1.5)
.  Testing the New Configuration . . . . . . . . . . . . 
[109](https://www.rfc-editor.org/rfc/rfc6241.html#page-109)

       
[E.1.6](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-E.1.6)
.  Making the Change Permanent . . . . . . . . . . . . . 
[109](https://www.rfc-editor.org/rfc/rfc6241.html#page-109)

       
[E.1.7](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-E.1.7)
.  Releasing the Configuration Lock  . . . . . . . . . . 
[110](https://www.rfc-editor.org/rfc/rfc6241.html#page-110)

     
[E.2](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-E.2)
.  Operations on Multiple Devices  . . . . . . . . . . . . . 
[111](https://www.rfc-editor.org/rfc/rfc6241.html#page-111)

   
[Appendix F](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-F)
.  Changes from 
[RFC 4741](https://www.rfc-editor.org/rfc/rfc4741)
  . . . . . . . . . . . . . . . 
[112](https://www.rfc-editor.org/rfc/rfc6241.html#page-112)


















[](https://www.rfc-editor.org/rfc/rfc6241)




[](https://www.rfc-editor.org/rfc/rfc6241.html#section-1)
