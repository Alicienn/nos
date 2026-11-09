---
rfc: 6241
section: "6.2.3"
titre: "Containment Nodes"
nso_version: "6.7"
---
6.2.3.  Containment Nodes


   Nodes that contain child elements within a subtree filter are called
   "containment nodes".  Each child element can be any type of node,
   including another containment node.  For each containment node
   specified in a subtree filter, all data model instances that exactly
   match the specified namespaces, element hierarchy, and any attribute
   match expressions are included in the filter output.

   Example:

     <filter type="subtree">
       <top xmlns="http://example.com/schema/1.2/config">
         <users/>
       </top>
     </filter>

   In this example, the <top> element is a containment node.


[](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.2.4)
