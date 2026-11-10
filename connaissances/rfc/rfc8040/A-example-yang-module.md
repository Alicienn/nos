---
source: "rfc8040_restconf.html"
version_doc: "rfc"
rfc: 8040
section: "A"
titre: "Example YANG Module"
pages: [105, 105]

---

<!-- page: 105 -->

# Appendix A. Example YANG Module

The example YANG module used in this document represents a simple
media jukebox interface.

YANG tree diagram for the "example-jukebox" module:

   +--rw jukebox!
      +--rw library
      |  +--rw artist* [name]
      |  |  +--rw name     string
      |  |  +--rw album* [name]
      |  |     +--rw name     string
      |  |     +--rw genre?   identityref
      |  |     +--rw year?    uint16
      |  |     +--rw admin
      |  |     |  +--rw label?              string
      |  |     |  +--rw catalogue-number?   string
      |  |     +--rw song* [name]
      |  |        +--rw name        string
      |  |        +--rw location    string
      |  |        +--rw format?     string
      |  |        +--rw length?     uint32
      |  +--ro artist-count?   uint32
      |  +--ro album-count?    uint32
      |  +--ro song-count?     uint32
      +--rw playlist* [name]
      |  +--rw name           string
      |  +--rw description?   string
      |  +--rw song* [index]
      |     +--rw index    uint32
      |     +--rw id       instance-identifier
      +--rw player
         +--rw gap?   decimal64

  rpcs:

  +---x play
      +--ro input
         +--ro playlist       string
         +--ro song-number    uint32
