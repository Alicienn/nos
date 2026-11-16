//! Traceability of package loading requirements for J6.
//!
//! Contract WP601 §1 explicitly excludes copying packages into a private tree.
//! The loader of §3 consumes the configured paths and keeps these paths for its reload
//! at runtime; it therefore does not implement the private-copy behaviors below.

// exigence-na: NSO-PKG-CHARGEMENT-01 Contract WP601 §1: the initial copy into a private tree is explicitly out of contract; §3 loads the configured paths directly.
// exigence-na: NSO-PKG-CHARGEMENT-07 Contract WP601 §1: no private copy to refresh is planned in J6; the reload of §3 is a runtime reload, not a copy at startup.
// exigence-na: NSO-PKG-CHARGEMENT-11 Contract WP601 §1: no private copy mechanism is planned in J6; §3 describes the runtime reload, not the handling of a path copied at startup.
