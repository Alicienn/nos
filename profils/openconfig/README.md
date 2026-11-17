# OpenConfig profiles

This directory describes the modules used by the OpenConfig catalogue without bundling
their YANG files. The code supports interfaces, VLANs, BGP and
static routing, provided the device profile declares the required modules.

The official repository is given in `catalogue.yaml`. Its revision and the exact YANG
revisions remain to be pinned by the WP501/WP528 model loader before the first use
with operator-supplied models. Catalogue profiles can add their
own deviations in their `openconfig.deviations` section; no vendor
deviation is hard-coded here.
