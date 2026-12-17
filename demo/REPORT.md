# Demo report

This demo reuses the all-in-one image and the startup scripts previously
prepared on a local working branch. It launches the server and three
`nos-sim` routers, loads the demonstration profile and YANG module, then
brings the routers in sync before opening RESTCONF and the CLI.

WP835 adapts the startup to the current configuration format, serves the module
with `nos-sim --module`, uses the sync commands available
in the active CLI and adds a Docker check bench. The Docker steps
remain to be run in an environment with a working Docker engine.
