# Minimal nos-sim simulator image (WP013).
# The build context is prepared by the operator: it contains
# this Dockerfile and the binary `nos-sim` compiled by
#   cargo build --release -p nos-testkit --bin nos-sim
# The credentials come from the container environment (NOS_SIM_UTILISATEUR,
# NOS_SIM_MOT_DE_PASSE), never from the image.
# The base must have a glibc at least as recent as the one on the build machine.
FROM ubuntu:24.04

COPY nos-sim /usr/local/bin/nos-sim

USER nobody
EXPOSE 830
ENTRYPOINT ["/usr/local/bin/nos-sim"]
