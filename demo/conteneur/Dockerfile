# Image de démo NOS « tout-en-un » : le serveur NOS et trois routeurs simulés dans un seul conteneur.
#   docker build -t nos-demo:1.0 -f demo/conteneur/Dockerfile .
#   docker run --rm -it -p 2024:2024 -p 8888:8888 nos-demo:1.0
FROM rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS construction

RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake clang pkg-config libssl-dev protobuf-compiler libprotobuf-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN cargo build --locked --release -p nos-server \
    && cargo build --locked --release -p nos-testkit --bin nos-sim

FROM ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libgcc-s1 openssl openssh-client tini \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --system nos \
    && useradd --system --gid nos --home-dir /var/lib/nos-demo --create-home --shell /usr/sbin/nologin nos

COPY --from=construction /src/target/release/nos-server /usr/local/bin/nos-server
COPY --from=construction /src/target/release/nos-sim /usr/local/bin/nos-sim
COPY profils /opt/nos-demo/profils
COPY demo/profils/demo-routeur/profil.yaml /opt/nos-demo/demo-routeur/profil.yaml
COPY demo/yang/demo-routeur.yang /opt/nos-demo/demo-routeur.yang
COPY banc/scripts/certificats-j4.sh /opt/nos-demo/certificats-j4.sh
COPY demo/conteneur/demarrer-conteneur.sh /usr/local/bin/demarrer-conteneur.sh

EXPOSE 2024 8888 830
USER nos:nos
WORKDIR /var/lib/nos-demo
HEALTHCHECK --interval=10s --timeout=3s --start-period=60s --retries=3 \
  CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/2024"]
ENTRYPOINT ["/usr/bin/tini", "--", "bash", "/usr/local/bin/demarrer-conteneur.sh"]
