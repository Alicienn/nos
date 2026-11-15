# Compilation du serveur. Les outils de construction restent dans cette étape.
FROM rust:1.99.1-bookworm AS construction

RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake clang pkg-config libssl-dev protobuf-compiler libprotobuf-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN cargo build --locked --release -p nos-server

# Exécution minimale : aucun dépôt de paquets, certificat ou secret n'est copié.
FROM ubuntu:24.04 AS execution

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHON_VERSION=3.12 \
    PATH="/opt/nos-venv/bin:${PATH}" \
    PYTHONPATH=/opt/nos/python

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates libgcc-s1 python3.12 python3.12-venv \
    && python3.12 -m venv /opt/nos-venv \
    && /opt/nos-venv/bin/python -m pip install --no-cache-dir \
       grpcio==1.85.1 protobuf==7.36.2 \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --system nos \
    && useradd --system --gid nos --home-dir /var/lib/nos --create-home \
       --shell /usr/sbin/nologin nos \
    && install -d -o nos -g nos /var/lib/nos /etc/nos /run/nos-tls /opt/nos/python

COPY --from=construction /src/target/release/nos-server /usr/local/bin/nos-server
COPY crates/nos-compat/python/ncs /opt/nos/python/ncs

VOLUME ["/var/lib/nos"]
EXPOSE 830 2024 8888 9464 9333
USER nos:nos

# L'exporteur Prometheus est local dans le conteneur. La configuration et les
# certificats nécessaires au démarrage sont fournis par montage.
HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=3 \
  CMD ["python", "-c", "import socket,sys; s=socket.socket(); s.settimeout(2); sys.exit(0 if s.connect_ex(('127.0.0.1',9464)) == 0 else 1)"]

ENTRYPOINT ["nos-server", "servir", "--config", "/etc/nos/config.yaml", "--donnees", "/var/lib/nos"]
