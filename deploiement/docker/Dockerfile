# Server build. The build tools remain in this stage.
FROM rust:1.99.1-bookworm AS construction

RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake clang pkg-config libssl-dev protobuf-compiler libprotobuf-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN cargo build --locked --release -p nos-server

# Minimal runtime: no package repository, certificate or secret is copied.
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
COPY --chmod=0755 deploiement/docker/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY crates/nos-compat/python/ncs /opt/nos/python/ncs

WORKDIR /var/lib/nos
ENV NOS_DONNEES=/var/lib/nos

VOLUME ["/var/lib/nos"]
EXPOSE 830 2024 8888 9464 9333
USER nos:nos

# Probe the mandatory RESTCONF HTTPS listener first (with fallback to the
# optional Prometheus exporter) so containers without `metrics` still become healthy.
HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=3 \
  CMD ["python", "-c", "import socket,sys; probe=lambda p: (s:=socket.socket(), s.settimeout(1.5), r:=s.connect_ex(('127.0.0.1',p)), s.close(), r==0)[-1]; sys.exit(0 if probe(8888) or probe(9464) else 1)"]

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD []
