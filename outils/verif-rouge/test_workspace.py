"""Guardrails on the Cargo workspace (WP004): the technical choices of the brief cannot be undone silently."""

from __future__ import annotations

import importlib.util
import re
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PRODUCT = ["nos-yang", "nos-data", "nos-store", "nos-txn", "nos-devices", "nos-connect", "nos-services", "nos-north",
           "nos-compat", "nos-server"]
CRATES = PRODUCT + ["nos-testkit"]
WITH_BENCH = ["nos-data", "nos-store", "nos-txn", "nos-devices", "nos-services"]

# FIXED list of WP004: the only external dependencies allowed in the workspace.
ALLOWED = {
    "tokio", "yang3", "russh", "quick-xml", "axum", "rustls", "tonic", "prost", "tonic-build", "redb", "rocksdb",
    "openraft", "tracing", "tracing-subscriber", "opentelemetry", "prometheus", "thiserror", "anyhow", "serde",
    "serde_json", "yaml_serde", "sha2", "aes-gcm", "argon2", "x509-parser", "rcgen", "tar", "flate2", "gix",
    "proptest", "criterion", "hyper", "opentelemetry-otlp", "tracing-opentelemetry",
    # Human exception to the brief (DECISIONS.md, 2026-11-11): TLS of tokio and HTTP server of hyper 1.x.
    "tokio-rustls", "hyper-util",
    # Human decision of 2026-11-17 (DECISIONS.md): regex, tower, rustls-pki-types, tokio-stream, opentelemetry_sdk.
    "regex", "tower", "rustls-pki-types", "tokio-stream", "opentelemetry_sdk",
    # Human decision of 2026-11-17 (DECISIONS.md): HTTP bodies of the RESTCONF client (WP1101).
    "bytes", "http-body-util",
    # Human-approved F4 Enterprise AAA plan of 2026-12-07 (DECISIONS.md): promote crates already in Cargo.lock.
    "aws-lc-rs", "md5", "zeroize",
}
TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


def read(path: str) -> dict:
    with open(REPO / path, "rb") as f:
        return tomllib.load(f)


def root() -> dict:
    return read("Cargo.toml")


def crate(name: str) -> dict:
    return read(f"crates/{name}/Cargo.toml")


def dep_table(name: str, table: str = "dependencies") -> dict:
    return crate(name).get(table, {})


def everywhere(name: str) -> set:
    c = crate(name)
    return {d for t in TABLES for d in c.get(t, {})}


def test_rust_edition_msrv():
    # exigence: BRIEF-TECH-1
    r = root()["workspace"]
    assert r["package"]["edition"] == "2024"
    channel = read("rust-toolchain.toml")["toolchain"]["channel"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", channel), "exact stable version expected"
    assert r["package"]["rust-version"] == channel
    assert read("clippy.toml")["msrv"] == channel
    assert r["resolver"] == "3"
    assert r["members"] == ["crates/*"] and r["exclude"] == ["fuzz"]
    assert {"rustfmt", "clippy", "llvm-tools-preview"} <= set(read("rust-toolchain.toml")["toolchain"]["components"])
    for c in CRATES:
        assert crate(c)["package"]["edition"] == {"workspace": True}
        assert crate(c)["package"]["rust-version"] == {"workspace": True}


def test_tokio():
    # exigence: BRIEF-TECH-2
    tokio = root()["workspace"]["dependencies"]["tokio"]
    assert "full" in tokio["features"]


def test_yang3_only_m1():
    # exigence: BRIEF-TECH-3
    assert "yang3" in dep_table("nos-yang")
    for c in CRATES:
        if c != "nos-yang":
            assert "yang3" not in everywhere(c), c


def test_ssh_xml():
    # exigence: BRIEF-TECH-4
    ws = root()["workspace"]["dependencies"]
    assert "russh" in ws and "quick-xml" in ws
    for c in ("nos-connect", "nos-north", "nos-testkit"):
        assert "russh" in dep_table(c), c


def test_http():
    # exigence: BRIEF-TECH-5
    for d in ("axum", "rustls"):
        assert d in dep_table("nos-north")


def test_grpc():
    # exigence: BRIEF-TECH-6
    ws = root()["workspace"]["dependencies"]
    assert "tonic" in ws and "prost" in ws
    for c in ("nos-connect", "nos-compat", "nos-testkit"):
        assert "tonic-build" in dep_table(c, "build-dependencies"), c


def test_storage():
    # exigence: BRIEF-TECH-7
    assert "redb" in dep_table("nos-store")
    assert "rocksdb" in root()["workspace"]["dependencies"]
    assert dep_table("nos-store")["rocksdb"].get("optional") is True
    assert "rocksdb" in crate("nos-store")["features"]


def test_raft():
    # exigence: BRIEF-TECH-8
    for c in ("nos-store", "nos-server"):
        assert "openraft" in dep_table(c), c


def test_monitoring():
    # exigence: BRIEF-TECH-9
    for c in CRATES:
        assert "tracing" in dep_table(c), c
    for d in ("opentelemetry", "opentelemetry-otlp", "tracing-opentelemetry", "prometheus", "tracing-subscriber"):
        assert d in dep_table("nos-server"), d
    assert "hyper" in dep_table("nos-testkit")


def test_test_tools():
    # exigence: BRIEF-TECH-10
    for c in CRATES:
        assert "proptest" in dep_table(c, "dev-dependencies"), c
    for c in WITH_BENCH:
        assert "criterion" in dep_table(c, "dev-dependencies"), c
        benches = crate(c).get("bench", [])
        assert benches and all(b.get("harness") is False for b in benches), c
    nextest = read(".config/nextest.toml")["profile"]
    # Exact filter (see the comments of .config/nextest.toml): excludes the banc_* binaries, the criterion bench
    # of nos-store that makes the filter valid as long as no banc_*.rs file exists (renamed "storage" in J9), and
    # the 414 s archive test moved to the banc profile (DECISIONS.md, 2026-11-15).
    assert nextest["default"]["default-filter"] == (
        r"not (binary_id(/::banc_[^:]*$|^nos-store::bench\/(stockage|storage)$/)"
        r" | test(=loader::tests::archive_limit_files_loaded_and_measured))"
    )
    assert nextest["banc"]["default-filter"] == "all()"
    fuzz = read("fuzz/Cargo.toml")
    assert fuzz["package"]["metadata"]["cargo-fuzz"] is True
    assert "workspace" in fuzz
    assert len(fuzz["bin"]) == 13
    for b in fuzz["bin"]:
        assert (REPO / "fuzz" / b["path"]).is_file()


def test_testkit_independent():
    # exigence: BRIEF-BANC-2
    assert not [d for d in dep_table("nos-testkit") if d.startswith("nos-")]
    assert not [d for d in dep_table("nos-testkit", "build-dependencies") if d.startswith("nos-")]
    assert not [d for d in dep_table("nos-testkit", "dev-dependencies") if d.startswith("nos-")]
    for c in PRODUCT:
        assert "nos-testkit" in dep_table(c, "dev-dependencies"), c
        assert "nos-testkit" not in dep_table(c), c


def test_formats_hashing():
    # exigence: BRIEF-TECH-12
    ws = root()["workspace"]["dependencies"]
    assert "serde_json" in ws and "sha2" in ws and "serde" in ws
    assert "serde_yaml" not in ws, "serde_yaml is archived"
    assert [d for d in ws if "yaml" in d], "a maintained YAML crate is expected"


def test_security():
    # exigence: BRIEF-TECH-13
    assert "aes-gcm" in dep_table("nos-devices")
    for d in ("argon2", "x509-parser"):
        assert d in dep_table("nos-north")
    for c in CRATES:
        # nos-testkit is a test crate: rcgen in its [dependencies] is allowed (DECISIONS.md, 2026-11-17).
        if c != "nos-testkit":
            assert "rcgen" not in dep_table(c), c
        assert "rcgen" not in dep_table(c, "build-dependencies"), c
    assert "rcgen" in dep_table("nos-north", "dev-dependencies")


def test_git_packages():
    # exigence: BRIEF-TECH-14
    for d in ("tar", "flate2"):
        assert d in dep_table("nos-compat")
    assert "gix" in dep_table("nos-store")


def test_dev_dependencies():
    # exigence: BRIEF-TECH-15
    for c in PRODUCT:
        dev = dep_table(c, "dev-dependencies")
        for d in ("proptest", "tracing-subscriber", "nos-testkit"):
            assert d in dev, (c, d)


def test_build_store():
    # exigence: BRIEF-TECH-8
    assert (REPO / "crates/nos-store/build.rs").is_file()
    assert "tonic-build" in dep_table("nos-store", "build-dependencies")


def test_no_dependency_outside_brief():
    # exigence: BRIEF-TECH-10
    assert set(root()["workspace"]["dependencies"]) <= ALLOWED
    for c in CRATES:
        external = {d for d in everywhere(c) if not d.startswith("nos-")}
        assert external <= ALLOWED, (c, external - ALLOWED)
    for b in read("fuzz/Cargo.toml")["dependencies"]:
        assert b == "libfuzzer-sys" or b.startswith("nos-"), b


def test_lints():
    # exigence: BRIEF-TECH-1
    w = root()["workspace"]["lints"]
    assert w["rust"]["unsafe_code"] == "forbid"
    assert w["clippy"]["unwrap_used"] == "deny" and w["clippy"]["expect_used"] == "deny"
    for c in CRATES:
        lints = crate(c)["lints"]
        if c == "nos-yang":
            assert "workspace" not in lints
            assert "unsafe_code" not in lints["rust"]
            assert lints["clippy"]["unwrap_used"] == "deny" and lints["clippy"]["expect_used"] == "deny"
            assert lints["rust"]["missing_docs"] == "warn"
        else:
            assert lints == {"workspace": True}, c


def test_anyhow_only_server():
    # exigence: BRIEF-TECH-1
    for c in CRATES:
        assert ("anyhow" in everywhere(c)) == (c == "nos-server"), c


def test_no_allow_nor_unsafe_in_sources():
    # exigence: BRIEF-TECH-1
    for c in CRATES:
        for f in (REPO / "crates" / c).rglob("*.rs"):
            text = f.read_text(encoding="utf-8")
            assert "#![allow" not in text, f
            if c != "nos-yang":  # unsafe is only allowed in the libyang bindings
                # the word in a comment or in a string literal is not unsafe code (same scanner as the CI check)
                spec = importlib.util.spec_from_file_location("surete_unsafe", REPO / "outils" / "ci" / "surete_unsafe.py")
                su = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(su)
                code = "\n".join(su.code_lines(text))
                assert not re.search(r"\bunsafe\b", code), f
