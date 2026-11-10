"""Garde-fous sur le workspace Cargo (WP004) : les choix techniques du brief ne peuvent pas être défaits en silence."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

DEPOT = Path(__file__).resolve().parents[2]
PRODUIT = ["nos-yang", "nos-data", "nos-store", "nos-txn", "nos-devices", "nos-connect", "nos-services", "nos-north",
           "nos-compat", "nos-server"]
CRATES = PRODUIT + ["nos-testkit"]
AVEC_BANC = ["nos-data", "nos-store", "nos-txn", "nos-devices", "nos-services"]

# Liste FIXÉ du WP004 : les seules dépendances externes permises dans le workspace.
PERMISES = {
    "tokio", "yang3", "russh", "quick-xml", "axum", "rustls", "tonic", "prost", "tonic-build", "redb", "rocksdb",
    "openraft", "tracing", "tracing-subscriber", "opentelemetry", "prometheus", "thiserror", "anyhow", "serde",
    "serde_json", "yaml_serde", "sha2", "aes-gcm", "argon2", "x509-parser", "rcgen", "tar", "flate2", "gix",
    "proptest", "criterion", "hyper", "opentelemetry-otlp", "tracing-opentelemetry",
}
TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


def lire(chemin: str) -> dict:
    with open(DEPOT / chemin, "rb") as f:
        return tomllib.load(f)


def racine() -> dict:
    return lire("Cargo.toml")


def crate(nom: str) -> dict:
    return lire(f"crates/{nom}/Cargo.toml")


def deps(nom: str, table: str = "dependencies") -> dict:
    return crate(nom).get(table, {})


def partout(nom: str) -> set:
    c = crate(nom)
    return {d for t in TABLES for d in c.get(t, {})}


def test_rust_edition_msrv():
    # exigence: BRIEF-TECH-1
    r = racine()["workspace"]
    assert r["package"]["edition"] == "2024"
    canal = lire("rust-toolchain.toml")["toolchain"]["channel"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", canal), "version stable exacte attendue"
    assert r["package"]["rust-version"] == canal
    assert lire("clippy.toml")["msrv"] == canal
    assert r["resolver"] == "3"
    assert r["members"] == ["crates/*"] and r["exclude"] == ["fuzz"]
    assert {"rustfmt", "clippy", "llvm-tools-preview"} <= set(lire("rust-toolchain.toml")["toolchain"]["components"])
    for c in CRATES:
        assert crate(c)["package"]["edition"] == {"workspace": True}
        assert crate(c)["package"]["rust-version"] == {"workspace": True}


def test_tokio():
    # exigence: BRIEF-TECH-2
    tokio = racine()["workspace"]["dependencies"]["tokio"]
    assert "full" in tokio["features"]


def test_yang3_seulement_m1():
    # exigence: BRIEF-TECH-3
    assert "yang3" in deps("nos-yang")
    for c in CRATES:
        if c != "nos-yang":
            assert "yang3" not in partout(c), c


def test_ssh_xml():
    # exigence: BRIEF-TECH-4
    ws = racine()["workspace"]["dependencies"]
    assert "russh" in ws and "quick-xml" in ws
    for c in ("nos-connect", "nos-north", "nos-testkit"):
        assert "russh" in deps(c), c


def test_http():
    # exigence: BRIEF-TECH-5
    for d in ("axum", "rustls"):
        assert d in deps("nos-north")


def test_grpc():
    # exigence: BRIEF-TECH-6
    ws = racine()["workspace"]["dependencies"]
    assert "tonic" in ws and "prost" in ws
    for c in ("nos-connect", "nos-compat", "nos-testkit"):
        assert "tonic-build" in deps(c, "build-dependencies"), c


def test_stockage():
    # exigence: BRIEF-TECH-7
    assert "redb" in deps("nos-store")
    assert "rocksdb" in racine()["workspace"]["dependencies"]
    assert deps("nos-store")["rocksdb"].get("optional") is True
    assert "rocksdb" in crate("nos-store")["features"]


def test_raft():
    # exigence: BRIEF-TECH-8
    for c in ("nos-store", "nos-server"):
        assert "openraft" in deps(c), c


def test_suivi():
    # exigence: BRIEF-TECH-9
    for c in CRATES:
        assert "tracing" in deps(c), c
    for d in ("opentelemetry", "opentelemetry-otlp", "tracing-opentelemetry", "prometheus", "tracing-subscriber"):
        assert d in deps("nos-server"), d
    assert "hyper" in deps("nos-testkit")


def test_outils_test():
    # exigence: BRIEF-TECH-10
    for c in CRATES:
        assert "proptest" in deps(c, "dev-dependencies"), c
    for c in AVEC_BANC:
        assert "criterion" in deps(c, "dev-dependencies"), c
        bancs = crate(c).get("bench", [])
        assert bancs and all(b.get("harness") is False for b in bancs), c
    nextest = lire(".config/nextest.toml")["profile"]
    # Filtre exact (voir les commentaires de .config/nextest.toml) : exclut les binaires banc_*, et le banc criterion
    # de nos-store qui rend le filtre valide tant qu'aucun fichier banc_*.rs n'existe.
    assert nextest["default"]["default-filter"] == r"not binary_id(/::banc_[^:]*$|^nos-store::bench\/stockage$/)"
    assert nextest["banc"]["default-filter"] == "all()"
    fuzz = lire("fuzz/Cargo.toml")
    assert fuzz["package"]["metadata"]["cargo-fuzz"] is True
    assert "workspace" in fuzz
    assert len(fuzz["bin"]) == 11
    for b in fuzz["bin"]:
        assert (DEPOT / "fuzz" / b["path"]).is_file()


def test_testkit_independant():
    # exigence: BRIEF-BANC-2
    assert not [d for d in deps("nos-testkit") if d.startswith("nos-")]
    assert not [d for d in deps("nos-testkit", "build-dependencies") if d.startswith("nos-")]
    assert not [d for d in deps("nos-testkit", "dev-dependencies") if d.startswith("nos-")]
    for c in PRODUIT:
        assert "nos-testkit" in deps(c, "dev-dependencies"), c
        assert "nos-testkit" not in deps(c), c


def test_formats_hachage():
    # exigence: BRIEF-TECH-12
    ws = racine()["workspace"]["dependencies"]
    assert "serde_json" in ws and "sha2" in ws and "serde" in ws
    assert "serde_yaml" not in ws, "serde_yaml est archivée"
    assert [d for d in ws if "yaml" in d], "une crate YAML maintenue est attendue"


def test_securite():
    # exigence: BRIEF-TECH-13
    assert "aes-gcm" in deps("nos-devices")
    for d in ("argon2", "x509-parser"):
        assert d in deps("nos-north")
    for c in CRATES:
        assert "rcgen" not in deps(c), c
        assert "rcgen" not in deps(c, "build-dependencies"), c
    assert "rcgen" in deps("nos-north", "dev-dependencies")


def test_paquets_git():
    # exigence: BRIEF-TECH-14
    for d in ("tar", "flate2"):
        assert d in deps("nos-compat")
    assert "gix" in deps("nos-store")


def test_dev_dependances():
    # exigence: BRIEF-TECH-15
    for c in PRODUIT:
        dev = deps(c, "dev-dependencies")
        for d in ("proptest", "tracing-subscriber", "nos-testkit"):
            assert d in dev, (c, d)


def test_build_store():
    # exigence: BRIEF-TECH-8
    assert (DEPOT / "crates/nos-store/build.rs").is_file()
    assert "tonic-build" in deps("nos-store", "build-dependencies")


def test_pas_de_dependance_hors_brief():
    # exigence: BRIEF-TECH-10
    assert set(racine()["workspace"]["dependencies"]) <= PERMISES
    for c in CRATES:
        externes = {d for d in partout(c) if not d.startswith("nos-")}
        assert externes <= PERMISES, (c, externes - PERMISES)
    for b in lire("fuzz/Cargo.toml")["dependencies"]:
        assert b == "libfuzzer-sys" or b.startswith("nos-"), b


def test_lints():
    # exigence: BRIEF-TECH-1
    w = racine()["workspace"]["lints"]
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


def test_anyhow_seulement_serveur():
    # exigence: BRIEF-TECH-1
    for c in CRATES:
        assert ("anyhow" in partout(c)) == (c == "nos-server"), c


def test_pas_d_allow_ni_unsafe_dans_les_sources():
    # exigence: BRIEF-TECH-1
    for c in CRATES:
        for f in (DEPOT / "crates" / c).rglob("*.rs"):
            texte = f.read_text(encoding="utf-8")
            assert "#![allow" not in texte, f
            if c != "nos-yang":  # unsafe n'est permis que dans les liaisons libyang
                # le mot dans un commentaire (`//`, `//!`, `///`) n'est pas du code unsafe
                code = "\n".join(ligne.split("//", 1)[0] for ligne in texte.splitlines())
                assert not re.search(r"\bunsafe\b", code), f
