#!/usr/bin/env python3
"""Mesure 20 applications CLI nos-server sur 1 puis 10 nos-sim locaux."""

from __future__ import annotations

import json
import math
import os
import pathlib
import platform
import shutil
import socket
import subprocess
import time
from datetime import datetime, timezone


ROOT = pathlib.Path(__file__).resolve().parents[2]
WORK = ROOT / "bench/resultats/j2/.mesure-transaction"
NS = "urn:wp222:mesure-transaction"
COUNT = 20


def run(args: list[str], *, env: dict[str, str] | None = None, timeout: int = 180) -> str:
    result = subprocess.run(args, cwd=ROOT, env=env, text=True, capture_output=True,
                            check=False, timeout=timeout)
    if result.returncode:
        raise RuntimeError(
            f"commande en échec ({result.returncode}): {' '.join(args)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result.stdout


def port_libre() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def machine() -> str:
    processeur = platform.processor() or "inconnu"
    memoire = "inconnue"
    try:
        for ligne in pathlib.Path("/proc/cpuinfo").read_text().splitlines():
            if ligne.lower().startswith(("model name", "hardware")):
                processeur = ligne.split(":", 1)[1].strip()
                break
        for ligne in pathlib.Path("/proc/meminfo").read_text().splitlines():
            if ligne.startswith("MemTotal:"):
                memoire = f"{int(ligne.split()[1]) // 1024} MiB"
                break
    except OSError:
        pass
    return f"processeur={processeur}; mémoire={memoire}; système={platform.platform()}"


def mediane(values: list[float]) -> float:
    ordered = sorted(values)
    mid = len(ordered) // 2
    return ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2


def harness_source() -> str:
    return f'''use std::{{net::SocketAddr, sync::Arc, time::Duration}};
use nos_testkit::{{sim_netconf::{{Authentification, ConfigSimulateur, ModuleYang, Simulateur}}, sim_store::{{NoeudXml, SchemaLeger}}}};
#[tokio::main]
async fn main() {{
    let mut sims = Vec::new();
    for arg in std::env::args().skip(1) {{
        let (nom, port) = arg.split_once(':').expect("nom:port");
        let mut c = ConfigSimulateur::nouvelle(nom, Authentification::MotDePasse {{
            utilisateur: "bench".into(),
            // Valeur fixe de test locale, pas un secret ni un identifiant réel.
            mot_de_passe: "local-only".into()
        }});
        c.ecoute = SocketAddr::from(([127, 0, 0, 1], port.parse().expect("port")));
        c.schema = SchemaLeger::vide();
        c.capacites_supplementaires.push("{NS}".into());
        c.config_initiale = Some(Arc::new(NoeudXml::element(Some("{NS}"), "data")
            .avec_enfant(NoeudXml::element(Some("{NS}"), "configure")
                .avec_enfant(NoeudXml::element(Some("{NS}"), "description")
                    .avec_texte("initiale")))));
        c.modules.push(ModuleYang {{ nom: "wp222-conf".into(), revision: "2026-01-01".into(),
            espace_noms: "{NS}".into(), texte: r#"module wp222-conf {{ namespace "{NS}"; prefix w;
                revision 2026-01-01; container configure {{ leaf description {{ type string; }} }} }}"#.into() }});
        let sim = Simulateur::demarrer(c).await.expect("démarrage nos-sim local");
        println!("{{}} {{}}", nom, sim.empreinte_cle_hote());
        sims.push(sim);
    }}
    use std::io::Write;
    std::io::stdout().flush().expect("flush empreintes");
    loop {{ tokio::time::sleep(Duration::from_secs(3600)).await; }}
}}
'''


def construire_harness(env: dict[str, str]) -> pathlib.Path:
    crate = WORK / "simulateur"
    source = crate / "src/main.rs"
    source.parent.mkdir(parents=True, exist_ok=True)
    (crate / "Cargo.toml").write_text(
        "[package]\nname = \"wp222-simulateur\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n"
        "[workspace]\n\n"
        "[[bin]]\nname = \"nos-sim\"\npath = \"src/main.rs\"\n\n"
        f"[dependencies]\nnos-testkit = {{ path = {json.dumps(str(ROOT / 'crates/nos-testkit'))} }}\n"
        "tokio = { version = \"1\", features = [\"macros\", \"rt-multi-thread\", \"time\"] }\n"
    )
    source.write_text(harness_source())
    run(["cargo", "build", "--quiet", "--release", "--manifest-path", str(crate / "Cargo.toml")],
        env={**env, "CARGO_BUILD_JOBS": "3"}, timeout=900)
    target_dir = pathlib.Path(env.get("CARGO_TARGET_DIR", ROOT / "target"))
    binary = target_dir / "release/nos-sim"
    if not binary.is_file():
        raise RuntimeError(f"binaire simulateur absent après compilation : {binary}")
    return binary


def lancer_simulateurs(binary: pathlib.Path, count: int) -> tuple[subprocess.Popen[str], list[tuple[str, int, str]]]:
    entries = [(f"j2-{i + 1:02}", port_libre()) for i in range(count)]
    process = subprocess.Popen(
        [str(binary), *(f"{name}:{port}" for name, port in entries)], cwd=ROOT,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
    )
    records: list[tuple[str, int, str]] = []
    assert process.stdout is not None
    deadline = time.monotonic() + 60
    while len(records) < count and time.monotonic() < deadline:
        if process.poll() is not None:
            out, err = process.communicate()
            raise RuntimeError(f"simulateur local arrêté au démarrage\n{out}\n{err}")
        import selectors
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        if selector.select(timeout=0.2):
            line = process.stdout.readline().strip()
            if line:
                name, fingerprint = line.split(maxsplit=1)
                port = next(port for candidate, port in entries if candidate == name)
                records.append((name, port, fingerprint))
        selector.close()
    if len(records) != count:
        process.terminate()
        raise RuntimeError(f"démarrage incomplet des simulateurs : {len(records)}/{count}")
    return process, records


def mesure(count: int, env_base: dict[str, str], simulator: pathlib.Path) -> dict[str, object]:
    label = "une" if count == 1 else "dix"
    data = WORK / f"donnees-{count}"
    cache = pathlib.Path.home() / ".cache/nos/wp222-mesure" / f"cache-{count}"
    profiles = WORK / f"profils-{count}"
    profile = profiles / "wp222-local"
    profile.mkdir(parents=True, exist_ok=True)
    (profile / "profil.yaml").write_text(
        f"nom: wp222-local\nmarque: local\nmodele: nos-sim\nfamille: test\n"
        f"niveau_support: simulateur\nreconnaissance: ['{NS}*']\n"
        "modules:\n  depart: [wp222-conf]\ndatastore_cible: candidate\n"
        "verrouiller: true\nvalider_avant_commit: true\n"
        f"filtres_lecture: ['<configure xmlns=\"{NS}\"/>']\n"
    )
    # Ces identifiants sont des valeurs fixes réservées au simulateur local, pas des secrets.
    server_env = {**env_base, "NOS_SIM_UTILISATEUR": "bench", "NOS_SIM_MOT_DE_PASSE": "local-only",
                  "NOS_CLE_MAITRESSE": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}
    common = ["--donnees", str(data), "--profils", str(profiles), "--cache-schemas", str(cache)]
    process, records = lancer_simulateurs(simulator, count)
    try:
        server = pathlib.Path(server_env["WP222_NOS_SERVER"])

        def invoke(*args: str) -> str:
            return run([str(server), *common, *args], env=server_env)

        for idx, (name, port, fingerprint) in enumerate(records, start=1):
            device = f"sim-{idx:02}"
            invoke("equipement", device, "ajouter", "--hote", "127.0.0.1", "--port", str(port),
                   "--profil", "wp222-local", "--empreinte-hote", fingerprint,
                   "--var-utilisateur", "NOS_SIM_UTILISATEUR", "--var-mot-de-passe", "NOS_SIM_MOT_DE_PASSE")
            invoke("equipement", device, "charger-modeles")
            invoke("equipement", device, "sync-from")

        times: list[float] = []
        for index in range(COUNT):
            value = f"transaction J2 {index % 2}"
            args: list[str] = ["transaction", "plan"]
            apply_args: list[str] = ["transaction", "appliquer", "--auteur", "wp222-mesure",
                                     "--message", f"transaction J2 {index + 1}"]
            for idx in range(1, count + 1):
                device = f"sim-{idx:02}"
                path = "/wp222-conf:configure/description"
                args.extend(["--equipement", device, "--set", f"{path}={value}"])
                apply_args.extend(["--equipement", device, "--set", f"{path}={value}"])
            invoke(*args)
            started = time.perf_counter_ns()
            invoke(*apply_args)
            times.append((time.perf_counter_ns() - started) / 1_000_000)

        ordered = sorted(times)
        output: dict[str, object] = {
            "repetitions": len(times),
            "mediane_ms": mediane(times),
            "p90_ms": ordered[math.ceil(0.9 * len(ordered)) - 1],
            "min_ms": min(times),
            "max_ms": max(times),
            "machine": machine(),
            "version": run(["git", "rev-parse", "HEAD"]).strip(),
            "date": datetime.now(timezone.utc).isoformat(),
            "echantillons_ms": times,
        }
        if count != 1:
            output["equipements"] = count
        destination = ROOT / "bench/resultats/j2" / (
            "petite_transaction.json" if count == 1 else "transaction_10_equipements.json"
        )
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(output, indent=2, ensure_ascii=False) + "\n")
        print(f"{destination.relative_to(ROOT)}")
        print(json.dumps(output, indent=2, ensure_ascii=False))
        return output
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)
        shutil.rmtree(cache, ignore_errors=True)


def main() -> None:
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "CARGO_BUILD_JOBS": "3"}
    # Clé constante de test pour ce banc local, sans valeur ni usage de production.
    server_env = {**env, "NOS_CLE_MAITRESSE": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}
    run(["cargo", "build", "--release", "-p", "nos-server", "-p", "nos-testkit"],
        env=server_env, timeout=1800)
    env["WP222_NOS_SERVER"] = str(pathlib.Path(env.get("CARGO_TARGET_DIR", ROOT / "target")) / "release/nos-server")
    try:
        simulator = construire_harness(env)
        mesure(1, env, simulator)
        mesure(10, env, simulator)
    finally:
        shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
