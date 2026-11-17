#!/usr/bin/env python3
"""Mesure 20 applications CLI nos-server sur un simulateur NETCONF local sans latence.

Linux/WSL seulement. L'identifiant NOS_SIM_UTILISATEUR et le secret
NOS_SIM_MOT_DE_PASSE sont lus dans l'environnement. Les valeurs de repli
"bench" et "local-only" sont factices et réservées au simulateur local.
Le champ JSON `version` est le commit HEAD au démarrage de la mesure.
"""

from __future__ import annotations

import json
import math
import os
import pathlib
import platform
import socket
import subprocess
import tempfile
import time
from datetime import datetime, timezone


ROOT = pathlib.Path(__file__).resolve().parents[2]
COUNT = 20
NS = "urn:wp128:petite-transaction"


def run(args: list[str], *, cwd: pathlib.Path = ROOT, env: dict[str, str] | None = None,
        timeout: int = 180) -> str:
    result = subprocess.run(args, cwd=cwd, env=env, text=True, capture_output=True,
                            check=False, timeout=timeout)
    if result.returncode:
        raise RuntimeError(
            f"commande en échec ({result.returncode}): {' '.join(args)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result.stdout


def reserver_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def machine() -> str:
    processeur = platform.processor() or "inconnu"
    memoire = "inconnue"
    try:
        cpuinfo = pathlib.Path("/proc/cpuinfo").read_text().splitlines()
        modele_cpu = next((ligne.split(":", 1)[1].strip() for ligne in cpuinfo
                           if ligne.lower().startswith(("model name", "hardware"))), None)
        if modele_cpu:
            processeur = modele_cpu
        for ligne in pathlib.Path("/proc/meminfo").read_text().splitlines():
            if ligne.startswith("MemTotal:"):
                memoire = f"{int(ligne.split()[1]) // 1024} MiB"
                break
    except OSError:
        pass
    return f"processeur={processeur}; mémoire={memoire}; système={platform.platform()}"


def mediane(values: list[float]) -> float:
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def main() -> None:
    version = run(["git", "rev-parse", "HEAD"]).strip()
    with tempfile.TemporaryDirectory(
        prefix="wp128-petite-transaction-", dir=ROOT / "bench/resultats/j1"
    ) as temp_name:
        temp = pathlib.Path(temp_name)
        harness = temp / "simulateur"
        (harness / "src").mkdir(parents=True)
        (harness / "Cargo.toml").write_text(
            "[package]\nname = \"wp128-simulateur\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n"
            "[workspace]\n\n"
            "[[bin]]\nname = \"nos-sim\"\npath = \"src/main.rs\"\n\n"
            f"[dependencies]\nnos-testkit = {{ path = {json.dumps(str(ROOT / 'crates/nos-testkit'))} }}\n"
            "tokio = { version = \"1\", features = [\"macros\", \"rt-multi-thread\", \"time\"] }\n"
        )
        (harness / "src/main.rs").write_text(
            "use std::{net::SocketAddr, sync::Arc, time::Duration};\n"
            "use nos_testkit::{sim_comportements::Comportements, sim_netconf::{Authentification, ConfigSimulateur, ModuleYang, Simulateur}, "
            "sim_store::{NoeudXml, SchemaLeger}};\n"
            "#[tokio::main]\nasync fn main() {\n"
            " let mut c = ConfigSimulateur::nouvelle(\"wp128-local\", Authentification::MotDePasse {"
            f" utilisateur: {json.dumps(os.environ.get('NOS_SIM_UTILISATEUR', 'bench'))}.into(),"
            f" mot_de_passe: {json.dumps(os.environ.get('NOS_SIM_MOT_DE_PASSE', 'local-only'))}.into() }});\n"
            " c.ecoute = SocketAddr::from(([127,0,0,1], std::env::args().nth(1).unwrap().parse().unwrap()));\n"
            " c.comportements = Comportements::default();\n"
            f" c.capacites_supplementaires.push({json.dumps(NS)}.into());\n"
            " c.schema = SchemaLeger::vide();\n"
            f" c.config_initiale = Some(Arc::new(NoeudXml::element(Some({json.dumps(NS)}), \"data\")"
            ".avec_enfant(NoeudXml::element(Some(" + json.dumps(NS) + "), \"configure\")"
            ".avec_enfant(NoeudXml::element(Some(" + json.dumps(NS) + "), \"description\")"
            ".avec_texte(\"initiale\")))));\n"
            " c.modules.push(ModuleYang { nom: \"wp128-conf\".into(), revision: \"2026-01-01\".into(), "
            f"espace_noms: {json.dumps(NS)}.into(), texte: r#\"module wp128-conf {{ namespace \"{NS}\"; "
            "prefix w; revision 2026-01-01; container configure { leaf description { type string; } } }\"#.into() });\n"
            " let sim = Simulateur::demarrer(c).await.expect(\"démarrage du simulateur local\");\n"
            " println!(\"{}\", sim.empreinte_cle_hote());\n"
            " loop { tokio::time::sleep(Duration::from_secs(3600)).await; }\n}\n"
        )

            # This local binary uses the WP014 nos-testkit simulator with a temporary YANG module.
        port = reserver_port()
        sim_build = subprocess.Popen(
            ["cargo", "run", "--quiet", "--release", "--manifest-path", str(harness / "Cargo.toml"), "--", str(port)],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={**os.environ, "CARGO_BUILD_JOBS": "3"},
        )
        cache_temp = tempfile.TemporaryDirectory(prefix="wp128-cache-", dir=ROOT.parent)
        try:
            deadline = time.monotonic() + 180
            fingerprint = None
            while time.monotonic() < deadline:
                if sim_build.poll() is not None:
                    out, err = sim_build.communicate()
                    raise RuntimeError(f"simulateur local terminé au démarrage\n{out}\n{err}")
                ready = subprocess.run(["bash", "-lc", f"</dev/tcp/127.0.0.1/{port}"], capture_output=True)
                if ready.returncode == 0:
                    # stdout is emitted after the bind; read the first line without waiting for the process to end.
                    import selectors

                    selector = selectors.DefaultSelector()
                    selector.register(sim_build.stdout, selectors.EVENT_READ)
                    if selector.select(timeout=1):
                        fingerprint = sim_build.stdout.readline().strip()
                    break
                time.sleep(0.1)
            if not fingerprint:
                raise RuntimeError("le simulateur local n'a pas démarré dans les 180 secondes")

            data = temp / "donnees"
            cache = pathlib.Path(cache_temp.name)
            profils = temp / "profils"
            profile = profils / "wp128-local"
            profile.mkdir(parents=True)
            (profile / "profil.yaml").write_text(
                f"nom: wp128-local\nmarque: local\nmodele: nos-sim\nfamille: test\n"
                f"niveau_support: simulateur\nreconnaissance: ['{NS}*']\n"
                "modules:\n  depart: [wp128-conf]\ndatastore_cible: candidate\n"
                "verrouiller: true\nvalider_avant_commit: true\n"
                f"filtres_lecture: ['<configure xmlns=\"{NS}\"/>']\n"
            )
            env = os.environ.copy()
            env.setdefault("NOS_SIM_UTILISATEUR", "bench")
            env.setdefault("NOS_SIM_MOT_DE_PASSE", "local-only")
            common = ["--donnees", str(data), "--profils", str(profils), "--cache-schemas", str(cache)]
            run(["cargo", "build", "--release", "-p", "nos-server", "-p", "nos-testkit"],
                env={**env, "CARGO_BUILD_JOBS": "3"}, timeout=600)
            target_dir = pathlib.Path(env.get("CARGO_TARGET_DIR", ROOT / "target"))
            serveur = target_dir / "release/nos-server"

            def server(*args: str) -> str:
                return run([str(serveur), *common, *args], env=env)

            server("equipement", "mesure", "ajouter", "--hote", "127.0.0.1", "--port", str(port),
                   "--profil", "wp128-local", "--empreinte-hote", fingerprint,
                   "--var-utilisateur", "NOS_SIM_UTILISATEUR", "--var-mot-de-passe", "NOS_SIM_MOT_DE_PASSE")
            server("equipement", "mesure", "charger-modeles")
            server("equipement", "mesure", "sync-from")

            config = temp / "modification.xml"
            times: list[float] = []
            for index in range(COUNT):
                value = f"transaction locale {index % 2}"
                config.write_text(
                    f'<configure xmlns="{NS}"><description>{value}</description></configure>\n'
                )
                server("equipement", "mesure", "plan", "--fichier", str(config))
                started = time.perf_counter_ns()
                server("equipement", "mesure", "appliquer", "--fichier", str(config),
                       "--auteur", "wp128-bench", "--message", f"petite transaction {index + 1}")
                times.append((time.perf_counter_ns() - started) / 1_000_000)

            ordered = sorted(times)
            result = {
                "repetitions": len(times),
                "mediane_ms": mediane(times),
                "p90_ms": ordered[math.ceil(0.9 * len(ordered)) - 1],
                "min_ms": min(times),
                "max_ms": max(times),
                "echantillons_ms": times,
                "machine": machine(),
                "version": version,
                "date": datetime.now(timezone.utc).isoformat(),
            }
            output = ROOT / "bench/resultats/j1/petite_transaction.json"
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
            print(json.dumps(result, indent=2, ensure_ascii=False))
        finally:
            sim_build.terminate()
            try:
                sim_build.wait(timeout=10)
            except subprocess.TimeoutExpired:
                sim_build.kill()
            cache_temp.cleanup()


if __name__ == "__main__":
    main()
