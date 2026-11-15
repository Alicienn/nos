"""Contrôles de l'outillage Python requis par l'API de compatibilité."""

import configparser
from importlib import metadata
from pathlib import Path

import google.protobuf
import grpc


RACINE_DEPOT = Path(__file__).resolve().parents[4]
CONFIG_COUVERTURE = Path(__file__).resolve().parents[1] / "couverture-vm.rc"


def _version(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split(".") if part.isdigit())


# exigence: BRIEF-TECH-16
def test_dependances_grpc_et_protobuf_sont_aux_versions_requises() -> None:
    assert _version(metadata.version("grpcio")) >= (1, 70, 0)
    assert _version(google.protobuf.__version__) >= (7, 36, 2)
    assert grpc.__version__ == metadata.version("grpcio")


# exigence: BRIEF-TECH-16
def test_outils_python_et_configuration_coverage_sont_disponibles() -> None:
    assert metadata.version("pytest")
    assert metadata.version("coverage")
    assert metadata.version("mutmut")

    configuration = configparser.ConfigParser()
    assert CONFIG_COUVERTURE.is_file()
    assert configuration.read(CONFIG_COUVERTURE, encoding="utf-8") == [
        str(CONFIG_COUVERTURE)
    ]
    assert configuration.getboolean("run", "branch")
    assert configuration.getboolean("run", "parallel")
    assert set(configuration.get("run", "patch").split(", ")) == {
        "subprocess",
        "_exit",
    }
    assert configuration.get("run", "source") == str(
        Path("crates/nos-compat/python/ncs")
    )
    assert (RACINE_DEPOT / configuration.get("run", "source")).is_dir()
