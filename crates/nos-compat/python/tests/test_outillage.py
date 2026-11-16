"""Contrôles de l'outillage Python requis par l'API de compatibilité."""

import configparser
from importlib import metadata
from pathlib import Path

import google.protobuf
import grpc


ROOT_REPOSITORY = Path(__file__).resolve().parents[4]
CONFIG_COVERAGE = Path(__file__).resolve().parents[1] / "couverture-vm.rc"


def _version(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split(".") if part.isdigit())


# exigence: BRIEF-TECH-16
def test_grpc_and_protobuf_dependencies_at_required_versions() -> None:
    assert _version(metadata.version("grpcio")) >= (1, 70, 0)
    assert _version(google.protobuf.__version__) >= (7, 36, 2)
    assert grpc.__version__ == metadata.version("grpcio")


# exigence: BRIEF-TECH-16
def test_python_tools_and_coverage_config_available() -> None:
    assert metadata.version("pytest")
    assert metadata.version("coverage")
    assert metadata.version("mutmut")

    configuration = configparser.ConfigParser()
    assert CONFIG_COVERAGE.is_file()
    assert configuration.read(CONFIG_COVERAGE, encoding="utf-8") == [
        str(CONFIG_COVERAGE)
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
    assert (ROOT_REPOSITORY / configuration.get("run", "source")).is_dir()
