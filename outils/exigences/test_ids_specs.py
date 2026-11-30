from __future__ import annotations

import ids_specs


def test_j1_reads_public_snapshot_without_local_packages(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    snapshot = tmp_path / "outils" / "tracabilite" / "perimetres" / "J1.txt"
    snapshot.parent.mkdir(parents=True)
    snapshot.write_text("NSO-DEVICE-TEST-01\n", encoding="utf-8")
    requirements = tmp_path / "requirements"
    requirements.mkdir()
    assert ids_specs.main(["--j1", "--exigences", str(requirements)]) == 1
    assert "NSO-DEVICE-TEST-01" in capsys.readouterr().out


def test_j1_prefers_local_packages_to_public_snapshot(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    packages = tmp_path / "agentwork" / "packages"
    packages.mkdir(parents=True)
    (packages / "WP101-spec.md").write_text("NSO-DEVICE-LOCAL-01\n", encoding="utf-8")
    snapshot = tmp_path / "outils" / "tracabilite" / "perimetres" / "J1.txt"
    snapshot.parent.mkdir(parents=True)
    snapshot.write_text("NSO-DEVICE-SNAPSHOT-01\n", encoding="utf-8")
    requirements = tmp_path / "requirements"
    requirements.mkdir()
    assert ids_specs.main(["--j1", "--exigences", str(requirements)]) == 1
    output = capsys.readouterr().out
    assert "NSO-DEVICE-LOCAL-01" in output
    assert "NSO-DEVICE-SNAPSHOT-01" not in output
