# -*- coding: utf-8 -*-
"""Configuration of the tests of the knowledge base tools."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """Fake git repository in a temporary folder; the current folder is set to it."""
    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    return tmp_path
