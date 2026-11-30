"""Gemeinsam fuer alle Tests: die Stufen aus config/stufen.yaml greifen nur dort,
wo ein Test sie ausdruecklich setzt. Sonst haengt jede Zustellprobe davon ab, ob
der Lauf im Image mit eingehaengter Konfiguration oder in der CI ohne sie laeuft."""

from pathlib import Path

import pytest

from app import stufen


@pytest.fixture(autouse=True)
def _stufen_aus(monkeypatch, tmp_path):
    monkeypatch.setattr(stufen, "STUFEN_PATH", Path(tmp_path) / "keine-stufen.yaml")
