"""Stufe einer Meldung: jetzt (Push), heute oder pflege (beide ohne Push).

Die Zuordnung steht in config/stufen.yaml (Entscheid 2026-11-28) und wird
bei jeder Aenderung der Datei neu gelesen, ohne Neustart. Ist sie unlesbar, gilt
fuer alles "jetzt": lieber ein Push zu viel als ein verschluckter Ausfall.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from app.logging_config import get_logger

log = get_logger(__name__)

STUFEN_PATH = Path("/app/config/stufen.yaml")
STUFEN = ("jetzt", "heute", "pflege")
# Kanaele, die die Stufe regelt. Andere Topics (host-probe fuer die
# Ende-zu-Ende-Probe) bleiben unberuehrt.
GEREGELTE_KANAELE = {"host-critical", "host-warn", "host-info"}
_VORGABE_KANAL = {"host-critical": "jetzt", "host-warn": "heute", "host-info": "heute"}

_stand: tuple[Path, float, dict[str, Any]] | None = None


def _laden(pfad: Path | None) -> dict[str, Any]:
    global _stand
    pfad = pfad or STUFEN_PATH
    try:
        mtime = pfad.stat().st_mtime
    except OSError as exc:
        log.warning("stufen.unlesbar", error=str(exc))
        return {}
    if _stand is not None and _stand[:2] == (pfad, mtime):
        return _stand[2]
    try:
        roh = yaml.safe_load(pfad.read_text(encoding="utf-8")) or {}
    except Exception as exc:
        log.warning("stufen.unlesbar", error=str(exc))
        return {}
    _stand = (pfad, mtime, roh)
    log.info("stufen.geladen", path=str(pfad))
    return roh


def _aus_liste(abschnitt: dict[str, Any] | None, name: str) -> str | None:
    for stufe in STUFEN:
        if name in ((abschnitt or {}).get(stufe) or []):
            return stufe
    return None


def stufe_alarm(name: str, severity: str, pfad: Path | None = None) -> str:
    daten = _laden(pfad)
    if not daten:
        return "jetzt"
    stufe = _aus_liste(daten.get("alarme"), name)
    if stufe:
        return stufe
    for muster in daten.get("muster_pflege") or []:
        if re.fullmatch(muster, name):
            return "pflege"
    return (daten.get("vorgabe_severity") or {}).get(str(severity).lower(), "heute")


def stufe_regel(rule_id: str, kanal: str, pfad: Path | None = None) -> str:
    daten = _laden(pfad)
    if not daten:
        return "jetzt"
    return _aus_liste(daten.get("regeln"), rule_id) or _VORGABE_KANAL.get(kanal, "jetzt")


def alarmname(topic: str, payload: dict[str, Any]) -> str | None:
    """alertname, wenn das Ereignis vom alerts-Dienst kommt (homelab/alerts/<Name>/...)."""
    teile = topic.split("/")
    if len(teile) < 4 or teile[0] != "homelab" or teile[1] != "alerts":
        return None
    labels = (payload or {}).get("labels")
    if isinstance(labels, dict) and labels.get("alertname"):
        return str(labels["alertname"])
    return teile[2] or None


def stufe_fuer(rule_id: str, kanal: str, topic: str, payload: dict[str, Any],
               pfad: Path | None = None) -> str:
    """Ein Alarm traegt seine Stufe nach Namen, auch wenn eine eigene Regel ihn
    meldet (disk-warning auf HostDiskAlmostFull); alles andere nach der Regel."""
    name = alarmname(topic, payload)
    if name:
        severity = (payload or {}).get("severity") or ((payload or {}).get("labels") or {}).get("severity") or ""
        return stufe_alarm(name, severity, pfad)
    return stufe_regel(rule_id, kanal, pfad)
