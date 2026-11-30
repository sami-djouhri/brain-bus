"""Stufen jetzt/heute/pflege (config/stufen.yaml, Entscheid 2026-11-28).

Nur "jetzt" geht ans Telefon. Geprueft wird der echte Zustellpfad, je Fall mit
Gegenprobe: eine Fassung, die gar nichts mehr pusht, bestuende sonst die Haelfte.
"""

from pathlib import Path

import pytest
import yaml

from app import stufen
from app.rules import Event, Rule
from tests.test_zustellung import _lauf

WURZEL = Path(__file__).resolve().parent.parent
ECHTE_STUFEN = WURZEL / "config" / "stufen.yaml"
REGELN = WURZEL / "config" / "rules.yaml"
ALARMREGELN = WURZEL.parent / "monitoring" / "prometheus" / "alerts.rules.yml"

PROBE = """
vorgabe_severity: {critical: jetzt, warning: heute, info: pflege}
alarme:
  jetzt: [WaechterAberWichtig]
  heute: [LauterCritical]
  pflege: [StillerWarning]
muster_pflege: ["Waechter.*"]
regeln:
  jetzt: [eine-erinnerung]
  heute: [ein-critical-der-wartet]
  pflege: [ci-rot]
"""


@pytest.fixture
def probe(monkeypatch, tmp_path):
    pfad = tmp_path / "stufen.yaml"
    pfad.write_text(PROBE, encoding="utf-8")
    monkeypatch.setattr(stufen, "STUFEN_PATH", pfad)
    return pfad


def _alarm(name: str, severity: str, *, topic: str = "host-warn") -> Rule:
    r = Rule(id="alarm-auffang", topic_pattern="homelab/alerts/+/fired", min_events=1,
             window_seconds=60, triage={"hint": "x"}, ntfy={"priority": "normal", "topic": topic},
             suggest_topic="homelab/brain/suggestion/infra", rueckfall=True)
    r.events.append(Event(topic=f"homelab/alerts/{name}/fired",
                          payload={"severity": severity, "labels": {"alertname": name, "severity": severity}},
                          received_at=1.0))
    return r


def _regel(rule_id: str, topic: str, prioritaet: str = "normal") -> Rule:
    r = Rule(id=rule_id, topic_pattern="homelab/system/x", min_events=1, window_seconds=60,
             triage={"hint": "x"}, ntfy={"priority": prioritaet, "topic": topic},
             suggest_topic="homelab/brain/suggestion/test")
    r.events.append(Event(topic="homelab/system/x", payload={}, received_at=1.0))
    return r


# ------------------------------------------------------------------ Zuordnung

def test_vorgabe_nach_severity(probe):
    assert stufen.stufe_alarm("IrgendwasKritisch", "critical") == "jetzt"
    assert stufen.stufe_alarm("IrgendeineWarnung", "warning") == "heute"
    assert stufen.stufe_alarm("IrgendeinHinweis", "info") == "pflege"


def test_liste_schlaegt_muster_und_vorgabe(probe):
    assert stufen.stufe_alarm("WaechterAberWichtig", "warning") == "jetzt"
    assert stufen.stufe_alarm("LauterCritical", "critical") == "heute"
    assert stufen.stufe_alarm("StillerWarning", "warning") == "pflege"


def test_muster_macht_pflege(probe):
    assert stufen.stufe_alarm("WaechterStehtStill", "warning") == "pflege"
    # Gegenprobe: das Muster ist ein voller Treffer, kein Teilwort
    assert stufen.stufe_alarm("KeinWaechter", "warning") == "heute"


def test_regeln_nach_kanal_und_liste(probe):
    assert stufen.stufe_regel("irgendeine", "host-critical") == "jetzt"
    assert stufen.stufe_regel("irgendeine", "host-warn") == "heute"
    assert stufen.stufe_regel("eine-erinnerung", "host-warn") == "jetzt"
    assert stufen.stufe_regel("ein-critical-der-wartet", "host-critical") == "heute"


def test_unlesbare_datei_meldet_lieber(monkeypatch, tmp_path):
    kaputt = tmp_path / "stufen.yaml"
    kaputt.write_text("alarme: [unvollstaendig", encoding="utf-8")
    monkeypatch.setattr(stufen, "STUFEN_PATH", kaputt)
    assert stufen.stufe_alarm("StillerWarning", "info") == "jetzt"
    assert stufen.stufe_regel("ci-rot", "host-warn") == "jetzt"


def test_aenderung_der_datei_wirkt_ohne_neustart(probe):
    assert stufen.stufe_alarm("NeuerName", "warning") == "heute"
    probe.write_text(PROBE.replace("[StillerWarning]", "[StillerWarning, NeuerName]"), encoding="utf-8")
    import os
    st = probe.stat()
    os.utime(probe, (st.st_atime, st.st_mtime + 5))
    assert stufen.stufe_alarm("NeuerName", "warning") == "pflege"


# ------------------------------------------------------------------ Zustellung

def test_jetzt_alarm_geht_ans_telefon(probe):
    ntfy = _lauf(_alarm("IrgendwasKritisch", "critical", topic="host-critical"))
    assert ntfy.aufrufe[0]["topic"] == "host-critical"


def test_pflege_und_heute_alarm_gehen_auf_stumm(probe):
    for name, sev in (("WaechterStehtStill", "warning"), ("IrgendeineWarnung", "warning"),
                      ("LauterCritical", "critical")):
        ntfy = _lauf(_alarm(name, sev, topic="host-critical"))
        assert ntfy.aufrufe[0]["topic"] == "host-stumm", name
        assert ntfy.aufrufe[0]["priority"] == "low", name


def test_stumme_stufe_bekommt_keine_ki_deutung(probe):
    from tests.test_zustellung import FakeLLM
    llm = FakeLLM("erfundene Ursache")
    _lauf(_alarm("IrgendeineWarnung", "warning"), llm=llm)
    assert llm.aufrufe == 0


def test_erinnerung_bleibt_push_gegenprobe_warnregel_nicht(probe):
    assert _lauf(_regel("eine-erinnerung", "host-warn")).aufrufe[0]["topic"] == "host-warn"
    assert _lauf(_regel("andere-warnung", "host-warn")).aufrufe[0]["topic"] == "host-stumm"


def test_fremdes_topic_bleibt_unberuehrt(probe):
    assert _lauf(_regel("ci-rot", "host-probe")).aufrufe[0]["topic"] == "host-probe"


def test_ohne_stufendatei_bleibt_alles_wie_vorher():
    # conftest setzt einen Pfad ohne Datei: dann gilt jetzt fuer alles
    assert _lauf(_regel("andere-warnung", "host-warn")).aufrufe[0]["topic"] == "host-warn"


# ------------------------------------------------------------------ echte Datei

def test_echte_datei_nennt_nur_vorhandene_regeln():
    daten = yaml.safe_load(ECHTE_STUFEN.read_text(encoding="utf-8"))
    ids = {r["id"] for r in yaml.safe_load(REGELN.read_text(encoding="utf-8"))["rules"]}
    genannt = {x for s in stufen.STUFEN for x in (daten["regeln"].get(s) or [])}
    assert genannt - ids == set()
    alle = [x for s in stufen.STUFEN for x in (daten["regeln"].get(s) or [])]
    assert len(alle) == len(set(alle)), "Regel in zwei Stufen"


def test_echte_datei_nennt_nur_vorhandene_alarme():
    if not ALARMREGELN.exists():
        pytest.skip("monitoring liegt nicht neben brain-bus (CI)")
    daten = yaml.safe_load(ECHTE_STUFEN.read_text(encoding="utf-8"))
    namen = {r["alert"] for g in yaml.safe_load(ALARMREGELN.read_text(encoding="utf-8"))["groups"]
             for r in g["rules"] if "alert" in r}
    genannt = [x for s in stufen.STUFEN for x in (daten["alarme"].get(s) or [])]
    assert set(genannt) - namen == set()
    assert len(genannt) == len(set(genannt)), "Alarm in zwei Stufen"
