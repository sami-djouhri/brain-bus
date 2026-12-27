"""Welle 1b (05.12.): was zwischen Ausloesen und Zustellen nicht kippen darf.

Zwischen dem Feuern einer Regel und der Zustellung liegt der LLM-Aufruf. In
dieser Zeit treffen weitere Ereignisse ein und andere Subjekte feuern. Alles,
was die Meldung ausmacht, muss deshalb vom AUSLOESENDEN Ereignis kommen:
Prioritaet (sie entscheidet, ob eine Meldung ohne Topic ueberhaupt rausgeht)
und die Zahl der unterdrueckten Wiederholungen.
"""

import asyncio
import unittest
from unittest import mock

from app import pipeline, verlauf
from app.rules import Event, Rule
from tests.test_zustellung import FakeLLM, FakeNtfy, _dispatch_stub


def _regel_ohne_topic() -> Rule:
    return Rule(
        id="test-regel",
        topic_pattern="homelab/+/service/+",
        min_events=1,
        window_seconds=60,
        triage={"hint": "Dienst meldet sich."},
        ntfy={"priority": "low"},
        suggest_topic="homelab/brain/suggestion/test",
    )


def _lauf(regel: Rule, **kwargs) -> FakeNtfy:
    ntfy = FakeNtfy()
    with (
        mock.patch.object(pipeline, "_mqtt_publish_raw"),
        mock.patch.object(pipeline.actions, "dispatch", _dispatch_stub),
        mock.patch.object(pipeline, "_safe_resolve_services", lambda topic, payload: []),
    ):
        asyncio.run(pipeline.run_reasoning(regel, "fp-test", FakeLLM(), ntfy=ntfy, **kwargs))
    return ntfy


class PrioritaetVomAusloeser(unittest.TestCase):
    def test_spaeteres_ereignis_verschluckt_die_meldung_nicht(self):
        regel = _regel_ohne_topic()
        ausloeser = Event(topic="homelab/dienst-a/service/unhealthy", payload={}, received_at=1.0)
        regel.events += [ausloeser, Event(topic="homelab/dienst-b/service/ok", payload={}, received_at=2.0)]
        ntfy = _lauf(regel, trigger_event=ausloeser)
        self.assertEqual(len(ntfy.aufrufe), 1)
        self.assertEqual(ntfy.aufrufe[0]["priority"], "high")

    def test_gegenprobe_spaeteres_ereignis_eskaliert_nicht_mit(self):
        regel = _regel_ohne_topic()
        ausloeser = Event(topic="homelab/dienst-a/service/ok", payload={}, received_at=1.0)
        regel.events += [ausloeser, Event(topic="homelab/dienst-b/service/unhealthy", payload={}, received_at=2.0)]
        self.assertEqual(_lauf(regel, trigger_event=ausloeser).aufrufe, [])


class UnterdruecktAlsWert(unittest.TestCase):
    def test_zahl_vom_ausloesen_gilt_nicht_das_ueberschriebene_feld(self):
        regel = Rule(
            id="test-regel", topic_pattern="homelab/system/test/x", min_events=1, window_seconds=60,
            triage={"hint": "Dienst tot."}, ntfy={"priority": "high", "topic": "host-critical"},
            suggest_topic="homelab/brain/suggestion/test",
        )
        regel.events.append(Event(topic="homelab/system/test/x", payload={}, received_at=1.0))
        regel.suppressed_at_last_fire = 0  # inzwischen von einem anderen Subjekt ueberschrieben
        ntfy = _lauf(regel, unterdrueckt=3)
        self.assertIn("+3 gleichartige unterdrueckt", ntfy.aufrufe[0]["message"])


class LabelsAlsListe(unittest.TestCase):
    def test_ist_kritisch_wirft_nicht(self):
        self.assertFalse(verlauf.ist_kritisch({"labels": ["severity", "critical"]}))
        self.assertTrue(verlauf.ist_kritisch({"labels": {"severity": "critical"}}))


if __name__ == "__main__":
    unittest.main()
