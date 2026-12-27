"""Stummschaltung je Meldungsart (Tardis-App > Meldungen, 2026-11-27).

Stumm heisst: nicht ans Telefon, aber auch nicht verloren. Die Meldung geht auf
host-stumm (kein Geraet abonniert es), die Meldungszentrale liest es weiter.
Schreiben nur mit dem Tardis-Geheimnis, wie die Freigaben.
"""
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from app import confirmations, db, pipeline
from app.main import app
from tests.test_zustellung import _lauf, _regel


class _MitDb(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        db.init(Path(self.tmp.name) / "brain.db")

    def tearDown(self):
        self.tmp.cleanup()


class Umleitung(_MitDb):
    def test_stumme_art_geht_auf_jarvis_stumm(self):
        db.stumm_setzen("test-regel", int(time.time()) + 3600, "probe", int(time.time()))
        ntfy = _lauf(_regel(prioritaet="high", topic="host-critical", hint="x"))
        self.assertEqual(ntfy.aufrufe[0]["topic"], "host-stumm")
        self.assertEqual(ntfy.aufrufe[0]["priority"], "low")

    def test_gegenprobe_andere_art_bleibt_auf_ihrem_kanal(self):
        db.stumm_setzen("andere-regel", int(time.time()) + 3600, "probe", int(time.time()))
        ntfy = _lauf(_regel(prioritaet="high", topic="host-critical", hint="x"))
        self.assertEqual(ntfy.aufrufe[0]["topic"], "host-critical")

    def test_abgelaufen_meldet_wieder(self):
        db.stumm_setzen("test-regel", int(time.time()) - 1, "probe", int(time.time()) - 100)
        ntfy = _lauf(_regel(prioritaet="normal", topic="host-warn", hint="x"))
        self.assertEqual(ntfy.aufrufe[0]["topic"], "host-warn")

    def test_unlesbare_db_meldet_statt_zu_verschlucken(self):
        with mock.patch.object(pipeline.db, "stumm_bis", side_effect=RuntimeError("weg")):
            ntfy = _lauf(_regel(prioritaet="normal", topic="host-warn", hint="x"))
        self.assertEqual(ntfy.aufrufe[0]["topic"], "host-warn")


class Schreibweg(_MitDb):
    def setUp(self):
        super().setUp()
        self.client = TestClient(app)

    def _post(self, **body):
        with mock.patch.object(confirmations, "_shared_secret", return_value="richtig"):
            return self.client.post("/api/stumm", json=body)

    def test_ohne_geheimnis_401(self):
        self.assertEqual(self._post(art="disk-warning", stunden=8).status_code, 401)

    def test_setzen_und_aufheben(self):
        r = self._post(art="disk-warning", stunden=8, secret="richtig", user="tardis")
        self.assertEqual(r.status_code, 200)
        liste = self.client.get("/api/stumm").json()["stumm"]
        self.assertEqual([z["art"] for z in liste], ["disk-warning"])
        self.assertAlmostEqual(liste[0]["bis"], time.time() + 8 * 3600, delta=60)
        self.assertEqual(self._post(art="disk-warning", stunden=0, secret="richtig").status_code, 200)
        self.assertEqual(self.client.get("/api/stumm").json()["stumm"], [])

    def test_hoechstens_eine_woche(self):
        self.assertEqual(self._post(art="disk-warning", stunden=169, secret="richtig").status_code, 400)

    def test_art_mit_pfadzeichen_abgewiesen(self):
        self.assertEqual(self._post(art="../x", stunden=1, secret="richtig").status_code, 400)


if __name__ == "__main__":
    unittest.main()
