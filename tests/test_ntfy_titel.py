"""ntfy-Kopfzeilen: Umlaute und Emoji kommen heil an, Antippen oeffnet Tardis."""

import asyncio
import email.header
import unittest
from unittest import mock

from app import notify


class _Antwort:
    status_code = 200
    is_success = True


class TitelKopf(unittest.TestCase):
    def test_ascii_bleibt_lesbar(self):
        self.assertEqual(notify.titel_kopf("Homelab: disk-warning"), "Homelab: disk-warning")

    def test_umlaut_und_emoji(self):
        kopf = notify.titel_kopf("Security-Risiko erhöht 🔐")
        self.assertTrue(kopf.isascii())
        roh, satz = email.header.decode_header(kopf)[0]
        self.assertEqual(roh.decode(satz), "Security-Risiko erhöht 🔐")


class Versand(unittest.TestCase):
    def _senden(self, **kw):
        client = notify.NtfyClient("http://ntfy", token_file="/nicht/da")
        post = mock.AsyncMock(return_value=_Antwort())
        with mock.patch.object(notify.httpx.AsyncClient, "post", post):
            asyncio.run(client.publish(title="Prüfung", message="x", topic="host-warn", **kw))
        return post.call_args.kwargs["headers"]

    def test_ohne_ziel_oeffnet_meldungszentrale(self):
        self.assertEqual(self._senden()["X-Click"], "tardis://meldungen")

    def test_eigenes_ziel_gewinnt(self):
        self.assertEqual(self._senden(click="tardis://alarm/A-7K2Q")["X-Click"], "tardis://alarm/A-7K2Q")
