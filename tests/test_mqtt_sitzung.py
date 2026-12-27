"""Dauerhafte MQTT-Sitzung: Alarme gehen bei einer Abwesenheit nicht verloren.

WORUM ES GEHT: brain-bus abonnierte homelab/# mit QoS 0 und
clean_session=True. Was mosquitto annahm, waehrend brain-bus neu startete,
war weg, auch die QoS-1-Alarme aus alerts. Jetzt: dauerhafte Sitzung mit
festem client_id, homelab/alerts/# zusaetzlich mit QoS 1, die Kopie aus dem
ueberlappenden homelab/# wird verworfen, und der PUBACK geht erst nach der
Verarbeitung raus.

Ohne echten Broker: paho wird durch eine Attrappe ersetzt, die das Verhalten
von mosquitto 2.x nachstellt (je passendem Abo eine Kopie, Zustell-QoS ist
das Minimum aus Publisher und Abo).
"""
import asyncio
from types import SimpleNamespace
from unittest import mock

import paho.mqtt.client as mqtt
import pytest

from app import mqtt_subscriber as ms


class _Client:
    angelegt: list["_Client"] = []

    def __init__(self, **kw):
        self.kw = kw
        self.abos: list[tuple[str, int]] = []
        self.acks: list[tuple[int, int]] = []
        _Client.angelegt.append(self)

    def username_pw_set(self, *a):
        pass

    def reconnect_delay_set(self, **kw):
        pass

    def connect_async(self, *a, **kw):
        pass

    def loop_start(self):
        pass

    def loop_stop(self):
        pass

    def disconnect(self):
        pass

    def subscribe(self, pattern, qos=0):
        self.abos.append((pattern, qos))

    def ack(self, mid, qos):
        self.acks.append((mid, qos))


def _nachricht(topic, payload=b"{}", *, qos=0, mid=0, retain=False):
    return SimpleNamespace(topic=topic, payload=payload, qos=qos, mid=mid, retain=retain)


def _broker_liefert(sub, client, topic, payload=b"{}", *, pub_qos=1, mid=1):
    """Wie mosquitto 2.x: eine Kopie je passendem Abo, QoS = min(pub, abo)."""
    for pattern, abo_qos in client.abos:
        if mqtt.topic_matches_sub(pattern, topic):
            q = min(pub_qos, abo_qos)
            sub._on_message(client, None, _nachricht(topic, payload, qos=q, mid=mid if q else 0))


@pytest.fixture
def aufbau(monkeypatch):
    _Client.angelegt = []
    monkeypatch.setattr(ms.mqtt, "Client", _Client)
    sub = ms.MqttSubscriber()
    empfangen: list[str] = []

    async def handler(topic, payload, meta):
        # Zum Zeitpunkt der Verarbeitung darf noch kein PUBACK raus sein.
        empfangen.append((topic, list(_Client.angelegt[0].acks)))

    sub.on("homelab/#", include_retained=True)(handler)
    sub.abonnieren("homelab/alerts/#", qos=1)
    return sub, empfangen


async def _starten(sub):
    await sub.start(asyncio.get_running_loop())
    client = _Client.angelegt[0]
    sub._on_connect(client, None, SimpleNamespace(session_present=False), 0)
    return client


async def _abarbeiten(sub):
    for _ in range(20):
        await asyncio.sleep(0)
    while not sub._queue.empty():
        await asyncio.sleep(0.01)
    await asyncio.sleep(0.01)


def test_dauerhafte_sitzung_und_abos(aufbau):
    sub, _ = aufbau

    async def lauf():
        client = await _starten(sub)
        assert client.kw["clean_session"] is False
        assert client.kw["manual_ack"] is True
        assert client.kw["client_id"] == "brain-bus-subscriber"
        assert client.abos == [("homelab/#", 0), ("homelab/alerts/#", 1)]
        await sub.stop()

    asyncio.run(lauf())


def test_alarm_aus_zwei_abos_nur_einmal(aufbau):
    sub, empfangen = aufbau

    async def lauf():
        client = await _starten(sub)
        _broker_liefert(sub, client, "homelab/alerts/PlatteVoll/fired", b'{"fp":"a"}', mid=7)
        _broker_liefert(sub, client, "homelab/kalender/tag/neu", b"{}", pub_qos=0)
        await _abarbeiten(sub)
        assert [t for t, _ in empfangen] == [
            "homelab/alerts/PlatteVoll/fired", "homelab/kalender/tag/neu",
        ]
        # Die QoS-1-Kopie wird bestaetigt, auch wenn sie als Kopie wegfiel.
        assert client.acks == [(7, 1)]
        await sub.stop()

    asyncio.run(lauf())


def test_ack_erst_nach_verarbeitung(aufbau, monkeypatch):
    sub, empfangen = aufbau

    async def lauf():
        client = await _starten(sub)
        sub._on_message(client, None, _nachricht("homelab/alerts/X/fired", qos=1, mid=3))
        await _abarbeiten(sub)
        assert empfangen == [("homelab/alerts/X/fired", [])]
        assert client.acks == [(3, 1)]
        await sub.stop()

    asyncio.run(lauf())


def test_abbruch_vor_verarbeitung_bestaetigt_nicht(aufbau):
    sub, empfangen = aufbau

    async def lauf():
        client = await _starten(sub)
        sub._on_message(client, None, _nachricht("homelab/alerts/X/fired", qos=1, mid=4))
        # Neustart, bevor der Worker drankommt: kein PUBACK, der Broker liefert neu.
        await sub.stop()
        assert empfangen == []
        assert client.acks == []

    asyncio.run(lauf())


def test_echte_wiederholung_nach_fenster_geht_durch(aufbau, monkeypatch):
    sub, empfangen = aufbau
    jetzt = {"t": 1000.0}
    monkeypatch.setattr(ms, "_uhr", lambda: jetzt["t"])

    async def lauf():
        client = await _starten(sub)
        _broker_liefert(sub, client, "homelab/alerts/A/fired", b"x", mid=1)
        jetzt["t"] += ms.KOPIE_FENSTER_S + 1
        _broker_liefert(sub, client, "homelab/alerts/A/fired", b"x", mid=2)
        await _abarbeiten(sub)
        assert [t for t, _ in empfangen] == ["homelab/alerts/A/fired"] * 2
        await sub.stop()

    asyncio.run(lauf())


def test_nachlieferung_gleicher_nachrichten_verwirft_keine(aufbau):
    """Aus der Sitzung kommt nur die QoS-1-Kopie: zwei gleiche sind zwei Ereignisse."""
    sub, empfangen = aufbau

    async def lauf():
        client = await _starten(sub)
        for mid in (1, 2):
            nachricht = _nachricht("homelab/alerts/A/fired", b"x", qos=1, mid=mid)
            sub._on_message(client, None, nachricht)
        await _abarbeiten(sub)
        assert [t for t, _ in empfangen] == ["homelab/alerts/A/fired"] * 2
        assert client.acks == [(1, 1), (2, 1)]
        await sub.stop()

    asyncio.run(lauf())


def test_live_gleiche_nachrichten_je_einmal(aufbau):
    sub, empfangen = aufbau

    async def lauf():
        client = await _starten(sub)
        for mid in (1, 2):
            _broker_liefert(sub, client, "homelab/alerts/A/fired", b"x", mid=mid)
        await _abarbeiten(sub)
        assert [t for t, _ in empfangen] == ["homelab/alerts/A/fired"] * 2
        await sub.stop()

    asyncio.run(lauf())


def test_ohne_ueberlappung_kein_verwerfen(aufbau):
    """Zwei gleiche Nachrichten auf einem Topic mit nur einem Abo sind zwei Ereignisse."""
    sub, empfangen = aufbau

    async def lauf():
        client = await _starten(sub)
        for _ in range(2):
            _broker_liefert(sub, client, "homelab/edge/domain/x/down", b"{}", pub_qos=0)
        await _abarbeiten(sub)
        assert len(empfangen) == 2
        await sub.stop()

    asyncio.run(lauf())


def test_ueberlauf_bestaetigt_und_meldet(aufbau):
    sub, _ = aufbau

    async def lauf():
        client = await _starten(sub)
        sub._worker.cancel()
        sub._queue = asyncio.Queue(maxsize=1)
        sub._enqueue("homelab/alerts/A/fired", b"1", False, 1, 1)
        sub._enqueue("homelab/alerts/B/fired", b"2", False, 2, 1)
        assert client.acks == [(2, 1)]
        await sub.stop()

    asyncio.run(lauf())


# Handlerfehler: kein PUBACK nach dem ersten Versuch, begrenzte Wiederholung,
# danach Dead-Letter und PUBACK (sonst belegte die Nachricht das Inflight-Fenster).

@pytest.fixture
def scheiternd(monkeypatch):
    _Client.angelegt = []
    monkeypatch.setattr(ms.mqtt, "Client", _Client)
    monkeypatch.setattr(ms, "WIEDERHOLEN_NACH_S", (0, 0), raising=False)
    sub = ms.MqttSubscriber()
    aufrufe: list[tuple[str, str, list]] = []
    plan: dict[str, list[bool]] = {}

    def handler_fuer(name):
        async def handler(topic, payload, meta):
            aufrufe.append((name, topic, list(_Client.angelegt[0].acks)))
            folge = plan.get((name, topic)) or []
            if folge and folge.pop(0):
                raise RuntimeError("kaputt")
        return handler

    return sub, aufrufe, plan, handler_fuer


def test_handlerfehler_kein_ack_vor_wiederholung(scheiternd):
    sub, aufrufe, plan, handler_fuer = scheiternd
    sub.on("homelab/alerts/#", qos=1)(handler_fuer("a"))
    plan[("a", "homelab/alerts/X/fired")] = [True, False]

    async def lauf():
        client = await _starten(sub)
        sub._on_message(client, None, _nachricht("homelab/alerts/X/fired", qos=1, mid=5))
        await _abarbeiten(sub)
        # Zweiter Versuch sah noch keinen PUBACK, danach genau einer.
        assert aufrufe == [("a", "homelab/alerts/X/fired", [])] * 2
        assert client.acks == [(5, 1)]
        assert list(sub.tote_nachrichten) == []
        await sub.stop()

    asyncio.run(lauf())


def test_dauerhaft_kaputt_wird_dead_letter_und_blockiert_nicht(scheiternd):
    sub, aufrufe, plan, handler_fuer = scheiternd
    sub.on("homelab/alerts/#", qos=1)(handler_fuer("a"))
    plan[("a", "homelab/alerts/K/fired")] = [True] * 10

    async def lauf():
        client = await _starten(sub)
        sub._on_message(client, None, _nachricht("homelab/alerts/K/fired", qos=1, mid=1))
        sub._on_message(client, None, _nachricht("homelab/alerts/G/fired", qos=1, mid=2))
        await _abarbeiten(sub)
        kaputt = [a for a in aufrufe if a[1] == "homelab/alerts/K/fired"]
        assert len(kaputt) == 1 + len(ms.WIEDERHOLEN_NACH_S)
        assert all(acks == [] for _, _, acks in kaputt)
        assert client.acks == [(1, 1), (2, 1)]
        tote = list(sub.tote_nachrichten)
        assert [t["topic"] for t in tote] == ["homelab/alerts/K/fired"]
        assert tote[0]["patterns"] == ["homelab/alerts/#"]
        await sub.stop()

    asyncio.run(lauf())


def test_wiederholung_nur_fuer_den_gescheiterten_handler(scheiternd):
    sub, aufrufe, plan, handler_fuer = scheiternd
    sub.on("homelab/alerts/#", qos=1)(handler_fuer("gut"))
    sub.on("homelab/alerts/+/fired", qos=1)(handler_fuer("schlecht"))
    plan[("schlecht", "homelab/alerts/X/fired")] = [True, False]

    async def lauf():
        client = await _starten(sub)
        sub._on_message(client, None, _nachricht("homelab/alerts/X/fired", qos=1, mid=9))
        await _abarbeiten(sub)
        assert [n for n, _, _ in aufrufe] == ["gut", "schlecht", "schlecht"]
        assert client.acks == [(9, 1)]
        await sub.stop()

    asyncio.run(lauf())


def test_qos0_wird_nicht_wiederholt(scheiternd):
    sub, aufrufe, plan, handler_fuer = scheiternd
    sub.on("homelab/#")(handler_fuer("a"))
    plan[("a", "homelab/x/y")] = [True, False]

    async def lauf():
        client = await _starten(sub)
        sub._on_message(client, None, _nachricht("homelab/x/y", qos=0))
        await _abarbeiten(sub)
        assert len(aufrufe) == 1
        assert client.acks == []
        assert list(sub.tote_nachrichten) == []
        await sub.stop()

    asyncio.run(lauf())


def test_abbruch_waehrend_wiederholung_bestaetigt_nicht(scheiternd, monkeypatch):
    sub, aufrufe, plan, handler_fuer = scheiternd
    monkeypatch.setattr(ms, "WIEDERHOLEN_NACH_S", (30.0,), raising=False)
    sub.on("homelab/alerts/#", qos=1)(handler_fuer("a"))
    plan[("a", "homelab/alerts/X/fired")] = [True]

    async def lauf():
        client = await _starten(sub)
        sub._on_message(client, None, _nachricht("homelab/alerts/X/fired", qos=1, mid=6))
        for _ in range(20):
            await asyncio.sleep(0)
        assert len(aufrufe) == 1
        await sub.stop()
        assert client.acks == []

    asyncio.run(lauf())
