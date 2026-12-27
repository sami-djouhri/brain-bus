"""Dauerhafte Sitzung gegen einen ECHTEN mosquitto, nicht gegen die Attrappe.

test_mqtt_sitzung.py stellt das Broker-Verhalten nach. Hier laeuft ein
eigener Wegwerf-mosquitto (127.0.0.1, freier Port, Persistenz in tmp_path)
als Prozess, und der echte MqttSubscriber verbindet sich dorthin. Geprueft
werden beide Ausfallreihenfolgen:

(a) brain-bus fehlt, der Broker laeuft weiter: QoS-1-Alarme aus der Pause
    kommen nach dem Wiederverbinden genau einmal an, auch nach einem Absturz
    mitten in der Verarbeitung (PUBACK erst danach).
(b) der Broker startet neu, brain-bus laeuft: das Abo haelt, mit und ohne
    gesicherte Sitzung, und eine Warteschlange ueberlebt einen geordneten
    Neustart.

Ohne mosquitto-Binary wird uebersprungen, mit Grund in der Meldung. Gesucht
wird in MOSQUITTO_BIN, im PATH und unter /usr/sbin. In der CI installiert
CI_APT das Paket, dort laeuft der Test also wirklich. Lokal auf host ohne
Paket: `apt-get download mosquitto libdlt2 libwebsockets19t64`, mit
`dpkg-deb -x` nach /tmp entpacken, MOSQUITTO_BIN und LD_LIBRARY_PATH setzen.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import socket
import subprocess
import time
from pathlib import Path

import paho.mqtt.client as mqtt
import pytest

from app import mqtt_subscriber as ms
from app.config import settings

pytestmark = pytest.mark.broker


def _mosquitto_bin() -> str | None:
    kandidaten = [os.environ.get("MOSQUITTO_BIN"), shutil.which("mosquitto"), "/usr/sbin/mosquitto"]
    for k in kandidaten:
        if k and os.access(k, os.X_OK):
            return k
    return None


MOSQUITTO = _mosquitto_bin()
if MOSQUITTO is None:
    pytest.skip(
        "kein mosquitto-Binary (MOSQUITTO_BIN, PATH, /usr/sbin): Broker-Probe nicht gelaufen",
        allow_module_level=True,
    )


def _freier_port() -> int:
    for _ in range(50):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        if port > 20000:
            return port
    raise RuntimeError("kein freier Port ueber 20000")


class Broker:
    def __init__(self, verzeichnis: Path) -> None:
        self.dir = verzeichnis
        self.port = _freier_port()
        self.conf = verzeichnis / "mosquitto.conf"
        self.conf.write_text(
            f"listener {self.port} 127.0.0.1\n"
            "allow_anonymous true\n"
            "persistence true\n"
            f"persistence_location {verzeichnis}/\n"
            # Vorgabe wie live: gesichert wird beim geordneten Beenden und alle 30 min.
            "autosave_interval 1800\n"
            f"log_dest file {verzeichnis}/mosquitto.log\n"
            # Als root (CI-Container) wirft mosquitto seine Rechte sonst auf den
            # Nutzer "mosquitto" ab und kann im tmp-Ordner weder Log noch
            # Persistenz schreiben: die Warteschlange ueberlebt den Neustart dann
            # nur scheinbar nicht (CI-Lauf 1996).
            + ("user root\n" if os.geteuid() == 0 else "")
        )
        self.proc: subprocess.Popen | None = None

    def start(self) -> None:
        self.proc = subprocess.Popen([MOSQUITTO, "-c", str(self.conf)])
        frist = time.monotonic() + 10
        while time.monotonic() < frist:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.5):
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("mosquitto kam nicht hoch: " + self.log())

    def stop(self, sig: int = signal.SIGTERM) -> None:
        if self.proc is None:
            return
        self.proc.send_signal(sig)
        self.proc.wait(timeout=10)
        self.proc = None

    def log(self) -> str:
        p = self.dir / "mosquitto.log"
        return p.read_text(errors="replace") if p.exists() else ""


@pytest.fixture
def broker(tmp_path, monkeypatch):
    b = Broker(tmp_path)
    b.start()
    monkeypatch.setattr(settings, "mqtt_host", "127.0.0.1")
    monkeypatch.setattr(settings, "mqtt_port", b.port)
    monkeypatch.setattr(settings, "mqtt_username", None)
    monkeypatch.setattr(settings, "mqtt_password", None)
    yield b
    b.stop(signal.SIGKILL)


class Sender:
    """Ein Publisher wie alerts.zustellen: QoS 1, wartet auf den PUBACK."""

    def __init__(self, port: int) -> None:
        self.c = mqtt.Client(callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
                             client_id=f"probe-sender-{time.monotonic_ns()}")
        self.c.connect("127.0.0.1", port)
        self.c.loop_start()

    def senden(self, topic: str, payload: dict, qos: int = 1) -> None:
        info = self.c.publish(topic, json.dumps(payload), qos=qos)
        info.wait_for_publish(timeout=5)
        assert info.is_published()

    def zu(self) -> None:
        self.c.loop_stop()
        self.c.disconnect()


def _neuer_bus(empfangen: list, *, haenger: asyncio.Event | None = None) -> ms.MqttSubscriber:
    """Verdrahtet wie app/main.py: homelab/# mit Handler, alerts zusaetzlich QoS 1."""
    sub = ms.MqttSubscriber()

    async def handler(topic, payload, meta):
        if haenger is not None and payload.get("haengen"):
            await haenger.wait()
        empfangen.append((topic, payload.get("n")))

    sub.on("homelab/#", include_retained=True)(handler)
    sub.abonnieren("homelab/alerts/#", qos=1)
    return sub


async def _warten(bedingung, frist: float = 15.0, was: str = "") -> None:
    ende = time.monotonic() + frist
    while time.monotonic() < ende:
        if bedingung():
            return
        await asyncio.sleep(0.05)
    raise AssertionError(f"Zeitablauf: {was}")


async def _bereit(sub_empfangen: list, sender: Sender, marke: str) -> None:
    """Wartet, bis das Abo am Broker steht: Probe-Nachrichten, bis eine ankommt."""
    ende = time.monotonic() + 20
    while time.monotonic() < ende:
        sender.senden(f"homelab/probe/{marke}", {"n": marke}, qos=0)
        await asyncio.sleep(0.2)
        if any(n == marke for _, n in sub_empfangen):
            return
    raise AssertionError(f"Abo nicht bereit ({marke})")


def _alarme(empfangen: list) -> list:
    return [n for t, n in empfangen if t.startswith("homelab/alerts/")]


def _absturz(sub: ms.MqttSubscriber) -> None:
    """Prozessende ohne DISCONNECT und ohne ausstehende PUBACKs (kill -9)."""
    client = sub._client
    client.loop_stop()
    client.socket().close()
    sub._client = None
    sub._worker.cancel()


# (a) brain-bus fehlt, Broker laeuft ---------------------------------------


def test_a_alarme_aus_der_pause_kommen_genau_einmal(broker):
    async def lauf():
        sender = Sender(broker.port)
        empfangen: list = []
        sub = _neuer_bus(empfangen)
        await sub.start(asyncio.get_running_loop())
        await _bereit(empfangen, sender, "a1")
        await sub.stop()

        for i in range(5):
            sender.senden(f"homelab/alerts/Probe{i}/fired", {"n": i, "fp": f"fp{i}"})
        sender.senden("homelab/system/rauschen", {"n": "qos0"}, qos=0)

        empfangen2: list = []
        sub2 = _neuer_bus(empfangen2)
        await sub2.start(asyncio.get_running_loop())
        await _warten(lambda: len(_alarme(empfangen2)) >= 5, was="Nachlieferung")
        await asyncio.sleep(1.0)  # spaete Doppel abwarten
        assert _alarme(empfangen2) == [0, 1, 2, 3, 4]
        # QoS 0 reiht mosquitto fuer Abwesende nicht ein (bewusst, siehe Modul).
        assert ("homelab/system/rauschen", "qos0") not in empfangen2

        # Live dazu: ein Alarm kommt ueber zwei Abos, verarbeitet wird er einmal.
        sender.senden("homelab/alerts/Live/fired", {"n": "live"})
        await _warten(lambda: "live" in _alarme(empfangen2), was="Live-Alarm")
        await asyncio.sleep(0.5)
        assert _alarme(empfangen2).count("live") == 1
        await sub2.stop()

        # Alles wurde bestaetigt: ein weiterer Neustart liefert nichts nach.
        empfangen3: list = []
        sub3 = _neuer_bus(empfangen3)
        await sub3.start(asyncio.get_running_loop())
        await _bereit(empfangen3, sender, "a3")
        await asyncio.sleep(1.0)
        assert _alarme(empfangen3) == []
        await sub3.stop()
        sender.zu()

    asyncio.run(lauf())


def test_a_absturz_waehrend_verarbeitung_liefert_neu(broker):
    async def lauf():
        sender = Sender(broker.port)
        empfangen: list = []
        haenger = asyncio.Event()  # wird nie gesetzt: der Handler steht
        sub = _neuer_bus(empfangen, haenger=haenger)
        await sub.start(asyncio.get_running_loop())
        await _bereit(empfangen, sender, "b1")
        sender.senden("homelab/alerts/Haenger/fired", {"n": "h", "haengen": True})
        await asyncio.sleep(1.0)
        assert _alarme(empfangen) == []  # Handler steht, kein PUBACK
        _absturz(sub)

        sender.senden("homelab/alerts/Danach/fired", {"n": "d"})

        empfangen2: list = []
        sub2 = _neuer_bus(empfangen2)  # ohne Haenger: verarbeitet sofort
        await sub2.start(asyncio.get_running_loop())
        await _warten(lambda: len(_alarme(empfangen2)) >= 2, was="Neuzustellung")
        await asyncio.sleep(1.0)
        assert _alarme(empfangen2) == ["h", "d"]
        await sub2.stop()
        sender.zu()

    asyncio.run(lauf())


def test_a_zwei_gleiche_alarme_aus_der_pause_sind_zwei(broker):
    """Nachgeliefert wird nur die QoS-1-Kopie. Die zweite gleiche Nachricht darf
    nicht als Kopie der ersten verworfen werden (fiel vor dem Fix weg)."""

    async def lauf():
        sender = Sender(broker.port)
        empfangen: list = []
        sub = _neuer_bus(empfangen)
        await sub.start(asyncio.get_running_loop())
        await _bereit(empfangen, sender, "g1")
        await sub.stop()

        for _ in range(2):
            sender.senden("homelab/alerts/Gleich/fired", {"n": "g", "fp": "gleich"})

        empfangen2: list = []
        sub2 = _neuer_bus(empfangen2)
        await sub2.start(asyncio.get_running_loop())
        await _warten(lambda: len(_alarme(empfangen2)) >= 2, was="beide gleichen Alarme")
        # Live dieselben zwei: auch hier zwei Ereignisse, keine vier.
        for _ in range(2):
            sender.senden("homelab/alerts/Gleich/fired", {"n": "g", "fp": "gleich"})
        await _warten(lambda: len(_alarme(empfangen2)) >= 4, was="live")
        await asyncio.sleep(1.0)
        assert _alarme(empfangen2) == ["g"] * 4
        await sub2.stop()
        sender.zu()

    asyncio.run(lauf())


# (b) Broker startet neu, brain-bus laeuft --------------------------------


@pytest.mark.parametrize("signal_", [signal.SIGTERM, signal.SIGKILL], ids=["geordnet", "kill9"])
def test_b_abo_haelt_nach_brokerneustart(broker, signal_):
    """SIGTERM sichert die Sitzung (session_present), SIGKILL vor dem ersten
    Autosave verliert sie: dann traegt nur das Neu-Abonnieren in _on_connect."""

    async def lauf():
        sender = Sender(broker.port)
        empfangen: list = []
        sub = _neuer_bus(empfangen)
        await sub.start(asyncio.get_running_loop())
        await _bereit(empfangen, sender, "c1")
        sender.senden("homelab/alerts/Vorher/fired", {"n": "vorher"})
        await _warten(lambda: "vorher" in _alarme(empfangen), was="vorher")
        sender.zu()

        broker.stop(signal_)
        await asyncio.sleep(1.5)
        broker.start()

        sender = Sender(broker.port)
        await _bereit(empfangen, sender, "c2")
        for i in range(3):
            sender.senden(f"homelab/alerts/Nachher{i}/fired", {"n": f"nach{i}"})
        await _warten(lambda: len(_alarme(empfangen)) >= 4, was="nach Neustart")
        await asyncio.sleep(1.0)
        assert _alarme(empfangen) == ["vorher", "nach0", "nach1", "nach2"]
        await sub.stop()
        sender.zu()

    asyncio.run(lauf())


def test_b_warteschlange_ueberlebt_geordneten_brokerneustart(broker):
    """Beides zugleich: brain-bus fehlt, und der Broker startet in der Pause neu."""

    async def lauf():
        sender = Sender(broker.port)
        empfangen: list = []
        sub = _neuer_bus(empfangen)
        await sub.start(asyncio.get_running_loop())
        await _bereit(empfangen, sender, "d1")
        await sub.stop()

        for i in range(3):
            sender.senden(f"homelab/alerts/Pause{i}/fired", {"n": i})
        sender.zu()
        broker.stop(signal.SIGTERM)
        broker.start()

        empfangen2: list = []
        sub2 = _neuer_bus(empfangen2)
        await sub2.start(asyncio.get_running_loop())
        await _warten(lambda: len(_alarme(empfangen2)) >= 3, was="Nachlieferung")
        await asyncio.sleep(1.0)
        assert _alarme(empfangen2) == [0, 1, 2]
        await sub2.stop()

    asyncio.run(lauf())
