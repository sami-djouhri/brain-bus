"""
MQTT-Subscriber als Pendant zu mqtt.py (Publisher).

Benutzung:

    from app.mqtt_subscriber import subscriber

    @subscriber.on("homelab/+/+/failed")
    async def on_failure(topic: str, payload: dict, meta: dict) -> None:
        log.info("failure", topic=topic, payload=payload)

    # in lifespan:
    await subscriber.start(asyncio.get_running_loop())
    ...
    await subscriber.stop()

Konventionen:
- payload wird JSON-dekodiert; bei Parse-Fehler kommt raw bytes als
  {"_raw": <bytes>} ins Handler-Dict.
- retain=True Messages werden per Default gedroppt (Discovery-Flut).
  Pro Subscription mit include_retained=True überschreibbar.
- Handler sind async. Ausnahmen werden geloggt; bei QoS 1 wird wiederholt
  und erst danach bestaetigt (siehe unten).

Dauerhafte Sitzung (clean_session=False, fester client_id): was der Broker
waehrend einer Abwesenheit annimmt, liefert er nach dem Wiederverbinden nach,
soweit Abo und Publisher beide QoS 1 tragen. QoS-0-Nachrichten reiht mosquitto
fuer abwesende Clients nicht ein (queue_qos0_messages steht auf der Vorgabe
false), ein grosser Rueckstand entsteht also nur aus QoS-1-Verkehr.

`abonnieren(pattern, qos=1)` legt ein zusaetzliches Broker-Abo ohne eigenen
Handler an, um einen Zweig eines breiteren Abos mit hoeherem QoS zu holen
(homelab/alerts/# unter homelab/#). mosquitto 2.x liefert bei ueberlappenden
Abos je Abo eine Kopie; die Kopien werden hier verworfen (`_ist_kopie`),
sonst zaehlte eine Regel mit Mindestanzahl jedes Ereignis doppelt.

Bestaetigt wird manuell (manual_ack): eine QoS-1-Nachricht bekommt ihren
PUBACK erst, wenn der Worker sie an die Handler gegeben hat. Wer vorher
stirbt oder neu startet, bekommt sie vom Broker noch einmal. Eine verworfene
Kopie und ein Ueberlauf der Warteschlange werden sofort bestaetigt.

Scheitert ein Handler an einer QoS-1-Nachricht, gibt es keinen PUBACK nach
dem ersten Versuch: der Worker wiederholt nur die gescheiterten Handler
(WIEDERHOLEN_NACH_S, danach ist Schluss) und bestaetigt erst dann. Was auch
dann scheitert, landet als `mqtt.subscriber.dead_letter` im Log und in
`tote_nachrichten`, und wird bestaetigt. Bewusst nicht unbestaetigt liegen
lassen: mosquitto stellt in einer laufenden Verbindung nichts neu zu (MQTT
3.1.1, nur beim Wiederverbinden mit dauerhafter Sitzung). Eine unbestaetigte
Nachricht belegt bis dahin einen Platz im Inflight-Fenster des Brokers
(max_inflight_messages, Vorgabe 20); zwanzig kaputte Alarme haetten jede
weitere QoS-1-Zustellung angehalten, und nach jedem Neustart kaeme dieselbe
kaputte Nachricht wieder. QoS 0 ist hoechstens-einmal und wird nicht
wiederholt (homelab/# ist zu laut, jede Wartezeit staute die Schlange).
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

import paho.mqtt.client as mqtt

from app.config import settings
from app.logging_config import get_logger

log = get_logger(__name__)

Handler = Callable[[str, dict[str, Any], dict[str, Any]], Awaitable[None]]

# Wie lange auf die Kopie einer ueberlappenden Zustellung gewartet wird. Die
# Kopien kommen vom Broker unmittelbar hintereinander.
KOPIE_FENSTER_S = 10.0
_uhr = time.monotonic

# Wartezeiten vor den Wiederholungen eines gescheiterten Handlers (nur QoS 1).
# Zwei Wiederholungen, hoechstens 6 s, in denen der Worker steht; Alarme sind
# selten, der Stau bleibt klein. Danach Dead-Letter und PUBACK.
WIEDERHOLEN_NACH_S: tuple[float, ...] = (1.0, 5.0)
TOTE_BEHALTEN = 100


@dataclass(slots=True)
class _Subscription:
    pattern: str
    handler: Handler
    qos: int
    include_retained: bool


class MqttSubscriber:
    def __init__(self) -> None:
        self._client: mqtt.Client | None = None
        self._subs: list[_Subscription] = []
        self._queue: asyncio.Queue[tuple[str, bytes, bool, int, int]] | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._worker: asyncio.Task[None] | None = None
        # Broker-Abos ohne eigenen Handler: (pattern, qos).
        self._zusatz: list[tuple[str, int]] = []
        # (topic, payload, retain) -> (noch erwartete Kopien, verfaellt um, gesehene QoS)
        self._kopien: dict[tuple[str, bytes, bool], tuple[int, float, frozenset[int]]] = {}
        self._kopien_lock = threading.Lock()
        # Nachrichten, an denen ein Handler auch nach den Wiederholungen scheiterte.
        self.tote_nachrichten: deque[dict[str, Any]] = deque(maxlen=TOTE_BEHALTEN)

    def on(
        self,
        pattern: str,
        *,
        qos: int = 0,
        include_retained: bool = False,
    ) -> Callable[[Handler], Handler]:
        """Decorator: registriert async-Handler für MQTT-Pattern."""

        def decorator(handler: Handler) -> Handler:
            self._subs.append(
                _Subscription(
                    pattern=pattern,
                    handler=handler,
                    qos=qos,
                    include_retained=include_retained,
                )
            )
            return handler

        return decorator

    def abonnieren(self, pattern: str, *, qos: int = 1) -> None:
        """Zusaetzliches Broker-Abo ohne eigenen Handler.

        Nachrichten darauf laufen durch die Handler der uebrigen Abos, deren
        Pattern passt; Kopien aus ueberlappenden Abos werden verworfen.
        """
        self._zusatz.append((pattern, qos))

    def _broker_abos(self) -> list[tuple[str, int]]:
        abos: list[tuple[str, int]] = []
        for key in [(s.pattern, s.qos) for s in self._subs] + self._zusatz:
            if key not in abos:
                abos.append(key)
        return abos

    def _ist_kopie(
        self, topic: str, payload: bytes, retained: bool, now: float, qos: int = 0
    ) -> bool:
        """True, wenn die Nachricht eine Kopie aus einem ueberlappenden Abo ist.

        Passt ein Topic auf n Broker-Abos, liefert mosquitto n Kopien, jede mit
        dem QoS ihres Abos (Minimum aus Publisher und Abo). Die erste geht durch,
        die naechsten n-1 innerhalb von KOPIE_FENSTER_S nicht. Eine echte
        Wiederholung danach geht wieder durch.

        Eine Kopie hat einen QoS, der fuer diese Nachricht noch nicht kam.
        Kommt derselbe QoS ein zweites Mal, ist es eine neue Nachricht mit
        gleichem Inhalt. Wichtig fuer die Nachlieferung aus der Sitzung: dort
        kommt nur die QoS-1-Kopie, und zwei gleiche Alarme aus der Pause sind
        zwei Ereignisse (vorher fiel der zweite als vermeintliche Kopie weg,
        belegt in brain-bus gegen echten mosquitto, tests/test_mqtt_echter_broker.py). Folge:
        ueberlappende Abos muessen verschiedene QoS tragen, sonst wird nichts
        verworfen; abonnieren() ist genau dafuer da (hoeheres QoS fuer einen Zweig).
        """
        n = sum(1 for p, _ in self._broker_abos() if mqtt.topic_matches_sub(p, topic))
        if n < 2:
            return False
        key = (topic, payload, retained)
        with self._kopien_lock:
            for k in [k for k, (_, bis, _q) in self._kopien.items() if bis <= now]:
                del self._kopien[k]
            offen = self._kopien.get(key)
            if offen is not None and qos not in offen[2]:
                rest, bis, gesehen = offen
                if rest <= 1:
                    del self._kopien[key]
                else:
                    self._kopien[key] = (rest - 1, bis, gesehen | {qos})
                return True
            self._kopien[key] = (n - 1, now + KOPIE_FENSTER_S, frozenset({qos}))
            return False

    async def start(self, loop: asyncio.AbstractEventLoop) -> None:
        if self._client is not None:
            return
        self._loop = loop
        self._queue = asyncio.Queue(maxsize=1000)
        self._kopien.clear()
        self._worker = loop.create_task(self._run_worker(), name="mqtt-subscriber")

        client = mqtt.Client(
            callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
            client_id=f"{settings.service_name}-subscriber",
            clean_session=False,
            manual_ack=True,
        )
        if settings.mqtt_username:
            client.username_pw_set(settings.mqtt_username, settings.mqtt_password)

        client.on_connect = self._on_connect
        client.on_message = self._on_message
        client.on_disconnect = self._on_disconnect

        client.reconnect_delay_set(min_delay=1, max_delay=60)
        client.connect_async(settings.mqtt_host, settings.mqtt_port, keepalive=60)
        client.loop_start()
        self._client = client
        log.info(
            "mqtt.subscriber.started",
            host=settings.mqtt_host,
            port=settings.mqtt_port,
            subscriptions=len(self._subs),
        )

    async def stop(self) -> None:
        if self._client is not None:
            self._client.loop_stop()
            self._client.disconnect()
            self._client = None
        if self._worker is not None:
            self._worker.cancel()
            try:
                await self._worker
            except (asyncio.CancelledError, Exception):
                pass
            self._worker = None
        log.info("mqtt.subscriber.stopped")

    # paho callbacks (thread context; must be thread-safe) ------------

    def _on_connect(
        self, client: mqtt.Client, userdata: Any, flags: Any, reason_code: Any, properties: Any = None
    ) -> None:
        if reason_code != 0:
            log.warning("mqtt.subscriber.connect_failed", rc=str(reason_code))
            return
        abos = self._broker_abos()
        for pattern, qos in abos:
            client.subscribe(pattern, qos=qos)
        log.info(
            "mqtt.subscriber.subscribed",
            count=len(abos),
            session_present=bool(getattr(flags, "session_present", False)),
        )

    def _on_disconnect(
        self, client: mqtt.Client, userdata: Any, *args: Any, **kwargs: Any
    ) -> None:
        log.info("mqtt.subscriber.disconnected")

    def _on_message(self, client: mqtt.Client, userdata: Any, msg: mqtt.MQTTMessage) -> None:
        retained = bool(msg.retain)
        if self._loop is None or self._queue is None:
            # Nicht bestaetigt: der Broker liefert nach dem Wiederverbinden neu.
            return
        if self._ist_kopie(msg.topic, msg.payload, retained, _uhr(), msg.qos):
            self._ack(msg.mid, msg.qos)
            return
        try:
            self._loop.call_soon_threadsafe(
                self._enqueue, msg.topic, msg.payload, retained, msg.mid, msg.qos
            )
        except RuntimeError:
            pass

    def _ack(self, mid: int, qos: int) -> None:
        if qos == 0 or self._client is None:
            return
        try:
            self._client.ack(mid, qos)
        except Exception as exc:  # pragma: no cover - Verbindung weg, Broker liefert neu
            log.warning("mqtt.subscriber.ack_failed", mid=mid, error=str(exc))

    def _enqueue(
        self, topic: str, payload: bytes, retained: bool, mid: int = 0, qos: int = 0
    ) -> None:
        assert self._queue is not None
        try:
            self._queue.put_nowait((topic, payload, retained, mid, qos))
        except asyncio.QueueFull:
            log.warning("mqtt.subscriber.queue_full", topic=topic, qos=qos)
            self._ack(mid, qos)

    # async worker ---------------------------------------------------

    async def _run_worker(self) -> None:
        assert self._queue is not None
        while True:
            topic, payload_raw, retained, mid, qos = await self._queue.get()
            await self._verarbeiten(topic, payload_raw, retained, qos)
            # Erst nach der Verarbeitung: ein Abbruch davor (Neustart, Absturz,
            # auch waehrend einer Wiederholung) laesst die Nachricht beim
            # Broker, der sie neu zustellt.
            self._ack(mid, qos)

    async def _verarbeiten(
        self, topic: str, payload_raw: bytes, retained: bool, qos: int
    ) -> None:
        wartezeiten = WIEDERHOLEN_NACH_S if qos > 0 else ()
        offen: list[_Subscription] | None = None
        versuch = 0
        while True:
            try:
                offen = await self._dispatch(topic, payload_raw, retained, nur=offen)
            except Exception as exc:  # pragma: no cover - Fehler ausserhalb der Handler
                log.exception("mqtt.subscriber.dispatch_error", error=str(exc))
                offen = offen or list(self._subs)
            if not offen or versuch >= len(wartezeiten):
                break
            await asyncio.sleep(wartezeiten[versuch])
            versuch += 1
            log.info("mqtt.subscriber.retry", topic=topic, versuch=versuch,
                     patterns=[s.pattern for s in offen])
        if offen and qos > 0:
            eintrag = {
                "topic": topic,
                "patterns": [s.pattern for s in offen],
                "versuche": versuch + 1,
                "bytes": len(payload_raw),
                "zeit": time.time(),
            }
            self.tote_nachrichten.append(eintrag)
            log.error("mqtt.subscriber.dead_letter", **eintrag)

    async def _dispatch(
        self,
        topic: str,
        payload_raw: bytes,
        retained: bool,
        nur: list[_Subscription] | None = None,
    ) -> list[_Subscription]:
        """Gibt die Nachricht an die passenden Handler, liefert die gescheiterten.

        `nur` beschraenkt auf diese Abos (Wiederholung): ein Handler, der schon
        durchlief, laeuft nicht ein zweites Mal.
        """
        gescheitert: list[_Subscription] = []
        payload: dict[str, Any]
        try:
            decoded = payload_raw.decode("utf-8")
            parsed = json.loads(decoded) if decoded else {}
            payload = parsed if isinstance(parsed, dict) else {"_value": parsed}
        except (UnicodeDecodeError, json.JSONDecodeError):
            payload = {"_raw": payload_raw}

        meta = {"retained": retained}
        for sub in self._subs if nur is None else nur:
            if retained and not sub.include_retained:
                continue
            if not mqtt.topic_matches_sub(sub.pattern, topic):
                continue
            try:
                await sub.handler(topic, payload, meta)
            except Exception as exc:
                log.exception(
                    "mqtt.subscriber.handler_error",
                    pattern=sub.pattern,
                    topic=topic,
                    error=str(exc),
                )
                gescheitert.append(sub)
        return gescheitert


subscriber = MqttSubscriber()
