"""
Pipeline für brain-bus.

Rule-Match → Suggestion auf MQTT (sofort) → Async Reasoning-Task → Reasoning auf MQTT.

Reasoning blockiert nichts; falls der Primärpfad (Qwen via memory-gateway) down ist,
wacht wake.sh auf node1 den Container auf, sonst Fallback zu Gemma-4B lokal.
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from typing import Any

from app import actions, db, decide, diagnose, stufen, tool_runner, verlauf
from app.llm_client import LLMClient
from app.logging_config import get_logger
from app.mqtt import publisher
from app.notify import IrcClient, NtfyClient
from app.registry import resolve_services
from app.rules import Event, Rule, rueckfall_annotation

log = get_logger(__name__)


def _safe_resolve_services(topic: str, payload: dict[str, Any]) -> list[Any]:
    try:
        return resolve_services(topic, payload)
    except Exception as exc:
        log.warning("registry.resolve_failed", topic=topic, error=str(exc))
        return []


def _priority_rank(value: str) -> int:
    normalized = str(value or "").strip().lower()
    if normalized in {"critical", "crit"}:
        return 4
    if normalized == "high":
        return 3
    if normalized in {"medium", "med", "normal"}:
        return 2
    if normalized == "low":
        return 1
    return 0


def _event_priority(rule: Rule, event: Event | None = None) -> str | None:
    """Eskalation aus dem AUSLOESENDEN Ereignis. Mit events[-1] bestimmte ein
    spaeter eingetroffenes Ereignis eines anderen Subjekts Prioritaet und damit,
    ob eine Meldung ohne ntfy.topic ueberhaupt zugestellt wird."""
    latest = event or (rule.events[-1] if rule.events else None)
    if latest is None:
        return None
    impacted = _safe_resolve_services(latest.topic, latest.payload or {})
    if any(service.criticality == "high" for service in impacted):
        return "critical"
    if latest.topic.endswith("/service/unhealthy"):
        return "high"
    if latest.topic.endswith("/service/degraded"):
        return "medium"
    return None


def _contextualize_payload(topic: str, payload: dict[str, Any]) -> dict[str, Any]:
    enriched = dict(payload or {})
    parts = topic.split("/")
    if len(parts) >= 2 and parts[0] == "homelab" and not enriched.get("service"):
        enriched["service"] = parts[1]
    enriched.setdefault("topic", topic)
    impacted = _safe_resolve_services(topic, enriched)
    if impacted and not enriched.get("affected_services"):
        enriched["affected_services"] = [service.id for service in impacted]
    return enriched


# Auffangregel: Kanal aus der Annotation `kanal`, sonst aus `severity`.
# Prioritaet je Kanal wie in scripts/kanaele-zuordnen.py: critical weckt (und
# geht nach Discord), warn leise, info stumm und ohne KI-Deutung.
_KANAL_AUS_SEVERITY = {"critical": "critical", "warning": "warn", "info": "info"}
_KANAL = {
    "critical": ("host-critical", "high"),
    "warn": ("host-warn", "normal"),
    "info": ("host-info", "low"),
}


def _rueckfall_kanal(payload: dict[str, Any]) -> str | None:
    kanal = rueckfall_annotation(payload, "kanal").lower()
    if kanal in _KANAL:
        return kanal
    if kanal:
        log.warning("rueckfall.kanal_unbekannt", kanal=kanal)
    severity = str((payload or {}).get("severity") or "").lower()
    return _KANAL_AUS_SEVERITY.get(severity)


def _meldename(rule: Rule, event: Event | None = None) -> str:
    """Name in Titel und IRC: die Regel-ID, bei der Auffangregel der Alarmname."""
    if rule.rueckfall and event is not None:
        labels = (event.payload or {}).get("labels") or {}
        name = labels.get("alertname") if isinstance(labels, dict) else None
        if not name:
            # homelab/alerts/<Name>/fired
            teile = event.topic.split("/")
            name = teile[2] if len(teile) > 2 else ""
        if name:
            return str(name)
    return rule.id


TARDIS_ALARM_URL = os.environ.get("TARDIS_ALARM_URL", "tardis://alarm/")

# Eine stummgeschaltete Meldungsart geht hierher statt auf ihren Kanal. Kein
# Geraet abonniert das Topic, die Meldungszentrale der App liest es trotzdem:
# stumm heisst "nicht am Telefon", nicht "verloren".
STUMM_TOPIC = "host-stumm"


def _stumm_bis(art: str) -> int | None:
    """Bis wann `art` stumm ist; None auch, wenn die DB nicht lesbar ist (dann
    lieber melden als verschlucken)."""
    try:
        return db.stumm_bis(art, int(time.time()))
    except Exception as exc:
        log.warning("brain.stumm.unlesbar", error=str(exc))
        return None


def _kurz_id(event: Event | None) -> str:
    """Kurze Alarm-ID aus dem alerts-Dienst (z.B. `A-7K2Q`), leer bei allem anderen.

    Wird hier nur durchgereicht, nie nachgerechnet: Tardis-Web und Tardis-App
    zeigen denselben Wert aus derselben Quelle (ZIELBILD 99 (5)).
    """
    if event is None:
        return ""
    wert = (event.payload or {}).get("kurz_id")
    return str(wert) if isinstance(wert, str) and wert else ""


def _effective_ntfy(rule: Rule, event: Event | None = None) -> dict[str, Any]:
    ntfy = dict(rule.ntfy or {})
    event = event or (rule.events[-1] if rule.events else None)
    if rule.rueckfall:
        kanal = _rueckfall_kanal(event.payload or {}) if event else None
        if kanal:
            ntfy["topic"], ntfy["priority"] = _KANAL[kanal]
    escalated_priority = _event_priority(rule, event)
    if escalated_priority and _priority_rank(escalated_priority) > _priority_rank(ntfy.get("priority", "")):
        ntfy["priority"] = escalated_priority
    # Stufe (config/stufen.yaml): nur "jetzt" geht ans Telefon. heute und
    # pflege landen wie eine stummgeschaltete Art auf host-stumm, also in der
    # Meldungszentrale, und bekommen damit auch keine KI-Deutung (low).
    if ntfy.get("topic") in stufen.GEREGELTE_KANAELE:
        stufe = stufen.stufe_fuer(rule.id, ntfy["topic"], event.topic if event else "",
                                  (event.payload or {}) if event else {})
        if stufe != "jetzt":
            ntfy["topic"], ntfy["priority"] = STUMM_TOPIC, "low"
            ntfy["stufe"] = stufe
    return ntfy


def _render_hint(rule: Rule, trigger_event: Event | None = None) -> str:
    """Setzt die {{ event.payload.* }}-Platzhalter des Hints gegen das letzte Event.

    Ohne diesen Schritt geht der Hint woertlich raus: bis 2026-08-23 stand in jeder
    Push-Nachricht '{{ event.payload.unit }}' statt der Unit. Betroffen waren genau
    die faktenreichen Regeln (mem-highwater, systemd-unit-failed, loki-security-alert,
    image-cve-alert ...), also die, bei denen Host/Container/Unit die Meldung erst
    handlungsfaehig machen. Der Renderer war da (tool_runner), nur nicht verdrahtet.

    Nebenwirkung, die genauso zaehlt: das LLM bekommt den Hint als Kontext. Ohne
    Werte hat es sie erfunden ('Der Service node1 ist fehlgeschlagen'), node1 ist
    ein Host, keine Unit; vgl. interne Notiz).
    """
    return _render_triage_feld(rule, "hint", trigger_event)


def _render_triage_feld(rule: Rule, feld: str, trigger_event: Event | None = None) -> str:
    """Rendert ein Textfeld aus `triage` (hint, erster_schritt) wie oben beschrieben."""
    if rule.rueckfall:
        return _rueckfall_text(rule, feld, trigger_event)
    hint = rule.triage.get(feld, "") or ""
    if not hint or "{{" not in hint:
        return hint
    # Gegen das AUSLOESENDE Ereignis rendern, nicht gegen das zuletzt
    # eingetroffene. Zwischen Ausloesen und Zustellen liegt der LLM-Aufruf; melden
    # mehrere Subjekte gleichzeitig, ist events[-1] dann ein anderes Subjekt und die
    # Meldung nennt den falschen Namen (Beleg an trigger_event in rules.py).
    # Das Ereignis wird als WERT durchgereicht, nicht ueber rule.trigger_event
    # gelesen: bei mehreren Feuerungen derselben Regel ueberschreibt die zweite das
    # Feld, bevor die erste Meldung gerendert ist. Genau der Tapo-Fall.
    # Rueckfall auf events[-1] nur, wenn kein Ereignis mitgegeben wurde.
    event = trigger_event or (rule.events[-1] if rule.events else None)
    payload = _contextualize_payload(event.topic, event.payload or {}) if event else {}
    try:
        return tool_runner._render(hint, {"event": {"payload": payload}})  # noqa: SLF001
    except Exception as exc:
        # Ein kaputter Platzhalter darf die Meldung nicht verschlucken,
        # lieber der Rohtext als gar kein Alarm.
        log.warning("hint.render_failed", rule_id=rule.id, feld=feld, error=str(exc))
        return hint


def _rueckfall_text(rule: Rule, feld: str, trigger_event: Event | None) -> str:
    """Texte der Auffangregel stehen in der Prometheus-Regel, eine Quelle je Alarm.

    Prometheus hat die Vorlagen ({{ $labels.host }}) beim Ausliefern schon
    eingesetzt, hier wird nur noch gewaehlt: Hinweis aus `hinweis`, sonst
    `description`, sonst `summary`; erster Schritt nur aus `erster_schritt`.
    """
    event = trigger_event or (rule.events[-1] if rule.events else None)
    if event is None:
        return ""
    payload = event.payload or {}
    if feld == "erster_schritt":
        return rueckfall_annotation(payload, "erster_schritt")
    if feld == "hint":
        for name in ("hinweis", "description", "summary"):
            text = rueckfall_annotation(payload, name)
            if text:
                return text
        return str(payload.get("summary") or "")
    return ""


_NTFY_PRIORITY = {"critical": "5", "high": "4", "normal": "3", "medium": "3", "low": "2"}

_RUECKFALL_MIN_RANK = _priority_rank("high")


def _build_suggestion(rule: Rule) -> dict[str, Any]:
    latest_topics = [e.topic for e in rule.events[-5:]]
    payloads = [e.payload for e in rule.events[-5:]]
    latest_event = rule.events[-1] if rule.events else None
    impacted = _safe_resolve_services(latest_event.topic, latest_event.payload or {}) if latest_event else []
    trigger = rule.trigger_event or latest_event
    ntfy = _effective_ntfy(rule, trigger)
    return {
        "rule_id": rule.id,
        "alarm": _meldename(rule, trigger),
        "hint": _render_hint(rule, trigger) if rule.rueckfall else rule.triage.get("hint", ""),
        "memory_tags": rule.triage.get("memory_tags", []),
        "events_in_window": len(rule.events),
        "sample_topics": latest_topics,
        "sample_payloads": payloads,
        "fingerprint": rule.fingerprint(),
        "source": "rule-match",
        "confidence": "rule-only",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "ntfy": ntfy,
        "impacted_services": [service.as_dict() for service in impacted],
    }


def _mqtt_publish_raw(topic: str, payload: dict[str, Any]) -> None:
    if publisher._client is None:  # noqa: SLF001
        publisher.connect()
    assert publisher._client is not None
    result = publisher._client.publish(topic, json.dumps(payload, default=str), qos=0, retain=False)
    log.debug("mqtt.publish.raw", topic=topic, rc=str(result.rc))


def publish_suggestion(rule: Rule) -> None:
    suggestion = _build_suggestion(rule)
    _mqtt_publish_raw(rule.suggest_topic, suggestion)
    log.info(
        "brain.suggestion.published",
        rule_id=rule.id,
        topic=rule.suggest_topic,
        events=len(rule.events),
    )


def _build_reasoning_prompt(rule: Rule, trigger_event: Event | None = None) -> tuple[str, str]:
    system = "Antwort auf Deutsch mit genau 2 sehr kurzen Saetzen. Nur Ursache und naechster Check."
    # Auch der Prompt bekommt das ausloesende Ereignis: sonst deutet das Modell ein
    # fremdes Subjekt und die "Einschaetzung (KI)" widerspricht der Messung darueber.
    event = trigger_event or rule.events[-1]
    payload = _contextualize_payload(event.topic, event.payload or {})
    impacted = _safe_resolve_services(event.topic, payload)
    user_parts = [
        f"regel {_meldename(rule, event)}",
    ]
    if payload.get("service"):
        user_parts.append(f"service {payload['service']}")
    if payload.get("host"):
        user_parts.append(f"host {payload['host']}")
    if payload.get("status"):
        user_parts.append(f"status {payload['status']}")
    if payload.get("summary"):
        summary = str(payload["summary"]).replace(".", " ").replace("\n", " ")[:48].strip()
        user_parts.append(f"summary {summary}")
    if impacted:
        names = ", ".join(f"{service.id}:{service.criticality}" for service in impacted[:3])
        user_parts.append(f"impact {names}")
    user = " ".join(user_parts)
    return system, user


async def run_reasoning(
    rule: Rule,
    fingerprint: str,
    llm: LLMClient,
    ntfy: NtfyClient | None = None,
    irc: IrcClient | None = None,
    trigger_event: Event | None = None,
    unterdrueckt: int | None = None,
) -> None:
    """Async-Enrichment: Diagnose → Reasoning → Decide → Action-Dispatch.

    `unterdrueckt` ist der Stand von `rule.suppressed_at_last_fire` beim
    Ausloesen, als Wert mitgegeben: feuert waehrenddessen ein anderes Subjekt,
    ueberschreibt es das Feld, und die Meldung nennte dessen Zahl.

    `trigger_event` ist das Ereignis, das diese Meldung ausgeloest hat. Es wird
    mitgegeben statt hier aus rule.events gelesen: zwischen Ausloesen und diesem
    Aufruf liegt der LLM-Aufruf, und bei mehreren Subjekten zeigt events[-1] dann
    auf ein fremdes (siehe trigger_event in rules.py).
    """
    event = trigger_event or (rule.events[-1] if rule.events else None)
    last_event_payload = _contextualize_payload(event.topic, event.payload or {}) if event else {}
    if unterdrueckt is None:
        unterdrueckt = rule.suppressed_at_last_fire

    # Stufe 8b: Diagnose-Kaskade (parallel risk:low Tools).
    diag_results = await diagnose.run_for_rule(
        rule.diagnose, last_event_payload
    )
    diag_block = diagnose.to_prompt_block(diag_results)
    verlauf_zeile = await verlauf.fuer_ereignis(event.topic, event.payload or {}) if event else ""

    if rule.triage.get("ohne_deutung") or _priority_rank(
        _effective_ntfy(rule, event).get("priority", "")
    ) <= _priority_rank("low"):
        result: dict[str, Any] = {"text": "", "source": "uebersprungen", "elapsed_ms": 0}
    else:
        system, user = _build_reasoning_prompt(rule, event)
        if diag_block:
            user = user + " " + diag_block.replace("\n", " ")
        result = await llm.reason(
            system,
            user,
            max_tokens=64,
            fallback_timeout=60.0,
            direct_timeout=60.0,
            primary_timeout=90.0,
        )
    reasoning_text = result.get("text") or ""
    payload = {
        "rule_id": rule.id,
        "fingerprint": fingerprint,
        "text": reasoning_text,
        "source": result.get("source"),
        "elapsed_ms": result.get("elapsed_ms"),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    topic = f"homelab/brain/reasoning/{rule.id}"
    _mqtt_publish_raw(topic, payload)
    log.info(
        "brain.reasoning.published",
        rule_id=rule.id,
        source=result.get("source"),
        elapsed_ms=result.get("elapsed_ms"),
        text_len=len(reasoning_text),
    )

    # Zustellung: ntfy traegt alles mit gesetztem Topic (die drei Kanaele
    # host-critical/-warn/-info trennen die Dringlichkeit). Ab high ohne Topic
    # geht die Meldung auf den Vorgabe-Kanal, damit ein echter Ausfall einer
    # Regel ohne Topic nicht still verloren geht.
    effective = _effective_ntfy(rule, event)
    priority = effective.get("priority", "")
    rank = _priority_rank(priority)
    topic = effective.get("topic")
    if (topic or rank >= _RUECKFALL_MIN_RANK) and _stumm_bis(_meldename(rule, event)):
        topic, priority = STUMM_TOPIC, "low"
    if (topic or rank >= _RUECKFALL_MIN_RANK) and ntfy is not None:
        hint = _render_hint(rule, event)
        kid = _kurz_id(event)
        title = f"Homelab {kid}: {_meldename(rule, event)}" if kid else f"Homelab: {_meldename(rule, event)}"
        # Der erste Schritt steht vor der Erklaerung: nachts auf dem Handy soll
        # der Befehl ohne Scrollen sichtbar sein, die Hints sind im Median ~450
        # Zeichen lang. Pflicht fuer host-critical, geprueft von
        # docker/monitoring/handlungstexte-pruefen.py.
        erster_schritt = _render_triage_feld(rule, "erster_schritt", event)
        body_parts = [f"Erster Schritt: {erster_schritt}"] if erster_schritt else []
        if hint:
            body_parts.append(hint)
        if verlauf_zeile:
            body_parts.append("\n" + verlauf_zeile)
        if reasoning_text:
            body_parts.append("\nEinschaetzung (KI): " + reasoning_text)
        meta = f"Events: {len(rule.events)}, Quelle: {result.get('source')}"
        if unterdrueckt:
            # Der Cooldown verschluckt Wiederholungen, aber nicht spurlos.
            # Ohne diese Zeile sieht eine gedaempfte Dauerstoerung aus wie ein Einzelfall.
            meta += f", +{unterdrueckt} gleichartige unterdrueckt"
        body_parts.append(f"\n_{meta}_")
        message = "\n".join(p for p in body_parts if p).strip()
        if ntfy is not None:
            await ntfy.publish(
                title=title,
                message=message[:4000],
                topic=topic or None,
                priority=priority,
                # Ein Alarm mit Kurzkennung oeffnet Tardis; sonst darf die Regel
                # selbst ein Ziel nennen (ntfy.click), etwa die Fitness-App bei
                # der Trainingserinnerung.
                click=(f"{TARDIS_ALARM_URL}{kid}" if kid and TARDIS_ALARM_URL
                       else str(effective.get("click") or "")),
            )

    # IRC bekommt ALLES, auch das, was weder ein Topic hat noch die Discord-Schwelle
    # reisst. Das ist der Punkt des Kanals: er draengelt nicht, also kostet
    # Vollstaendigkeit dort nichts. Was hier fehlt, fehlt spaeter beim Nachlesen.
    # Eine Zeile statt eines Blocks, weil IRC zeilenweise gelesen wird.
    if irc is not None:
        hinweis = _render_hint(rule, event) or _meldename(rule, event)
        kid = _kurz_id(event)
        zeile = f"{kid + ' ' if kid else ''}{_meldename(rule, event)}: {hinweis}"
        erster_schritt = _render_triage_feld(rule, "erster_schritt", event)
        if erster_schritt:
            zeile += f" | Erster Schritt: {erster_schritt}"
        if reasoning_text:
            zeile += f" | Einschaetzung (KI): {reasoning_text}"
        if unterdrueckt:
            zeile += f" | +{unterdrueckt} gleichartige unterdrueckt"
        await irc.melde(text=zeile, dringlichkeit=priority or "info")

    # Stufe 8b: Decide-Gate nur wenn Action risk:med/high ODER Diagnose-Daten
    # vorliegen. Reine risk:low Auto-Actions ohne Diagnose laufen weiter
    # gate-frei (= 8a Verhalten, kein LLM-Aufwand für triviale Rules).
    # failure_class-Branch (Backup): transiente Fehler 1x automatisch retrien
    # (risk->low, kein Button), echte Fehler ueber den Confirm-Button mit
    # Diagnose. Attempt-Cap verhindert Auto-Retry-Endlosschleifen.
    effective_action = rule.action
    auto_transient = False
    if rule.action and rule.action.get("tool") == "backup.retry_service":
        fclass = str(last_event_payload.get("failure_class") or "").lower()
        service_key = str(
            last_event_payload.get("service_db_id")
            or last_event_payload.get("service_id")
            or ""
        )
        if fclass == "transient" and not actions.recent_auto_retry(
            tool="backup.retry_service", service_key=service_key, within_s=1800
        ):
            effective_action = {**rule.action, "risk": "low"}
            auto_transient = True
            log.info(
                "backup.transient_auto_retry",
                rule_id=rule.id,
                service=service_key,
            )

    decision: dict[str, Any] | None = None
    if effective_action and not auto_transient:
        action_risk = str(effective_action.get("risk", "")).lower()
        if action_risk in ("medium", "med", "high") or rule.diagnose:
            decision = await decide.judge(
                llm=llm,
                rule_id=rule.id,
                rule_hint=rule.triage.get("hint", ""),
                proposed_action=effective_action,
                event_payload=last_event_payload,
                diagnose_block=diag_block,
            )

    dispatch_result = await actions.dispatch(
        rule_id=rule.id,
        fingerprint=fingerprint,
        action_spec=effective_action,
        event_payload=last_event_payload,
        decision=decision,
    )
    log.info("action.dispatched", rule_id=rule.id, **dispatch_result)
