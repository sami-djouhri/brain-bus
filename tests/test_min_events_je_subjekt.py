"""min_events zaehlt je Subjekt, wenn die Regel einen Subjekt-Schluessel traegt.

Vorher zaehlte das Fenster alle Ereignisse der Regel: vier Dienste mit je einem
unhealthy loesten service-flapping fuer den vierten aus, samt Neustart-Vorschlag.
"""

from app.rules import Rule, RuleEngine

TOPIC = "homelab/+/service/unhealthy"


def _flapping(key_fields: list[str]) -> Rule:
    return Rule(
        id="service-flapping",
        topic_pattern=TOPIC,
        min_events=4,
        window_seconds=900,
        triage={"hint": "x"},
        ntfy={"priority": "high", "topic": "host-critical"},
        suggest_topic="homelab/brain/suggestion/incident",
        cooldown_seconds=3600,
        cooldown_key_fields=key_fields,
    )


def _melden(engine: RuleEngine, service: str):
    return engine.on_event(
        f"homelab/host/service/unhealthy",
        {"host": "host", "service": service},
        retained=False,
    )


def test_vier_verschiedene_dienste_loesen_nicht_aus():
    engine = RuleEngine([_flapping(["host", "service"])])
    for name in ("a", "b", "c", "d"):
        assert _melden(engine, name) == []


def test_viermal_derselbe_dienst_loest_aus():
    engine = RuleEngine([_flapping(["host", "service"])])
    for _ in range(3):
        assert _melden(engine, "a") == []
    _melden(engine, "b")
    assert [r.id for r in _melden(engine, "a")] == ["service-flapping"]


def test_ohne_schluessel_zaehlt_weiter_die_ganze_regel():
    engine = RuleEngine([_flapping([])])
    for name in ("a", "b", "c"):
        assert _melden(engine, name) == []
    assert [r.id for r in _melden(engine, "d")] == ["service-flapping"]
