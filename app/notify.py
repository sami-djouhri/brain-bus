"""
Push-Clients für brain-bus.

ntfy ist seit 2026-11-20 der einzige Push-Weg. Der frühere NotifyClient
(POST an host-junior /notify, Discord) ist mit der Ablösung von Junior
entfallen. Alle Clients sind fail-silent, ein Versandfehler blockiert nichts.
"""

from __future__ import annotations

import base64
from pathlib import Path

import httpx

from app.logging_config import get_logger

log = get_logger(__name__)


# Antippen am Telefon oeffnet die Tardis-App (tardis://-Links faengt sie ab).
# Ohne eigenes Ziel landet man in der Meldungszentrale.
KLICK_VORGABE = "tardis://meldungen"


def titel_kopf(title: str) -> str:
    """Titel als Kopfzeile: ASCII bleibt, sonst RFC-2047-Wort, das ntfy aufloest.
    Bis 2026-11-27 ersetzte `encode("ascii", "replace")` Umlaute und Emoji
    durch Fragezeichen."""
    title = title[:200]
    if title.isascii():
        return title
    return "=?UTF-8?B?" + base64.b64encode(title.encode("utf-8")).decode() + "?="


class NtfyClient:
    """Push an den host-ntfy (notify-net), drei Kanaele nach Dringlichkeit.
    Fail-silent: ein ntfy-Fehler darf die Pipeline nie blockieren."""

    _PRIORITY_MAP = {
        "critical": "5",
        "crit": "5",
        "high": "4",
        "normal": "3",
        "medium": "3",
        "med": "3",
        "low": "2",
    }

    def __init__(
        self,
        base_url: str,
        token_file: str | None = None,
        default_topic: str = "host-critical",
        enabled: bool = True,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token_file = token_file or "/run/secrets/ntfy_token"
        self.default_topic = default_topic
        self.enabled = enabled and bool(self.base_url)

    def _token(self) -> str:
        try:
            return Path(self.token_file).read_text(encoding="utf-8").strip()
        except Exception:
            return ""

    async def publish(
        self, *, title: str, message: str, topic: str | None = None, priority: str = "",
        click: str = "",
    ) -> None:
        if not self.enabled:
            return
        target = topic or self.default_topic
        try:
            headers = {"X-Title": titel_kopf(title), "X-Click": click or KLICK_VORGABE}
            token = self._token()
            if token:
                headers["Authorization"] = f"Bearer {token}"
            prio = self._PRIORITY_MAP.get(priority)
            if prio:
                headers["X-Priority"] = prio
            async with httpx.AsyncClient(timeout=httpx.Timeout(5.0, connect=2.0)) as c:
                resp = await c.post(
                    f"{self.base_url}/{target}",
                    content=message.encode("utf-8"),
                    headers=headers,
                )
                # Wie oben: ohne diese Unterscheidung sieht ein fehlendes
                # Topic-Recht (403) im Log genauso aus wie eine zugestellte
                # Meldung, und der Kanal traegt still nie etwas.
                if resp.is_success:
                    log.info(
                        "ntfy.sent", status=resp.status_code, topic=target, title=title[:60]
                    )
                else:
                    log.warning(
                        "ntfy.rejected", status=resp.status_code, topic=target, title=title[:60]
                    )
        except Exception as exc:
            log.warning("ntfy.failed", error=str(exc), topic=target, title=title[:60])

