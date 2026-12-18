"""
Tells you when capture stops: without packets SentinelAI can't detect
anything, and nothing else would say so.

Each pass looks at how long ago the newest packet reached the stream. Once
capture has been seen working, a gap of `capture_silent_minutes` sends one
"Capture stopped" notification, and packets arriving again send "Capture is
back". An install where capture has never run (the demo alone, say) is left
alone.

What it knows lives in Redis, so restarting the notifier neither forgets an
outage nor reports it twice. It can only report while the notifier itself is
running: if the whole stack is down, so is this.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
from typing import Any, Callable

from . import messages
from .config import Settings

log = logging.getLogger(__name__)

STREAM_NAME = "packet_stream"
STATE_KEY = "sentinel:notifier:capture"
# Packets newer than this mean capture is working again.
LIVE_SECONDS = 60


def packet_age(r, now: float) -> float | None:
    """Seconds since the newest packet reached the stream, or None if it has none."""
    last = r.xrevrange(STREAM_NAME, count=1)
    if not last:
        return None
    entry_id = last[0][0]
    if isinstance(entry_id, bytes):
        entry_id = entry_id.decode()
    return max(0.0, now - int(entry_id.split("-", 1)[0]) / 1000)


class CaptureWatch:
    """
    `queue(message)` queues a notification; it's only called when
    notifications are on and quiet hours don't hold the message back.
    """

    def __init__(self, r) -> None:
        self.r = r

    def _load(self) -> dict[str, Any]:
        raw = self.r.get(STATE_KEY)
        state = {"seen_live": False, "down_since": None, "told_down": False}
        if raw:
            state.update(json.loads(raw))
        return state

    def _save(self, state: dict[str, Any]) -> None:
        self.r.set(STATE_KEY, json.dumps(state))

    def check(
        self,
        now: dt.datetime,
        age: float | None,
        settings: Settings,
        quiet_now: bool,
        queue: Callable[[messages.Message], None],
    ) -> None:
        limit = settings.capture_silent_minutes * 60
        if limit <= 0:
            return
        state = self._load()
        before = dict(state)
        can_send = settings.enabled and bool(settings.channels)

        if age is not None and age <= LIVE_SECONDS:
            if state["down_since"] is not None:
                if state["told_down"]:
                    if not can_send or quiet_now:
                        return  # say it's back when that can be said, before anything else
                    down_for = now.timestamp() - state["down_since"]
                    queue(messages.capture_back(down_for, settings.dashboard_url))
                    log.info("capture is back after %.0f minutes", down_for / 60)
                state["down_since"] = None
                state["told_down"] = False
            state["seen_live"] = True
        elif state["seen_live"] and (age is None or age >= limit):
            if state["down_since"] is None:
                # When the last packet arrived, not when this noticed.
                state["down_since"] = now.timestamp() - (age if age is not None else limit)
                log.warning("no packets for %.0f minutes: capture looks stopped", (age or limit) / 60)
            let_through = settings.quiet is not None and settings.quiet.let_high_through
            if not state["told_down"] and can_send and (not quiet_now or let_through):
                last_seen = dt.datetime.fromtimestamp(state["down_since"], dt.timezone.utc)
                queue(messages.capture_stopped(last_seen, settings.dashboard_url, settings.zone))
                state["told_down"] = True

        if state != before:
            self._save(state)
