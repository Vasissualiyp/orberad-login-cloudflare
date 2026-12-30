"""Who signed in at Access lately, so that the owner can list their own identity."""

from __future__ import annotations

import shlex
from collections.abc import Mapping
from typing import Any

from agentctl_core.auth import clean_name
from agentctl_core.kernel import log
from agentctl_core.kernel.clock import Clock, SystemClock, iso, parse
from agentctl_core.kernel.store import JsonStore

MAX_ROWS = 10
QUIET_S = 60.0


class Seen:
    def __init__(self, store: JsonStore, *, clock: Clock | None = None) -> None:
        self._store = store
        self._clock = clock or SystemClock()

    def note(self, subject: str, label: str, client: str) -> None:
        """Never raises: a list that cannot be written must not stop a sign-in."""
        now = self._clock.now()
        row = {
            "subject": subject,
            "label": clean_name(label),
            "at": iso(now),
            "client": clean_name(client, 64),
        }

        def add(data: dict[str, Any]) -> dict[str, Any] | None:
            items = data.get("items", [])
            old = next((r for r in items if r["subject"] == subject), None)
            if old and 0 <= now - parse(old["at"]) < QUIET_S:
                return None
            rest = [r for r in items if r["subject"] != subject]
            return {**data, "items": [row, *rest][:MAX_ROWS]}

        try:
            self._store.update(add)
        except Exception as error:
            log.get("login-cloudflare").warning("seen list not written: %s", type(error).__name__)

    def rows(self) -> list[dict[str, str]]:
        """Newest first."""
        return self._store.read().get("items", [])


def add_command(provider: str, row: Mapping[str, str]) -> str:
    command = f"actl web login add identity {provider} {shlex.quote(row['subject'])}"
    return command + (f" --label {shlex.quote(row['label'])}" if row["label"] else "")
