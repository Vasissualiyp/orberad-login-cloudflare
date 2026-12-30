"""Core's network guard, for child processes too, with a record of what it refused.

Importing this module installs the guard, so naming CONTRIBUTOR in ACTL_CONTRIB puts it into
a server or command process before any request. HANGING also makes the name lookup of
Cloudflare hang there.
"""

from __future__ import annotations

import socket
import time
from typing import Any

from agentctl_core.testing import isolation

BLOCKED: list[str] = []
HANG_S = 30.0


def install() -> None:
    allowed = isolation._loopback
    if not getattr(allowed, "records", False):

        def recording(host: object) -> bool:
            if allowed(host):
                return True
            BLOCKED.append(str(host))
            return False

        recording.records = True
        isolation._loopback = recording  # every guard of core asks it
    socket.socket.connect = isolation._guard_connect
    socket.socket.connect_ex = isolation._guard_connect_ex
    socket.socket.sendto = isolation._guard_sendto
    socket.getaddrinfo = isolation._guard_getaddrinfo


class _Guard:
    id = owner = "test-netguard"
    requires: tuple[str, ...] = ()
    optional: tuple[str, ...] = ()

    def register(self, api: Any) -> None:
        pass


class _Hanging(_Guard):
    id = owner = "test-hanging"  # an id of its own, or the base drops it as a duplicate

    def register(self, api: Any) -> None:
        guarded = socket.getaddrinfo

        def lookup(host: Any, *args: Any, **kwargs: Any) -> Any:
            if str(host).endswith("cloudflareaccess.com"):
                time.sleep(HANG_S)
            return guarded(host, *args, **kwargs)

        socket.getaddrinfo = lookup


CONTRIBUTOR = _Guard()
HANGING = _Hanging()
install()
