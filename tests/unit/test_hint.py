from __future__ import annotations

import hashlib
import re

from orberad_login_cloudflare.provider import NO_AGENT, browser_kind, hint

FIREFOX = "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0"
CHROME = "Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0 Safari/537.36"


def test_update_keeps_hint():
    assert hint("alice", FIREFOX) == hint("alice", FIREFOX.replace("120.0", "121.0.1"))


def test_system_update_keeps_hint():
    phone = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1_2 like Mac OS X) Mobile"
    assert hint("alice", phone) == hint("alice", phone.replace("17_1_2", "17_2"))


def test_other_browser_other_hint():
    assert hint("alice", FIREFOX) != hint("alice", CHROME)


def test_other_user_other_hint():
    assert hint("alice", FIREFOX) != hint("bob", FIREFOX)


def test_empty_agent_has_its_own_value():
    assert browser_kind("") == NO_AGENT
    assert browser_kind("1.2.3") == NO_AGENT  # intended: nothing but a version says nothing
    assert hint("alice", "") != hint("alice", "x")


def test_hint_shape():
    assert re.fullmatch(r"[0-9a-f]{32}", hint("alice", FIREFOX))
    data = "\x00".join(("v1", "login-cloudflare", "alice", "Firefox/"))
    assert hint("alice", "Firefox/1.0") == hashlib.sha256(data.encode()).hexdigest()[:32]
