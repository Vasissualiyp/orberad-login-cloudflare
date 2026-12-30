from __future__ import annotations

import logging

import pytest
from agentctl_core.kernel.clock import FakeClock
from agentctl_core.kernel.store import JsonStore

from actl_login_cloudflare.seen import Seen, add_command


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def seen(tmp_path, clock):
    return Seen(JsonStore(tmp_path / "seen.json"), clock=clock)


def subjects(seen):
    return [row["subject"] for row in seen.rows()]


def test_newest_first_and_capped(seen, clock):
    for number in range(12):
        seen.note(f"user{number}", "", "192.0.2.7")
        clock.advance(1)
    assert subjects(seen) == [f"user{number}" for number in range(11, 1, -1)]
    seen.note("user5", "", "192.0.2.7")
    clock.advance(61)
    seen.note("user4", "", "192.0.2.7")
    assert subjects(seen)[:2] == ["user4", "user11"]
    assert len(subjects(seen)) == len(set(subjects(seen))) == 10


def test_quiet_minute(seen, clock):
    seen.note("alice", "first", "192.0.2.7")
    clock.advance(59)
    seen.note("alice", "second", "192.0.2.8")
    assert seen.rows()[0]["label"] == "first"
    clock.advance(2)
    seen.note("alice", "third", "192.0.2.8")
    assert [(row["label"], row["client"]) for row in seen.rows()] == [("third", "192.0.2.8")]
    clock.advance(-3600)  # a clock set back does not freeze the list
    seen.note("alice", "fourth", "192.0.2.8")
    assert seen.rows()[0]["label"] == "fourth"


def test_labels_cleaned(seen):
    seen.note("alice", "a\x1b[31m\nb" + "c" * 100, "192.0.2.7\n" + "9" * 100)
    (row,) = seen.rows()
    assert row["label"].isprintable()
    assert len(row["label"]) == 40
    assert row["client"].isprintable()
    assert len(row["client"]) == 64


def test_a_write_that_fails_is_only_logged(tmp_path, caplog):
    (tmp_path / "file").write_text("")
    seen = Seen(JsonStore(tmp_path / "file" / "seen.json"))
    with caplog.at_level(logging.WARNING):
        seen.note("alice", "label", "192.0.2.7")
    assert "alice" not in caplog.text


def test_add_command_is_shell_quoted():
    row = {"subject": "https://a.example.com x';id", "label": "a b"}
    assert add_command("login-cloudflare", row) == (
        "actl web login add identity login-cloudflare "
        "'https://a.example.com x'\"'\"';id' --label 'a b'"
    )
    assert add_command("login-cloudflare", {"subject": "alice", "label": ""}) == (
        "actl web login add identity login-cloudflare alice"
    )
