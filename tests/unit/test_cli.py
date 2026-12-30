from __future__ import annotations

import io
import json
import shlex
import sys

import pytest
from agentctl_core.auth.identities import Identities
from agentctl_core.cli import main
from agentctl_core.kernel.boot import boot
from agentctl_core.kernel.config import Config
from agentctl_core.kernel.corepoints import CorePoints
from agentctl_core.kernel.paths import Paths
from tests.stub_jwt import StubJwtService, StubOidc

from actl_login_cloudflare import contributor

ISSUER = "https://example-team.cloudflareaccess.com"
SUBJECT = f"{ISSUER} alice-id"
SECTION = {"team": "example-team", "audience": "0123456789abcdef"}
CLAIMS = {"iss": ISSUER, "sub": "alice-id", "type": "app", "email": "alice@example.com"}


def listener(headers=("cf-access-jwt-assertion",)):
    return {
        "address": "unix:/run/actl/proxy.sock",
        "trust": "proxy",
        "identity_headers": list(headers),
    }


def data(section=SECTION, *, listen=None, public_url="https://agents.example.com", **more):
    web = {"listen": [listen or listener()], "public_url": public_url}
    return {"web": web, "plugins": {"login-cloudflare": section}, **more}


def run(*argv, settings=None, service=None):
    paths = Paths.from_env()
    paths.ensure()
    booted = boot(
        [CorePoints(), StubOidc(service), contributor],
        paths=paths,
        config=Config(data() if settings is None else settings),
    )
    out, err = io.StringIO(), io.StringIO()
    status = main.run(["login-cloudflare", *argv], booted, out, err)
    assert not err.getvalue(), err.getvalue()
    return status, out.getvalue()


def checks(**kwargs):
    status, out = run("check", "--json", **kwargs)
    answer = json.loads(out)
    found = {line["id"]: line for line in answer["checks"]}
    assert answer["ok"] is (status == 0)
    return status, found


def stdin(monkeypatch, text):
    monkeypatch.setattr(sys, "stdin", io.StringIO(text))


def test_check_all_fine():
    service = StubJwtService()
    status, found = checks(service=service)
    assert status == 0
    assert list(found) == [
        *("config", "oidc", "listener", "public_url", "keys", "identity", "machines")
    ]
    assert {name: line["status"] for name, line in found.items()} == {
        "config": "ok",
        "oidc": "ok",
        "listener": "ok",
        "public_url": "ok",
        "keys": "ok",
        "identity": "warn",
        "machines": "ok",
    }
    assert service.sets[0].refreshed == 1


def test_check_off():
    status, found = checks(settings=data({}), service=StubJwtService())
    assert status == 1
    assert found["config"]["status"] == "fail"
    assert 'team = "example-team"' in found["config"]["fix"]
    assert found["keys"]["detail"] == "not checked: fix config first"


def test_check_invalid_names_each_problem():
    status, found = checks(settings=data({"team": "Team", "audience": "x"}))
    assert status == 1
    assert "team " in found["config"]["fix"]
    assert "audience " in found["config"]["fix"]


def test_check_without_oidc_fails():
    status, out = run("check")
    assert status == 1
    assert "fail  oidc" in out
    assert "      install and enable login-oidc (>=0.1,<1)" in out


@pytest.mark.parametrize(
    "listen",
    [listener(()), listener(("remote-user",)), {"address": "127.0.0.1:8790"}],
    ids=["none", "other", "no-proxy"],
)
def test_check_missing_identity_header_prints_lines(listen):
    status, out = run("check", settings=data(listen=listen), service=StubJwtService())
    assert status == 1
    state = Paths.from_env().state_dir
    for line in (
        "[[web.listen]]",
        f'address = "unix:{state}/run/proxy.sock"',
        'trust = "proxy"',
        'identity_headers = ["cf-access-jwt-assertion"]',
    ):
        assert f"      {line}\n" in out


def test_check_public_url():
    assert checks(settings=data(public_url=""), service=StubJwtService())[0] == 1
    status, found = checks(settings=data(public_url="http://localhost:1"), service=StubJwtService())
    assert (status, found["public_url"]["status"]) == (0, "warn")


@pytest.mark.parametrize(
    ("ok", "closed", "status", "detail"),
    [
        (True, False, "ok", "1 keys from "),
        (False, False, "warn", "could not fetch now; cached keys are 120 s old"),
        (False, True, "fail", "no usable keys: cannot fetch "),
    ],
)
def test_check_keys_ok_warn_fail(ok, closed, status, detail):
    code, found = checks(service=StubJwtService(ok=ok, closed=closed))
    assert found["keys"]["status"] == status
    assert found["keys"]["detail"].startswith(detail)
    assert code == (1 if status == "fail" else 0)


@pytest.mark.parametrize(("value", "status"), [(False, "warn"), ("no", "warn"), (True, "ok")])
def test_check_confirm_off_warns(value, status):
    more = {"login": {"login-cloudflare": {"confirm_new_machines": value}}}
    _, found = checks(settings=data(**more), service=StubJwtService())
    assert found["machines"]["status"] == status


def test_check_identity_listed():
    paths = Paths.from_env()
    paths.ensure()
    Identities(paths).add("login-cloudflare", SUBJECT, by="cli")
    _, found = checks(service=StubJwtService())
    assert found["identity"]["status"] == "ok"


def test_check_leads_a_new_owner_through():
    _, found = checks(service=StubJwtService())
    assert found["identity"]["status"] == "warn"
    steps = ["actl web login try login-cloudflare", "actl login-cloudflare seen"]
    assert found["identity"]["fix"].splitlines() == steps


@pytest.mark.parametrize("others", [(), (SUBJECT,)])
def test_check_wants_an_old_helper_entry_gone(others):
    helper = f"{ISSUER} first sign-in"
    for subject in (helper, *others):
        Identities(Paths.from_env()).add("login-cloudflare", subject, by="cli")
    _, found = checks(service=StubJwtService())
    remove = f"actl web login remove identity login-cloudflare '{helper}'"
    # the helper alone may be all that lets the server start, so it goes last
    fix = remove if others else f"actl login-cloudflare seen\n{remove}"
    assert (found["identity"]["status"], found["identity"]["fix"]) == ("warn", fix)


@pytest.mark.parametrize(
    ("headers", "status"),
    [
        (("cf-access-jwt-assertion", "cf-access-authenticated-user-email"), "ok"),
        (("cf-access-jwt-assertion", "remote-user"), "fail"),
    ],
)
def test_check_fails_on_forgeable_names_on_the_tunnel(headers, status):
    _, found = checks(settings=data(listen=listener(headers)), service=StubJwtService())
    assert found["listener"]["status"] == status
    assert ("remote-user" in found["listener"]["detail"]) is (status == "fail")


def test_check_and_token_test_leave_the_key_cache_alone(monkeypatch):
    class Writing(StubJwtService):
        def key_set(self, url, store, **kwargs):
            store.update(lambda doc: {**doc, "url": url, "touched": True})
            return super().key_set(url, store, **kwargs)

    path = Paths.from_env().plugin_state_dir / "login-cloudflare" / "keys.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"v": 1, "rev": 3, "url": "kept", "keys": []}))
    before = path.read_bytes()
    service = Writing(answers={"good": CLAIMS})
    checks(service=service)
    stdin(monkeypatch, "good\n")
    assert run("check", "--token-stdin", service=service)[0] == 0
    assert len(service.sets) == 2
    assert path.read_bytes() == before


def test_token_stdin_ok_and_refused(monkeypatch):
    service = StubJwtService(answers={"good": CLAIMS, "bad": "sig"})
    command = (
        f"actl web login add identity login-cloudflare {shlex.quote(SUBJECT)}"
        " --label alice@example.com"
    )
    stdin(monkeypatch, "good\n")
    status, out = run("check", "--token-stdin", service=service)
    assert (status, out) == (0, f"ok  {SUBJECT}  alice@example.com\n  {command}\n")
    stdin(monkeypatch, "good\n")
    status, out = run("check", "--token-stdin", "--json", service=service)
    assert status == 0
    assert json.loads(out) == {
        "ok": True,
        "code": None,
        "subject": SUBJECT,
        "label": "alice@example.com",
        "command": command,
    }
    stdin(monkeypatch, "bad\n")
    assert run("check", "--token-stdin", service=service) == (1, "refused: jwt_sig\n")
    stdin(monkeypatch, "bad\n")
    status, out = run("--json", "check", "--token-stdin", service=service)
    assert status == 1
    assert json.loads(out) == {
        "ok": False,
        "code": "jwt_sig",
        "subject": None,
        "label": None,
        "command": None,
    }
    assert [token for token, _ in service.calls] == ["good", "good", "bad", "bad"]


def test_token_stdin_without_oidc(monkeypatch):
    stdin(monkeypatch, "good\n")
    status, out = run("check", "--token-stdin")
    assert status == 1
    assert "fail  oidc" in out
    assert out.endswith("refused: unavailable\n")


def test_seen_text_and_json():
    assert run("seen") == (0, "Nobody has signed in with Cloudflare Access yet.\n")
    assert json.loads(run("seen", "--json")[1]) == {"seen": []}
    store = Paths.from_env().plugin_state_dir / "login-cloudflare" / "seen.json"
    store.parent.mkdir(parents=True, exist_ok=True)
    row = {"subject": SUBJECT, "label": "", "at": "2030-01-01T00:00:00+00:00", "client": "box1"}
    store.write_text(json.dumps({"v": 1, "rev": 1, "items": [row]}))
    command = f"actl web login add identity login-cloudflare {shlex.quote(SUBJECT)}"
    status, out = run("seen")
    assert status == 0
    assert out.splitlines() == [
        "Signed in at Cloudflare Access lately, newest first. A row only says who signed in at "
        "Access: add only your own identity.",
        f"2030-01-01T00:00:00+00:00  {SUBJECT}  from box1",
        f"  {command}",
    ]
    assert json.loads(run("seen", "--json")[1]) == {"seen": [{**row, "command": command}]}


def test_token_stdin_with_a_service_that_raises(monkeypatch):
    class Broken(StubJwtService):
        def key_set(self, url, store, **kwargs):
            raise RuntimeError("broken")

    stdin(monkeypatch, "good\n")
    assert run("check", "--token-stdin", service=Broken()) == (1, "refused: unavailable\n")
