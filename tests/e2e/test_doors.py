"""What stays shut and what stays open, on a real server without the fixture backend."""

from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from orberad.auth import totp
from orberad.auth.identities import Identities
from orberad.testing.web import PERSON
from tests.conftest import OIDC, PROXY, ROOT, need_oidc, need_proxy
from tests.support import access
from tests.support.real import (
    HEADER,
    ID,
    NETGUARD,
    SECTION,
    VERIFY,
    Site,
    cookie_of,
    device_of,
    keep_cookie,
    pair_in,
    refused,
)

PUBLIC = "https://agents.example.com"
PASSWORD = "correct horse battery staple 9"
HANGING = f"{NETGUARD},tests.support.netguard:HANGING"


@pytest.fixture
def site(tmp_path, short_dir):
    with Site(tmp_path, short_dir) as made:
        yield made


def copied(base: Path, tree: Path, name: str) -> Path:
    made = base / name
    shutil.copytree(tree / "src", made / "src", ignore=shutil.ignore_patterns("__pycache__"))
    for file in ("plugin.toml", "LICENSE"):
        shutil.copy(tree / file, made / file)
    return made


def raising(base: Path, tree: Path, package: str) -> Path:
    """The plugin, failing after it has contributed everything."""
    made = copied(base, tree, f"raising-{package}")
    init = made / "src" / package / "__init__.py"
    text = init.read_text().replace("contributor = Plugin()", "")
    init.write_text(
        text + "class Raising(Plugin):\n"
        "    def register(self, api):\n"
        "        super().register(api)\n"
        '        raise RuntimeError("broken on purpose")\n\n\n'
        "contributor = Raising()\n"
    )
    return made


def other_version(base: Path) -> Path:
    made = copied(base, OIDC, "newer-oidc")
    service = made / "src" / "orberad_login_oidc" / "service.py"
    text = service.read_text()
    assert 'VERSION = "1.0"' in text
    service.write_text(text.replace('VERSION = "1.0"', 'VERSION = "2.0"'))
    return made


# -- the broken states

AUD = f'audience = "{access.AUD}"'
TEAM = f'team = "{access.TEAM}"'
STATES = {
    "empty-section": {"section": None},
    "no-team": {"section": AUD},
    "no-audience": {"section": TEAM},
    "team-wrong-type": {"section": f"team = 5\n{AUD}"},
    "audience-wrong-type": {"section": f"{TEAM}\naudience = 5"},
    "team-another-host": {"section": f'team = "evil.example.com"\n{AUD}'},
    "unknown-key": {"section": f'{SECTION}\ninsecure = "yes"'},
    "header-not-passed": {"headers": ()},
    "no-keys-and-unreachable": {"keys": False},
    "register-raises": {"trees": "ours-raises"},
    "oidc-missing": {"trees": "no-oidc"},
    "oidc-raises": {"trees": "oidc-raises"},
    "oidc-other-version": {"trees": "oidc-newer"},
    "oidc-disabled": {"more": '[plugins]\ndisabled = ["login-oidc"]'},
}
# The method is there and says why it is off.
OFF = {
    "empty-section": "Not set up",
    "no-team": "orberad login-cloudflare check",
    "no-audience": "orberad login-cloudflare check",
    "team-wrong-type": "orberad login-cloudflare check",
    "audience-wrong-type": "orberad login-cloudflare check",
    "team-another-host": "orberad login-cloudflare check",
    "unknown-key": "orberad login-cloudflare check",
    "oidc-other-version": "Needs the login-oidc plugin.",
}


def trees(kind: str, base: Path) -> tuple[Path, ...]:
    need_oidc()
    if kind == "ours-raises":
        return (raising(base, ROOT, "orberad_login_cloudflare"), OIDC)
    if kind == "no-oidc":
        return (ROOT,)
    if kind == "oidc-raises":
        return (ROOT, raising(base, OIDC, "orberad_login_oidc"))
    if kind == "oidc-newer":
        return (ROOT, other_version(base))
    return (ROOT, OIDC)


def build(state: str, base: Path, short_dir: str, **more) -> Site:
    found = dict(STATES[state])
    made = Site(base, short_dir, trees=trees(found.pop("trees", ""), base))
    made.configure(found.pop("section", SECTION), confirm=False, **found, **more)
    return made


def shut(site: Site) -> None:
    """Nothing the plugin offers ends in a session."""
    proxied = {HEADER: access.token()}
    begun = site.request("POST", f"/login/{ID}/begin", {}, headers=proxied)
    assert not cookie_of(begun)
    for body in ({}, {"purpose": "login"}, {"purpose": "step_up"}):
        reply = site.request("POST", VERIFY, body, headers=proxied)
        assert reply.status in (403, 404), (reply.status, reply.body)
        assert not cookie_of(reply)
    assert site.request("GET", "/api/session", headers=proxied).status == 401


@pytest.mark.parametrize("state", STATES)
def test_fail_closed_and_the_local_way_stays(tmp_path, short_dir, state):
    with build(state, tmp_path, short_dir) as site:
        # Listed, so that nothing but the broken state stands in the way. Written directly:
        # the command refuses to list for a plugin that did not load.
        Identities(site.paths).add(ID, access.SUBJECT)
        site.start()
        shut(site)
        assert site.browser().get("/login").status == 200
        shown = site.request("GET", "/login/state", headers={HEADER: access.token()})
        assert shown.status == 200
        methods = {m["id"]: m for m in shown.json()["methods"]}
        assert methods["pair"]["ok"]
        if state in OFF:
            assert methods[ID]["ok"] is False and OFF[state] in methods[ID]["reason"]
        if state in ("register-raises", "oidc-missing", "oidc-raises", "oidc-disabled"):
            assert ID not in methods
            listing = site.orberad("plugin", "ls").stdout
            assert ID in listing
        assert pair_in(site).get("/api/session").status == 200
        code = json.loads(site.orberad("web", "pair", "--json").stdout)["code"]
        assert site.request("POST", "/login/pair", {"code": code}).status == 200
        assert access.SUBJECT in site.orberad("web", "login", "list", "--json").stdout
        site.orberad("web", "login", "remove", "identity", ID, access.SUBJECT)
        assert access.SUBJECT not in site.orberad("web", "login", "list", "--json").stdout


def test_the_states_would_open_if_nothing_were_broken(site):
    """The control of the test above: the same requests with a sound set-up do sign in."""
    site.configure(confirm=False).list_owner()
    site.start()
    assert site.sign_in().status == 200


@pytest.mark.parametrize(
    "state", ["empty-section", "team-wrong-type", "oidc-other-version", "header-not-passed"]
)
def test_a_public_server_with_only_this_broken_method_does_not_start(tmp_path, short_dir, state):
    """The listed identity counts for nothing while the method cannot work."""
    with build(state, tmp_path, short_dir, public_url=PUBLIC) as site:
        Identities(site.paths).add(ID, access.SUBJECT)
        assert "No sign-in method fits" in site.refuses_to_start()


@pytest.mark.parametrize("state", ["register-raises", "oidc-missing", "oidc-raises"])
def test_a_public_server_whose_only_method_did_not_load_stays_shut(tmp_path, short_dir, state):
    with build(state, tmp_path, short_dir, public_url=PUBLIC) as site:
        Identities(site.paths).add(ID, access.SUBJECT)
        assert "No sign-in method fits" in site.refuses_to_start()


def test_a_hanging_certs_address_holds_up_nothing_else(tmp_path, short_dir):
    with Site(tmp_path, short_dir, contrib=HANGING) as site:
        site.configure(confirm=False, keys=False).list_owner()
        site.start()
        answer: list = []

        def stranger() -> None:
            began = time.monotonic()
            answer.extend([site.sign_in(), time.monotonic() - began])

        waiting = threading.Thread(target=stranger)
        waiting.start()
        time.sleep(0.5)
        code = json.loads(site.orberad("web", "pair", "--json").stdout)["code"]
        for check in (
            lambda: site.browser().get("/login"),
            lambda: site.browser().get("/login/state"),
            lambda: site.browser().post("/login/pair", {"code": code}),
        ):
            began = time.monotonic()
            assert check().status == 200
            assert time.monotonic() - began < 2.0
        waiting.join(20)
        refused(answer[0])
        assert answer[1] > 4.0  # it did hang: the fetch waited its 5 s, and only it
        assert [line.get("code") for line in site.audit() if line.get("action") == "login"][
            -1
        ] == "jwt_keys"


def test_a_hanging_certs_address_holds_up_no_shutdown(tmp_path, short_dir):
    with Site(tmp_path, short_dir, contrib=HANGING) as site:
        site.configure(confirm=False, keys=False).list_owner()
        site.start()

        def attempt() -> None:
            with contextlib.suppress(OSError):  # the server went away under it
                site.sign_in()

        waiting = threading.Thread(target=attempt, daemon=True)
        waiting.start()
        time.sleep(1)
        began = time.monotonic()
        site.stop()
        assert time.monotonic() - began < 8.0


# -- settings are the config files' alone


def test_settings_cannot_be_changed_over_the_web(site):
    site.configure(confirm=False).list_owner()
    site.start()
    session = pair_in(site)
    schemas = session.get("/api/settings/schema").json()["schemas"]
    assert ID not in {s["owner"] for s in schemas}
    assert session.get("/api/settings").status == 200
    values = {"team": "other-team", "audience": "fedcba9876543210"}
    for key, value in values.items():
        answer = session.post("/api/settings", {"owner": ID, "values": {key: value}})
        assert answer.status in (400, 404), (key, answer.status, answer.body)
    site.stop()
    saved = {"v": 1, "rev": 1, "items": {ID: values}}
    (site.paths.state_dir / "settings.json").write_text(json.dumps(saved))
    site.start()
    assert device_of(site, site.sign_in())["subject"] == access.SUBJECT


# -- side by side


@pytest.fixture
def idp(tmp_path):
    """The stand-in provider of the OpenID Connect plugin, from its checkout."""
    need_oidc()
    import tests.support

    tests.support.__path__.append(str(OIDC / "tests" / "support"))  # its keys and TLS server
    spec = importlib.util.spec_from_file_location("oidc_fakeidp", OIDC / "tests" / "fakeidp.py")
    module = sys.modules[spec.name] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with module.FakeIdp(tmp_path / "idp") as running:
        running.browse = module.browse
        yield running


@pytest.fixture
def every(idp, tmp_path, short_dir):
    """A server with this plugin, login-oidc and login-proxy, the proxy on a listener of its own.
    Its public address is the loopback listener's, where the provider sends browsers back."""
    need_proxy()
    with Site(tmp_path, short_dir, trees=(ROOT, OIDC, PROXY)) as site:
        idp.redirect_uris.append(f"{site.url}/login/login-oidc/callback")
        site.idp = idp
        site.other = f"{short_dir}/proxy.sock"
        site.more = "\n".join(
            [
                "[[web.listen]]",
                f'address = "unix:{site.other}"',
                'trust = "proxy"',
                'identity_headers = ["remote-user"]',
                "[login.login-proxy]",
                "confirm_new_machines = false",
                "[plugins.login-proxy]",
                'preset = "authelia"',
                idp.section(),
            ]
        )
        site.configure(public_url=site.url, confirm=False, more=site.more)
        yield site


PROXY_VERIFY = "/login/login-proxy/verify"


def proxy_in(site, user="alice", headers=None):
    sent = {"Remote-User": user, **(headers or {})}
    return site.request("POST", PROXY_VERIFY, {}, headers=sent, unix=site.other)


def oidc_answer(site, session) -> dict:
    """Begin, visit the provider, return the body the callback page would post."""
    started = session.post("/login/login-oidc/begin", {"purpose": "login"})
    assert started.status == 200, started.body
    back = site.idp.browse(started.json()["redirect"], site.idp.ca_file)
    return {"purpose": "login", **back}


def oidc_in(site, headers=None):
    session = site.browser()
    body = oidc_answer(site, session)
    reply = session.post("/login/login-oidc/verify", body, headers=headers)
    keep_cookie(session, reply)
    return reply, session


def set_password(site):
    """`orberad web login add password --totp`, answering as a person would."""
    command = ["web", "login", "add", "password", "--totp", "--password-stdin"]
    with subprocess.Popen(
        [sys.executable, "-P", "-u", "-c", PERSON, *command],
        env={**os.environ, **site.env},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    ) as process:
        process.stdin.write(PASSWORD + "\n")
        process.stdin.flush()
        secret = None
        for line in process.stdout:
            if found := re.search(r"type the secret: ([A-Z2-7 ]+)", line):
                secret = found[1].replace(" ", "")
                break
        assert secret, "no authenticator secret was shown"
        step = int(time.time() // 30)
        process.communicate(totp.at(secret, step) + "\n", timeout=60)
        assert process.returncode == 0
    return secret, step


def password_in(site, secret, step, password=PASSWORD, headers=None):
    body = {"purpose": "login", "password": password, "otp": totp.at(secret, step + 1)}
    return site.request("POST", "/login/password/verify", body, headers=headers)


def session_of(site, reply) -> int:
    return site.request("GET", "/api/session", cookie=cookie_of(reply)).status


def oidc_subject(site) -> str:
    return f"{site.idp.issuer} alice"


def test_an_identity_of_one_method_never_signs_in_through_another(every):
    others = Identities(every.paths)
    # the subject of the Cloudflare token, listed everywhere but under Cloudflare
    for provider in ("password", "login-oidc", "login-proxy", "tailscale", "passkey"):
        others.add(provider, access.SUBJECT)
    # and theirs under Cloudflare only
    others.add(ID, "alice")
    others.add(ID, "owner")
    others.add(ID, oidc_subject(every))
    secret, step = set_password(every)
    others.remove("password", "owner")
    every.start()
    refused(every.sign_in())
    refused(proxy_in(every))
    reply, session = oidc_in(every)
    assert reply.status == 403 and not session.cookie
    refused(password_in(every, secret, step))


def test_a_cloudflare_token_signs_in_through_no_other_method(every):
    every.list_owner()
    every.list_owner("alice", "login-proxy")
    every.list_owner(oidc_subject(every), "login-oidc")
    set_password(every)
    every.start()
    token = access.token()
    header = {HEADER: token}
    for provider in ("login-proxy", "login-oidc", "password"):
        for body in ({}, {"token": token, "code": token, "state": token, "password": token}):
            path = f"/login/{provider}/verify"
            for unix in ("", every.other):
                reply = every.request("POST", path, body, headers=header, unix=unix)
                assert reply.status == 403 and not cookie_of(reply), (provider, reply.body)
    assert every.sign_in().status == 200  # it was a good token


def test_the_two_proxy_listeners_stay_apart(every):
    every.list_owner()
    every.list_owner("alice", "login-proxy")
    every.start()
    # the proxy plugin's header on the tunnel's socket, and the token on the proxy's
    refused(every.request("POST", PROXY_VERIFY, {}, headers={"Remote-User": "alice"}))
    refused(every.sign_in(unix=every.other))
    assert proxy_in(every).status == 200
    assert every.sign_in().status == 200
    # both on the loopback listener, where neither is believed while OIDC works
    every.list_owner(oidc_subject(every), "login-oidc")
    headers = {"remote-user": "alice", HEADER: access.token()}
    refused(every.browser().post(PROXY_VERIFY, {}, headers=headers))
    refused(every.browser().post(VERIFY, {}, headers=headers))
    assert every.browser().get("/api/session", headers=headers).status == 401
    reply, session = oidc_in(every, headers)
    assert reply.status == 200, reply.body
    assert session.get("/api/session").json()["device"]["method"] == "login-oidc"


def test_answers_and_failures_of_one_method_do_not_touch_another(every):
    every.list_owner()
    every.list_owner("alice", "login-proxy")
    every.list_owner(oidc_subject(every), "login-oidc")
    secret, step = set_password(every)
    every.start()
    waiting = every.browser()
    callback = oidc_answer(every, waiting)
    refused(every.request("POST", VERIFY, callback))  # its state and code mean nothing here
    reply = waiting.post("/login/login-oidc/verify", callback)
    assert reply.status == 200, reply.body
    for _ in range(12):
        refused(every.sign_in(access.token(sub="mallory-id")))
    assert password_in(every, secret, step).status == 200
    wrong = [password_in(every, secret, step, "wrong password").status for _ in range(8)]
    assert set(wrong) <= {403, 429} and wrong[-1] == 429  # the password is locked for a while
    assert every.sign_in().status == 200  # and the others are not
    assert proxy_in(every).status == 200
    assert oidc_in(every)[0].status == 200


@pytest.mark.parametrize("gone", [ID, "login-proxy", "login-oidc", "password"])
def test_removing_one_method_leaves_the_others_signed_in(every, gone):
    who = {ID: access.SUBJECT, "login-proxy": "alice", "login-oidc": oidc_subject(every)}
    for provider, subject in who.items():
        every.list_owner(subject, provider)
    secret, step = set_password(every)
    every.start()
    replies = {
        ID: every.sign_in(),
        "login-proxy": proxy_in(every),
        "login-oidc": oidc_in(every)[0],
        "password": password_in(every, secret, step),
    }
    assert [r.status for r in replies.values()] == [200] * 4
    args = ("password",) if gone == "password" else ("identity", gone, who[gone])
    every.orberad("web", "login", "remove", *args)
    for name, reply in replies.items():
        assert session_of(every, reply) == (401 if name == gone else 200), name


def test_revoking_an_access_device_leaves_the_others(every):
    every.list_owner()
    every.list_owner("alice", "login-proxy")
    every.start()
    by_access, by_proxy = every.sign_in(), proxy_in(every)
    paired = pair_in(every)
    every.orberad("web", "revoke", device_of(every, by_access)["id"])
    assert session_of(every, by_access) == 401
    assert session_of(every, by_proxy) == 200
    assert paired.get("/api/session").status == 200
    refused(every.sign_in())
    assert proxy_in(every).status == 200


@pytest.mark.parametrize("broken", [ID, "login-proxy", "login-oidc"])
def test_a_broken_section_hides_no_other_method(every, broken):
    more = every.more
    section = SECTION
    if broken == ID:
        section = "team = 5"
    elif broken == "login-proxy":
        more = more.replace('preset = "authelia"', "preset = 5")
    else:
        more = more.replace("client_id = ", "client_id_wrong = ")
    every.configure(section, public_url=every.url, confirm=False, more=more)
    every.list_owner()
    every.list_owner("alice", "login-proxy")
    every.list_owner(oidc_subject(every), "login-oidc")
    secret, step = set_password(every)
    every.start()
    token, user = {HEADER: access.token()}, {"Remote-User": "alice"}
    for unix, name, sent in (
        ("", ID, token),
        (every.other, "login-proxy", user),
        ("", "login-oidc", token),
    ):
        state = every.request("GET", "/login/state", unix=unix, headers=sent).json()
        methods = {m["id"]: m for m in state["methods"]}
        assert methods["password"]["ok"] and methods["pair"]["ok"]
        if name == broken:
            assert methods[name]["ok"] is False
        elif name != "login-oidc":  # oidc works at the loopback address only
            assert methods[name]["ok"] is True, methods[name]
    assert password_in(every, secret, step).status == 200
    assert (every.sign_in().status == 200) is (broken != ID)
    assert (proxy_in(every).status == 200) is (broken != "login-proxy")
    if broken != "login-oidc":
        assert oidc_in(every)[0].status == 200


def test_one_listener_for_the_tunnel_and_the_proxy_by_mistake(tmp_path, short_dir):
    """What `check` refuses: the tunnel's listener also believes the proxy plugin's header.
    cloudflared hands on a header the client sent, so whoever passes Access as anyone names any
    user to login-proxy. This plugin still lets nobody in by that header."""
    need_proxy()
    with Site(tmp_path, short_dir, trees=(ROOT, OIDC, PROXY)) as site:
        more = "\n".join(
            [
                "[login.login-proxy]",
                "confirm_new_machines = false",
                "[plugins.login-proxy]",
                'preset = "authelia"',
            ]
        )
        site.configure(confirm=False, headers=(HEADER, "remote-user"), more=more).list_owner()
        site.list_owner("alice", "login-proxy")
        lines = {
            c["id"]: c
            for c in json.loads(site.orberad(ID, "check", "--json", check=False).stdout)["checks"]
        }
        assert (
            lines["listener"]["status"] == "fail" and "remote-user" in lines["listener"]["detail"]
        )
        site.start()
        bob = {HEADER: access.token(sub="bob-id"), "Remote-User": "alice"}
        refused(site.request("POST", VERIFY, {}, headers=bob))
        refused(site.request("POST", VERIFY, {}, headers={"Remote-User": "alice"}))
        # the hole check warns of: login-proxy believes what bob wrote
        hole = site.request("POST", "/login/login-proxy/verify", {}, headers=bob)
        assert hole.status == 200 and cookie_of(hole)
