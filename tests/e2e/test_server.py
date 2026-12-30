"""Signing in on a real server, through the tunnel's socket."""

from __future__ import annotations

import json

import pytest
from tests.support import access
from tests.support.real import (
    CHROME,
    FIREFOX,
    HEADER,
    ID,
    Site,
    cookie_of,
    device_of,
    refused,
)

PUBLIC = "https://agents.example.com"


@pytest.fixture
def site(tmp_path, short_dir):
    with Site(tmp_path, short_dir) as made:
        yield made


def listed(site, *, confirm: bool = False) -> Site:
    site.configure(confirm=confirm).list_owner()
    return site.start("--fixture")


def codes(site) -> list[str]:
    return [line.get("code") for line in site.audit() if line.get("action") == "login"]


def test_signs_in_with_access_token(site):
    listed(site)
    device = device_of(site, site.sign_in())
    assert (device["method"], device["subject"]) == (ID, access.SUBJECT)


def test_new_machine_then_confirmed_by_pairing(site):
    listed(site, confirm=True)
    first = site.sign_in()
    assert (first.status, first.json()["code"]) == (403, "new_machine"), first.body
    code = json.loads(site.orberad("web", "pair", "--json").stdout)["code"]
    paired = site.request(
        "POST",
        "/login/pair",
        {"code": code, "confirm_machine": True},
        headers={HEADER: access.token()},
    )
    assert paired.status == 200, paired.body
    assert device_of(site, paired)["method"] == ID
    assert device_of(site, site.sign_in())["method"] == ID
    assert site.sign_in(agent=CHROME).json()["code"] == "new_machine"


def test_header_only_on_the_proxy_listener(site):
    listed(site)
    refused(site.sign_in(port=site.port))


def test_email_header_and_cookie_are_ignored(site):
    listed(site)
    forged = {
        "Cf-Access-Authenticated-User-Email": "alice@example.com",
        "Cookie": f"CF_Authorization={access.token()}",
    }
    refused(site.sign_in("", headers=forged))
    assert codes(site)[-1] == "unavailable"


def test_a_repeated_assertion_is_refused(site):
    listed(site)
    token = access.token()
    answer = site.raw([f"{HEADER}: {token}", f"Cf-Access-Jwt-Assertion: {token}"])
    assert answer.startswith(b"HTTP/1.1 400"), answer
    assert b"set-cookie" not in answer.lower()


@pytest.mark.parametrize(
    ("over", "code"),
    [
        ({"sub": "", "common_name": "client.access"}, "service_token"),
        ({"exp": 1}, "jwt_exp"),
        ({"aud": ["another-application"]}, "jwt_aud"),
        ({"iss": "https://other-team.cloudflareaccess.com"}, "jwt_iss"),
        ({"type": "org"}, "type"),
    ],
    ids=["service_token", "jwt_exp", "jwt_aud", "jwt_iss", "type"],
)
def test_refusals_are_audited_with_codes(site, over, code):
    listed(site)
    refused(site.sign_in(access.token(**over)))
    assert codes(site)[-1] == code


def test_revoke_blocks_that_browser_kind_only(site):
    listed(site)
    firefox, twice = site.sign_in(agent=FIREFOX), site.sign_in(agent=FIREFOX)
    chrome = site.sign_in(agent=CHROME)
    site.orberad("web", "revoke", device_of(site, firefox)["id"])
    for reply, status in ((firefox, 401), (twice, 401), (chrome, 200)):
        assert site.request("GET", "/api/session", cookie=cookie_of(reply)).status == status
    refused(site.sign_in(agent=FIREFOX))
    refused(site.sign_in(agent=FIREFOX.replace("120.0", "121.0")))
    assert site.sign_in(agent=CHROME).status == 200
    assert chrome.status == 200


def test_unlisted_then_listed(site):
    site.configure(confirm=False)
    site.start("--fixture")
    refused(site.sign_in())
    (row,) = json.loads(site.orberad(ID, "seen", "--json").stdout)["seen"]
    assert (row["subject"], row["client"]) == (access.SUBJECT, "192.0.2.7")
    site.orberad("web", "login", "add", "identity", ID, row["subject"], "--label", row["label"])
    assert row["command"].startswith(f"orberad web login add identity {ID} ")
    assert device_of(site, site.sign_in())["subject"] == access.SUBJECT


def test_check_token_stdin(site):
    site.configure()
    good = site.orberad(ID, "check", "--token-stdin", "--json", text=access.token() + "\n")
    answer = json.loads(good.stdout)
    assert (answer["ok"], answer["subject"]) == (True, access.SUBJECT)
    head, payload, signature = access.token().split(".")
    flipped = ("A" if signature[9] != "A" else "B").join([signature[:9], signature[10:]])
    bad = site.orberad(
        ID, "check", "--token-stdin", "--json", check=False, text=f"{head}.{payload}.{flipped}\n"
    )
    assert (bad.returncode, json.loads(bad.stdout)["code"]) == (1, "jwt_sig")


def test_check_command(site):
    site.configure().list_owner()
    path = site.paths.plugin_state_dir / ID / "keys.json"
    before = path.read_bytes()
    found = site.orberad(ID, "check", "--json")
    checks = {item["id"]: item["status"] for item in json.loads(found.stdout)["checks"]}
    assert checks == {
        "config": "ok",
        "oidc": "ok",
        "listener": "ok",
        "public_url": "warn",
        "keys": "warn",  # the tests reach no Cloudflare; the stored keys are still good
        "identity": "ok",
        "machines": "ok",
    }
    assert path.read_bytes() == before


def test_public_class_counts_sso(site):
    site.configure(public_url=PUBLIC, confirm=False)
    assert "No sign-in method fits" in site.refuses_to_start()
    site.list_owner()
    site.start("--fixture")
    reply = site.sign_in()
    assert reply.status == 200, reply.body
    assert "Secure" in next(line for line in reply.cookies if "Max-Age=0" not in line)
    refused(site.sign_in(access.token(sub="bob-id")))
