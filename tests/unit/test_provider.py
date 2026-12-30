from __future__ import annotations

import logging

import pytest
from agentctl_core.auth.types import LoginContext
from agentctl_core.kernel.errors import Denied
from agentctl_core.kernel.store import JsonStore
from tests.stub_jwt import CODES, StubJwtService

from actl_login_cloudflare import config
from actl_login_cloudflare.provider import AccessProvider, hint
from actl_login_cloudflare.seen import Seen

ISSUER = "https://example-team.cloudflareaccess.com"
AUD = "0123456789abcdef"
SUB = "7c1d0e3a-0000-4000-8000-000000000001"
SUBJECT = f"{ISSUER} {SUB}"
AGENT = "Mozilla/5.0 (X11) Firefox/120.0"
TOKEN = "aaaa.bbbb.cccc"
SETTINGS = config.parse({"team": "example-team", "audience": AUD})


def claims(**over):
    found = {"iss": ISSUER, "sub": SUB, "type": "app", "email": "alice@example.com", **over}
    return {name: value for name, value in found.items() if value is not Ellipsis}


def context(headers=None, *, trust="proxy"):
    if headers is None:
        headers = {"cf-access-jwt-assertion": TOKEN}
    return LoginContext(
        public_origin="https://agents.example.com",
        secure=True,
        rp_id="agents.example.com",
        listener="proxy",
        trust=trust,
        client="192.0.2.7",
        user_agent=AGENT,
        headers=headers,
    )


@pytest.fixture
def service():
    return StubJwtService(answers={TOKEN: claims()})


@pytest.fixture
def seen(tmp_path):
    return Seen(JsonStore(tmp_path / "seen.json"))


@pytest.fixture
def make(tmp_path, seen, service):
    def build(settings=SETTINGS, service=service):
        store = JsonStore(tmp_path / "keys.json")
        return AccessProvider(lambda: settings, lambda: service, store, seen)

    return build


def denied(provider, ctx=None, body=None):
    with pytest.raises(Denied) as refusal:
        provider.verify(ctx or context(), body or {})
    return refusal.value.code


def test_attributes(make):
    provider = make()
    assert (provider.id, provider.label, provider.kind) == (
        "login-cloudflare",
        "Cloudflare Access",
        "ambient",
    )
    assert provider.sso is True
    assert provider.needs == {"listener:proxy"}


def test_rules_given_to_the_service(make, service):
    make().verify(context(), {})
    ((token, rules),) = service.calls
    assert token == TOKEN
    assert rules.issuer == ISSUER
    assert rules.audiences == (AUD,)
    assert rules.algorithms == ("RS256",)
    assert rules.leeway_s == 60
    assert rules.max_lifetime_s == 2678400
    assert rules.require_iat is True
    assert rules.kid_required is True
    assert rules.max_size == 8192
    assert rules.typ == ()
    assert service.sets[0].url == f"{ISSUER}/cdn-cgi/access/certs"


def test_identity(make):
    identity = make().verify(context(), {})
    assert identity.provider == "login-cloudflare"
    assert identity.subject == SUBJECT
    assert identity.amr == ("sso",)
    assert identity.label == "alice@example.com"
    assert identity.device_hint == hint(SUBJECT, AGENT)


def test_only_the_assertion_header(make, service):
    ctx = context(
        {
            "cf-access-authenticated-user-email": "alice@example.com",
            "cookie": f"CF_Authorization={TOKEN}",
        }
    )
    assert denied(make(), ctx) == "header_missing"
    assert not make().available(ctx).ok
    assert service.calls == []


@pytest.mark.parametrize("trust", ["none", "tailscale"])
def test_only_on_proxy_trust(make, service, trust):
    provider = make()
    assert denied(provider, context(trust=trust)) == "untrusted"
    assert service.calls == []
    state = provider.available(context(trust=trust))
    assert (state.ok, state.reason) == (False, "Only through Cloudflare Access.")


@pytest.mark.parametrize("code", CODES)
def test_jwt_errors_map_to_codes(make, service, code):
    service.answers[TOKEN] = code
    assert denied(make()) == f"jwt_{code}"


@pytest.mark.parametrize("kind", ["org", ..., "App", "", None, ["app"]], ids=repr)
def test_type_must_be_app(make, service, kind):
    service.answers[TOKEN] = claims(type=kind)
    assert denied(make()) == "type"


@pytest.mark.parametrize(
    ("over", "code"),
    [
        ({"sub": "", "common_name": "client.access"}, "service_token"),
        ({"sub": ..., "common_name": "client.access"}, "service_token"),
        ({"sub": ""}, "sub"),
        ({"sub": ...}, "sub"),
        ({"sub": "", "common_name": 7}, "sub"),
        ({"sub": "al ice"}, "sub"),
        ({"sub": "alice\n"}, "sub"),
        ({"sub": "a" * 256}, "sub"),
        ({"sub": "alicé"}, "sub"),
        ({"sub": 7, "common_name": "client.access"}, "sub"),
    ],
)
def test_service_token(make, service, over, code):
    service.answers[TOKEN] = claims(**over)
    assert denied(make()) == code


@pytest.mark.parametrize(
    ("over", "label"),
    [
        ({"email_verified": False}, ""),
        ({"email_verified": True}, "alice@example.com"),
        ({"email": "ALICE@example.com "}, "alice@example.com"),
        ({"email": "not an address"}, ""),
        ({"email": "alice@localhost"}, ""),
        ({"email": "alice@example.com\nx"}, ""),
        ({"email": "alicé@example.com"}, ""),
        ({"email": "Klice@example.com"}, ""),  # lower() would make it ASCII
        ({"email": "a" * 64 + "@" + ("b" * 60 + ".") * 3 + "example"}, ""),
        ({"email": 7}, ""),
        ({"email": ...}, ""),
    ],
)
def test_email_is_label_only(make, service, over, label):
    service.answers[TOKEN] = claims(**over)
    identity = make().verify(context(), {})
    assert identity.label == label
    assert identity.subject == SUBJECT


def test_no_service(make):
    provider = make(service=None)
    state = provider.available(context())
    assert (state.ok, state.reason) == (False, "Needs the login-oidc plugin.")
    assert provider.configured() is False
    assert denied(provider) == "unavailable"


@pytest.mark.parametrize(
    ("section", "reason"),
    [
        ({}, "Not set up on this server."),
        (
            {"team": "Example"},
            "The settings are not valid; run actl login-cloudflare check on the host.",
        ),
    ],
)
def test_broken_settings(make, service, section, reason):
    provider = make(settings=config.parse(section))
    state = provider.available(context())
    assert (state.ok, state.reason) == (False, reason)
    assert provider.configured() is False
    assert denied(provider) == "unavailable"
    assert service.calls == []


def test_available_does_no_io(make, service):
    assert make().available(context()).ok
    assert make().configured() is True
    assert service.sets == []


def test_one_key_set(make, service):
    provider = make()
    provider.verify(context(), {})
    provider.verify(context(), {})
    assert len(service.sets) == 1


def test_seen_only_for_verified(make, service, seen):
    provider = make()
    for answer in ("sig", claims(type="org"), claims(sub="")):
        service.answers[TOKEN] = answer
        denied(provider)
    assert seen.rows() == []
    service.answers[TOKEN] = claims()
    provider.verify(context(), {})
    (row,) = seen.rows()
    assert (row["subject"], row["label"], row["client"]) == (
        SUBJECT,
        "alice@example.com",
        "192.0.2.7",
    )


def test_core_confirmation_body(make):
    assert make().verify(context(), {"purpose": "login"}).subject == SUBJECT


@pytest.mark.parametrize("purpose", ["step_up", "enrol", "other", None])
def test_purposes(make, service, purpose):
    provider = make()
    assert denied(provider, body={"purpose": purpose}) == "purpose"
    with pytest.raises(Denied):
        provider.begin(context(), {"purpose": purpose})
    with pytest.raises(Denied):
        provider.enrol(context(), {"purpose": purpose})
    assert service.calls == []


def test_begin_for_a_login(make):
    assert make().begin(context(), {}) == {}
    assert make().begin(context(), {"purpose": "login"}) == {}


@pytest.mark.parametrize(
    "secret",
    ["eyJzZWNyZXQ.cGF5bG9hZA.c2lnbmF0dXJl", "plain.secret-value.c2lnbmF0dXJl"],
    ids=["jwt-shaped", "redaction-cannot-tell"],
)
def test_no_token_in_logs(make, service, caplog, secret):
    caplog.set_level(logging.DEBUG)
    caplog.set_level(logging.DEBUG, logger="actl")  # the base's loggers stop at WARNING
    provider = make()
    ctx = context({"cf-access-jwt-assertion": secret})
    for answer in ("sig", claims(type="org"), claims(), "keys"):
        service.answers[secret] = answer
        try:
            provider.verify(ctx, {})
        except Denied as refusal:
            assert secret not in f"{refusal} {refusal.code}"
    assert secret not in caplog.text
    assert "c2lnbmF0dXJl" not in caplog.text


@pytest.mark.parametrize("broken", ["Rules", "key_set", "verify"])
def test_a_broken_service_lets_nobody_in(make, service, broken, caplog):
    def fail(*args, **kwargs):
        raise RuntimeError(f"secret {TOKEN}")

    setattr(service, broken, fail)
    assert denied(make()) == "unavailable"
    assert TOKEN not in caplog.text


@pytest.mark.parametrize(
    "answer",
    [
        None,
        "claims",
        [("iss", ISSUER)],
        claims(iss=...),
        claims(iss="https://other-team.cloudflareaccess.com"),
        claims(iss=f"{ISSUER} x"),
    ],
    ids=["none", "text", "list", "no-iss", "other-team", "iss-with-space"],
)
def test_claims_the_service_did_not_verify_let_nobody_in(make, service, seen, answer):
    service.verify = lambda *args, **kwargs: answer
    assert denied(make()) == "unavailable"
    assert seen.rows() == []


def test_the_subject_is_built_from_the_configured_issuer(make, service):
    class Sly(str):
        """Equal to the issuer, but says something else when printed."""

        def __str__(self):
            return "https://other-team.cloudflareaccess.com"

        def __format__(self, spec):
            return str(self)

    service.answers[TOKEN] = claims(iss=Sly(ISSUER))
    assert make().verify(context(), {}).subject == SUBJECT
