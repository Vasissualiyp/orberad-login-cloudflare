"""The token rules through this plugin, with the real service of login-oidc."""

from __future__ import annotations

import json
import time

import pytest
from tests.conftest import OIDC

pytest.importorskip(
    "actl_login_oidc.service",
    reason=f"needs the source of the login-oidc plugin at {OIDC}: clone it there or set"
    " ACTL_LOGIN_OIDC_TREE (README, Development)",
)

from actl_login_oidc import fetch as oidc_fetch
from actl_login_oidc.service import JwtService
from agentctl_core.auth.types import LoginContext
from agentctl_core.kernel.clock import FakeClock
from agentctl_core.kernel.errors import Denied
from agentctl_core.kernel.paths import Paths
from agentctl_core.kernel.store import JsonStore
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from tests.support import access

from actl_login_cloudflare import config
from actl_login_cloudflare.provider import AccessProvider
from actl_login_cloudflare.seen import Seen

SETTINGS = config.parse({"team": access.TEAM, "audience": access.AUD})


class Cloudflare:
    """Stands where the certs address would answer: down until `keys` are set."""

    def __init__(self) -> None:
        self.calls = 0
        self.keys: list | None = None

    def get(self, url: str, **kwargs: object) -> bytes:
        assert url == access.CERTS_URL
        self.calls += 1
        if self.keys is None:
            raise oidc_fetch.FetchError("network")
        return json.dumps({"keys": self.keys}).encode()


@pytest.fixture
def cloudflare(monkeypatch):
    stand_in = Cloudflare()
    monkeypatch.setattr(oidc_fetch, "get", stand_in.get)
    return stand_in


@pytest.fixture
def paths():
    found = Paths.from_env()
    found.ensure()
    return found


@pytest.fixture
def clock():
    return FakeClock(time.time())


@pytest.fixture
def make(paths, clock, cloudflare, tmp_path):
    def build(*privates, prefill=True, **stored):
        if prefill:
            access.prefill(paths, *(privates or [access.key()]), **stored)
        store = JsonStore(paths.plugin_state_dir / "login-cloudflare" / "keys.json", clock=clock)
        seen = Seen(JsonStore(tmp_path / "seen.json"), clock=clock)
        service = JwtService()
        return AccessProvider(lambda: SETTINGS, lambda: service, store, seen, clock=clock)

    return build


def code_of(provider, token: str) -> str:
    with pytest.raises(Denied) as refusal:
        provider.identity_from_token(token)
    return refusal.value.code


def test_valid_token(make, cloudflare):
    provider = make()
    ctx = LoginContext(
        public_origin="https://agents.example.com",
        secure=True,
        rp_id="agents.example.com",
        listener="proxy",
        trust="proxy",
        client="192.0.2.7",
        headers={"cf-access-jwt-assertion": access.token()},
    )
    identity = provider.verify(ctx, {})
    assert (identity.subject, identity.label) == (access.SUBJECT, "alice@example.com")
    assert cloudflare.calls == 0


@pytest.mark.parametrize("what", ["flip_sig", "swap_payload", "header"])
def test_tampering(make, what):
    head, payload, signature = access.token().split(".")
    if what == "flip_sig":
        signature = ("A" if signature[9] != "A" else "B").join([signature[:9], signature[10:]])
    elif what == "swap_payload":
        payload = access.token(sub="mallory").split(".")[1]
    else:
        head = access.b64url(json.dumps({"alg": "RS256", "kid": "k1", "x": 1}).encode())
    assert code_of(make(), f"{head}.{payload}.{signature}") == "jwt_sig"


def test_alg(make, paths):
    provider = make()
    assert code_of(provider, access.token(alg="none")) == "jwt_alg"
    assert code_of(provider, access.token(alg="none").rpartition(".")[0] + ".") == "jwt_format"
    assert code_of(provider, access.token(alg="HS256")) == "jwt_alg"
    assert code_of(provider, access.token(alg="PS256")) == "jwt_alg"


def test_alg_es256_with_its_key_in_the_store(make):
    other = ec.generate_private_key(ec.SECP256R1())
    provider = make(access.key(), other)
    assert code_of(provider, access.token(other, alg="ES256", kid="k2")) == "jwt_alg"


def test_kid(make, cloudflare):
    provider = make()
    assert code_of(provider, access.token(kid=None)) == "jwt_kid"
    assert code_of(provider, access.token(kid="unknown")) == "jwt_kid"
    assert code_of(provider, access.token(rsa.generate_private_key(65537, 2048))) == ("jwt_sig")


def test_weak_key_in_store_is_ignored(make):
    weak = access.key(1024)
    assert code_of(make(weak), access.token(weak)) == "jwt_keys"


@pytest.mark.parametrize(
    ("over", "code"),
    [
        ({"aud": ["another-application"]}, "jwt_aud"),
        ({"iss": "https://other-team.cloudflareaccess.com"}, "jwt_iss"),
        ({"exp": -3600}, "jwt_exp"),
        ({"exp": 32 * 86400}, "jwt_lifetime"),
        ({"nbf": 3600}, "jwt_nbf"),
        ({"iat": 3600}, "jwt_iat"),
        ({"iat": access.DROP}, "jwt_iat"),
    ],
    ids=["aud", "iss", "exp-past", "exp-32-days", "nbf", "iat-future", "iat-missing"],
)
def test_claims(make, over, code):
    # times are written as seconds from now
    now = int(time.time())
    times = {k: now + v for k, v in over.items() if k in ("exp", "nbf", "iat") and type(v) is int}
    assert code_of(make(), access.token(**{**over, **times})) == code


def test_a_month_is_still_accepted(make):
    token = access.token(exp=int(time.time()) + 30 * 86400)
    assert make().identity_from_token(token).subject == access.SUBJECT


def test_aud_list_containing_ours(make):
    token = access.token(aud=["another-application", access.AUD])
    assert make().identity_from_token(token).subject == access.SUBJECT


def test_duplicate_aud_key_cannot_smuggle(make):
    body = json.dumps(access.claims(aud=["another-application"]))
    raw = (body[:-1] + f', "aud": ["{access.AUD}"]}}').encode()
    assert code_of(make(), access.token(raw_payload=raw)) == "jwt_payload"


def test_size(make):
    assert code_of(make(), "a" * 8193) == "jwt_size"


def test_unknown_kid_fetches_once_a_minute(make, cloudflare, clock):
    provider = make()
    for number in range(50):
        assert code_of(provider, access.token(kid=f"random{number}")) == "jwt_kid"
        clock.advance(59 / 50)
    assert cloudflare.calls == 1
    clock.advance(5)
    assert code_of(provider, access.token(kid="another")) == "jwt_kid"
    assert cloudflare.calls == 2


def test_rotation(make, cloudflare):
    provider = make()
    new = rsa.generate_private_key(65537, 2048)
    cloudflare.keys = [access.jwk(new, "k2")]
    assert provider.identity_from_token(access.token(new, kid="k2")).subject == access.SUBJECT
    assert cloudflare.calls == 1
    # The old key is gone at once. It is unknown now, so it earns one more look, then none.
    assert code_of(provider, access.token()) == "jwt_kid"
    assert code_of(provider, access.token()) == "jwt_kid"
    assert cloudflare.calls == 2


def test_closed_after_a_day(make, cloudflare):
    provider = make(fetched_at=time.time() - 86401)
    assert code_of(provider, access.token()) == "jwt_keys"
    assert cloudflare.calls == 1


def test_still_open_within_the_day(make, cloudflare):
    provider = make(fetched_at=time.time() - 86000)
    assert provider.identity_from_token(access.token()).subject == access.SUBJECT


def test_store_of_another_team_is_ignored(make):
    url = "https://other-team.cloudflareaccess.com/cdn-cgi/access/certs"
    assert code_of(make(url=url), access.token()) == "jwt_keys"


def test_unreachable_without_any_keys(make, cloudflare):
    assert code_of(make(prefill=False), access.token()) == "jwt_keys"
    assert cloudflare.calls == 1


def test_verify_is_fast_enough(make):
    provider, token = make(), access.token()
    began = time.monotonic()
    for _ in range(200):
        provider.identity_from_token(token)
    assert time.monotonic() - began < 2


def _signed_by(private, head: dict) -> str:
    parts = (json.dumps(head).encode(), json.dumps(access.claims()).encode())
    body = ".".join(access.b64url(part) for part in parts)
    return f"{body}.{access.b64url(access._sign(private, 'RS256', body.encode()))}"


@pytest.mark.parametrize(
    ("head", "code"),
    [
        ({"kid": "k1", "jku": "https://127.0.0.1:1/keys"}, "jwt_sig"),
        ({"kid": "k1", "x5u": "https://127.0.0.1:1/cert"}, "jwt_sig"),
        ({"kid": "k1", "jwk": "ATTACKER"}, "jwt_sig"),
        ({"jwk": "ATTACKER"}, "jwt_kid"),
        ({"kid": "../../keys.json"}, "jwt_kid"),
        ({"kid": "k" * 300}, "jwt_kid"),
        ({"kid": 1}, "jwt_kid"),
        ({"kid": ["k1"]}, "jwt_kid"),
    ],
    ids=["jku", "x5u", "jwk", "jwk-no-kid", "kid-path", "kid-long", "kid-int", "kid-list"],
)
def test_a_key_named_in_the_token_is_never_used(make, cloudflare, head, code):
    """Signed by a key of the attacker's that the header points at or carries."""
    attacker = rsa.generate_private_key(65537, 2048)
    if head.get("jwk") == "ATTACKER":
        head = {**head, "jwk": access.jwk(attacker, "k1")}
    assert code_of(make(), _signed_by(attacker, {"alg": "RS256", **head})) == code
    assert cloudflare.calls <= 1  # an unknown kid may cause one look at Cloudflare, nothing else
