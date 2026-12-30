"""Checks the application token that Cloudflare Access adds to every request."""

from __future__ import annotations

import hashlib
import re
import threading
from collections.abc import Callable, Mapping
from typing import Any

from agentctl_core.auth import clean_name
from agentctl_core.auth.types import Availability, Identity, LoginContext, Subject
from agentctl_core.kernel import log
from agentctl_core.kernel.clock import Clock, SystemClock
from agentctl_core.kernel.errors import Denied
from agentctl_core.kernel.store import JsonStore

from . import config
from .seen import Seen

HEADER = config.HEADER
MAX_LIFETIME_S = 2678400.0  # 31 days
EMAIL_RE = re.compile(
    r"[^@\s\x00-\x1f\x7f]{1,64}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z][a-z0-9-]{0,61}[a-z0-9]"
)
SUB_RE = re.compile(r"[\x21-\x7e]{1,255}")
HINT_VERSION = "v1"
NO_AGENT = "\x00none"


def browser_kind(user_agent: str) -> str:
    """The User-Agent without digits, dots and underscores, so an update of the browser or the
    system (iOS writes `17_1_2`) keeps the hint."""
    return re.sub(r"[0-9._]", "", user_agent) or NO_AGENT


def hint(subject: str, user_agent: str) -> str:
    data = "\x00".join((HINT_VERSION, "login-cloudflare", subject, browser_kind(user_agent)))
    return hashlib.sha256(data.encode("utf-8", "surrogatepass")).hexdigest()[:32]


def _label(claims: Mapping[str, Any]) -> str:
    email = claims.get("email")
    if not isinstance(email, str) or not email.isascii() or claims.get("email_verified") is False:
        return ""
    found = email.strip().lower()
    return clean_name(found) if len(found) <= 254 and EMAIL_RE.fullmatch(found) else ""


class AccessProvider:
    id = "login-cloudflare"
    label = "Cloudflare Access"
    kind = "ambient"
    sso = True
    needs = frozenset({"listener:proxy"})
    settings = config.SCHEMA

    def __init__(
        self,
        settings: Callable[[], config.Settings],
        service: Callable[[], Any | None],
        keys_store: JsonStore,
        seen: Seen,
        *,
        clock: Clock | None = None,
    ) -> None:
        self._settings = settings
        self._service = service
        self._keys_store = keys_store
        self.seen = seen
        self._clock = clock or SystemClock()
        self._keys: Any = None
        self._lock = threading.Lock()

    def configured(self) -> bool:
        """With False a listed identity counts for nothing. All of it is settled when the server
        starts; whether Cloudflare answers now is no reason."""
        found = self._settings()
        return found.state == "ok" and found.passed and self._service() is not None

    def available(self, ctx: LoginContext) -> Availability:
        state = self._settings().state
        if state == "off":
            return Availability(False, "Not set up on this server.")
        if state != "ok":
            reason = "The settings are not valid; run actl login-cloudflare check on the host."
            return Availability(False, reason)
        if self._service() is None:
            return Availability(False, "Needs the login-oidc plugin.")
        if ctx.trust != "proxy":
            return Availability(False, "Only through Cloudflare Access.")
        # Without its header the method cannot work here (another proxy's listener): say so, and
        # spare the login page a sign-in that is refused.
        if HEADER not in ctx.headers:
            return Availability(False, "No Access token came with this request.")
        return Availability(True)

    def begin(self, ctx: LoginContext, body: Mapping[str, Any]) -> dict[str, Any]:
        if body.get("purpose", "login") != "login":
            raise Denied("purpose")
        return {}

    def verify(self, ctx: LoginContext, body: Mapping[str, Any]) -> Identity:
        if body.get("purpose", "login") != "login":
            raise Denied("purpose")
        if ctx.trust != "proxy":
            raise Denied("untrusted")
        self._ready()
        token = ctx.headers.get(HEADER)
        if token is None:
            raise Denied("header_missing")
        identity = self.identity_from_token(token, ctx.user_agent)
        self.seen.note(identity.subject, identity.label, ctx.client)
        return identity

    def _ready(self) -> tuple[config.AccessConfig, Any]:
        found, service = self._settings().config, self._service()
        if found is None or service is None:
            raise Denied("unavailable")
        return found, service

    def _claims(self, token: str, store: Any) -> tuple[str, dict[str, Any]]:
        """The configured issuer and the claims the service verified. Whatever the service does
        wrong (raising, rubbish, claims of another issuer), nobody gets in."""
        found, service = self._ready()
        try:
            rules = service.Rules(
                issuer=found.issuer,
                audiences=found.audiences,
                algorithms=("RS256",),
                leeway_s=60.0,
                max_lifetime_s=MAX_LIFETIME_S,
                require_iat=True,
                typ=(),
                max_size=8192,
                kid_required=True,
            )
            keys = self.key_set() if store is None else self.new_key_set(store)
            try:
                claims = service.verify(token, keys, rules, now=self._clock.now())
            except service.JwtError as error:
                raise Denied(f"jwt_{error.code}") from None
        except Denied:
            raise
        except Exception as error:
            log.get(self.id).warning("login-oidc.jwt failed: %s", type(error).__name__)
            raise Denied("unavailable") from None
        if type(claims) is not dict or claims.get("iss") != found.issuer:
            log.get(self.id).warning("login-oidc.jwt answered something unverified")
            raise Denied("unavailable")
        return found.issuer, claims

    def new_key_set(self, store: Any) -> Any:
        found, service = self._ready()
        return service.key_set(found.certs_url, store, clock=self._clock.now)

    def key_set(self) -> Any:
        """The server's own, made on first use, not at boot."""
        with self._lock:
            if self._keys is None:
                self._keys = self.new_key_set(self._keys_store)
            return self._keys

    def identity_from_token(self, token: str, user_agent: str = "", store: Any = None) -> Identity:
        """`store`: a key store of the caller's own (the check command's copy), else the
        server's key set."""
        issuer, claims = self._claims(token, store)
        if claims.get("type") != "app":  # "org" is the global session token
            raise Denied("type")
        sub = claims.get("sub")
        if sub in (None, "") and isinstance(claims.get("common_name"), str):
            raise Denied("service_token")
        if not isinstance(sub, str) or not SUB_RE.fullmatch(sub):
            raise Denied("sub")
        subject = f"{issuer} {sub}"
        kind = hint(subject, user_agent)
        return Identity(self.id, subject, amr=("sso",), device_hint=kind, label=_label(claims))

    def enrol(self, ctx: LoginContext, body: Mapping[str, Any]) -> Subject:
        raise Denied("purpose")  # identities are added on the host

    def forget(self, subject: Subject) -> None:
        return None
