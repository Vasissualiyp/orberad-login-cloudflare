"""A stand-in for the service login-oidc.jwt and for the plugin that provides it."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

CODES = (
    *("size", "format", "header", "alg", "kid", "key", "sig", "payload", "iss", "aud", "exp"),
    *("nbf", "iat", "lifetime", "typ", "keys"),
)


@dataclass(frozen=True)
class Rules:
    issuer: str
    audiences: tuple[str, ...]
    algorithms: tuple[str, ...]
    leeway_s: float = 60.0
    max_lifetime_s: float = 86400.0
    require_iat: bool = True
    typ: tuple[str, ...] = ()
    max_size: int = 8192
    kid_required: bool = True


class JwtError(Exception):
    def __init__(self, code: str) -> None:
        assert code in CODES
        super().__init__(code)
        self.code = code


@dataclass
class StubKeySet:
    url: str
    refreshed: int = 0
    ok: bool = True
    closed: bool = False

    def refresh(self) -> bool:
        self.refreshed += 1
        return self.ok

    def status(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "kids": ["k1"],
            "count": 1,
            "fetched_at": 1.0,
            "failed_at": None,
            "age_s": 120,
            "closed": self.closed,
        }


@dataclass
class StubJwtService:
    Rules = Rules
    JwtError = JwtError
    CODES = CODES

    answers: dict[str, dict[str, Any] | str] = field(default_factory=dict)
    calls: list[tuple[str, Rules]] = field(default_factory=list)
    sets: list[StubKeySet] = field(default_factory=list)
    ok: bool = True
    closed: bool = False

    def key_set(self, url: str, store: Any, *, ca_file: str = "", clock: Any = None) -> StubKeySet:
        self.sets.append(StubKeySet(url, ok=self.ok, closed=self.closed))
        return self.sets[-1]

    def verify(self, token: str, key_set: Any, rules: Rules, *, now: float | None = None) -> dict:
        self.calls.append((token, rules))
        answer = self.answers.get(token, "format")
        if isinstance(answer, str):
            raise JwtError(answer)
        return dict(answer)


class StubOidc:
    """Stands where login-oidc would: the owner this plugin requires, providing the service."""

    id = owner = "login-oidc"
    requires: tuple[str, ...] = ()
    optional: tuple[str, ...] = ()

    def __init__(self, service: StubJwtService | None, version: str = "1.0") -> None:
        self.service, self.version = service, version

    def register(self, api: Any) -> None:
        if self.service is not None:
            api.services.provide("login-oidc.jwt", self.service, version=self.version)
