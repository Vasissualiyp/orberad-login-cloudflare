"""The `[plugins.login-cloudflare]` section, read from the config files only."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any

from agentctl_core.auth.exposure import ExposureError, parse_listen

# The only input: the e-mail header and the CF_Authorization cookie are never read.
HEADER = "cf-access-jwt-assertion"
DOMAIN = ".cloudflareaccess.com"
# Lower case only and no dots: a typo must not send the key fetches to another host.
TEAM_RE = re.compile(r"([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.cloudflareaccess\.com)?")
AUD_RE = re.compile(r"[A-Za-z0-9._-]{8,128}")
_AUD = {"type": "string", "pattern": f"^{AUD_RE.pattern}$"}
_AUDS = {"type": "array", "minItems": 1, "maxItems": 8, "uniqueItems": True, "items": _AUD}
SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "team": {"type": "string", "pattern": f"^{TEAM_RE.pattern}$"},
        "audience": {"oneOf": [_AUD, _AUDS]},
    },
    "required": ["team", "audience"],
}


@dataclass(frozen=True)
class AccessConfig:
    team: str  # without the domain
    audiences: tuple[str, ...]

    @property
    def issuer(self) -> str:
        return f"https://{self.team}{DOMAIN}"

    @property
    def certs_url(self) -> str:
        return f"{self.issuer}/cdn-cgi/access/certs"


@dataclass(frozen=True)
class Settings:
    state: str  # "off" | "ok" | "invalid"
    config: AccessConfig | None = None
    problems: tuple[str, ...] = ()
    passed: bool = True  # a listener hands the header on


OFF = Settings("off")


def parse(section: object) -> Settings:
    if not isinstance(section, Mapping):
        return Settings("invalid", problems=("plugins.login-cloudflare must be a table.",))
    if not section:
        return OFF
    problems = [
        f"unknown key: {''.join(c for c in str(key)[:40] if c.isprintable())}"
        for key in section
        if key not in SCHEMA["properties"]
    ]
    team = section.get("team")
    found = TEAM_RE.fullmatch(team) if isinstance(team, str) else None
    if not found:
        problems.append('team must be your Access team name in lower case, such as "example-team".')
    audience = section.get("audience")
    values = [audience] if isinstance(audience, str) else audience
    if not (
        isinstance(values, list)
        and 1 <= len(values) <= 8
        and all(isinstance(v, str) and AUD_RE.fullmatch(v) for v in values)
        and len(set(values)) == len(values)
    ):
        problems.append("audience must be the AUD tag of your Access application, or up to 8.")
    if problems or not found:
        return Settings("invalid", problems=tuple(problems))
    return Settings("ok", AccessConfig(found.group(1), tuple(values)))


def passed(config: Any, header: str) -> bool:
    """Whether a proxy listener hands this header on; without one nobody can sign in."""
    try:
        specs = [parse_listen(entry, own_uid=os.getuid()) for entry in config.get("web.listen", [])]
    except ExposureError:
        return False  # the server does not start with these
    return any(spec.trust == "proxy" and header in spec.identity_headers for spec in specs)


def from_config(config: Any) -> Settings:
    found = parse(config.get("plugins.login-cloudflare", {}))
    if found.config is None:
        return found
    return replace(found, passed=passed(config, HEADER))
