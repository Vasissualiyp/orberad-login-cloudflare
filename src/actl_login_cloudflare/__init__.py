"""Sign in with the Cloudflare Access login in front of the server."""

from __future__ import annotations

from typing import Any


class Plugin:
    id = "login-cloudflare"
    owner = "login-cloudflare"
    requires: tuple[str, ...] = ("login-oidc",)
    optional: tuple[str, ...] = ()

    def register(self, api: Any) -> None:
        try:
            import agentctl_core.auth.types  # noqa: F401 - a node has no login package
        except ImportError:
            return
        from agentctl_core.kernel.contrib import CliCommand

        from . import config
        from .provider import AccessProvider
        from .seen import Seen

        settings: list[config.Settings] = []
        service: list[Any] = []

        def ready(booted: Any) -> None:
            settings.append(config.from_config(booted.config))
            service.append(booted.services.get("login-oidc.jwt", ">=1.0,<2"))

        api.on_ready(ready)
        provider = AccessProvider(
            lambda: settings[0] if settings else config.OFF,
            lambda: service[0] if service else None,
            api.store("keys"),
            Seen(api.store("seen"), clock=api.clock),
            clock=api.clock,
        )
        api.points.contribute("core.login_providers", provider)
        help_text = "check and help Cloudflare Access sign-in"
        command = CliCommand("login-cloudflare", help_text, "actl_login_cloudflare.cli:COMMAND")
        api.points.contribute("core.cli", command)


contributor = Plugin()
