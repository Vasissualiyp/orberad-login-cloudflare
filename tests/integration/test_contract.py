"""What every sign-in method owes the base."""

from __future__ import annotations

import pytest
from agentctl_core.auth.types import LoginContext
from agentctl_core.kernel.store import JsonStore
from agentctl_core.testing.login_contract import LoginProviderContract
from tests.stub_jwt import StubJwtService

from actl_login_cloudflare import config
from actl_login_cloudflare.provider import AccessProvider
from actl_login_cloudflare.seen import Seen

SETTINGS = config.parse({"team": "example-team", "audience": "0123456789abcdef"})


def make(tmp_path) -> AccessProvider:
    service = StubJwtService()
    keys, seen = JsonStore(tmp_path / "keys.json"), Seen(JsonStore(tmp_path / "seen.json"))
    return AccessProvider(lambda: SETTINGS, lambda: service, keys, seen)


class TestAccessProvider(LoginProviderContract):
    """On the base's own context, a listener without trust. No `valid_login`: an ambient
    method answers every request."""

    @pytest.fixture
    def provider(self, tmp_path):
        return make(tmp_path)


class TestAccessProviderTrusted(LoginProviderContract):
    @pytest.fixture
    def ctx(self):
        return LoginContext(
            public_origin="https://agents.example.com",
            secure=True,
            rp_id="agents.example.com",
            listener="proxy",
            trust="proxy",
            client="192.0.2.7",
        )

    @pytest.fixture
    def provider(self, tmp_path):
        return make(tmp_path)
