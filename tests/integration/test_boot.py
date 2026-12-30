"""The plugin in the base: what boots, what is skipped, what boot must not do."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest
from agentctl_core import builtin
from agentctl_core.auth.types import LoginContext
from agentctl_core.kernel import config as core_config
from agentctl_core.kernel.boot import Booted, boot
from agentctl_core.kernel.paths import Paths
from agentctl_core.testing import plugins
from tests.conftest import OIDC, ROOT, need_oidc
from tests.stub_jwt import StubJwtService, StubOidc
from tests.support import netguard

from actl_login_cloudflare import Plugin, contributor

PYTHONPATH = os.pathsep.join([str(ROOT / "src"), os.environ.get("PYTHONPATH", "")])
SECTION = {"team": "example-team", "audience": "0123456789abcdef"}


def booted_with(
    section: object = SECTION, *, others: tuple = (), light: bool = False, data: dict | None = None
) -> Booted:
    cfg = core_config.Config(data or {"plugins": {"login-cloudflare": section}})
    make = builtin.light_contributors if light else builtin.contributors
    found = make(config=cfg, env={})
    return boot(
        [*found, *others, contributor],
        paths=Paths.from_env(),
        config=cfg,
        disabled=builtin.disabled_owners(cfg),
    )


def stub(version: str = "1.0") -> StubOidc:
    return StubOidc(StubJwtService(), version)


def entry(booted: Booted, owner: str = "login-cloudflare"):
    (found,) = [e for e in booted.report if e.owner == owner]
    return found


def provider(booted: Booted):
    return booted.points.get("core.login_providers", "login-cloudflare")


def tunneled() -> LoginContext:
    return LoginContext(
        public_origin="https://agents.example.com",
        secure=True,
        rp_id="agents.example.com",
        listener="proxy",
        trust="proxy",
        client="192.0.2.7",
        headers={"cf-access-jwt-assertion": "token"},
    )


def real_trees() -> list[Path]:
    need_oidc()
    return [ROOT, OIDC]


def test_boots_with_core_and_oidc() -> None:
    booted = plugins.boot_with(real_trees(), backend="fixture")
    for owner in ("login-cloudflare", "login-oidc"):
        assert plugins.report_of(booted, owner).status == "ok", booted.report
    found = provider(booted)
    assert (found.kind, found.sso, found.label) == ("ambient", True, "Cloudflare Access")
    assert found.needs == frozenset({"listener:proxy"})
    assert booted.points.get("core.cli", "login-cloudflare").inside_agent == "allow"
    assert booted.services.get("login-oidc.jwt", ">=1.0,<2") is not None
    assert found._service() is booted.services.get("login-oidc.jwt")


def test_skipped_without_oidc() -> None:
    booted = booted_with()
    assert entry(booted).status == "skipped"
    assert entry(booted).reason == "requires login-oidc, which is not installed"
    assert provider(booted) is None


def test_an_installed_tree_is_blocked_without_oidc() -> None:
    booted = plugins.boot_with([ROOT])
    assert not [e for e in booted.report if e.owner == "login-cloudflare" and e.status == "ok"]
    assert provider(booted) is None


def test_disabled_oidc_skips_it() -> None:
    data = {"plugins": {"disabled": ["login-oidc"], "login-cloudflare": SECTION}}
    booted = booted_with(others=(stub(),), data=data)
    assert entry(booted).status == "skipped"
    assert "disabled" in entry(booted).reason
    assert provider(booted) is None


@pytest.mark.parametrize("version", ["0.9", "2.0"])
def test_another_service_version_turns_it_off(version: str) -> None:
    booted = booted_with(others=(stub(version),))
    assert entry(booted).status == "ok", entry(booted).reason
    state = provider(booted).available(tunneled())
    assert (state.ok, state.reason) == (False, "Needs the login-oidc plugin.")


def test_light_boot() -> None:
    assert entry(booted_with(others=(stub(),), light=True)).status == "ok"


def test_without_auth_package(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("agentctl_core.auth", "agentctl_core.auth.types"):
        monkeypatch.setitem(sys.modules, name, None)
    contributed: list = []
    api = SimpleNamespace(points=SimpleNamespace(contribute=lambda *a: contributed.append(a)))
    Plugin().register(api)
    assert contributed == []


def test_register_imports_nothing_heavy() -> None:
    script = """
import json, sys
from agentctl_core import builtin
from agentctl_core.kernel import config
from agentctl_core.kernel.boot import boot
from agentctl_core.kernel.paths import Paths
from tests.stub_jwt import StubOidc
import actl_login_cloudflare
cfg = config.Config({})
found = builtin.light_contributors(config=cfg, env={}) + [StubOidc(None)]
if sys.argv[1] == "with":
    found.append(actl_login_cloudflare.contributor)
booted = boot(found, paths=Paths.from_env(), config=cfg)
assert all(e.status == "ok" for e in booted.report), booted.report
heavy = ("cryptography", "ssl", "urllib.request", "http.client", "subprocess", "socket",
         "actl_login_oidc")
print(json.dumps([name for name in heavy if name in sys.modules]))
"""

    def loaded(mode: str) -> set[str]:
        found = subprocess.run(
            [sys.executable, "-P", "-c", script, mode],
            env={**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT), PYTHONPATH])},
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        )
        return set(json.loads(found.stdout))

    assert loaded("with") - loaded("without") == set()


def test_settings_come_from_files_only() -> None:
    paths = Paths.from_env()
    paths.ensure()
    other = {"login-cloudflare": {"team": "other-team", "audience": "fedcba9876543210"}}
    (paths.state_dir / "settings.json").write_text(json.dumps({"items": other}))
    booted = booted_with(others=(stub(),))
    assert provider(booted)._settings().config.team == "example-team"
    off = booted_with({}, others=(stub(),))
    assert provider(off).available(tunneled()).reason == "Not set up on this server."
    assert not [s for s in booted.points.items("core.settings") if s.owner == "login-cloudflare"]


@pytest.mark.parametrize(
    "section", [{"team": 5}, {"nope": "x"}, "text", {"team": "Example", "audience": "x"}]
)
def test_broken_section_never_fails_boot(section: object) -> None:
    booted = booted_with(section, others=(stub(),))
    assert entry(booted).status == "ok", entry(booted).reason
    state = provider(booted).available(tunneled())
    assert not state.ok
    assert "actl login-cloudflare check" in state.reason


def test_boot_writes_nothing() -> None:
    netguard.BLOCKED.clear()
    oidc = stub()
    booted = booted_with(others=(oidc,))
    assert entry(booted).status == "ok"
    assert oidc.service.sets == []  # the key set is not made at boot
    directory = Paths.from_env().plugin_state_dir / "login-cloudflare"
    assert not directory.exists() or not any(directory.iterdir())
    assert netguard.BLOCKED == []


def test_manifest(tmp_path: Path) -> None:
    manifest = tomllib.loads((ROOT / "plugin.toml").read_text())
    assert (manifest["id"], contributor.id, contributor.owner) == ("login-cloudflare",) * 3
    assert manifest["requires"] == {"core": ">=1.13,<2", "login-oidc": ">=0.1,<1"}
    assert contributor.requires == ("login-oidc",)
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert manifest["version"] == project["version"]
    assert [p.name for p in (ROOT / "src").iterdir() if (p / "__init__.py").is_file()] == [
        "actl_login_cloudflare"
    ]
    listed = subprocess.run(
        ["git", "ls-files", "-s"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.splitlines()
    assert not [line for line in listed if line.startswith(("120000", "160000"))]
    assert not [line for line in listed if line.endswith(".pyc")]
    # The check boots the tree on trial, so what it requires must be installed there.
    home = plugins.home_with(real_trees()[1:], tmp_path / "home")
    found = subprocess.run(
        [sys.executable, "-P", "-m", "agentctl_core", "plugin", "check", str(ROOT)],
        env={**os.environ, "ACTL_HOME": str(home), "PYTHONPATH": PYTHONPATH},
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert found.returncode == 0, found.stdout + found.stderr
