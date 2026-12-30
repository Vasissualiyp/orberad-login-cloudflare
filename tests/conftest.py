"""Isolation is core's pytest plugin; here is what this plugin adds to it."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def checkout(plugin: str, variable: str) -> Path:
    """Another plugin's source tree: named by the variable, else a clone beside this one."""
    return Path(os.environ.get(variable) or ROOT.parent / f"orberad-{plugin}").expanduser()


def need(tree: Path, plugin: str, variable: str) -> None:
    """Skip, saying what to do, when that tree is not there."""
    if not (tree / "src").is_dir():
        pytest.skip(
            f"needs the source of the {plugin} plugin at {tree}: clone it there or set {variable}"
            " (README, Development)"
        )


def need_oidc() -> None:
    need(OIDC, "login-oidc", "ORBERAD_LOGIN_OIDC_TREE")


def need_proxy() -> None:
    need(PROXY, "login-proxy", "ORBERAD_LOGIN_PROXY_TREE")


OIDC = checkout("login-oidc", "ORBERAD_LOGIN_OIDC_TREE")  # required by this plugin
PROXY = checkout("login-proxy", "ORBERAD_LOGIN_PROXY_TREE")  # only for the side-by-side tests
sys.path.insert(0, str(ROOT))  # for tests.support
if (OIDC / "src").is_dir():
    sys.path.append(str(OIDC / "src"))

pytest_plugins = ["orberad.testing.isolation"]


@pytest.fixture(autouse=True, scope="session")
def _record_blocked(_block_network: None) -> None:
    # Imported here: core's isolation module has to be registered as a pytest plugin first.
    from tests.support import netguard

    netguard.install()


@pytest.fixture
def short_dir() -> Iterator[str]:
    """For unix sockets: their paths must stay under 104 bytes."""
    directory = tempfile.mkdtemp(prefix="orberad-px-", dir="/tmp")
    yield directory
    shutil.rmtree(directory, ignore_errors=True)
