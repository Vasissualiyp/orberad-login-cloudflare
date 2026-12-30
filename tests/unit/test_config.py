from __future__ import annotations

import pytest
from agentctl_core.kernel.config import Config

from actl_login_cloudflare import config

AUD = "0123456789abcdef"
ISSUER = "https://example-team.cloudflareaccess.com"

SOCKET = {"address": "unix:/run/x/proxy.sock", "trust": "proxy"}


def parse(**section):
    return config.parse({"team": "example-team", "audience": AUD, **section})


def test_empty_is_off():
    assert config.parse({}) == config.OFF
    assert config.from_config({}) == config.OFF


@pytest.mark.parametrize("section", ["example-team", None, ["team"]])
def test_a_section_that_is_no_table_is_invalid(section):
    assert config.parse(section).state == "invalid"


@pytest.mark.parametrize(
    "team", ["example-team", "example-team.cloudflareaccess.com", "a", "a" * 63]
)
def test_team_forms(team):
    found = parse(team=team)
    assert found.state == "ok"
    name = team.removesuffix(".cloudflareaccess.com")
    assert found.config.issuer == f"https://{name}.cloudflareaccess.com"
    assert found.config.certs_url == f"{found.config.issuer}/cdn-cgi/access/certs"
    if name == "example-team":
        assert found.config.issuer == ISSUER


@pytest.mark.parametrize(
    "team",
    [
        "Example-Team",
        "example-team.cloudflareaccess.com.evil.example.com",
        "evil.example.com",
        "-x",
        "x-",
        "a" * 64,
        "example_team",
        "https://example-team.cloudflareaccess.com",
        "example-team.cloudflareaccess.com.",
        "example-team.",
        "example-team\n",
        "example-team/x",
        "",
        None,
        7,
    ],
)
def test_team_refused(team):
    found = parse(team=team)
    assert found.state == "invalid"
    assert found.config is None
    assert any(problem.startswith("team ") for problem in found.problems)


def test_audience_forms_and_rules():
    assert parse(audience=AUD).config.audiences == (AUD,)
    assert parse(audience=[AUD, "second.aud_tag-1"]).config.audiences == (AUD, "second.aud_tag-1")
    assert parse(audience=[f"audience-{n}" for n in range(8)]).state == "ok"
    for bad in (
        [f"audience-{n}" for n in range(9)],
        [],
        [AUD, AUD],
        "a" * 7,
        "a" * 129,
        "audience with space",
        AUD + "\n",
        [AUD, 1],
        None,
        12345678,
    ):
        found = parse(audience=bad)
        assert found.state == "invalid", bad
        assert any(problem.startswith("audience ") for problem in found.problems)


def test_both_keys_are_required():
    assert config.parse({"team": "example-team"}).state == "invalid"
    assert config.parse({"audience": AUD}).state == "invalid"


def test_unknown_key():
    found = parse(**{"audiance\x1b" + "x" * 100: 1})
    assert found.state == "invalid"
    assert found.config is None
    assert found.problems[0].startswith("unknown key: audiance")
    assert "\x1b" not in found.problems[0]
    assert len(found.problems[0]) < 60


def test_schema_describes_the_two_keys():
    assert set(config.SCHEMA["properties"]) == {"team", "audience"}
    assert config.SCHEMA["additionalProperties"] is False


@pytest.mark.parametrize(
    ("listen", "passed"),
    [
        ([{**SOCKET, "identity_headers": ["cf-access-jwt-assertion"]}], True),
        (
            [
                {"address": "127.0.0.1:8790"},
                {**SOCKET, "identity_headers": ["cf-access-jwt-assertion"]},
            ],
            True,
        ),
        ([SOCKET], False),
        ([{"address": "127.0.0.1:8790"}], False),
        ([{"address": "nowhere"}], False),
    ],
)
def test_whether_a_proxy_listener_hands_the_header_on(listen, passed):
    data = {
        "plugins": {"login-cloudflare": {"team": "example-team", "audience": AUD}},
        "web": {"listen": listen},
    }
    assert config.from_config(Config(data)).passed is passed
