"""`actl login-cloudflare check|seen`. Neither changes the sign-in settings."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
from typing import Any, TextIO

from agentctl_core.auth.exposure import ExposureError, parse_listen
from agentctl_core.auth.identities import Identities
from agentctl_core.kernel.errors import Denied
from agentctl_core.kernel.store import JsonStore

from . import config
from .provider import HEADER
from .seen import add_command

ID = "login-cloudflare"
TOKEN_CHARS = 16384
# Before `actl web login try` an entry ending so brought the button up. It never signs in (a user ID
# holds no space), but core counts it as listed.
NOBODY = "first sign-in"
EXAMPLE = '[plugins.login-cloudflare]\nteam = "example-team"\naudience = "<AUD tag>"'
Line = tuple[str, str, str, str]  # id, status, detail, fix


class _Memory:
    """A copy of the server's key store: the command changes nothing, that cache included."""

    def __init__(self, booted: Any) -> None:
        self.document = JsonStore(booted.paths.plugin_state_dir / ID / "keys.json").read()

    def read(self) -> dict[str, Any]:
        return dict(self.document)

    def update(self, change: Any) -> None:
        self.document = change(self.read()) or self.document


def _config(found: config.Settings) -> Line:
    if found.config is not None:
        return ("config", "ok", f"team {found.config.team}", "")
    if found.state == "off":
        return ("config", "fail", "not set up", EXAMPLE)
    return ("config", "fail", "the settings are not valid", "\n".join(found.problems))


def _oidc(booted: Any) -> Line:
    if booted.services.get("login-oidc.jwt", ">=1.0,<2") is None:
        return ("oidc", "fail", "login-oidc is missing", "install and enable login-oidc (>=0.1,<1)")
    return ("oidc", "ok", f"login-oidc.jwt {booted.services.version('login-oidc.jwt')}", "")


def _listener(booted: Any) -> Line:
    try:
        entries = booted.config.get("web.listen", [])
        specs = [parse_listen(entry, own_uid=os.getuid()) for entry in entries]
    except ExposureError:
        return ("listener", "fail", "the listeners are not valid", "run actl doctor --exposure")
    tunnels = [s for s in specs if s.trust == "proxy" and HEADER in s.identity_headers]
    if not tunnels:
        fix = (
            f'[[web.listen]]\naddress = "unix:{booted.paths.state_dir}/run/proxy.sock"\n'
            f'trust = "proxy"\nidentity_headers = ["{HEADER}"]'
        )
        return ("listener", "fail", f"no proxy listener passes {HEADER}", fix)
    # cloudflared hands on what the client sends, so another name here can be made up: whoever
    # passes Access could name any user to the method that reads it.
    others = {n for s in tunnels for n in s.identity_headers if not n.startswith("cf-")}
    if others:
        note = f"the tunnel's listener also believes {', '.join(sorted(others))}"
        fix = "anyone who passes Access can make these up: give them a listener of their own"
        return ("listener", "fail", note, fix)
    return ("listener", "ok", f"a proxy listener passes {HEADER}", "")


def _public_url(booted: Any) -> Line:
    url = booted.config.get("web.public_url", "")
    if not url:
        return ("public_url", "fail", "web.public_url is not set", "set it under [web]")
    if not url.startswith("https://"):
        note = "not https: Access always serves https, so an http address here means testing"
        return ("public_url", "warn", note, "")
    return ("public_url", "ok", url, "")


def _keys(booted: Any, provider: Any) -> Line:
    try:
        keys = provider.new_key_set(_Memory(booted))
        fetched = keys.refresh()
        status = keys.status()
    except Exception as error:
        return ("keys", "fail", f"login-oidc.jwt failed: {type(error).__name__}", "")
    if fetched:
        return ("keys", "ok", f"{status['count']} keys from {status['url']}", "")
    if not status["closed"]:
        age = status["age_s"]
        note = f"could not fetch now; cached keys are {age} s old (refused after 24 h)"
        return ("keys", "warn", note, "")
    return ("keys", "fail", f"no usable keys: cannot fetch {status['url']}", "")


def _identity(booted: Any, found: config.Settings) -> Line:
    listed = Identities(booted.paths).list()["items"]
    subjects = {str(i.get("subject", "")) for i in listed if i.get("provider") == ID}
    helpers = sorted(s for s in subjects if s.endswith(f" {NOBODY}"))
    if helpers:
        remove = [f"actl web login remove identity {ID} {shlex.quote(s)}" for s in helpers]
        if len(helpers) == len(subjects):
            note = "only a helper entry is listed, which is nobody: press the button it shows, see"
            note += " who it was, list yourself, and remove the helper last"
            return ("identity", "warn", note, "\n".join([f"actl {ID} seen", *remove]))
        note = "a helper entry is listed that is nobody, yet counts as a sign-in method; remove it"
        return ("identity", "warn", note, "\n".join(remove))
    if subjects:
        return ("identity", "ok", "an identity is listed", "")
    if found.config is None:
        return ("identity", "warn", "nobody listed yet", "")
    note = "nobody listed yet: show the button for 10 minutes, press it, then see who it was"
    return ("identity", "warn", note, f"actl web login try {ID}\nactl {ID} seen")


def _machines(booted: Any) -> Line:
    value = booted.config.get(f"login.{ID}.confirm_new_machines", True)
    if value is False:
        note = "any browser signed in at Access gets in without your confirmation"
        return ("machines", "warn", note, "")
    if not isinstance(value, bool):
        note = "confirm_new_machines is not true or false; core treats it as true"
        return ("machines", "warn", note, "")
    return ("machines", "ok", "a new kind of browser is confirmed once", "")


def _print_lines(lines: list[Line], out: TextIO) -> None:
    for name, status, detail, fix in lines:
        print(f"{status:<4}  {name:<10}  {detail}", file=out)
        for extra in fix.splitlines():
            print(f"      {extra}", file=out)


def _check(booted: Any, provider: Any, as_json: bool, out: TextIO) -> int:
    found = config.from_config(booted.config)
    lines = [_config(found), _oidc(booted)]
    usable = all(line[1] == "ok" for line in lines)
    lines += [_listener(booted), _public_url(booted)]
    skipped = ("keys", "warn", "not checked: fix config first", "")
    lines.append(_keys(booted, provider) if usable else skipped)
    lines += [_identity(booted, found), _machines(booted)]
    ok = all(line[1] != "fail" for line in lines)
    if as_json:
        checks = [dict(zip(("id", "status", "detail", "fix"), line, strict=True)) for line in lines]
        print(json.dumps({"ok": ok, "checks": checks}), file=out)
    else:
        _print_lines(lines, out)
    return 0 if ok else 1


def _check_token(booted: Any, provider: Any, as_json: bool, out: TextIO) -> int:
    settings = config.from_config(booted.config)
    failed = [line for line in (_config(settings), _oidc(booted)) if line[1] != "ok"]
    result = {"ok": False, "code": None, "subject": None, "label": None, "command": None}
    try:
        token = sys.stdin.readline(TOKEN_CHARS + 2).removesuffix("\n").removesuffix("\r")
        found = provider.identity_from_token(token, store=_Memory(booted))
        row = {"subject": found.subject, "label": found.label}
        result |= {"ok": True, **row, "command": add_command(ID, row)}
    except Denied as refusal:
        result["code"] = refusal.code
    except UnicodeError:
        result["code"] = "jwt_format"
    if as_json:
        print(json.dumps(result), file=out)
        return 0 if result["ok"] else 1
    _print_lines(failed, out)
    if not result["ok"]:
        print(f"refused: {result['code']}", file=out)
        return 1
    print(f"ok  {result['subject']}  {result['label']}".rstrip(), file=out)
    print(f"  {result['command']}", file=out)
    return 0


def _seen(provider: Any, as_json: bool, out: TextIO) -> int:
    rows = [{**row, "command": add_command(ID, row)} for row in provider.seen.rows()]
    if as_json:
        print(json.dumps({"seen": rows}), file=out)
    elif not rows:
        print(f"Nobody has signed in with {provider.label} yet.", file=out)
    else:
        print(
            f"Signed in at {provider.label} lately, newest first. A row only says who signed in "
            "at Access: add only your own identity.",
            file=out,
        )
        for row in rows:
            who = row["label"] or row["subject"]
            print(f"{row['at']}  {who}  from {row['client']}\n  {row['command']}", file=out)
    return 0


class Command:
    def configure(self, parser: argparse.ArgumentParser) -> None:
        verbs = parser.add_subparsers(dest="verb", required=True, metavar="COMMAND")
        check = verbs.add_parser("check", help="say what is set up and what is missing")
        check.add_argument("--token-stdin", action="store_true", help="test one token from stdin")
        seen = verbs.add_parser("seen", help="who signed in lately, and how to list them")
        for verb in (check, seen):
            verb.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    def run(self, args: argparse.Namespace, out: TextIO) -> int:
        provider = args.booted.points.get("core.login_providers", ID)
        as_json = getattr(args, "json", False)
        if args.verb == "seen":
            return _seen(provider, as_json, out)
        check = _check_token if args.token_stdin else _check
        return check(args.booted, provider, as_json, out)


COMMAND = Command()
