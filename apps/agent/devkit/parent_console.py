"""Play the parent against the REAL server from a terminal, until the dashboard pages use real data.

A development tool, never packaged. It logs in like the browser does (login page, CSRF token, session
cookie) and calls the same `/api/v1` routes as the dashboard, so a demo shows the production path:
the server checks, signs, audits and pushes. It keeps one login for the whole demo, because the server
allows only ten logins per minute.

Example (it asks for the password; `real_server.py console` fills everything in):
    uv run python apps/agent/devkit/parent_console.py --ca <ca.pem> --name An=<child-id> --name PC=<device-id>
    parent> quota An 3 3
    parent> send PC An add_minutes 15

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import argparse
import getpass
import io
import json
import os
import re
import shlex
import ssl
import sys
import time
from collections.abc import Callable, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
from ogk_core.domain.schedule import SLOT_MINUTES, Schedule

DEMO_EMAIL = "demo-parent@ogk.example"
PASSWORD_VARIABLE = "OGK_DEMO_PASSWORD"  # noqa: S105  # pragma: allowlist secret (the name of a variable)
_ACK_WAIT_S = 10.0
_POLL_S = 0.25  # the server allows 60 requests a minute per session
_CSRF_META = re.compile(r'<meta name="csrf-token" content="([^"]+)"')

HELP = """Commands (a name given with --name works wherever an id is expected):
  create-child <name> <birth-year>                    a second child for the same family
  quota <child> <weekday-min> <weekend-min> [open|night|close-now]
                                                      daily minutes, and which hours are open
  domain <child> <domain> <category> <verdict>        allow, block or limit a site
  app <child> <file.exe> <sha256> <category> <verdict>
  send <device> <child> lock|unlock|add_minutes [minutes]
                                                      an urgent command; prints how long the PC took
  requests <child>                                    what the child asked for and is still waiting
  decide <child> <request-id> approved|rejected
  report <child>   audit <child>                      what the parent sees
  clear-data <child>                                  "Delete all my child's data"
  unbind <device> <child>                             remove one child from one PC
  help   quit"""


class ConsoleError(Exception):
    """A refusal to show to the operator: an HTTP status with the server's code, or wrong usage."""


def closed_now(now: datetime) -> Schedule:
    """Open all week except the current half hour and the next one, so the PC must lock at once (F1.2)."""
    first = (now.hour * 60 + now.minute) // SLOT_MINUTES
    grid = Schedule.all_open().with_slot(now.weekday(), first, False)
    return grid.with_slot(now.weekday(), min(first + 1, Schedule.SLOTS - 1), False)


class ParentSession:
    """One logged-in parent. The session cookie lives in the client, the CSRF token here.

    Owner: SV-Client · Task: T-060
    """

    def __init__(self, client: httpx.Client) -> None:
        self._client = client
        self._csrf = ""

    def login(self, email: str, password: str) -> str:
        """Follow the browser's steps: the login page gives a token, the login gives a session."""
        page = self._client.get("/login")
        token = _CSRF_META.search(page.text)
        if page.status_code != 200 or token is None:
            raise ConsoleError(f"login page: HTTP {page.status_code}")
        self._csrf = token.group(1)
        self.call("POST", "/auth/login", {"email": email, "password": password})
        session = self.call("GET", "/auth/session")
        self._csrf = session["csrf_token"]
        return str(session["account_name"])

    def call(self, method: str, path: str, body: dict[str, object] | None = None) -> Any:
        """Call one API route; a refusal becomes a short line with the server's own code."""
        response = self.send(method, path, body)
        if response.status_code >= 400:
            raise ConsoleError(f"HTTP {response.status_code} {_problem(response).get('code', '')}".strip())
        return response.json() if response.content else {}

    def send(self, method: str, path: str, body: dict[str, object] | None = None) -> httpx.Response:
        # The server compares Origin with its own address: that is how it refuses other sites' forms.
        origin = str(self._client.base_url).rstrip("/")
        headers = {"Origin": origin, "X-CSRF-Token": self._csrf}
        return self._client.request(method, f"/api/v1{path}", json=body, headers=headers)


def _problem(response: httpx.Response) -> dict[str, Any]:
    try:
        body = response.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


class Console:
    """Turn typed lines into parent actions.

    Owner: SV-Client · Task: T-060
    """

    def __init__(
        self,
        session: ParentSession,
        names: dict[str, str],
        *,
        names_file: Path | None = None,
        now: Callable[[], datetime] = lambda: datetime.now().astimezone(),
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._session, self._names, self._names_file = session, names, names_file
        self._now, self._monotonic, self._sleep = now, monotonic, sleep
        self._commands: dict[str, Callable[..., Any]] = {
            "create-child": self._create_child,
            "quota": self._quota,
            "domain": self._domain,
            "app": self._app,
            "send": self._send,
            "requests": lambda child: self._get(child, "requests"),
            "decide": self._decide,
            "report": lambda child: self._get(child, "report/today"),
            "audit": lambda child: self._get(child, "audit"),
            "clear-data": lambda child: session.call("DELETE", f"/children/{self._id(child)}/data"),
            "unbind": self._unbind,
            "help": lambda: HELP,
        }

    def run(self, line: str) -> str:
        """Run one line and return the text to show."""
        words = shlex.split(line)
        if not words:
            return ""
        command = self._commands.get(words[0])
        if command is None:
            raise ConsoleError(f"unknown command: {words[0]} (type help)")
        try:
            result = command(*words[1:])
        except (TypeError, ValueError):  # a wrong number of words, or a word that is not a number
            raise ConsoleError(f"wrong arguments for {words[0]} (type help)") from None
        return result if isinstance(result, str) else json.dumps(result, ensure_ascii=False, indent=2)

    def _id(self, name: str) -> str:
        return self._names.get(name, name)

    def _get(self, child: str, what: str) -> Any:
        return self._session.call("GET", f"/children/{self._id(child)}/{what}")

    def _create_child(self, name: str, year: str) -> Any:
        created = self._session.call("POST", "/children", {"display_name": name, "birth_year": int(year)})
        self._names[name] = created["child_id"]
        if self._names_file is not None:
            known = json.loads(self._names_file.read_text(encoding="utf-8")) | {name: created["child_id"]}
            self._names_file.write_text(json.dumps(known), encoding="utf-8")
        return created

    def _quota(self, child: str, weekday: str, weekend: str, hours: str = "open") -> Any:
        grids = {"open": Schedule.all_open, "night": Schedule.night_lock, "close-now": lambda: closed_now(self._now())}
        if hours not in grids:
            raise ConsoleError("hours must be open, night or close-now")
        grid = grids[hours]().to_b64()
        body: dict[str, object] = {
            "base_version": 0,
            "quota_min": {"weekday": int(weekday), "weekend": int(weekend)},
            "schedule": {"weekday": grid, "weekend": grid},
        }
        path = f"/children/{self._id(child)}/policy"
        # The API wants the version the page was built from. This tool has no page, so the first try asks for it.
        first = self._session.send("PUT", path, body)
        if first.status_code == 409 and "current_version" in _problem(first):
            body["base_version"] = _problem(first)["current_version"]
        return self._session.call("PUT", path, body)

    def _domain(self, child: str, domain: str, category: str, verdict: str) -> Any:
        rule: dict[str, object] = {"category": category, "verdict": verdict}
        return self._session.call("PUT", f"/children/{self._id(child)}/domains/{domain}", rule)

    def _app(self, child: str, exe: str, sha256: str, category: str, verdict: str) -> Any:
        rule: dict[str, object] = {"name": exe, "category": category, "verdict": verdict}
        return self._session.call("PUT", f"/children/{self._id(child)}/apps/by-hash/{sha256.lower()}", rule)

    def _decide(self, child: str, request_id: str, decision: str) -> Any:
        path = f"/children/{self._id(child)}/requests/{request_id}/decision"
        return self._session.call("POST", path, {"decision": decision})

    def _unbind(self, device: str, child: str) -> str:
        self._session.call("DELETE", f"/devices/{self._id(device)}/profiles/{self._id(child)}")
        return "unbound: the PC erases this child's data when the signed command arrives"

    def _send(self, device: str, child: str, kind: str, minutes: str | None = None) -> str:
        """Send an urgent command and wait for the PC's answer (F4.2: at most 5 s)."""
        body: dict[str, object] = {"child_id": self._id(child), "kind": kind}
        if minutes is not None:
            body["minutes"] = int(minutes)
        path = f"/devices/{self._id(device)}/commands"
        started = self._monotonic()
        sent = self._session.call("POST", path, body)
        while self._monotonic() - started < _ACK_WAIT_S:
            status = self._session.call("GET", f"{path}/{sent['cmd_id']}")
            if status["status"] == "acked":
                answer = " ".join(str(part) for part in (status["result"], status["code"]) if part)
                return f"{kind}: {answer} after {self._monotonic() - started:.2f} s"
            self._sleep(_POLL_S)
        return f"{kind}: no answer within {_ACK_WAIT_S:.0f} s (last status: {status['status']})"


def _names(pairs: Sequence[str]) -> dict[str, str]:
    names = dict(pair.split("=", 1) for pair in pairs if "=" in pair)
    if len(names) != len(pairs):
        raise ConsoleError("--name needs <name>=<id>, each name once")
    return names


def _parse(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Play the parent against the real server (development only).")
    parser.add_argument("--url", default="https://127.0.0.1:8453", help="The server's OGK_PUBLIC_ORIGIN.")
    parser.add_argument("--ca", required=True, type=Path, help="ca.pem of the lab certificate authority.")
    parser.add_argument("--email", default=DEMO_EMAIL)
    parser.add_argument("--name", action="append", default=[], help="Short name for an id, e.g. An=<child-id>.")
    parser.add_argument("--names-file", type=Path, help="JSON file of short names; new children are added to it.")
    parser.add_argument("command", nargs="*", help="One command to run; without it the tool asks for commands.")
    return parser.parse_args(argv)


def _loop(console: Console) -> None:
    print(HELP)
    while True:
        try:
            line = input("parent> ").strip()
        except EOFError:
            return
        if line in ("quit", "exit"):
            return
        try:
            print(console.run(line))
        except (ConsoleError, httpx.HTTPError) as exc:
            print(f"refused: {exc}")


def main(argv: Sequence[str] | None = None, *, transport: httpx.BaseTransport | None = None) -> int:
    """Log in once, then run the given command or ask for commands."""
    args = _parse(argv)
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # names may be Vietnamese
    password = os.environ.get(PASSWORD_VARIABLE) or getpass.getpass("Demo parent's password: ")
    try:
        verify = True if transport is not None else ssl.create_default_context(cafile=str(args.ca))
        with httpx.Client(base_url=args.url, verify=verify, transport=transport, timeout=15, trust_env=False) as client:
            session = ParentSession(client)
            print(f"logged in as {session.login(args.email, password)}")
            saved = json.loads(args.names_file.read_text(encoding="utf-8")) if args.names_file else {}
            console = Console(session, saved | _names(args.name), names_file=args.names_file)
            if not args.command:
                _loop(console)
                return 0
            print(console.run(shlex.join(args.command)))
    except (ConsoleError, httpx.HTTPError, OSError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
