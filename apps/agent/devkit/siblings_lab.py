"""Show several children on one PC with the lab server, until the real server can bind a second child.

The real server has no route yet for "add a child to this PC" (spec T-084 §3.2), so this tool runs the
in-memory lab server on the same address, with the same certificate, as `real_server.py`. The connection
folder therefore stays valid and the installer cannot tell the difference. A development tool, never packaged.

    siblings_lab.py run --work C:\\ogk-real             the server (keep it running)
    siblings_lab.py code An --work ...                  a code for "Pair this PC"
    siblings_lab.py add-code Minh --work ...            a code for "Add a child to this PC"
    siblings_lab.py policy An 60 blocked-1.example --work ...

Everything lives in memory: after a restart of this server the PC must be paired again.

Owner: SV-Client · Task: T-060, T-084
"""

from __future__ import annotations

import argparse
import json
import secrets
import ssl
import sys
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from ogk_core.domain.schedule import Schedule

if __package__ in (None, ""):  # started by path: make `devkit` importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from devkit.dev_server import DevServerState, create_app

CHILDREN = ("An", "Minh")
STATE_FILE = "siblings.json"


class LabError(Exception):
    """A refusal to show to the operator."""


def load_lab(work: Path) -> dict[str, Any]:
    """The children, the last policy version of each and the lab token; made at the first call."""
    path = work / STATE_FILE
    if not path.exists():
        if not (work / "env.json").exists():
            raise LabError(f"{work} is not prepared: run `real_server.py prepare` first")
        children = {name: {"id": str(uuid.uuid4()), "version": 0} for name in CHILDREN}
        path.write_text(json.dumps({"token": secrets.token_urlsafe(32), "children": children}), encoding="utf-8")
        path.chmod(0o600)
    lab: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return lab


def policy_body(child_id: str, version: int, quota: int, blocked: Sequence[str], now: datetime) -> dict[str, Any]:
    """One child's rules: a daily quota, no closed hours, and the sites to block."""
    schedule = Schedule.all_open().to_b64()
    issued = now.astimezone(UTC).replace(microsecond=0)
    stamp = "%Y-%m-%dT%H:%M:%SZ"
    return {
        "policy_id": str(uuid.uuid5(uuid.UUID(child_id), str(version))),
        "child_id": child_id,
        "version": version,
        "issued_at": issued.strftime(stamp),
        "expires_at": (issued + timedelta(days=7)).strftime(stamp),
        "tz": "Asia/Ho_Chi_Minh",
        "quota_min": {"weekday": quota, "weekend": quota},
        "schedule": {"weekday": schedule, "weekend": schedule},
        "budgets": [],
        "apps": [],
        "domains": [{"suffix": name, "category": "games", "verdict": "block"} for name in blocked],
        "category_verdicts": {"adult": "block", "uncategorized": "allow"},
        "safesearch": "strict",
        "set_by": {"display": "Parent", "at": issued.strftime(stamp)},
    }


class SiblingsLab:
    """The parent's side of the lab: codes, one policy per child, commands and a removal.

    Owner: SV-Client · Task: T-060, T-084
    """

    def __init__(self, client: httpx.Client, work: Path) -> None:
        self._client, self._work, self._lab = client, work, load_lab(work)

    def _child(self, name: str) -> dict[str, Any]:
        if name not in self._lab["children"]:
            raise LabError(f"unknown child {name}: known are {', '.join(self._lab['children'])}")
        child: dict[str, Any] = self._lab["children"][name]
        return child

    def _post(self, path: str, body: dict[str, object]) -> Any:
        answer = self._client.post(f"/dev{path}", json=body, headers={"X-Dev-Token": self._lab["token"]})
        if answer.status_code >= 400:
            raise LabError(f"HTTP {answer.status_code} {answer.text}")
        return answer.json()

    def code(self, name: str) -> str:
        made = self._post("/enroll-codes", {"child_id": self._child(name)["id"]})
        return f"Code to PAIR this PC with {name}: {made['code']} (10 minutes, single use)"

    def add_code(self, name: str) -> str:
        made = self._post("/profile-codes", {"child_id": self._child(name)["id"]})
        return f"Code to ADD {name} to this PC: {made['code']} (10 minutes, single use)"

    def policy(self, name: str, quota: int, blocked: Sequence[str]) -> str:
        child = self._child(name)
        version = child["version"] + 1
        self._post("/policy", {"body": policy_body(child["id"], version, quota, blocked, datetime.now(UTC))})
        child["version"] = version
        (self._work / STATE_FILE).write_text(json.dumps(self._lab), encoding="utf-8")
        return f"{name}: version {version}, {quota} minutes a day, blocked: {', '.join(blocked) or 'nothing'}"

    def send(self, name: str, kind: str, minutes: int | None) -> str:
        body: dict[str, object] = {"kind": kind, "child_id": self._child(name)["id"]}
        if minutes is not None:
            body["minutes"] = minutes
        return f"sent {kind} for {name}: {self._post('/commands', body)['body']['cmd_id']}"

    def remove(self, name: str) -> str:
        self._post("/deprovision", {"child_id": self._child(name)["id"]})
        return f"{name} will be removed at the next heartbeat (at most 60 s)"

    def acks(self) -> str:
        answer = self._client.get("/dev/acks", headers={"X-Dev-Token": self._lab["token"]})
        answer.raise_for_status()
        rows = [f"{row['cmd_id']}  {row['result']} {row['code']}".rstrip() for row in answer.json()["acks"]]
        return "\n".join(rows) or "no answers yet"


def _parse(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Several children on one PC, with the lab server (development only).")
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("run", "code", "add-code", "policy", "send", "remove", "acks"):
        action = actions.add_parser(name)
        action.add_argument("--work", required=True, type=Path, help="The folder of `real_server.py prepare`.")
        if name not in ("run", "acks"):
            action.add_argument("child", help=" or ".join(CHILDREN))
        if name == "policy":
            action.add_argument("quota", type=int, help="Minutes a day.")
            action.add_argument("blocked", nargs="*", help="Sites to block; use *.example names.")
        if name == "send":
            action.add_argument("kind", choices=("lock", "unlock", "add_minutes"))
            action.add_argument("minutes", nargs="?", type=int)
    return parser.parse_args(argv)


def _run(lab: SiblingsLab, args: argparse.Namespace) -> str:
    if args.action == "policy":
        return lab.policy(args.child, args.quota, args.blocked)
    if args.action == "send":
        return lab.send(args.child, args.kind, args.minutes)
    if args.action == "acks":
        return lab.acks()
    answer: str = {"code": lab.code, "add-code": lab.add_code, "remove": lab.remove}[args.action](args.child)
    return answer


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse(argv)
    work, ca = args.work.absolute(), args.work.absolute() / "ca"
    try:
        token = load_lab(work)["token"]
        url = json.loads((work / "env.json").read_text(encoding="utf-8"))["OGK_PUBLIC_ORIGIN"]
        if args.action == "run":
            app = create_app(DevServerState(admin_token=token))
            port, cert, key = int(url.rsplit(":", 1)[1]), str(ca / "server.pem"), str(ca / "server.key")
            uvicorn.run(app, host="127.0.0.1", port=port, ssl_certfile=cert, ssl_keyfile=key)
            return 0
        verify = ssl.create_default_context(cafile=str(ca / "ca.pem"))
        with httpx.Client(base_url=url, verify=verify, timeout=10, trust_env=False) as client:
            print(_run(SiblingsLab(client, work), args))
    except (LabError, httpx.HTTPError, OSError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
