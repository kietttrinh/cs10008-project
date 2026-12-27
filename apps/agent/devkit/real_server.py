"""Run the REAL server for a demo on one PC, with short commands instead of a page of settings.

A development tool, never packaged. It only automates what an operator would type: create the keys and
the lab certificate, migrate the database, create the demo family, start uvicorn over TLS. The server code
that runs is the production code. Everything lives in one work folder, which holds secrets: keep it closed
to the child's account and delete it after the demo.

    python apps/agent/devkit/real_server.py prepare --work C:\\ogk-real
    python apps/agent/devkit/real_server.py run     --work C:\\ogk-real      (leave it running)
    python apps/agent/devkit/real_server.py code    --work C:\\ogk-real An   (a pairing code for the wizard)
    python apps/agent/devkit/real_server.py console --work C:\\ogk-real      (play the parent)

Owner: SV-Client · Task: T-060
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

if __package__ in (None, ""):  # started as a file: make the sibling tools importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from devkit import parent_console
from devkit.make_dev_ca import generate_dev_ca

REPO = Path(__file__).resolve().parents[3]
FIRST_CHILD = "An"
KEY_NAMES = ("token", "policy", "lookup", "data")
_UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"


def server_env(work: Path, port: int, password: str) -> dict[str, str]:
    """The `OGK_*` settings the server reads at start (02 §9), pointing into the work folder."""
    env = {f"OGK_{name.upper()}_KEY_FILE": str(work / "keys" / f"{name}.key") for name in KEY_NAMES}
    return env | {
        "OGK_ENV": "dev",
        "OGK_DATABASE_URL": f"sqlite+aiosqlite:///{(work / 'ogk.db').as_posix()}",
        "OGK_TOKEN_KID": "token-1",
        "OGK_POLICY_KID": "policy-1",
        "OGK_PUBLIC_ORIGIN": f"https://127.0.0.1:{port}",
        parent_console.PASSWORD_VARIABLE: password,
    }


def uvicorn_args(work: Path, port: int) -> list[str]:
    """One worker, because live agent connections are kept in memory (ADR-001). Loopback only."""
    ca = work / "ca"
    listen = ["--host", "127.0.0.1", "--port", str(port), "--workers", "1"]
    tls = ["--ssl-certfile", str(ca / "server.pem"), "--ssl-keyfile", str(ca / "server.key")]
    sockets = ["--ws-ping-interval", "120", "--ws-ping-timeout", "20", "--ws-max-size", "16384"]
    return ["-m", "uvicorn", "ogk_server.main:app", *listen, *tls, *sockets]


def write_connection(work: Path, port: int, pin: str) -> Path:
    """The folder for the installer: the server's address and how to recognise it. It holds no secret."""
    folder = work / "connection"
    folder.mkdir(exist_ok=True)
    shutil.copyfile(work / "ca" / "ca.pem", folder / "ca.pem")
    text = f'server_url = "https://127.0.0.1:{port}"\nca_file = "ca.pem"\nspki_pins = ["{pin}"]\n'
    (folder / "config.toml").write_text(text, encoding="utf-8")
    return folder


class Lab:
    """One prepared work folder.

    Owner: SV-Client · Task: T-060
    """

    def __init__(self, work: Path) -> None:
        self.work, self.names_file = work, work / "names.json"
        self.env: dict[str, str] = json.loads((work / "env.json").read_text(encoding="utf-8"))

    def python(self, *args: str, cwd: Path = REPO, capture: bool = True) -> str:
        """Run a project tool with the server's settings; its error text stays visible."""
        stdout = subprocess.PIPE if capture else None
        command = [sys.executable, *args]
        env = os.environ | self.env | {"PYTHONUTF8": "1"}  # Windows would otherwise use the old code page
        done = subprocess.run(command, cwd=cwd, env=env, stdout=stdout, encoding="utf-8", check=True)  # noqa: S603
        return done.stdout or ""

    def code(self, name: str) -> str:
        """A new one-time pairing code for a child of the demo family."""
        names = json.loads(self.names_file.read_text(encoding="utf-8"))
        if name not in names:
            raise SystemExit(f"unknown child {name}: known are {', '.join(sorted(names))}")
        return self.python("tools/dev_enroll_code.py", "--child", names[name])

    def device(self) -> str | None:
        """The newest PC that is still paired."""
        active = re.findall(rf"^({_UUID})\s+active\s+(\S+)", self.python("tools/ogk_admin.py", "list-devices"), re.M)
        return max(active, key=lambda row: row[1])[0] if active else None

    def console(self, command: Sequence[str]) -> int:
        """Open the parent console with the certificate, the password and the short names filled in."""
        os.environ[parent_console.PASSWORD_VARIABLE] = self.env[parent_console.PASSWORD_VARIABLE]
        args = ["--url", self.env["OGK_PUBLIC_ORIGIN"], "--ca", str(self.work / "ca" / "ca.pem")]
        args += ["--names-file", str(self.names_file)]
        if (device := self.device()) is not None:
            args += ["--name", f"PC={device}"]
        return parent_console.main([*args, *command])


def prepare(work: Path, port: int) -> Lab:
    """Create everything once. A second run is refused, so it can never replace the keys of a paired PC."""
    if (work / "env.json").exists():
        raise SystemExit(f"{work} is already prepared; delete the folder to start again (paired PCs must pair again)")
    (work / "keys").mkdir(parents=True)
    for name in KEY_NAMES:
        key = work / "keys" / f"{name}.key"
        key.write_bytes(secrets.token_bytes(32))
        key.chmod(0o600)
    bundle = generate_dev_ca(work / "ca")
    write_connection(work, port, bundle.pin)
    env = json.dumps(server_env(work, port, secrets.token_urlsafe(18)), indent=2)
    (work / "env.json").write_text(env, encoding="utf-8")
    (work / "env.json").chmod(0o600)
    lab = Lab(work)
    lab.python("-m", "alembic", "upgrade", "head", cwd=REPO / "apps" / "server")
    family = re.search(rf"child ({_UUID})", lab.python("tools/dev_enroll_code.py", "--demo"))
    if family is None:
        raise SystemExit("the demo family was not created")
    lab.names_file.write_text(json.dumps({FIRST_CHILD: family.group(1)}), encoding="utf-8")
    lab.python("tools/dev_enroll_code.py", "--demo-policy")
    return lab


def _parse(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the real OGK server for a demo (development only).")
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("prepare", "run", "code", "console"):
        action = actions.add_parser(name)
        action.add_argument("--work", required=True, type=Path, help="The private work folder.")
        if name == "prepare":
            action.add_argument("--port", type=int, default=8443)
        if name == "code":
            action.add_argument("child", nargs="?", default=FIRST_CHILD)
        if name == "console":
            action.add_argument("command", nargs="*", help="One command; without it the console asks.")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse(argv)
    work = args.work.absolute()
    if args.action == "prepare":
        prepare(work, args.port)
        print(f"ready. Connection folder for the installer: {work / 'connection'}")
        return 0
    if not (work / "env.json").exists():
        raise SystemExit(f"{work} is not prepared: run the prepare step first")
    lab = Lab(work)
    if args.action == "run":
        port = int(lab.env["OGK_PUBLIC_ORIGIN"].rsplit(":", 1)[1])
        lab.python(*uvicorn_args(work, port), capture=False)
        return 0
    if args.action == "code":
        print(lab.code(args.child))
        return 0
    return lab.console(args.command)


if __name__ == "__main__":
    sys.exit(main())
