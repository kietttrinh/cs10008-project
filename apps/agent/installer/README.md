# Installer: the OGK setup wizard · Owner: SV-Client · Task: T-060, T-116

`OGK-Setup.exe` is a normal Windows setup wizard (Inno Setup) that a parent runs on the child's PC. It installs the visible `OGKService` Windows service and the tray, and its standard uninstaller in **Apps & features** gives the PC back as it was. There are no operator scripts: every change is made by tested Python code in `ogk-service.exe setup <step>`; the wizard only asks questions and shows the answers.

| File | What it is |
|---|---|
| `build.py` | Developer build (Python, **Windows only**): freezes the programs, renders the texts, runs Inno Setup |
| `ogk.iss` | The wizard script (Inno Setup **6.4 or newer**, because it reads step output with `ExecAndCaptureOutput`). Every wizard text, the silent-install refusal included, comes from the catalogs through the generated `messages.iss` (nothing is written inline) |
| `ogk-tray.manifest` | Manifest of `ogk-tray.exe`: `asInvoker`, never elevated |
| `dev/` | Developer-only service scripts for a test machine (not the product installer) |

## Build (on Windows)

Prerequisites: Windows 10/11 x64, Python 3.12 through `uv`, **Inno Setup 6.4 or newer** (`ISCC.exe`; `build.py` tries `--iscc`, then the `ISCC` variable, then `Inno Setup 6\ISCC.exe` in `Program Files (x86)`, `Program Files` and `%LOCALAPPDATA%\Programs`, where winget puts a per-user install).

```powershell
uv sync --locked --all-packages --extra build --extra tray     # PyInstaller and PySide6, pinned by uv.lock
uv run --no-sync python apps\agent\installer\build.py
```

The build first deletes an older `dist\OGK-Setup.exe` and checks that `LICENSE` and every file of `licenses\` exist. Then it runs these steps and stops at the first one that fails:

1. PyInstaller `onedir` of `ogk-service` → `dist\ogk-service\ogk-service.exe`. It adds the hidden import `win32timezone`, Babel and `tzdata` data (Windows has no time-zone or locale database), the package metadata, `data\doh_endpoints.csv` and `data\nt6_allowlist.json` under `_internal\data`, and the two locale catalogs under `_internal\ogk_core\locales`, where `service/resources.py` and `ogk_core.i18n` look for them.
2. `PRIVACY.md` and `docs\en\PRIVACY.md` are copied beside the exe, so the agreement can point at files that exist.
3. The tray (`apps/agent/tray`) is frozen as `dist\ogk-tray\ogk-tray.exe` with the `asInvoker` manifest. **If it does not build, the whole build fails** (exit code 1), because OGK enforces nothing without its tray icon (NT1). Only `--skip-tray` builds an installer without it, for tests. The build also fails if the tray contains Qt WebEngine, or if Qt is damaged or its files are missing: run the `uv sync` line that the message shows, which reinstalls Qt. The lock screen's help sites are installed separately as `{app}\data\nt6_allowlist.json`, because the frozen tray looks there.
4. The frozen `ogk-service.exe setup texts --out build\installer --notices .` writes `consent_vi.rtf`, `consent_en.rtf` and `messages.iss` from the catalogs and the two privacy notices. The agreement is pure ASCII RTF without a BOM (other letters are `\uN?` units), one catalog key per section. This also proves that the frozen Babel and catalog data work.
5. `ISCC.exe` compiles `ogk.iss` → `dist\OGK-Setup.exe`. The licence texts go to `{app}\licenses`.
6. The SHA-256 is written to `dist\OGK-Setup.exe.sha256`.

`build.py` refuses to run on any other system (exit code 2) and says why.

## What the wizard does

0. **Language**: Vietnamese or English. Every page, button and message after it is in that language only; the wizard passes `--lang` to every `setup` step.
1. **Parent agreement** (the licence page, titled "Parent agreement"): nine numbered sections with bullets. The same box continues with the full privacy notice (`PRIVACY.md` or `docs/en/PRIVACY.md`). The accept option reads "I am the parent or legal guardian and I agree" and is not preselected. Declining changes nothing. A silent install (`/SILENT`, `/VERYSILENT`) is refused, because Inno skips this page in silent mode.
2. **Mode choice (installed PC only)**: when OGK is already installed (`OgkAlreadyInstalled`: service registered, `config.toml` exists, or installed exe exists), the wizard asks whether to **Update OGK** (default, skips the folder and pairing-code pages), **Pair this PC again** (shows the folder page and, for a connection folder, the pairing-code page; a developer can also choose a developer bundle here; an empty folder page is not accepted, because the old enrollment would be kept and the wizard would still say "done") or **Add a child to this PC** (account page and pairing-code page, no folder page). A fresh PC never sees this page.
3. **Child account**: the names of the PC's local accounts, read by `setup accounts`. Administrators are shown but cannot be picked; in **Add a child** an account that already belongs to a child cannot be picked either. Disabled and built-in accounts are not listed. A name can still be typed: the box appears for "Another account". The "?" button explains how to create an account and why a name is grey; another button opens the Windows page for other users and **Refresh** reads the list again. The preflight stays the check that decides.
4. **Connection folder** (optional on a fresh PC, required for "Pair this PC again", skipped on "Update OGK" and "Add a child"): OGK only reads this folder; the parent gets it from whoever runs the server. The box is filled in from `connection` beside `OGK-Setup.exe`, then from `C:\ogk-real\connection` (only when ordinary users cannot write to it), and a **Browse** button chooses another one. The server address read by `setup describe-connection` is shown before the parent goes on, and an invalid folder is refused on this page. A free-text box is used (not Inno's folder-picker page, which rejects an empty value before `NextButtonClick` runs); trailing backslashes are all stripped before the path is quoted onto a command line. The kind of folder is decided once, when the page is left, and that answer is used by the preflight and by the pairing or apply step: a `keys.json` that appears in the folder later cannot turn a pairing into a developer bundle. Two kinds of folder are accepted:
   - **Connection folder** (`config.toml` with no `keys.json`): enters the pairing flow and shows the pairing-code page next.
   - **Developer bundle** (`config.toml` and `keys.json`, output of `devkit/provision.py --for-installer`): keeps the existing `setup apply --bundle=...` path. With "Pair this PC again" the wizard adds `--reprovision`; without it `setup apply` keeps the installed enrollment and ignores the bundle.
   - Empty is accepted on a fresh PC after a question that says OGK will have no server ("No" is the default).
5. **Pairing code (connection folder or added child)**: asks for the 8-character pairing code from the parent page and validates its syntax on the page (case-insensitive, surrounding spaces allowed, optional middle hyphen `XXXX-XXXX`, Crockford Base32 plus look-alikes `I`/`L`/`O`, rejecting `U` and anything else) before any file is copied.
6. **Preflight, before any change**: the service folder is unpacked to a temporary folder (once, when a page first needs it) and `ogk-service.exe setup preflight` runs from there (child account exists, is enabled, is not built in and is not an Administrator; no unsafe existing folders; no foreign loopback resolver; for a developer bundle, the bundle is complete; for a connection folder, `--connection=<folder>` runs the same check as `setup pair`, so a wrong folder is refused while the old service still runs and before a code is spent). Any refusal stops the wizard with the reason: **every non-zero result, a step that cannot be started, a capture that reports an error (`Output.Error`, even when the output says `RESULT ok`), and a missing or malformed `RESULT` line stop it with a non-empty message** (a generic text with the result code if the step printed nothing). On an **upgrade** (`OgkAlreadyInstalled`), `setup stop` runs **from the staged exe** (the installed one may be missing or older) and stops the old service and tray.
   Before the copy, the summary page lists where things go: program `C:\Program Files\OGK`, data `C:\ProgramData\OGK`, the chosen account, and the server address, "not connected" or "unchanged".
7. **Copy** into `C:\Program Files\OGK` (fixed folder; `/DIR` is refused so the tray path stays pinned).
8. **Pair or apply**:
   - **Connection folder**: writes the account name and pairing code to two UTF-8 files in `{tmp}`, runs `ogk-service.exe setup pair --child=<file> --connection=<folder> --code-file=<file>` from the installed exe, and deletes both temporary files in a `finally` block (neither value is ever on a command line or in the setup log). On failure, a retry dialog shows the step's own bilingual text and lets the parent enter a new code and try again, or give up. It asks only for the results where trying again can help (`code_not_found`, `code_used`, `code_expired`, `code_malformed`, `too_many_tries`, `unreachable`, `server_error`, `outcome_unknown`); for every other one, such as `account_mapped`, `untrusted` or a service that does not start, the text is shown without asking. Whenever the step fails and the service is stopped, it gives the adapters their DNS settings back and locks `secrets` again, so the PC keeps its internet connection (exceptions: no Administrator rights, or a `ProgramData\OGK` folder that others can write to, whose saved settings are not trusted). When pairing again freed other children's accounts, the step succeeds with `children_released` and the wizard shows that message once. Giving up on a fresh install offers the rollback uninstaller; giving up on an upgrade shows the upgrade warning and never offers uninstall. Succeeding on a retry leaves `ApplyFailed` false and exits 0.
   - **Add a child**: the files are updated as in an update and `setup apply` runs first, so the service that is asked is the new one and it is running. Then `ogk-service.exe setup add-child --child=<file> --code-file=<file>` runs in the same retry loop, with the same two temporary files. The step checks elevation, that the account is a Standard account that no child uses yet, that the PC is paired and that the service runs. It does **not** call the server and does not read the secrets: it writes one request file into `C:\ProgramData\OGK` (SYSTEM and Administrators only) and waits at most 45 s. The running service deletes the request, calls `POST /devices/{did}/profiles`, maps the account to the returned child and writes a result code; both files are removed. A PC set up with a developer bundle is refused (`pair_first`) until it is paired with a code. If the update worked and the child was not added, the wizard says exactly that and still exits with code 20.
   - **Developer bundle or update**: runs `setup apply` as before (locks `C:\ProgramData\OGK`, provisions if needed, registers the service with automatic start and 5/5/30 s recovery, saves and sets `HideFastUserSwitching`, starts the service and waits until it is healthy). On a **fresh install** a failure offers to roll back with the uninstaller. On an **upgrade** the uninstaller is never offered (it would delete the enrollment and backups); run the setup again.
   - A failed apply or gave-up pairing makes `OGK-Setup.exe` exit with a **non-zero code** (20; 21 if the rollback uninstaller also failed, which is reported on screen too).
9. **Finish**: the done text and how to uninstall (or the failure notice if apply/pairing failed).

The wizard **never runs `doh-apply`**. DoH hardening (firewall rules and browser policies) is a separate lab step in [`docs/guides/WINDOWS_DEMO.md`](../../../docs/guides/WINDOWS_DEMO.md); `setup remove` still undoes it, so a forgotten lab step is cleaned up at uninstall.

## What the uninstaller does

After the parent confirms, `setup remove --verify-host <name>` runs **before any file is deleted** (the name is the `VerifyHost` constant at the top of `ogk.iss`, default `example.com`; a lab whose resolver cannot resolve it must change it, or pass `/DVerifyHost=<name>` to ISCC): disable and stop the service, restore DNS by adapter GUID (disconnected adapters included), `doh-restore`, remove OGK firewall rules, restore policy values and `HideFastUserSwitching` only if unchanged, verify no adapter is on loopback, then delete the service and `ProgramData\OGK`. If it cannot start or exits non-zero, the uninstaller shows the message and stops; nothing is deleted and it can be run again. If the exe cannot run at all, use the **Manual recovery** section of `docs/guides/WINDOWS_DEMO.md`: stop and disable the service, restore from the saved state, verify, and delete `ProgramData\OGK` only after every check passes (keep the backups otherwise). The firewall rules it removes follow the same ownership rule as the product: an `OGK-hard-*` group, or an ungrouped rule named `OGK block ...`.

## Connection folder (pairing with a code)

A **connection folder** tells the wizard which OGK server to trust without containing any secret, refresh token, or device identity. It contains only `config.toml` and the server's CA certificate (no `keys.json` — that is how the wizard distinguishes it from a developer bundle).

Example `config.toml` (only these three keys are allowed):

```toml
server_url = "https://192.168.56.1:8443"
ca_file = "ca.pem"
spki_pins = ["BASE64_SHA256_SPKI_PIN_FROM_PIN_TXT="]
```

How to make one from `apps/agent/devkit/make_dev_ca.py` output (`ca.pem` and `pin.txt`):

```powershell
# 1. Generate the dev CA and server certificate (writes ca.pem, server.pem, server.key, pin.txt)
uv run python apps\agent\devkit\make_dev_ca.py --out dev-tls --host 192.168.56.1

# 2. Create a connection folder with ca.pem and config.toml (using the single line from pin.txt)
New-Item -ItemType Directory -Force -Path connection | Out-Null
Copy-Item dev-tls\ca.pem connection\ca.pem
$pin = (Get-Content dev-tls\pin.txt -Raw).Trim()
@"
server_url = "https://192.168.56.1:8443"
ca_file = "ca.pem"
spki_pins = ["$pin"]
"@ | Set-Content -Encoding UTF8 connection\config.toml
```

Copy the `connection\` folder to the child's PC and select it on the wizard's folder page.

## Provisioning bundle handling

`provision.py --for-installer` writes the refresh token as a plain `secrets\refresh_token` file on any OS, so a Windows dev machine can build the folder too. The bundle therefore holds a **plaintext token**: stage it in an administrator-only folder on the target (not a shared folder) and delete it right after a successful install; the demo guide has the commands and the row that checks it is gone (V15). The installed copy is sealed with DPAPI on the target.

## `ogk-service.exe setup` contract

`setup texts --out <dir> --notices <repo>` · `setup accounts --out <file>` · `setup describe-connection --folder <dir> [--require-protected]` · `setup preflight --child <name> [--bundle <dir>] [--connection <dir>]` · `setup stop` · `setup apply --child <name> [--bundle <dir>] [--reprovision]` · `setup pair --child <account-file> --connection <dir> --code-file <code-file>` · `setup remove [--verify-host <name>]`. Exit code 0 = done, 1 = refused or failed, 2 = usage. `setup remove` also takes `--verify-host <name>`. Standard output is UTF-8: the message lines (Vietnamese, then English), then a last line `RESULT <code>`. A successful `setup describe-connection` prints only the server address before that line.

## Unit tests and what only the VM can prove

`apps/agent/tests/installer/` checks the build arguments, the `ISCC.exe` lookup, the refusal off Windows and the text of `ogk.iss` (fixed `AppId`, administrator rights, the step order, no `doh-apply`, `setup remove` after the uninstall confirmation, silent installs refused, the bundle page being free text with a Browse button, a capture error counting as a failed step, every trailing backslash stripped, every failure path carrying a message, the exit code of a failed apply, the upgrade detection, the staged payload first in `[Files]`, the `--verify-host` argument). The DNS filtering row (A07) runs the suite locally on the Lab VM against loopback, because the DNS guard listens only on `127.0.0.1` and `::1`. Whether PyInstaller really produces a service that starts under the SCM, and whether Inno compiles and runs the wizard as intended, is verified on the Windows VM with the rows of `docs/guides/WINDOWS_DEMO.md`.

Not signed: the lab build is unsigned, so Defender SmartScreen may warn. Authenticode signing is out of scope.
