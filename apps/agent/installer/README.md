# Installer: the OGK setup wizard · Owner: SV-Client · Task: T-060

`OGK-Setup.exe` is a normal Windows setup wizard (Inno Setup) that a parent runs on the child's PC. It installs the visible `OGKService` Windows service and the tray, and its standard uninstaller in **Apps & features** gives the PC back as it was. There are no operator scripts: every change is made by tested Python code in `ogk-service.exe setup <step>`; the wizard only asks questions and shows the answers.

| File | What it is |
|---|---|
| `build.py` | Developer build (Python, **Windows only**): freezes the programs, renders the texts, runs Inno Setup |
| `ogk.iss` | The wizard script (Inno Setup **6.4 or newer**, because it reads step output with `ExecAndCaptureOutput`). Every wizard text, the silent-install refusal included, comes from the catalogs through the generated `messages.iss` (nothing is written inline) |
| `ogk-tray.manifest` | Manifest of `ogk-tray.exe`: `asInvoker`, never elevated |
| `dev/` | Developer-only service scripts for a test machine (not the product installer) |

## Build (on Windows)

Prerequisites: Windows 10/11 x64, Python 3.12 through `uv`, **Inno Setup 6.4 or newer** (`ISCC.exe`; the default path is `C:\Program Files (x86)\Inno Setup 6\ISCC.exe`, otherwise pass `--iscc` or set the `ISCC` variable).

```powershell
uv sync --all-packages --extra build --extra tray     # PyInstaller and PySide6, pinned by uv.lock
uv run --no-sync python apps\agent\installer\build.py
```

The build runs these steps and stops at the first one that fails:

1. PyInstaller `onedir` of `ogk-service` → `dist\ogk-service\ogk-service.exe`. It adds the hidden import `win32timezone`, Babel and `tzdata` data (Windows has no time-zone or locale database), the package metadata, `data\doh_endpoints.csv` and `data\nt6_allowlist.json` under `_internal\data`, and the two locale catalogs under `_internal\ogk_core\locales`, where `service/resources.py` and `ogk_core.i18n` look for them.
2. `PRIVACY.md` and `docs\en\PRIVACY.md` are copied beside the exe, so the consent text can point at files that exist.
3. The tray (`apps/agent/tray`) is frozen as `dist\ogk-tray\ogk-tray.exe` with the `asInvoker` manifest. **If it does not build, the build says so and continues**; the installer then has no tray and the demo marks the tray rows open. `--skip-tray` forces that. The lock screen's help sites are installed separately as `{app}\data\nt6_allowlist.json`, because the frozen tray looks there.
4. The frozen `ogk-service.exe setup texts --out build\installer` writes `consent.txt` and `messages.iss` from the catalogs. This also proves that the frozen Babel and catalog data work.
5. `ISCC.exe` compiles `ogk.iss` → `dist\OGK-Setup.exe`.

`build.py` refuses to run on any other system (exit code 2) and says why.

## What the wizard does

1. **Consent** (the license page, Vietnamese then English). The accept option reads "I am the parent or legal guardian of this child and I agree". Declining changes nothing. A silent install (`/SILENT`, `/VERYSILENT`) is refused, because Inno skips this page in silent mode.
2. **Child account**: the child's Windows account (required) and an optional provisioning folder (the output of `devkit/provision.py --for-installer`). The folder is a free-text box with a **Browse** button, not Inno's folder-picker page: that page refuses an empty value before the script can look at it, so the folder could not really be optional. Empty is accepted (an upgrade needs none); a non-empty value must be an existing folder. Trailing backslashes are all stripped before the path is quoted onto a command line.
3. **Preflight, before any change**: the service folder is unpacked to a temporary folder and `ogk-service.exe setup preflight` runs from there (child account exists and is not an Administrator; no unsafe existing folders; no foreign loopback resolver; the provisioning folder is complete). Any refusal stops the wizard with the reason: **every non-zero result, a step that cannot be started, a capture that reports an error (`Output.Error`, even when the output says `RESULT ok`), and a missing or malformed `RESULT` line stop it with a non-empty message** (a generic text with the result code if the step printed nothing). An **upgrade** is any run where the service `OGKService` is registered, `C:\ProgramData\OGK\config.toml` exists, or the installed exe exists; then `setup stop` runs **from the staged exe** (the installed one may be missing or older) and stops the old service and tray.
4. **Copy** into `C:\Program Files\OGK` (fixed folder; `/DIR` is refused so the tray path stays pinned).
5. **Apply**: `setup apply` locks `C:\ProgramData\OGK`, provisions, registers the service (automatic start, recovery 5/5/30 s), saves and sets `HideFastUserSwitching`, starts the service and waits until it is healthy. On a **fresh install** a failure offers to roll back with the uninstaller. On an **upgrade** the uninstaller is never offered (it would delete the enrollment and backups); run the setup again. A failed apply makes `OGK-Setup.exe` exit with a **non-zero code** (20; 21 if the rollback uninstaller also failed, which is reported on screen too).
6. **Finish**: the done text and how to uninstall.

The wizard **never runs `doh-apply`**. DoH hardening (firewall rules and browser policies) is a separate lab step in [`docs/guides/WINDOWS_DEMO.md`](../../../docs/guides/WINDOWS_DEMO.md); `setup remove` still undoes it, so a forgotten lab step is cleaned up at uninstall.

## What the uninstaller does

After the parent confirms, `setup remove --verify-host <name>` runs **before any file is deleted** (the name is the `VerifyHost` constant at the top of `ogk.iss`, default `example.com`; a lab whose resolver cannot resolve it must change it, or pass `/DVerifyHost=<name>` to ISCC): disable and stop the service, restore DNS by adapter GUID (disconnected adapters included), `doh-restore`, remove OGK firewall rules, restore policy values and `HideFastUserSwitching` only if unchanged, verify no adapter is on loopback, then delete the service and `ProgramData\OGK`. If it cannot start or exits non-zero, the uninstaller shows the message and stops; nothing is deleted and it can be run again. If the exe cannot run at all, use the **Manual recovery** section of `docs/guides/WINDOWS_DEMO.md`: stop and disable the service, restore from the saved state, verify, and delete `ProgramData\OGK` only after every check passes (keep the backups otherwise). The firewall rules it removes follow the same ownership rule as the product: an `OGK-hard-*` group, or an ungrouped rule named `OGK block ...`.

## Provisioning bundle handling

`provision.py --for-installer` writes the refresh token as a plain `secrets\refresh_token` file on any OS, so a Windows dev machine can build the folder too. The bundle therefore holds a **plaintext token**: stage it in an administrator-only folder on the target (not a shared folder) and delete it right after a successful install; the demo guide has the commands and the row that checks it is gone (V15). The installed copy is sealed with DPAPI on the target.

## `ogk-service.exe setup` contract

`setup texts --out <dir>` · `setup preflight --child <name> [--bundle <dir>]` · `setup stop` · `setup apply --child <name> [--bundle <dir>] [--reprovision]` · `setup remove [--verify-host <name>]`. Exit code 0 = done, 1 = refused or failed, 2 = usage. `setup remove` also takes `--verify-host <name>`. Standard output is UTF-8: the message lines (Vietnamese, then English), then a last line `RESULT <code>`.

## Unit tests and what only the VM can prove

`apps/agent/tests/installer/` checks the build arguments, the `ISCC.exe` lookup, the refusal off Windows and the text of `ogk.iss` (fixed `AppId`, administrator rights, the step order, no `doh-apply`, `setup remove` after the uninstall confirmation, silent installs refused, the bundle page being free text with a Browse button, a capture error counting as a failed step, every trailing backslash stripped, every failure path carrying a message, the exit code of a failed apply, the upgrade detection, the staged payload first in `[Files]`, the `--verify-host` argument). The DNS filtering row (A07) runs the suite locally on the Lab VM against loopback, because the DNS guard listens only on `127.0.0.1` and `::1`. Whether PyInstaller really produces a service that starts under the SCM, and whether Inno compiles and runs the wizard as intended, is verified on the Windows VM with the rows of `docs/guides/WINDOWS_DEMO.md`.

Not signed: the lab build is unsigned, so Defender SmartScreen may warn. Authenticode signing is out of scope.
