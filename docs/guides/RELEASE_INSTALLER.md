# Build, publish and install OGK for a parent

How to turn the source code into one download, `OGK.zip`, that a parent can install. The server must already run: see
[`SERVER_DEPLOY.md`](SERVER_DEPLOY.md).

| Who | Does what | How often |
|---|---|---|
| Operator (the team) | Sections 1 to 5: connection folder, build, ZIP, download page | Once per version |
| Parent | Section 6: register, download, install, type a code | Once per PC |

> **What was tested.** On 2026-12-28 the installer was built on Windows (from the T-116 branch), packed, published on a VPS and
> downloaded again with the same SHA-256; the agent's own code accepted the connection folder. **Not run yet:** installing
> from this ZIP and pairing a real Windows PC with a VPS. Write what you observe in [`WINDOWS_DEMO.md`](WINDOWS_DEMO.md).

> **Machine details never go in this file.** Use `ogk.example.com` for your domain and `<user>` for your login on the VPS.

---

## 1. The connection folder

`OGK-Setup.exe` does not contain the address of a server. A small folder, `connection`, tells it which server to trust:

| File | Content |
|---|---|
| `config.toml` | Address of the server, name of the CA file, SHA-256 of the server's public key (the pin) |
| `ca.pem` | The Let's Encrypt root certificates |

It holds **no secret** and is the same for every family on this server. Make it once. Make it again only if the domain or the
TLS key changes.

**On the VPS**, after the HTTPS address works:

```bash
D=ogk.example.com
mkdir -p ~/connection && cd ~/connection

for f in isrgrootx1 isrg-root-x2 gen-y/root-ye gen-y/root-yr; do
  curl -fsS "https://letsencrypt.org/certs/$f.pem"; echo
done > ca.pem
grep -c 'BEGIN CERTIFICATE' ca.pem      # 4

PIN=$(openssl s_client -connect 127.0.0.1:443 -servername "$D" </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | base64)

printf 'server_url = "https://%s"\nca_file = "ca.pem"\nspki_pins = ["%s"]\n' "$D" "$PIN" > config.toml
cat config.toml
```

**Analysis**
- The command asks Caddy over `127.0.0.1`, so nobody on the network can hand you a false key to pin. It also works where a VPS
  cannot reach its own public address.
- The agent makes two checks: the certificate must come from an authority in `ca.pem`, **and** the hash of the server's
  public key must be in `spki_pins`. Someone who takes over the DNS name can get a valid certificate, but does not have the
  server's key.
- It does not use the Windows certificate store, so the roots must be in the file. Two roots are the older generation and
  two the newer one, so a change of chain at Let's Encrypt does not cut the agents off.
- A pin of `47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=` means the command **failed**: it is the hash of nothing.

---

## 2. Prepare the Windows build machine (once)

PyInstaller does not cross-compile, so this works on Windows only. In a normal PowerShell window:

```powershell
winget install --id Git.Git -e
winget install --id astral-sh.uv -e
winget install --id JRSoftware.InnoSetup -e
```

Close the window and open a new one, so that it finds the new programs. Python is not needed: `uv` downloads version 3.12.

```powershell
Set-Location $HOME
git clone https://github.com/kietttrinh/cs10008-project.git ogk-build
```

---

## 3. Build `OGK-Setup.exe`

```powershell
Set-Location $HOME\ogk-build
git switch main; git pull
git log --oneline -1                       # note the commit you release
uv sync --locked --all-packages --extra build --extra tray
uv run --no-sync python apps\agent\installer\build.py
```

The last line must be `Built …\dist\OGK-Setup.exe`. The script freezes the service, freezes the tray, writes the consent
texts and then runs Inno Setup. Check that all three programs exist:

```powershell
Get-Item dist\OGK-Setup.exe, dist\ogk-service\ogk-service.exe, dist\ogk-tray\ogk-tray.exe | Select-Object Name, Length
```

**Never release a build made with `--skip-tray`.** Without the tray icon OGK applies no rule at all, by design (NT1). If
the tray does not build, the script stops with exit code 1 and leaves no installer.

The script also writes `dist\OGK-Setup.exe.sha256`. The receiver compares it with
`(Get-FileHash OGK-Setup.exe).Hash`.

| Message | Fix |
|---|---|
| `git` or `uv` is not recognized | Open a new PowerShell window |
| `Inno Setup 6.4 or newer was not found` | Install it again, or add `--iscc "<path to ISCC.exe>"` |
| `freeze the tray failed` | Run the `uv sync` line again, with `--extra tray`, then build again |
| `The frozen tray contains Qt WebEngine` | The environment still has the old `PySide6` package. Run the `uv sync` line that the message shows, then build again |
| `PySide6 is missing or damaged`, `The frozen tray cannot start` | Run the `uv sync` line that the message shows (it reinstalls Qt), then build again |
| `Licence files are missing` | Restore the named files: `git restore LICENSE licenses` |
| Defender removes a file | Read the entry in Protection History; do not switch Defender off |

---

## 4. Pack `OGK.zip`

Put `OGK-Setup.exe` and the folder `connection` next to each other. The names matter.

```powershell
$r = "$HOME\ogk-release"
New-Item -ItemType Directory -Force $r | Out-Null
Copy-Item dist\OGK-Setup.exe $r -Force
```

Now copy the folder of section 1 to `$r\connection`, for example with a USB stick. If this machine cannot reach the VPS with
SSH, do **not** copy an SSH key to it. Create the folder here instead, with your domain and your pin:

```powershell
$c = "$r\connection"
New-Item -ItemType Directory -Force $c | Out-Null

'isrgrootx1','isrg-root-x2','gen-y/root-ye','gen-y/root-yr' |
  ForEach-Object { curl.exe -fsS "https://letsencrypt.org/certs/$_.pem" } |
  Set-Content -Encoding ascii $c\ca.pem

'server_url = "https://ogk.example.com"',
'ca_file = "ca.pem"',
'spki_pins = ["<the pin of section 1>"]' |
  Set-Content -Encoding ascii $c\config.toml
```

Keep `-Encoding ascii`. Notepad and PowerShell can write UTF-8 with an invisible mark (BOM) at the start, and OGK then
refuses the file as an invalid configuration.

Check, then pack:

```powershell
(Select-String 'BEGIN CERTIFICATE' $r\connection\ca.pem).Count      # 4
Get-Content $r\connection\config.toml
Get-ChildItem $r -Recurse | Select-Object FullName                  # nothing else in it
Compress-Archive -Path $r\* -DestinationPath $HOME\OGK.zip -Force
```

Anyone can download this file, so it must contain exactly `OGK-Setup.exe`, `connection\config.toml` and
`connection\ca.pem`. No key, password or database. Expect a file of about 200 MB.

Install it once on a test PC (section 6) **before** you publish it.

---

## 5. Publish the download

Caddy can serve the file; the OGK server needs no change.

### 5.1 Caddy, once

```bash
sudo install -d -o root -g root -m 755 /srv/ogk-download
sudo cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.bak
sudo nano /etc/caddy/Caddyfile
```

Replace the block `reverse_proxy 127.0.0.1:8000 { … }` at the end of the site with:

```caddy
	handle_path /download/* {
		root * /srv/ogk-download
		header Cache-Control "no-cache"
		file_server
	}

	handle {
		reverse_proxy 127.0.0.1:8000 {
			stream_close_delay 5m
		}
	}
```

```bash
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
```

| Line | Reason |
|---|---|
| `handle_path /download/*` | Only this path goes to the folder; the prefix is removed before the file is looked up |
| `Cache-Control "no-cache"` | A browser asks whether there is a newer version before it uses its copy |
| `file_server` without `browse` | Visitors cannot list the folder |
| `handle { … }` | Everything else still goes to OGK |

If `validate` reports an error, Caddy keeps running with the old settings. To go back, copy `Caddyfile.bak` over the file and
reload.

### 5.2 Upload, for every version

From a machine that has the SSH key, with the path where you put the file there; the `:` at the end is required:

```bash
scp ~/Downloads/OGK.zip <user>@ogk.example.com:
```

On the VPS:

```bash
sudo install -o root -g root -m 644 ~/OGK.zip /srv/ogk-download/OGK.zip
sudo sh -c 'cd /srv/ogk-download && sha256sum OGK.zip > OGK.zip.sha256'
cat /srv/ogk-download/OGK.zip.sha256
rm ~/OGK.zip
```

No reload is needed. Check in an empty folder on another machine that the hash is the same as the one of your own file:

```bash
curl -fsSO https://ogk.example.com/download/OGK.zip
shasum -a 256 OGK.zip                       # macOS; on Linux: sha256sum OGK.zip
```

Also publish the hash somewhere else, for example in the GitHub release: parents compare with that one (section 6). **A real limit:** the pin protects the connection
*after* the right installer is on the PC. Someone who controls the website could replace the program, the pin and the hash
beside them. Only a second place for the hash, or a code signature, helps against that. The demo build is not signed.

---

## 6. Install on the child's PC

This is what a parent does. Test on a PC of the team: OGK changes the DNS settings of the PC, so first prepare a restore
point and a standard Windows account for the child ([`WINDOWS_RUNBOOK.md`](WINDOWS_RUNBOOK.md) section 2).

1. Register at `https://ogk.example.com/register`, open the link in the mail, choose a password.
2. **Children** page: add the child, add a PC, agree and create the code. It has 8 characters, is valid for 10 minutes and
   works once.
3. On the child's PC, in a parent (administrator) account, download `https://ogk.example.com/download/OGK.zip`.
4. Check the file before running it: `Get-FileHash $HOME\Downloads\OGK.zip` in PowerShell must show the hash the team published
   **outside** this website. If it differs, stop.
5. Right-click the file → **Extract All**. Do not start the program from inside the ZIP window: Windows then usually
   unpacks only the program, without `connection`.
6. Run `OGK-Setup.exe`. SmartScreen warns because the build is not signed: **More info** → **Run anyway**, only if the hash
   was right.
7. Read and accept the agreement, choose the child's Windows account.
8. Connection folder: a build that contains T-116 fills in the `connection` folder beside the program and shows the server
   address. With an older build, or if the box is empty, choose that folder yourself. Check that the address is right.
9. Type the code and finish. If its 10 minutes are over, create a new one.

The code cannot be left out: it ties this PC to one child and records the parent's consent, without typing the parent's
password on the child's PC.

### Check the pairing

Log in to the child's account; the OGK icon must appear. After one minute, on the VPS:

```bash
ogk-run .venv/bin/python tools/ogk_admin.py list-devices
```

The PC must be `active` and its time must move about once a minute. Then press **Lock** on the dashboard; the PC must react
in under 5 seconds.

| Problem | Cause and fix |
|---|---|
| The certificate does not match, nothing was sent | Wrong pin or `ca.pem`: make the folder of section 1 again. The code was not used |
| The code is not correct | Older than 10 minutes, already used or mistyped: create a new one |
| The connection folder is not valid | A file is missing, or `config.toml` starts with a BOM: section 4 |
| No connection to the server | Compare `Resolve-DnsName ogk.example.com` on the PC with the VPS address; see [`SERVER_DEPLOY.md`](SERVER_DEPLOY.md) section 13 |
| The PC was paired with another server | Run the setup again and choose **Pair this PC again** |
