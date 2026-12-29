# Build and run the OGK server

Two ways to run it: on your own machine for development (section A), and on an Ubuntu VPS with a real domain (sections 0 to
15). Every step says what to type, what to see and why it is done that way.

| You want to | Read |
|---|---|
| Try the server on your own machine | section A |
| Put the server on the Internet | sections 0 to 8 |
| Build `OGK-Setup.exe`, publish it, pair a child's PC | [`RELEASE_INSTALLER.md`](RELEASE_INSTALLER.md) |
| Run everything on one Windows PC, without a VPS | [`WINDOWS_RUNBOOK.md`](WINDOWS_RUNBOOK.md) appendix B |
| Capture packets | [`WIRESHARK_LABS.md`](WIRESHARK_LABS.md), and section 12 here |

> **What was tested.** Sections 1 to 8 were followed on 2026-12-28 on one Ubuntu 24.04 ARM VPS at Oracle Cloud with a free
> DuckDNS name: the Let's Encrypt certificate, signup by mail and a child profile worked. Section A, the backup, the
> certificate renewal and pairing with the agent's network code were run on a Mac. **Not run yet:** the `ufw` variant,
> password reset, two-step login, a restore or update on a VPS, sections 15.2 to 15.4, and a real Windows agent paired with
> a VPS.

> **Machine details never go in this file.** Real addresses, host names, user names, mail accounts and pins belong in a
> private, git-ignored note. Use invented names for the children in the demo.

Conventions:
- Replace `ogk.example.com` with your domain and `<user>` with your login on the VPS.
- Commands run **on the VPS**, as a normal user with `sudo`, unless marked **[Mac]** or **[Windows]**.
- Copy settings from this file, not from a chat or a word processor: those may turn `'` into curly quotes.

---

## A. Run the server on your own machine (development)

For macOS or Linux; on Windows use `WINDOWS_RUNBOOK.md` appendix B. It needs Git and `uv`, but no domain, certificate or mail.

**1. Install the libraries**, from the root of the repository:

```bash
uv sync --all-packages --all-extras
```

**2. Create keys and settings**, once. The server has no built-in keys: without these settings it stops with `Field
required`, also in development. They are kept outside the repository, so they cannot be committed:

```bash
W="$HOME/.ogk-dev"
mkdir -p "$W/keys" && chmod 700 "$W" "$W/keys"
for k in token policy lookup data; do
  [ -e "$W/keys/$k.key" ] || (umask 077; head -c 32 /dev/urandom > "$W/keys/$k.key")
done
cat > "$W/env" <<EOF
OGK_ENV='dev'
OGK_PUBLIC_ORIGIN='http://127.0.0.1:8000'
OGK_DATABASE_URL='sqlite+aiosqlite:///$W/ogk.db'
OGK_TOKEN_KEY_FILE='$W/keys/token.key'
OGK_TOKEN_KID='token-1'
OGK_POLICY_KEY_FILE='$W/keys/policy.key'
OGK_POLICY_KID='policy-1'
OGK_LOOKUP_KEY_FILE='$W/keys/lookup.key'
OGK_DATA_KEY_FILE='$W/keys/data.key'
EOF
```

**3. Create the database and a sample family.** The last command asks for a password for the sample parent and prints a
pairing code:

```bash
set -a; . "$HOME/.ogk-dev/env"; set +a          # load the settings into this terminal
uv run alembic -c apps/server/alembic.ini upgrade head
uv run python tools/dev_enroll_code.py --demo
```

**4. Run it** in the same terminal. In a new terminal, load the settings again first (first line of step 3):

```bash
uv run uvicorn ogk_server.main:app --reload --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/login` and log in as `demo-parent@ogk.example`. `/readyz` must say `{"status":"ready"}`. Stop the
server with Ctrl+C.

- Type `127.0.0.1`, not `localhost`: the address must equal `OGK_PUBLIC_ORIGIN`, or forms are refused.
- The session cookies are marked `Secure`. If the login page keeps coming back, the browser refuses such cookies over plain
  HTTP (Safari does): use Edge, Chrome or Firefox. The login was tested with `curl`, not in each browser.
- `/register` and `/forgot-password` give 404, because no mail server is set.
- An agent cannot pair with this server: it accepts HTTPS only.
- After `git pull`, run the `alembic` command again. To start over, delete `~/.ogk-dev` and repeat from step 2.

---

## 0. The picture

```
Parent's browser ─┐
                  ├─ HTTPS / WSS :443 ─► Caddy ─► 127.0.0.1:8000 Uvicorn + FastAPI (1 worker) ─► SQLite
Agent (Windows) ──┘                                              └─► SMTP :587 (signup, password reset)
```

| Piece | Job | Why it is separate |
|---|---|---|
| Caddy | TLS, certificate, HTTP/2, security headers | Only this process faces the Internet |
| Uvicorn + FastAPI | API, WebSocket, dashboard, background jobs | Listens on loopback only, so nobody can bypass TLS |
| SQLite | All data, one file | One small server needs no database service |
| systemd | Start at boot, restart after a crash | The server must not depend on an SSH session |

Three things break everything if you get them wrong:
1. **Keep `reuse_private_keys` in the Caddyfile.** The agent pins the server's public key. Without this line Caddy makes
   a new key at renewal and every child PC loses the server at once.
2. **Back up the keys** (section 10.2). Without `data.key`, names and emails cannot be decrypted. Without `policy.key` or
   the TLS key, every PC must be paired again.
3. **Exactly one worker.** Open WebSockets and rate-limit counters live in the memory of one process. With two workers a
   lock command could reach the process that does not hold the PC's connection.

---

## 1. Check the VPS first

```bash
lsb_release -d                                   # Ubuntu version
df -h /                                          # Avail: 3 GB minimum, 5 GB comfortable
free -h                                          # available: 500 MB or more
sudo ss -tlnp | grep -E ':(80|443|8000)\s'       # should print nothing
timedatectl | grep -i synchronized               # must say yes
timeout 5 bash -c '</dev/tcp/smtp.gmail.com/587' && echo "587 open" || echo "587 BLOCKED"
```

**How to read it**

- **Ubuntu 24.04** ships Python 3.12. On another version use the alternative command in step 4.
- **Port 80 or 443 in use:** another web server is running. Do not stop it before you know what it serves. If nothing
  needs it: `sudo systemctl disable --now nginx` (or `apache2`) **before** installing Caddy;
  this keeps it off after a reboot and deletes nothing. If something does, use another VPS or add OGK as a site
  of that server, which this guide does not cover.
- **Clock not synchronized:** `sudo timedatectl set-ntp true`. Tokens, pairing codes and policies all carry times, and the
  agents take their trusted time from this server.
- **Little disk space left:** SQLite cannot save anything on a full disk. OGK itself needs about 2 GB.
- **Port 587 blocked:** some providers block outgoing SMTP. Parents then cannot register or reset a password. Ask the
  provider to open it, or use section 8.2.

**Only if the VPS has 1 GB of RAM or less and `free -h` shows no swap:**

```bash
sudo fallocate -l 1G /swapfile && sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

Why: the server used about 190 MB after the rehearsal, and Argon2 needs extra memory for each password check. Swap stops
a short peak from killing the process.

---

## 2. DNS

**No domain?** Sign in at `https://www.duckdns.org`, add a name and set its IP to the public IPv4 of the VPS
(`curl -4 -s https://ifconfig.me; echo`). Leave IPv6 empty. Then use `<name>.duckdns.org` wherever this guide says
`ogk.example.com`.

**Your own domain**, at the provider:

| Type | Name | Value |
|---|---|---|
| A | `ogk` | IPv4 of the VPS |
| AAAA | `ogk` | IPv6 of the VPS; leave it out if the VPS has none |

```bash
dig +short ogk.example.com        # [Mac] must print the VPS address
```

**Analysis**
- Let's Encrypt connects to this name to prove you own it. Wait until `dig` is right before step 7, because failed
  attempts are rate-limited.
- A wrong AAAA record is worse than none: some clients try IPv6 first and fail.
- On Cloudflare choose **DNS only** (grey cloud). With the proxy on, the agent sees Cloudflare's certificate, the pin does
  not match and it refuses to connect. The traffic would also pass through a third party.

---

## 3. System packages, firewall, Caddy

### 3.1 Packages

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y git sqlite3 ufw cron curl openssl gnupg
```

On a VPS that runs other things, skip `apt upgrade`. On Oracle Cloud, also leave `ufw` out of the list.

### 3.2 Firewall

**On Oracle Cloud do not use `ufw`**, go to 3.2.1: its Ubuntu image has iptables rules of its own that `ufw` can conflict
with. Elsewhere:

```bash
sudo ufw allow OpenSSH        # FIRST, or you lock yourself out
sudo ufw allow 80/tcp         # certificate check, redirect to HTTPS
sudo ufw allow 443/tcp        # HTTPS and WebSocket
sudo ufw allow 443/udp        # HTTP/3 for browsers
sudo ufw enable
sudo ufw status
```

- If SSH uses another port: `sudo ufw allow <port>/tcp` instead of the first line.
- If the VPS already runs other services, allow their ports too before `ufw enable`.
- If the provider has its own firewall page, open the same ports there.
- Port 8000 stays closed. It is plain HTTP, and Uvicorn listens on `127.0.0.1` only, so this is a second barrier.

#### 3.2.1 Oracle Cloud: two layers

Both must allow the ports.

1. Web console: Networking → Virtual cloud networks → your VCN → the subnet → Security List → Add Ingress Rules: source
   `0.0.0.0/0`, protocol TCP, destination ports `80,443`. If the instance uses a Network Security Group, add it there.
2. On the VPS. iptables reads rules from top to bottom, so the new ones must stand **before** the final `REJECT`:

```bash
sudo iptables -L INPUT -n --line-numbers                    # find the number of the REJECT line
N=6                                                         # put that number here
sudo cp /etc/iptables/rules.v4 ~/rules.v4.before-ogk        # copy of the saved rules
sudo iptables -I INPUT $N -p tcp -m state --state NEW --dport 443 -j ACCEPT
sudo iptables -I INPUT $N -p tcp -m state --state NEW --dport 80 -j ACCEPT
sudo iptables -L INPUT -n --line-numbers                    # 80 and 443 now stand above REJECT
sudo netfilter-persistent save                              # keep it after a reboot
```

Never run `iptables -F`: it deletes the rules other services use. Run the two `-I` lines only once, or the rules appear twice.

### 3.3 uv

```bash
curl -LsSf https://astral.sh/uv/install.sh | sudo env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh
uv --version
```

`uv` installs exactly the versions in `uv.lock`, so the VPS runs the same libraries as the team's machines.

### 3.4 Caddy

```bash
sudo apt install -y debian-keyring debian-archive-keyring apt-transport-https
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | sudo tee /etc/apt/sources.list.d/caddy-stable.list
sudo chmod o+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg /etc/apt/sources.list.d/caddy-stable.list
sudo apt update && sudo apt install -y caddy
caddy version
sudo apt-mark hold caddy
```

`apt-mark hold` freezes the version until after the defense. Caddy's documentation says `reuse_private_keys` may be
removed one day, and an automatic upgrade is a bad moment to find out. Undo it later with `sudo apt-mark unhold caddy`.

---

## 4. Code and libraries

```bash
sudo useradd --system --home-dir /var/lib/ogk --shell /usr/sbin/nologin ogk
sudo install -d -o ogk  -g ogk -m 700 /var/lib/ogk /var/backups/ogk
sudo install -d -o root -g ogk -m 750 /etc/ogk
sudo install -d -o ogk  -g ogk -m 700 /etc/ogk/keys

sudo git clone https://github.com/kietttrinh/cs10008-project.git /opt/ogk
cd /opt/ogk
```

Ubuntu 24.04:

```bash
sudo uv sync --package ogk-server --no-dev --frozen --python /usr/bin/python3.12
```

Any other Ubuntu version, where `/usr/bin/python3.12` does not exist:

```bash
sudo env UV_PYTHON_INSTALL_DIR=/opt/uv-python uv sync --package ogk-server --no-dev --frozen --python 3.12
```

Check:

```bash
sudo -u ogk /opt/ogk/.venv/bin/python --version      # Python 3.12.x
```

**Analysis**

| Choice | Reason |
|---|---|
| A separate user with no login | A bug in the server gives an attacker `ogk`, not root |
| Code owned by root | A compromised server cannot rewrite its own code |
| `--package ogk-server --no-dev` | Leaves out PySide6 and the test tools; `.venv` was 83 MB in the rehearsal |
| `--frozen` | Uses `uv.lock` as it is, never resolves newer versions |
| `UV_PYTHON_INSTALL_DIR=/opt/uv-python` | By default uv puts Python under `/root`, which user `ogk` cannot read |
| No `--no-editable` | The server finds `data/categories.csv` and `PRIVACY.md` by their place in the repository |

---

## 5. Secrets and settings

### 5.1 Four keys (once only)

```bash
sudo -u ogk bash -c '
umask 077
for k in token policy lookup data; do
  f=/etc/ogk/keys/$k.key
  [ -e "$f" ] && echo "$f exists, skipped" || head -c 32 /dev/urandom > "$f"
done
ls -l /etc/ogk/keys'
```

Expect four files of 32 bytes with mode `-rw-------`.

| Key | Used for | If it leaks | If it is lost |
|---|---|---|---|
| `token.key` | Signs the PCs' access tokens (Ed25519) | Someone can pretend to be a PC | PCs must get new tokens |
| `policy.key` | Signs rules and commands (Ed25519); agents pin it | Someone can forge rules | Every PC must pair again |
| `lookup.key` | HMAC of the email, to find an account | Emails can be guessed and checked | Nobody can log in |
| `data.key` | AES-256-GCM of names, emails, birth years | A stolen database becomes readable | That data is gone |

Why four: one leak must not open everything. The server refuses to start if keys are shared or readable by other users.

### 5.2 Mail password

Use a Gmail account made only for this project, with 2-Step Verification and an **App Password** (16 characters). The prompt keeps it out of the shell history:

```bash
sudo -u ogk bash -c 'umask 077; read -rsp "SMTP password: " p; printf "%s" "${p// /}" > /etc/ogk/keys/smtp.pass; echo'
sudo wc -c /etc/ogk/keys/smtp.pass        # 16
```

Paste the password and press Enter. **Nothing appears while you type**; that is intended. Google shows the password in four
groups; `${p// /}` removes the spaces. Create it at `https://myaccount.google.com/apppasswords`. If Google says the setting is
not available for your account, 2-Step Verification is not on yet, or a school or company manages the account.

Gmail is allowed **only for the course demo** and only for signup and password-reset mail (`PRIVACY.md`). It is the
project's only third-party exception. Gmail keeps a copy of every mail, with the parent's address and the link, in **Sent**:
empty Sent and the bin after every test and demo.

### 5.3 `/etc/ogk/env`

Change the domain, the Gmail address and the contact. Keep the single quotes.

```bash
sudo tee /etc/ogk/env >/dev/null <<'EOF'
OGK_ENV='prod'
OGK_PUBLIC_ORIGIN='https://ogk.example.com'
OGK_DATABASE_URL='sqlite+aiosqlite:////var/lib/ogk/ogk.db'
OGK_TRUSTED_PROXIES='["127.0.0.1"]'

OGK_TOKEN_KEY_FILE='/etc/ogk/keys/token.key'
OGK_TOKEN_KID='token-1'
OGK_POLICY_KEY_FILE='/etc/ogk/keys/policy.key'
OGK_POLICY_KID='policy-1'
OGK_LOOKUP_KEY_FILE='/etc/ogk/keys/lookup.key'
OGK_DATA_KEY_FILE='/etc/ogk/keys/data.key'

OGK_SMTP_HOST='smtp.gmail.com'
OGK_SMTP_PORT='587'
OGK_SMTP_SECURITY='starttls'
OGK_SMTP_USERNAME='your-project-account@gmail.com'
OGK_SMTP_FROM='your-project-account@gmail.com'
OGK_SMTP_PASSWORD_FILE='/etc/ogk/keys/smtp.pass'
OGK_OPERATOR_CONTACT='OGK team, 0900 000 000'
OGK_REGISTRATION='open'
EOF
sudo chown root:ogk /etc/ogk/env && sudo chmod 640 /etc/ogk/env
sudo grep -nP '[^\x00-\x7F]' /etc/ogk/env        # must print nothing
```

The last line finds curly quotes. They look right but break the file: Alembic then says `unable to open database file`, or
the shell says `command not found`. Fix the printed lines with `sudo nano /etc/ogk/env`. Write the contact without accents.

| Setting | Effect, and what a mistake looks like |
|---|---|
| `OGK_ENV='prod'` | Closes `/openapi.json` and `/web/demo/*` |
| `OGK_PUBLIC_ORIGIN` | Used for the CSRF check and the links in mails. Lower case, `https://`, **no `/` at the end**; otherwise the server does not start. A different domain than the browser shows gives 403 on forms |
| `OGK_DATABASE_URL` | **Four** slashes: three plus an absolute path |
| `OGK_TRUSTED_PROXIES` | Believe the client address only when Caddy reports it. Must match `--forwarded-allow-ips` in step 6 |
| `OGK_SMTP_*` | Without them `/register` and `/forgot-password` return 404 |
| `OGK_REGISTRATION` | Set to `'closed'` after the demo families have signed up, then `sudo systemctl restart ogk` |

**Nothing else has to be switched on.** Policy renewal, daily reports, request expiry, idle-device cleanup and data
retention are background jobs of the same process and are on by default.

### 5.4 Helper `ogk-run`

```bash
sudo tee /usr/local/bin/ogk-run >/dev/null <<'EOF'
#!/bin/bash
# Run a command as user ogk, with the server's settings, from /opt/ogk
exec sudo -u ogk bash -c 'set -a; . /etc/ogk/env; set +a; cd /opt/ogk; exec "$@"' ogk-run "$@"
EOF
sudo chmod 755 /usr/local/bin/ogk-run
```

Why: admin tools must see the same settings as the server. Run as root they could also leave root-owned database files
that the server can no longer write.

### 5.5 Create the database

```bash
ogk-run .venv/bin/alembic -c apps/server/alembic.ini upgrade head
ogk-run .venv/bin/alembic -c apps/server/alembic.ini current      # must end with (head)
```

`(head)` means the database has the newest schema.

The server never creates tables itself. Alembic applies the versioned schema changes in order, now and at every update.

---

## 6. Run the server with systemd

```bash
sudo tee /etc/systemd/system/ogk.service >/dev/null <<'EOF'
[Unit]
Description=OGK server
After=network-online.target
Wants=network-online.target

[Service]
User=ogk
Group=ogk
WorkingDirectory=/opt/ogk
EnvironmentFile=/etc/ogk/env
ExecStart=/opt/ogk/.venv/bin/uvicorn ogk_server.main:app --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips 127.0.0.1 --workers 1 --ws-ping-interval 120 --ws-ping-timeout 20 --ws-max-size 16384 --timeout-graceful-shutdown 10 --no-access-log
Restart=always
RestartSec=3
TimeoutStopSec=30
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ReadWritePaths=/var/lib/ogk

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now ogk
```

Check:

```bash
systemctl status ogk --no-pager
curl -s http://127.0.0.1:8000/healthz; echo      # {"status":"ok"}
curl -s http://127.0.0.1:8000/readyz; echo       # {"status":"ready"}
```

`healthz` means the process is alive. `readyz` also checks the schema version, that the database can be written,
and that no background worker has stopped. The answer never says which one failed; the log does:
`sudo journalctl -u ogk -n 50 --no-pager`.

| Log line | Meaning |
|---|---|
| `schema_mismatch`, `database_not_readable` | Step 5.5 was skipped, or the database file is missing or damaged |
| `database_not_writable` | Wrong owner or mode of `/var/lib/ogk`, or a read-only disk |
| `worker_stopped` | The worker named in `code` died: restart the server and keep the log |

The database check is repeated every 10 seconds at most, so wait that long after a repair. A **full disk** does not show here:
look for `error_class` in the log lines of the background jobs.

| Option | Reason |
|---|---|
| `--host 127.0.0.1` | Reachable only through Caddy |
| `--proxy-headers --forwarded-allow-ips 127.0.0.1` | Rate limits and the audit log see the real client address, and clients cannot fake it |
| `--ws-ping-interval 120` | The agent already pings; Uvicorn's default of 20 s would add about 0.95 MB a day per PC (goal G6: under 3 MB) |
| `--ws-max-size 16384` | A peer cannot fill the memory with a huge message |
| `--no-access-log` | Does not store IP addresses and child ids in the system log |
| `ProtectSystem=strict`, `ReadWritePaths` | The process can write only to `/var/lib/ogk` and its private temp folder |

Limit the size of the system log:

```bash
sudo mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nSystemMaxUse=200M\n' | sudo tee /etc/systemd/journald.conf.d/size.conf
sudo systemctl restart systemd-journald
```

---

## 7. Caddy and HTTPS

**Does this VPS already serve other sites with Caddy? Do not run the block below**, because it replaces the whole file. Add only
the site block (from `ogk.example.com {` to the last `}`) with `sudo nano /etc/caddy/Caddyfile`, then run the last two commands.

```bash
sudo tee /etc/caddy/Caddyfile >/dev/null <<'EOF'
ogk.example.com {
	tls {
		protocols tls1.3
		issuer acme {
			dir https://acme-v02.api.letsencrypt.org/directory
		}
		reuse_private_keys
	}

	encode zstd gzip
	request_body {
		max_size 256KiB
	}

	header {
		Strict-Transport-Security "max-age=31536000"
		Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"
		X-Content-Type-Options nosniff
		Referrer-Policy no-referrer
		Permissions-Policy "camera=(), microphone=(), geolocation=()"
		-Server
	}

	reverse_proxy 127.0.0.1:8000 {
		stream_close_delay 5m
	}
}
EOF
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

| Line | Reason |
|---|---|
| `protocols tls1.3` | Newest TLS only: handshake in 1 RTT, certificate encrypted. The agent and current browsers support it |
| `issuer acme` with one `dir` | Only Let's Encrypt. Another authority would not be in the agent's `ca.pem` |
| `reuse_private_keys` | The certificate changes at renewal, the key and so the pin do not |
| `max_size 256KiB` | The same limit as the server (262,144 bytes) |
| `header` | Blocks foreign scripts, framing and MIME guessing. All pages load only local files. The app sends the same values; this block replaces them, so each header arrives once, and also covers the error page while the app is down |
| `127.0.0.1`, not `localhost` | `localhost` may become `::1`, which is not a trusted proxy; all users would then share one rate limit |
| `stream_close_delay` | Reloading Caddy does not cut every PC's WebSocket at once |

WebSocket needs no extra setting: Caddy forwards the upgrade by itself.

Trade-off you may be asked about: reusing one key makes pinning practical, but a leaked key stays useful for longer. The
agent accepts several pins, so a planned change of key is possible: add the new pin first, then change the key.

**Port 80 cannot be reached?** Let's Encrypt can check the domain on port 443 instead. Add one line inside `issuer acme`,
then reload Caddy:

```caddy
		issuer acme {
			dir https://acme-v02.api.letsencrypt.org/directory
			disable_http_challenge
		}
```

The only loss is the automatic redirect from `http://`: people must open the `https://` address.

Wait 30 seconds, then test from outside. A test **from the VPS itself** to its own public address may time out although
everything works:

```bash
# [Mac]
curl -i https://ogk.example.com/readyz                                             # 200 and the headers above
curl -s -o /dev/null -w '%{http_code}\n' https://ogk.example.com/openapi.json      # 404
curl -s -o /dev/null -w '%{http_code}\n' https://ogk.example.com/web/demo/today    # 404
curl -m 5 http://ogk.example.com:8000/healthz                                      # must NOT connect
```

No certificate? `sudo journalctl -u caddy -n 50 --no-pager`. Usual causes: DNS, or port 80/443 closed at the provider.

---

## 8. First parent account

### 8.1 With mail (the real path)

1. Open `https://ogk.example.com/register` and enter an email.
2. Open the link in the mail (valid 15 minutes, single use) and choose a name and a password. You are then logged in.
3. Add a child on the **Children** page.

No mail? Look in Spam, then:

```bash
sudo journalctl -u ogk --since '10 min ago' --no-pager | grep -iE 'mail|smtp'
```

### 8.2 Without mail (demo only)

Remove every `OGK_SMTP_*` line from `/etc/ogk/env`, run `sudo systemctl restart ogk`, then create the sample family. It
asks for a password:

```bash
ogk-run env OGK_ENV=dev .venv/bin/python tools/dev_enroll_code.py --demo
```

Log in as `demo-parent@ogk.example`. `OGK_ENV=dev` applies to this one command. **Never** put it in `/etc/ogk/env`.
Signup and password reset do not work in this mode.

---

## 9. Pair the child's PC

Make the connection folder, build the installer, publish the download and pair a PC: [`RELEASE_INSTALLER.md`](RELEASE_INSTALLER.md).
Then come back here to operate the server.

The team builds and publishes **once per version**. A parent only registers, downloads, installs and types a code.

---

## 10. Backup, restore, update

### 10.1 Database, every day

```bash
sudo tee /etc/cron.d/ogk-backup >/dev/null <<'EOF'
15 2 * * * ogk sqlite3 /var/lib/ogk/ogk.db ".backup /var/backups/ogk/ogk-$(date +\%F).db"
45 2 * * * ogk find /var/backups/ogk -name '*.db' -mtime +7 -delete
EOF
sudo chmod 644 /etc/cron.d/ogk-backup

sudo -u ogk sqlite3 /var/lib/ogk/ogk.db ".backup /var/backups/ogk/test.db"      # try it now
sudo -u ogk sqlite3 /var/backups/ogk/test.db "PRAGMA integrity_check"           # ok
```

- Never `cp` a live database: the newest data is still in the `-wal` file. `.backup` takes a consistent copy.
- Copies still hold data that a parent has deleted, so **every** copy goes after about a week, manual ones too.

### 10.2 Keys, once, stored elsewhere

```bash
sudo -v        # type the sudo password now, so its prompt does not mix with the next one
sudo tar czf - /etc/ogk /etc/caddy/Caddyfile /var/lib/caddy/.local/share/caddy/certificates \
  | openssl enc -aes-256-cbc -pbkdf2 -salt -out ~/ogk-keys.tgz.enc
```

```bash
scp <user>@ogk.example.com:ogk-keys.tgz.enc .        # [Mac]
```

```bash
rm ~/ogk-keys.tgz.enc                                # VPS, after the copy arrived
```

Keep this file and the database copies in **two different places**: both together open all data. Not on GitHub.

### 10.3 Restore the database

Not used on a VPS yet; the middle part was tried on a Mac. Change the first line. The block checks the copy **before** it
touches the live data, and stops at the first error:

```bash
B=/var/backups/ogk/ogk-2026-12-28.db            # the copy to restore
sudo systemctl stop ogk
sudo -u ogk bash -euc '
[ "$(sqlite3 "file:$1?mode=ro" "PRAGMA integrity_check")" = ok ]
old=/var/lib/ogk/before-restore-$(date +%F-%H%M%S)
mkdir "$old"
for f in ogk.db ogk.db-wal ogk.db-shm; do [ ! -e "/var/lib/ogk/$f" ] || mv "/var/lib/ogk/$f" "$old/"; done
cp "$1" /var/lib/ogk/ogk.db
echo "restored; the old files are in $old"
' restore "$B"
```

Continue only after the line `restored; …`:

```bash
ogk-run .venv/bin/alembic -c apps/server/alembic.ini upgrade head
sudo systemctl start ogk
```

The three files are moved together, because the `-wal` file can hold the newest saved data. **The database is now as old as the
copy**, so before anyone uses it again:

- Deletions made since then are undone. Repeat them: children, histories, accounts and PCs (`revoke-device`).
- Passwords are the old ones again. If one was changed because it leaked, reset it.
- Save a changed rule and check that it reaches every PC. A PC refuses a rule whose version is not newer than the one it already
  has, and its tokens may be newer than the copy. Pair such a PC again.
- Delete the `before-restore-…` folder when you no longer need it: it holds personal data.

### 10.4 Update to a new version

```bash
cd /opt/ogk
sudo git log --oneline -1                          # note this commit, to go back
sudo git fetch origin
sudo git log --oneline HEAD..origin/main           # what is new

sudo systemctl stop ogk
sudo -u ogk sqlite3 /var/lib/ogk/ogk.db ".backup /var/backups/ogk/before-update.db"
sudo git merge --ff-only origin/main
sudo uv sync --package ogk-server --no-dev --frozen --python /usr/bin/python3.12     # or the variant of step 4
ogk-run .venv/bin/alembic -c apps/server/alembic.ini upgrade head
sudo systemctl start ogk
curl -s http://127.0.0.1:8000/readyz; echo
```

- Stop first: a migration needs the write lock. PCs keep applying their last signed rules and send their events later.
- To go back: stop, `sudo git checkout <old commit>`, the same `sudo uv sync` line
  again, then restore `before-update.db` as in 10.3 **without** its `alembic` line.
- **Once, when updating to the version with T-124** (the session cookie gets a new name): every parent must sign in again. Before
  `sudo systemctl start ogk`, also delete the old sessions, because a parent can no longer log them out:
  `sudo -u ogk sqlite3 /var/lib/ogk/ogk.db "DELETE FROM session"`
- Do not update just before the demo.
- If the update also changes the agent, build and publish the installer again.

---

## 11. Check every feature

Everything below runs in the one service you started.

| Feature | How to check it |
|---|---|
| Signup, login, logout | `/register`, the mail, `/login` |
| Password reset | `/forgot-password`, the mail (link valid 5 minutes) |
| Two-step login (TOTP), change password | `/security` |
| Vietnamese / English | Language switch on any page |
| Child profiles, pairing codes, several children on one PC | **Children** page |
| Daily quota and weekly 30-minute grid | Child → Schedule; save, the PC gets it within seconds |
| Apps, domains, categories, SafeSearch, age presets | Child → Rules |
| Reports | Child → Today and Week, after some minutes of use |
| Lock, unlock, extra time | Child → Today; the PC reacts in under 5 s |
| Requests from the child | Ask in the tray; it appears on Today; approve it |
| Remove a PC or a child, delete a child's data | **Children** page and the API; do it last |
| Audit log | API `/api/v1/children/<id>/audit`; integrity: `verify-audit` below |
| Offline and synchronization | Unplug the PC for some minutes, plug in again: no event counted twice |
| Background jobs | Always on: policy renewal, daily totals, request expiry, idle PCs, data retention |

Not switched on, by design: `/openapi.json` and `/web/demo/*` (development only), and the "password changed while logged
in" and "two-step verification turned off" notices when mail goes through Gmail (privacy decision).

### Operator commands

Form: `ogk-run .venv/bin/python tools/ogk_admin.py <command>`. Type an email only when it asks, never on the command line.

| Command | Effect |
|---|---|
| `list-devices` | Id, state and last contact of each PC |
| `revoke-device <id>` | Blocks one PC; it must pair again |
| `unlock-parent` | Clears the lock after too many wrong passwords |
| `reset-limit` | Lets one address receive signup or reset mail again |
| `disable-totp` | For a parent who lost the phone and the codes. Check the person face to face or by a phone number you already have, never by email alone. If someone else may know the password, the parent resets it **first** |
| `delete-account` | Shows counts; add `--yes` to delete. It cannot be undone and sends no mail: tell the parent yourself. Note the device ids it prints, because a second run finds no account; `list-devices` then shows whether those PCs have cleaned up. Parents can also delete their own account (T-125) |
| `verify-audit` | Checks the hash chain; copy the `anchor to note` line to a place outside the VPS |

---

## 12. Wireshark with this setup

Capture only on the Windows PC.

| Picture | Interface | Display filter |
|---|---|---|
| Blocked DNS, SafeSearch | Loopback | `dns` |
| TLS handshake | Wi-Fi / Ethernet | `ip.addr == <VPS IP> && tcp.port == 443 && tls.handshake` |
| Heartbeat, pushed lock | Wi-Fi / Ethernet | `ip.addr == <VPS IP> && tcp.port == 443 && tls.app_data` |
| ARP | Wi-Fi / Ethernet | `arp`: it asks for the **gateway**, because the VPS is outside the subnet |

Add `tracert ogk.example.com` and the SYN to SYN-ACK time as the measured RTT. The content of the requests stays
encrypted, which is the point to show.

---

## 13. Troubleshooting

| Symptom | Usual cause | Fix |
|---|---|---|
| `Unit file ogk.service does not exist` | The file of step 6 was not created | Run the first block of step 6 |
| `unable to open database file` or `command not found` | Curly quotes in `/etc/ogk/env` | The `grep` of step 5.3 |
| `Permission denied (publickey)` from `ssh` or `scp` | This machine does not have the SSH key | Use the machine that has it, or `scp -i <key file>`. Do not copy the key to a child's PC |
| Browser: `DNS_PROBE_FINISHED_NXDOMAIN` on one PC only | That PC remembers an old answer, or its DNS server fails for this name | `ipconfig /flushdns`; compare `Resolve-DnsName <domain>` with and without `-Server 8.8.8.8`; if only the second works, change the DNS server. An agent on that PC needs the name too |
| `key file must be readable by its owner only` | Mode too open | `sudo sh -c 'chmod 600 /etc/ogk/keys/*'` |
| `key file cannot be read by the server user` | Wrong owner | `sudo chown -R ogk:ogk /etc/ogk/keys` |
| `OGK_PUBLIC_ORIGIN must be a canonical origin` | `/` at the end or capitals | Fix `/etc/ogk/env`, restart |
| `readyz` says `not_ready` | Usually no migration; the log names the reason | Table in section 6; step 5.5, restart |
| 502 in the browser | Server is down | `sudo journalctl -u ogk -n 50` |
| 403 `csrf_failed` | Browser address differs from `OGK_PUBLIC_ORIGIN`, or an old page | Correct address, reload |
| `/register` gives 404 | No SMTP settings, or registration closed | Step 5.3 |
| `smtp_auth_refused` in the log | Wrong App Password; the server pauses mail for 15 minutes | Step 5.2, restart |
| Mail timeout | Provider blocks port 587 | Port test of step 1 |
| `detected dubious ownership` from git | Code belongs to root | Use `sudo git …` |
| Installer: certificate does not match | Wrong pin or `ca.pem`, or Cloudflare proxy on | Make the connection folder again, proxy off |
| All PCs lose the server after a renewal | `reuse_private_keys` missing, key changed | Section 13.1 |

---

### 13.1 Bring back the old TLS key

A certificate and its key belong together, so restore the whole `certificates` folder, not one file. First make sure that
`reuse_private_keys` is in the Caddyfile, or Caddy changes the key again. This procedure has **not been rehearsed**.

```bash
mkdir -m 700 ~/ogk-restore && cd ~/ogk-restore          # copy ogk-keys.tgz.enc into this folder first
openssl enc -d -aes-256-cbc -pbkdf2 -in ogk-keys.tgz.enc | tar xzf -
sudo systemctl stop caddy
C=/var/lib/caddy/.local/share/caddy
sudo mv $C/certificates $C/certificates.old
sudo cp -r var/lib/caddy/.local/share/caddy/certificates $C/
sudo chown -R caddy:caddy $C/certificates
sudo systemctl start caddy
```

Compute the pin again (`RELEASE_INSTALLER.md` section 1). It must equal the old one. Then delete `~/ogk-restore`: it holds all keys.
Without a backup of the key, make a new connection folder and pair every PC again.

## 14. Points that are easy to get wrong

| Point | What happens |
|---|---|
| Certificate renewed with `reuse_private_keys` | New serial number, **same pin**: the agents stay connected |
| `tls internal` instead of Let's Encrypt | Caddy may change the key, and a pinned agent then loses the server. The lab sample in `docs/en/05_IMPLEMENTATION.md` §1.3 is not for a VPS |
| Wrong pin | The agent refuses with `PinMismatch` and sends nothing |
| `git log` without `sudo` in `/opt/ogk` | `detected dubious ownership`, because the code belongs to root |
| `sudo chmod 600 /etc/ogk/keys/*` | Fails: the shell expands `*` before `sudo`, and your user cannot read the folder. Section 13 has the form that works |
| Cleaning up only `ogk-*.db` backups | Copies with other names stay for good, with data a parent has deleted. The pattern here is `*.db` |
| Key file with mode 644, or `/` at the end of the origin | The server refuses to start |
| Database without migration | `readyz` gives 503 `not_ready` |

### 14.1 Before the demo

- [ ] `https://ogk.example.com/readyz` says `ready` from a phone on 4G
- [ ] A new account can be registered by mail
- [ ] The pin computed again (`RELEASE_INSTALLER.md` section 1) equals the one in `config.toml` on the PC
- [ ] Lock and unlock work from the dashboard within seconds
- [ ] After `sudo reboot`, `ogk` and `caddy` start by themselves
- [ ] There is a database copy from today, and the encrypted key file is outside the VPS

---

## 15. Uninstall

`uv sync` in step 4 creates the virtual environment `/opt/ogk/.venv`. All Python libraries are in it and nothing is added
to the system's Python. A virtual environment holds libraries only, so the other parts have their own places:

| Part | Place |
|---|---|
| Code and libraries | `/opt/ogk` (with `.venv`), `/opt/uv-python` if you used the variant of step 4 |
| Data and backups | `/var/lib/ogk`, `/var/backups/ogk` |
| Keys and settings | `/etc/ogk` |
| Service, helper, backup job, log limit | `/etc/systemd/system/ogk.service`, `/usr/local/bin/ogk-run`, `/etc/cron.d/ogk-backup`, `/etc/systemd/journald.conf.d/size.conf` |
| HTTPS | the `caddy` package, `/etc/caddy`, `/var/lib/caddy` |
| Published installer | `/srv/ogk-download` |

### 15.1 Only rebuild the libraries (keeps all data)

If step 4 used the variant for other Ubuntu versions, use that `uv sync` line here too.

```bash
sudo systemctl stop ogk
sudo rm -r /opt/ogk/.venv
cd /opt/ogk && sudo uv sync --package ogk-server --no-dev --frozen --python /usr/bin/python3.12
sudo systemctl start ogk
```

### 15.2 Remove the server, keep data and keys

**First remove every PC from the dashboard (or uninstall OGK on it) while the server still runs.** Otherwise those PCs
keep looking for a server that is gone and keep applying their last rules. A PC that is switched off gets the removal only when it is
online again: wait until each PC has really stopped applying rules, or uninstall OGK on it.

```bash
sudo systemctl disable --now ogk
sudo rm /etc/systemd/system/ogk.service /etc/cron.d/ogk-backup /usr/local/bin/ogk-run
sudo systemctl daemon-reload
sudo rm -r /opt/ogk
```

To install again later: steps 4 (the folders and user may already exist), 5.4, 5.5 and 6, then the cron job of 10.1.

### 15.3 Delete the data and keys too (cannot be undone)

```bash
sudo rm -r /var/lib/ogk /var/backups/ogk /etc/ogk
sudo userdel ogk
```

### 15.4 Give the VPS back as it was

Only if Caddy serves nothing but OGK. Otherwise remove just the OGK site block from the Caddyfile and reload Caddy.

```bash
sudo systemctl disable --now caddy
sudo apt-mark unhold caddy
sudo apt purge -y caddy
sudo rm -rf /etc/caddy /var/lib/caddy                       # also deletes the TLS key
sudo rm -f /etc/apt/sources.list.d/caddy-stable.list /usr/share/keyrings/caddy-stable-archive-keyring.gpg
sudo rm -rf /srv/ogk-download                               # the published installer
sudo rm -f /etc/systemd/journald.conf.d/size.conf /usr/local/bin/uv /usr/local/bin/uvx
sudo rm -rf /root/.cache/uv /opt/uv-python

# Oracle Cloud only (section 3.2.1):
sudo iptables -D INPUT -p tcp -m state --state NEW --dport 80 -j ACCEPT
sudo iptables -D INPUT -p tcp -m state --state NEW --dport 443 -j ACCEPT
sudo netfilter-persistent save

sudo systemctl enable --now nginx                           # if you want nginx back
```

By hand: delete the 80,443 rule in the provider's firewall, the DNS name, the Gmail App Password and, at the end of the
course, the Gmail account itself.
