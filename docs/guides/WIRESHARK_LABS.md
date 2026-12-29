# Wireshark labs L1–L3, L8, L9 (DNS, SafeSearch, ARP, DoH)

These five labs are the client part of the report section "Network analysis" (`docs/en/03_NETWORK_ANALYSIS.md` §11, requirements F2.3, F2.5, F2.6). Each lab gives you: a capture to record, the traffic to send, the packets to look for, and a script that checks the capture so the answer is not only a screenshot.

> **OGK already installed on the PC?** Use [`WIRESHARK_MANUAL.md`](WIRESHARK_MANUAL.md): the same labs by hand in the Wireshark window, without the developer demo.

> **Own machines only.** Capture only on the team's own test machine. Never capture on someone else's network. Use a dedicated lab VM with nothing else running: a capture saves every packet that passes the capture filter, including other programs' traffic.

> **Captures are never committed.** `*.pcap`, `*.pcapng` and `*.cap` are git-ignored. Save them under `$env:TEMP\ogk-labs`, outside the repository, and delete the folder when the demo is over (section 6).

> **Status.** The checker and the traffic script are unit-tested on a Mac; the checker was also tried against real `tshark` output of crafted captures. The labs themselves still have to be run once on the Windows lab VM and the verdicts written into the progress log of `docs/specs/T-056.md`.

## 0. What you need (once)

1. The test VM from `docs/guides/WINDOWS_TESTING.md` §1 (Windows 10/11, repository cloned, `uv sync --all-packages --python 3.12` done).
2. **Wireshark with Npcap.** Check in a normal PowerShell window:

   ```powershell
   & "C:\Program Files\Wireshark\tshark.exe" -v
   & "C:\Program Files\Wireshark\tshark.exe" -D
   ```

   `-D` must list the loopback interface: current Npcap shows `\Device\NPF_Loopback` ("Adapter for loopback capture"); older installs show `Npcap Loopback Adapter`. Either works. If neither is listed, Npcap was installed without loopback support; reinstalling it is the owner's step (administrator). If capture says "permission denied", Npcap may be set to administrators only: use an elevated window for `dumpcap`.
3. **Before the demo is ever started** (the demo overwrites the adapters' DNS), note the upstream resolver your PC really uses: `Get-DnsClientServerAddress -AddressFamily IPv4`, entry of the adapter that carries the default route. Call it `<DNS>`.
4. From the `-D` list note the number of the loopback interface (`<LO>`) and of the physical adapter that carries the default route (`<LAN>`).
5. **Start every PowerShell window with these two lines** (a variable set in one window does not exist in another):

   ```powershell
   $labs = Join-Path $env:TEMP "ogk-labs"; New-Item -ItemType Directory -Force $labs | Out-Null
   $dc = "C:\Program Files\Wireshark\dumpcap.exe"
   ```

**Capture filters and display filters are different things.** A *capture filter* (BPF, `dumpcap -f`) decides what is saved at all, so unrelated traffic never lands in the file. A *display filter* (Wireshark, `tshark -Y`) only hides packets after the fact. The table of `03` §11 lists display filters; the labs below give the capture filter to record with. Even a narrow filter such as `udp port 53` saves the DNS of every program on the VM, so keep the VM quiet and delete the files afterwards.

Always give `dumpcap` an explicit `-w` path and start it **before** the traffic. Two captures that must run at the same time need **two PowerShell windows** (a second command in the same window waits for the first one to finish).

## 1. Start the agent with a demo policy

Everything below needs the agent running with a signed policy; with no policy the agent runs a safe default that blocks nothing. In an **elevated** PowerShell window, from the repository root:

```powershell
.\apps\agent\devkit\demo_run.ps1 -QuotaMinutes 120
```

It signs a development policy that blocks `blocked-1.example` (every other name is forwarded), blocks the program `ping.exe` by hash, points every adapter's DNS at `127.0.0.1` and `::1`, and puts the DNS settings back when you press Ctrl+C. Wait a few seconds after `=== OGK demo is ready ===` until the agent's own lines appear. Leave this window open. (Over Remote Desktop it tells you it treats the window as the console session; that is expected.) Always repeat `-QuotaMinutes 120`: the default is 3 minutes and the screen would lock in the middle of a lab.

Traffic is generated with `apps\agent\devkit\lab_traffic.ps1` in a **normal** (not elevated) window, while `dumpcap` records in another. Checks run from the repository root, no administrator needed:

```powershell
$env:PATH += ";C:\Program Files\Wireshark"
uv run python apps/agent/devkit/lab_check.py <lab> ...
```

The checker prints `PASS`, `FAIL` or `INCONCLUSIVE` and exits with 0, 1 or 2. `INCONCLUSIVE` means "the capture does not prove it" (empty file, wrong adapter, a cached answer): fix the setup and capture again, never count it as a pass.

## 2. Lab L1 — DNS on loopback

**Goal.** See the local proxy answer a blocked name, byte by byte.

1. Window A (record the loopback adapter, 40 seconds):

   ```powershell
   & $dc -i <LO> -f "udp port 53" -a duration:40 -w "$labs\l1.pcapng"
   ```

2. Window B: `.\apps\agent\devkit\lab_traffic.ps1 -Lab L1` (blocked name A and AAAA, one allowed name).
3. Check both record types (record L1 as passed only when both pass):

   ```powershell
   uv run python apps/agent/devkit/lab_check.py l1 --loopback "$labs\l1.pcapng" --name blocked-1.example
   uv run python apps/agent/devkit/lab_check.py l1 --loopback "$labs\l1.pcapng" --name blocked-1.example --qtype AAAA
   ```

4. In Wireshark open the file and apply `udp.port == 53 && (ip.addr == 127.0.0.1 || ipv6.addr == ::1)`. Select the reply and open its bytes pane.

**Answer sheet** (structure of one blocked reply for `blocked-1.example`, type A; the transaction ID and ports of your capture differ. Fill your own frame number and values into the report). The checker reads the decoded fields: the compression pointer and the byte layout are things you confirm by eye in the bytes pane.

| Bytes | Field | Value | Meaning |
|---|---|---|---|
| 0–1 | Transaction ID | e.g. `0x3a7c` | Random 16 bits, copied from the query; pairs reply to query |
| 2–3 | Flags | `0x8180` | QR=1 (response), RD=1 (client asked recursion), RA=1 (proxy offers it), AA=0 (not authoritative), RCODE=0 |
| 4–5, 6–7 | QDCOUNT, ANCOUNT | 1, 1 | one question, one answer |
| 8–9, 10–11 | NSCOUNT, ARCOUNT | 0, 0 (1 if the client sent EDNS0) | authority and additional records |
| 12… | Question | `09 "blocked-1" 07 "example" 00`, type A, class IN | the name as length-prefixed labels (19 bytes) |
| after the question | Answer name | `c0 0c` | compression pointer: the top two bits `11` mean "pointer", the other 14 bits are the offset 12 where the question name starts (RFC 1035 §4.1.4) |
| | Type, class, **TTL** | A, IN, **60** | the block reply is cached for only 60 s |
| | RDLENGTH, RDATA | 4, `00 00 00 00` | the sinkhole address 0.0.0.0 (for AAAA: 16 zero bytes, `::`) |

**Questions.** Which flag tells you the proxy is a recursive resolver for the client? (RA.) Why `c0 0c` instead of repeating the name? (2 bytes instead of 19.) Why TTL 60? (Short, so unblocking is fast; the proxy cannot control how long the OS caches beyond that.)

## 3. Labs L2 and L3 — one recording, two windows

L2 (DNS leaving for the upstream) and L3 (SafeSearch) share one recording of two adapters, so that L2 proves the upstream capture works for L3.

> **Clear-text upstream only.** These two labs read the upstream question in clear text on UDP/53, so `dot_mode` in the demo's `$env:LOCALAPPDATA\OGK-demo\OGK\config.toml` must be `off` (the default, also when the line is missing). With DNS-over-TLS on (T-064), the upstream hop is TLS on port 853, no question is readable, and the checker reports L2 and L3 as inconclusive. The DoT capture has its own steps in `docs/guides/WINDOWS_TESTING.md` (T-064 section).

1. **Cold start.** Stop the demo (Ctrl+C), start it again with the same command as in section 1, so the proxy cache is empty, and wait for the agent lines. (`<DNS>` is the address you noted in section 0; while the demo runs, `Get-DnsClientServerAddress` only shows `127.0.0.1`.)
2. **Window A** (loopback) and **Window B** (the physical adapter), both 60 seconds, started before the traffic:

   ```powershell
   # Window A
   & $dc -i <LO> -f "udp port 53" -a duration:60 -w "$labs\l23-loop.pcapng"
   # Window B
   & $dc -i <LAN> -f "udp port 53 and host <DNS>" -a duration:60 -w "$labs\l23-up.pcapng"
   ```

3. **Window C**, in this order: `.\apps\agent\devkit\lab_traffic.ps1 -Lab L2`, then `.\apps\agent\devkit\lab_traffic.ps1 -Lab L3`. L2 prints three fresh names `lab-<hex>.example.com`; copy them.
4. Check:

   ```powershell
   uv run python apps/agent/devkit/lab_check.py l2 --loopback "$labs\l23-loop.pcapng" --upstream "$labs\l23-up.pcapng" --name lab-<hex1>.example.com --name lab-<hex2>.example.com --name lab-<hex3>.example.com
   uv run python apps/agent/devkit/lab_check.py l3 --loopback "$labs\l23-loop.pcapng" --upstream "$labs\l23-up.pcapng" --name www.google.com --target forcesafesearch.google.com
   ```

5. In Wireshark use `dns && !(ip.addr == 127.0.0.1)` on the upstream file.

**L2: what to see.** Each fresh name appears on both captures: first the client to `127.0.0.1:53`, then the proxy to the upstream resolver on port 53 from another source port (the checker lists the ports it saw). The question is readable in the packet bytes. A few queries cannot prove the operating system randomizes source ports, so the guide only lists them; spoofing needs the 16-bit ID **and** the port (`03` §5.7).

**The stated limit.** Anyone who can observe that network path (the router, the Wi-Fi, the ISP) can read the child's queries in clear text. `03` §5.7 offers DoT (port 853) to a trusted resolver for that hop; it is not implemented yet and will be a separate task. When it exists, repeat L2 and compare: port 853, a TLS handshake, nothing readable.

**L3: what to see.** Loopback reply to the A query for `www.google.com`: `www.google.com CNAME forcesafesearch.google.com`, followed by the target's address records. Some targets are aliases themselves (`strict.bing.com` adds two CNAMEs to a CDN host before the address), so the checker follows the CNAME chain from the target and wants the address on its last name. Upstream: a query for `forcesafesearch.google.com`, not for `www.google.com` (the checker looks only at A and AAAA types: Windows may also ask an HTTPS-type query for the original name, and the proxy passes types other than A/AAAA through; that is expected). The other engines (`SafeSearchFilter.MAP`: Bing, YouTube, DuckDuckGo) are read in the code, not queried again.

**Questions.** Why must the L2 names be fresh? (A cached name is answered locally and nothing leaves.) Why is the upstream source port not 53? (53 is the server port; clients take an ephemeral port.) Why does the proxy resolve the target itself? (The client gets the address in the same reply and needs no second query.) Does SafeSearch work for a browser that uses DoH? (No: it never asks the proxy; that is why F2.6 closes DoH.)

## 4. Lab L8 — ARP

**Goal.** See how Windows finds the gateway's MAC address. The agent gets the gateway **IP** from the routing table (`Get-NetRoute -DestinationPrefix 0.0.0.0/0`, `platform/windows/dns_config.py`), not from ARP; ARP only turns that IP into a MAC on the local link.

1. Pick the gateway of the default route Windows really uses (route metric plus interface metric) and write down three values, because the variables do not exist in the other windows:

   ```powershell
   $r = Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4).InterfaceMetric } | Select-Object -First 1
   $gw = $r.NextHop; $idx = $r.InterfaceIndex
   $me = (Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4).IPAddress
   "gateway=$gw  interface=$idx  this PC=$me"
   ```

   Below, `<gw>`, `<idx>` and `<me>` mean the literal values this prints. Map the index to the Npcap adapter: `Get-NetAdapter -InterfaceIndex <idx>` gives the name to match with the `tshark -D` list (`<LAN>`).
2. **Warning.** If you drive the VM over SSH on this same adapter, the SSH reply creates ARP traffic of its own, and over a VPN adapter there is no ARP at all. Use the console or a second adapter.
3. Window A: start the capture first, 30 seconds, only ARP of the gateway:

   ```powershell
   & $dc -i <LAN> -f "arp host <gw>" -a duration:30 -w "$labs\l8.pcapng"
   ```

4. Window B (**elevated**): remove only that neighbour entry: `Remove-NetNeighbor -IPAddress <gw> -InterfaceIndex <idx> -Confirm:$false`. Do not use `arp -d *`: it clears unrelated entries.
5. Window C (normal): `.\apps\agent\devkit\lab_traffic.ps1 -Lab L8 -GatewayIp <gw> -InterfaceIndex <idx>` (it waits for Enter, then sends one echo).
6. Check: `uv run python apps/agent/devkit/lab_check.py l8 --capture "$labs\l8.pcapng" --gateway <gw> --client-ip <me>`

**What to see.** A request: Ethernet destination `ff:ff:ff:ff:ff:ff`, opcode 1 (who-has `<gw>`), then a unicast reply, opcode 2, from the gateway's MAC to the asker's MAC. The ARP payload is 28 bytes for IPv4 over Ethernet.

**Questions.** Why broadcast? (The MAC is unknown, so the question goes to everyone on the link.) Why is the reply unicast? (The asker's MAC is in the request.) What if someone else answers first? (ARP has no authentication: that is ARP spoofing, which is why the lab stays on our own network.)

## 5. Lab L9 — DoH

### L9a — the DoH name is blocked at the DNS layer

1. Window A: `& $dc -i <LO> -f "udp port 53" -a duration:20 -w "$labs\l9a.pcapng"`; Window B: `.\apps\agent\devkit\lab_traffic.ps1 -Lab L9a`.
2. Check: `uv run python apps/agent/devkit/lab_check.py l9a --loopback "$labs\l9a.pcapng" --host cloudflare-dns.com`

**What to see.** `cloudflare-dns.com` answers `0.0.0.0` (`DohHostFilter`, `pipeline.py`). The script asks for the A record only; if the capture also holds an AAAA exchange for the name (a browser asks both), the checker wants `::` there too. A browser that cannot resolve its DoH server's name cannot open the encrypted side channel. This lab does **not** test the firewall. For the application view (curl with a DoH resolver failing) use `apps\agent\devkit\doh_check.ps1`, which runs `curl.exe --doh-url`.

### L9b — the DoH address is blocked at the firewall

`--resolve` pins the name to its address, so the DNS proxy is skipped and only the firewall rule can stop the connection. The same command runs twice, blocked and control, on the same adapter with the same capture filter. Use **`1.1.1.1`** (it is in `data/doh_endpoints.csv` and in the script's list; the script also accepts `1.0.0.1`, `104.16.248.249`, `104.16.249.249`).

1. **Apply the rules now, not earlier** (a restart of the demo deletes the data folder with the backup that `doh-restore` needs). In an elevated window, with the demo still running from section 3:

   ```powershell
   $env:ProgramData = Join-Path $env:LOCALAPPDATA "OGK-demo"
   .\.venv\Scripts\python.exe -I -m ogk_agent.service doh-apply
   ```

   Expect `policies=13` (`policies=8` when `allow_proxy = true`) and `rules=` equal to 12 + 2 × the number of program paths found: 10 DoH rules (5 providers × TCP/UDP 443) and 2 DoT rules (TCP/UDP 853) always, then a TCP and a UDP port-53 rule for each program that exists on the machine, out of the `System32` and `SysWOW64` copies of `nslookup.exe`, `curl.exe` and `powershell.exe` and the four browsers. On 64-bit Windows 10/11 with all six system copies present that is 24, plus 2 per installed browser (Edge ships with Windows, so usually 26). `.\.venv\Scripts\python.exe -I -m ogk_agent.service diagnose` prints the split as `doh= dot= dns=`; `docs/guides/WINDOWS_TESTING.md` (T-052 and T-081 section) explains each rule. `Get-NetFirewallRule -DisplayName "OGK*"` lists the rules; check that one of them covers `1.1.1.1` (`Get-NetFirewallRule -DisplayName "OGK*" | Get-NetFirewallAddressFilter`) and port 443 (`… | Get-NetFirewallPortFilter`).
2. Optional host-side evidence: switch on the firewall's own log of blocked connections. First save the current values, then switch it on (elevated; written to `%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log`):

   ```powershell
   Get-NetFirewallProfile | Select-Object Name, LogBlocked | Tee-Object "$labs\logblocked-before.txt"
   Set-NetFirewallProfile -Profile Domain,Private,Public -LogBlocked True
   ```

   Undo it in the teardown from the saved file.
3. Window A: `& $dc -i <LAN> -f "host 1.1.1.1 and tcp port 443" -a duration:30 -w "$labs\l9b-blocked.pcapng"`. Window B: `.\apps\agent\devkit\lab_traffic.ps1 -Lab L9b-blocked -DohIp 1.1.1.1`. **Write down curl's exit code.**
4. Remove the rules: `.\.venv\Scripts\python.exe -I -m ogk_agent.service doh-restore` (same `$env:ProgramData`). `Get-NetFirewallRule -DisplayName "OGK*"` must now return nothing.
5. The control run: the same capture command into `l9b-control.pcapng`, then `.\apps\agent\devkit\lab_traffic.ps1 -Lab L9b-control -DohIp 1.1.1.1`. The exit code must be 0.
6. Check:

   ```powershell
   uv run python apps/agent/devkit/lab_check.py l9b --blocked "$labs\l9b-blocked.pcapng" --control "$labs\l9b-control.pcapng" --ip 1.1.1.1 --blocked-curl-exit <code from step 3>
   ```

**What to see.** The Windows Firewall blocks an outbound connection **before** the TCP handshake starts, so in the blocked run curl fails at once with exit code 7 (could not connect) and the capture holds **no packet at all** for `1.1.1.1:443`. Any other non-zero code proves nothing about the firewall and the checker reports it as inconclusive: 2 (a bad option) stops curl before it connects, and 28 (a timeout) can also come after a connection was made, because `--max-time` covers the whole transfer. If the capture does hold packets for that address (even an unanswered SYN), the connection reached the wire, so the host did not block it and the check fails. With the log switched on, `pfirewall.log` has `DROP … 1.1.1.1 … 443 … SEND` lines for that time (the path column `SEND` comes last). There is no ClientHello, so an SNI filter finds nothing. The control run is what makes the empty blocked capture meaningful: it shows the same adapter and filter do see the traffic, with the full handshake (SYN, SYN-ACK, ACK) and a ClientHello with SNI `cloudflare-dns.com`. The control run sends one request to a public DoH provider from the team's own machine: that is the point of the lab. If the *blocked* run shows a SYN-ACK, the connection was allowed: the rule list does not cover that address. Address-based rules can go stale when a provider changes addresses. T-081 P1 (merged in PR #47) did not add a way to renew them: `doh-refresh` is planned as T-081 P2 and is not built, so a stale list is a recorded limit of this approach.

**Questions.** Which layer does each of L9a and L9b test? (7 DNS; then 3/4 host firewall.) Why can the blocked run alone not prove the rule works? (An empty capture also happens on the wrong adapter or filter; the control run shows the capture point works.) Why is there no SNI to read in the blocked run? (The handshake never starts.)

## 6. Teardown

Do the recovery steps **before** deleting anything: the demo data folder holds the backups (`dns_backup.json`, `doh_backup.json`) that the restore commands read.

1. Ctrl+C in the demo window: it restores each adapter's DNS. Check it: `Get-DnsClientServerAddress -AddressFamily IPv4` must show the servers you noted in section 0, not `127.0.0.1`. If not, run `.\.venv\Scripts\python.exe -I -m ogk_agent.service dns-restore` with `$env:ProgramData = Join-Path $env:LOCALAPPDATA "OGK-demo"` (elevated) and check again.
2. If you ran `doh-apply` and did not `doh-restore`: do it now (same `$env:ProgramData`). `Get-NetFirewallRule -DisplayName "OGK*"` must return nothing.
3. If you switched the firewall log on: set each profile back to the value in `$labs\logblocked-before.txt` with `Set-NetFirewallProfile -Profile <Name> -LogBlocked <value>` (one command per profile).
4. Only now delete what the labs created: `Remove-Item -Recurse -Force "$env:TEMP\ogk-labs"`, `Remove-Item -Force "$env:TEMP\game.exe"`, and `Remove-Item -Recurse -Force "$env:LOCALAPPDATA\OGK-demo"`.
5. Close every PowerShell window in which `$env:ProgramData` was redirected.

## 7. Known limits of the checker

- It reads IPv4 captures. If the upstream resolver is reached over IPv6, the upstream file shows no usable rows and L2 and L3 report `INCONCLUSIVE`; use an IPv4 upstream on the lab VM.
- It never decides that randomness of source ports is proven; it lists what it saw.
- It cannot see why a packet was missing: `INCONCLUSIVE` always means "set up again", not "passed". The L9b verdict combines the packets with the curl exit code you give it; the firewall log, if you switched it on, is extra evidence for the report.
- The compression pointer and the byte table in L1 are read by eye in Wireshark.
