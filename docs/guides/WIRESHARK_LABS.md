# Wireshark labs L1–L3, L8, L9 (DNS, SafeSearch, ARP, DoH)

These five labs are the client part of the report section "Network analysis" (`docs/en/03_NETWORK_ANALYSIS.md` §11, requirements F2.3, F2.5, F2.6). Each lab gives you: a capture to record, the traffic to send, the packets to look for, and a script that checks the capture so the answer is not only a screenshot.

> **Own machines only.** Capture only on the team's own test machine. Never capture on someone else's network. Use a dedicated lab VM with nothing else running: a capture saves every packet that passes the filter, including other programs' traffic.

> **Captures are never committed.** `*.pcap`, `*.pcapng` and `*.cap` are git-ignored. Save them under `$env:TEMP\ogk-labs`, outside the repository, and delete the folder when the demo is over (section 6).

## 0. What you need (once)

1. The test VM from `docs/guides/WINDOWS_TESTING.md` §1 (Windows 10/11, repository cloned, `uv sync --all-packages --python 3.12` done).
2. **Wireshark with Npcap**, installed with the option **Support loopback traffic**. Check it in a normal PowerShell window:

   ```powershell
   & "C:\Program Files\Wireshark\tshark.exe" -v
   & "C:\Program Files\Wireshark\tshark.exe" -D
   ```

   `-D` must list an interface called `Npcap Loopback Adapter` (older Npcap: `\Device\NPF_Loopback`). Without it L1 and L3 cannot be captured; reinstall Npcap with the loopback option (this needs an administrator and is the owner's step).
3. Note the number of the physical adapter in the `tshark -D` list (for example `4. \Device\NPF_{…} (Ethernet)`). Call it `<LAN>` below, and the loopback number `<LO>`.
4. A working folder for captures:

   ```powershell
   $labs = Join-Path $env:TEMP "ogk-labs"; New-Item -ItemType Directory -Force $labs | Out-Null
   ```

## 1. Start the agent with a demo policy

Everything below needs the agent running with a signed policy; with no policy the agent runs a safe default that blocks nothing. In a first **elevated** PowerShell window, from the repository root:

```powershell
.\apps\agent\devkit\demo_run.ps1 -QuotaMinutes 120
```

It signs a development policy, blocks `blocked-1.example`, points every adapter's DNS at `127.0.0.1` and `::1`, and puts the DNS settings back when you press Ctrl+C. Leave this window open for all labs. (Over Remote Desktop it says so and treats the window as the console session; that is expected.)

For L9b only, in a second elevated window set the same data folder as the demo and apply the DoH rules:

```powershell
$env:ProgramData = Join-Path $env:LOCALAPPDATA "OGK-demo"
.\.venv\Scripts\python.exe -I -m ogk_agent.service doh-apply
```

**Capture filters and display filters are different things.** A *capture filter* (BPF, `dumpcap -f`) decides what is saved at all; use it so that unrelated traffic never lands in the file. A *display filter* (Wireshark, `tshark -Y`) only hides packets after the fact. The table of `03` §11 lists display filters; the labs below give the capture filter to record with.

All traffic is generated with `apps\agent\devkit\lab_traffic.ps1` in a **normal** (not elevated) window, while `dumpcap` records in another. `dumpcap` is in `C:\Program Files\Wireshark\`.

Checking a capture afterwards (from the repository root, no administrator needed):

```powershell
$env:PATH += ";C:\Program Files\Wireshark"
uv run python apps/agent/devkit/lab_check.py <lab> ...
```

The checker prints `PASS`, `FAIL` or `INCONCLUSIVE` and exits with 0, 1 or 2. `INCONCLUSIVE` means "the capture does not prove it" (empty file, wrong adapter, a cached answer): fix the setup and capture again, never count it as a pass.

## 2. Lab L1 — DNS on loopback

**Goal.** See the local proxy answer a blocked name, byte by byte.

1. Start the capture on the loopback adapter, 40 seconds is plenty:

   ```powershell
   & "C:\Program Files\Wireshark\dumpcap.exe" -i <LO> -f "udp port 53" -a duration:40 -w "$labs\l1.pcapng"
   ```

2. In another window: `.\apps\agent\devkit\lab_traffic.ps1 -Lab L1`
3. Check: `uv run python apps/agent/devkit/lab_check.py l1 --loopback "$labs\l1.pcapng" --name blocked-1.example` (add `--qtype AAAA` for the IPv6 answer).
4. In Wireshark open the file and apply the display filter `udp.port == 53 && (ip.addr == 127.0.0.1 || ipv6.addr == ::1)`.

**Answer sheet** (one real blocked reply; your numbers differ in the ID and ports, the structure is the same):

| Bytes | Field | Value | Meaning |
|---|---|---|---|
| 0–1 | Transaction ID | e.g. `0x3a7c` | Random 16 bits, copied from the query; pairs reply to query |
| 2–3 | Flags | `0x8180` | QR=1 (response), RD=1 (client asked recursion), RA=1 (proxy offers it), AA=0 (not authoritative: the proxy is not the owner of the name) |
| 4–7 | QDCOUNT, ANCOUNT | 1, 1 | one question, one answer |
| 12… | Question | `\x09blocked-1\x07example\x00`, type A, class IN | name as length-prefixed labels |
| after question | Answer name | `c0 0c` | compression pointer: the top two bits `11` mean "pointer", the rest is the offset 12 where the question name starts (RFC 1035 §4.1.4) |
| | Type, class, **TTL** | A, IN, **60** | the block reply is cached by the client for only 60 s, so a parent's rule change shows quickly |
| | RDLENGTH, RDATA | 4, `00 00 00 00` | the sinkhole address 0.0.0.0 (for AAAA: 16 zero bytes, `::`) |

**Questions.** Which flag tells you the proxy is a recursive resolver for the client? (RA.) Why does the answer name use `c0 0c` instead of repeating the name? (Saves bytes: 2 instead of 19.) Why TTL 60? (Short, so unblocking is fast; the proxy does not control how long the OS caches.)

## 3. Lab L2 — DNS leaving for the upstream

**Goal.** Show that the proxy's own queries leave the PC from a different source port, in clear text.

1. Record **both** adapters at the same time (two `dumpcap` windows, or one window per command), 40 seconds:

   ```powershell
   & "C:\Program Files\Wireshark\dumpcap.exe" -i <LO>  -f "udp port 53" -a duration:40 -w "$labs\l2-loop.pcapng"
   & "C:\Program Files\Wireshark\dumpcap.exe" -i <LAN> -f "udp port 53" -a duration:40 -w "$labs\l2-up.pcapng"
   ```

2. `.\apps\agent\devkit\lab_traffic.ps1 -Lab L2` sends three names that never existed before, so no cache can answer.
3. Check:

   ```powershell
   uv run python apps/agent/devkit/lab_check.py l2 --loopback "$labs\l2-loop.pcapng" --upstream "$labs\l2-up.pcapng" --name lab-<hex1>.example.com --name lab-<hex2>.example.com --name lab-<hex3>.example.com
   ```

   Copy the three names from the script's output.
4. In Wireshark use the display filter `dns && !(ip.addr == 127.0.0.1)` on the upstream file.

**What to see.** The same name on both captures: first the client to `127.0.0.1:53`, then the proxy to the upstream resolver on port 53 from another source port (the checker lists the ports it saw). The question is readable in plain text in the packet bytes. A *few* queries cannot prove the operating system randomizes source ports, so the guide only lists them. Spoofing needs the 16-bit ID **and** the port (`03` §5.7).

**The stated limit.** Anyone on the same LAN can read the child's queries here. `03` §5.7 offers DoT (port 853) to a trusted resolver for that hop; it is not implemented yet and will be a separate task. When it exists, repeat this lab and compare: port 853, a TLS handshake, nothing readable.

**Questions.** Why must the name be fresh? (A cached name is answered locally and nothing leaves.) Why is the source port not 53 upstream? (53 is the *server* port; clients take an ephemeral port.)

## 4. Lab L3 — SafeSearch

**Goal.** See the CNAME that forces SafeSearch, and see that the proxy resolves the *target* itself.

1. Restart the demo window (Ctrl+C, then `demo_run.ps1` again) so the proxy cache is empty, then record both adapters as in L2 (`l3-loop.pcapng`, `l3-up.pcapng`).
2. `.\apps\agent\devkit\lab_traffic.ps1 -Lab L3` (an A and an AAAA query for `www.google.com`).
3. Check:

   ```powershell
   uv run python apps/agent/devkit/lab_check.py l3 --loopback "$labs\l3-loop.pcapng" --upstream "$labs\l3-up.pcapng" --name www.google.com --target forcesafesearch.google.com
   ```

**What to see.** Loopback reply: an answer `www.google.com CNAME forcesafesearch.google.com` followed by the target's address records. Upstream: the query is for `forcesafesearch.google.com`, not for `www.google.com` (the checker looks only at A and AAAA types: Windows may also ask an HTTPS-type query for the original name, and the proxy passes types other than A/AAAA through; that is expected). The other engines (`SafeSearchFilter.MAP`: Bing, YouTube, DuckDuckGo) are read in the code, not queried again.

**Questions.** Why does the proxy resolve the target and not just return the CNAME? (The client gets the address in the same reply and needs no second query.) Does SafeSearch work for a browser that uses DoH? (No: it never asks the proxy; that is why F2.6 closes DoH.)

## 5. Labs L8 and L9

### L8 — ARP

**Goal.** See how Windows finds the gateway's MAC address. The agent gets the gateway **IP** from the routing table (`Get-NetRoute -DestinationPrefix 0.0.0.0/0`), not from ARP; ARP only turns that IP into a MAC on the local link.

1. Find the gateway IP: `(Get-NetRoute -DestinationPrefix 0.0.0.0/0).NextHop`.
2. Start `dumpcap` on `<LAN>` with the capture filter `arp`, 30 seconds. **Warning:** if you drive the VM over SSH on this same adapter, the SSH reply creates ARP traffic of its own, and over a VPN adapter there is no ARP at all. Use the console or a second adapter.
3. In an **elevated** window remove only the gateway's neighbour entry: `Remove-NetNeighbor -IPAddress <gw> -Confirm:$false` (do not use `arp -d *`, it clears unrelated entries and lets background traffic win the race).
4. At once, in a normal window: `.\apps\agent\devkit\lab_traffic.ps1 -Lab L8 -GatewayIp <gw>`.
5. Check: `uv run python apps/agent/devkit/lab_check.py l8 --capture "$labs\l8.pcapng" --gateway <gw>`.

**What to see.** A request: Ethernet destination `ff:ff:ff:ff:ff:ff`, opcode 1 (who-has `<gw>`), then a unicast reply, opcode 2, from the gateway's MAC to the asker's MAC. The ARP payload is 28 bytes for IPv4 over Ethernet.

**Questions.** Why broadcast? (The MAC is unknown, so the question goes to everyone.) Why does the reply go unicast? (The asker's MAC is in the request.) What if someone else answers first? (ARP has no authentication: that is ARP spoofing, which is why the lab stays on our own network.)

### L9a — DoH name blocked at the DNS layer

1. Record loopback with `-f "udp port 53"` for 20 seconds, then `.\apps\agent\devkit\lab_traffic.ps1 -Lab L9a`.
2. Check: `uv run python apps/agent/devkit/lab_check.py l9a --loopback "$labs\l9a.pcapng" --host cloudflare-dns.com`.

**What to see.** `cloudflare-dns.com` answers `0.0.0.0` (`DohHostFilter`, `pipeline.py`). A browser that cannot resolve its DoH server's name cannot open the encrypted side channel. This lab does **not** test the firewall: the connection is never attempted.

### L9b — DoH blocked at the firewall

`--resolve` pins the name to its address, so the DNS proxy is skipped and only the firewall rule can stop the connection. The same command runs twice: blocked, then control.

1. With `doh-apply` in place (section 1), pick one address from `data/doh_endpoints.csv`, for example `1.1.1.1`. Record the physical adapter with `-f "host 1.1.1.1 and tcp port 443"` for 30 seconds into `l9b-blocked.pcapng`, and run `.\apps\agent\devkit\lab_traffic.ps1 -Lab L9b-blocked -DohIp 1.1.1.1`.
2. Undo the rules: `.\.venv\Scripts\python.exe -I -m ogk_agent.service doh-restore` (same `$env:ProgramData`), then record `l9b-control.pcapng` the same way and run `-Lab L9b-control -DohIp 1.1.1.1`.
3. Check:

   ```powershell
   uv run python apps/agent/devkit/lab_check.py l9b --blocked "$labs\l9b-blocked.pcapng" --control "$labs\l9b-control.pcapng" --ip 1.1.1.1
   ```

**What to see.** Blocked: SYN retries (about 1 s, 2 s, 4 s) to `1.1.1.1:443` and **no SYN-ACK**; the firewall drops the packets before a TLS handshake exists, so there is no ClientHello to find with an SNI filter. Control: the three-way handshake completes and a ClientHello with SNI `cloudflare-dns.com` follows. The control run sends one request to a public DoH provider from the team's own machine: that is the point of the lab. If the *blocked* run shows a SYN-ACK, the address list is stale (CDN addresses change); `doh-refresh` renews it, and this is a recorded limit of address-based rules.

To correlate with Windows, `Get-NetFirewallRule -DisplayName "OGK*"` lists the rules that dropped the packets while `doh-apply` was active.

**Questions.** Which layer does each of L9a and L9b test? (7 DNS, then 3/4 firewall.) Why can the blocked run alone not prove the rule works? (A dead address also gets no SYN-ACK; the control run shows it is alive.)

## 6. Teardown

1. Ctrl+C in the demo window: it restores each adapter's DNS.
2. If you ran `doh-apply`: `doh-restore` (same `$env:ProgramData`). `Get-NetFirewallRule -DisplayName "OGK*"` must return nothing.
3. Delete the captures: `Remove-Item -Recurse -Force "$env:TEMP\ogk-labs"`.
4. If DNS looks broken: `.\.venv\Scripts\python.exe -I -m ogk_agent.service dns-restore` with the demo's `$env:ProgramData`.

## 7. Known limits of the checker

- It reads IPv4 captures. If the upstream resolver is reached over IPv6 the upstream file shows no usable rows and L2 and L3 report `INCONCLUSIVE`; use an IPv4 upstream on the lab VM.
- It never decides that randomness of source ports is proven; it lists what it saw.
- It cannot see why a packet was missing: `INCONCLUSIVE` always means "set up again", not "passed".
