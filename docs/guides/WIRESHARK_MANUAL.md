# Client Wireshark labs by hand (L1, L2, L3, L8, L9)

For a Windows PC with OGK **installed and paired** ([`RELEASE_INSTALLER.md`](RELEASE_INSTALLER.md) section 6). You
record in the Wireshark window and type each command yourself. Nothing is captured on the server.

[`WIRESHARK_LABS.md`](WIRESHARK_LABS.md) covers the same five labs with the **developer demo** and its scripts, and has
the byte tables and the oral-defence questions. Do not run that demo on a PC where OGK is installed: both want DNS port
53.

> **Own machines only.** Record only on the team's own test PC and network. Real addresses and names never go in this
> file.

**Tested:** most display filters and the checks of section 7, on made-up captures. **Not tested:** the steps on a real
Windows PC. If you see something else than written here, note what you really saw.

---

## 0. Prepare

1. Install **Wireshark** and accept **Npcap** when the installer offers it.
2. On the dashboard, as the parent:
   - block the website `blocked-1.example` for this child;
   - use a test child with an invented name, and note any rule you change, to put it back later;
   - leave more than 60 minutes of screen time, inside the allowed hours.
3. Log in to Windows as the **child** (`kid`). The OGK icon must be in the tray. The rules follow the child who sits at
   the PC.
4. In that session open two programs with **Run as administrator** (password of the parent's account):
   - **PowerShell**: all commands below;
   - **Wireshark**.
5. Close browsers and other programs. A capture contains every DNS question of the PC, also those of background services.
   Use a test PC, not one with someone's daily work on it.
6. Create a folder for the files. If `C:\ogk-labs` already exists, choose another name, because section 8 deletes it:

```powershell
New-Item -ItemType Directory C:\ogk-labs
```

**Check before you start:**

```powershell
Get-Service OGKService
Resolve-DnsName blocked-1.example -Type A -Server 127.0.0.1 -DnsOnly
```

The service must be `Running` and the address must be `0.0.0.0`. If not, stop here: the child is not logged in, the icon
is missing, or the rule has not arrived.

**Find your network values** and write them down:

```powershell
Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Select-Object InterfaceAlias, InterfaceIndex, NextHop
Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias, IPAddress
```

| Name in this guide | Value |
|---|---|
| `<CARD>` | `InterfaceAlias`, for example `Wi-Fi` or `Ethernet` |
| `<IDX>` | `InterfaceIndex` |
| `<GW>` | `NextHop`, the gateway |
| `<ME>` | `IPAddress` of the same card |

If the first command prints several lines, take the card that you use for the Internet.

**How to record** (the same every time):

1. On the start page of Wireshark (or **Capture → Options**) type the **capture filter** and select the adapter.
2. Click the blue shark fin to start. **Start before you send anything.**
3. Type the commands.
4. Wait 3 seconds, click the red square, then **File → Save As** with the name given.

A **capture filter** decides what is recorded. A **display filter** (the bar above the packet list) only hides packets
afterwards. Their languages are different.

---

## 1. L1: a blocked name

**Shows:** the OGK proxy on this PC answers a blocked name itself.

- Adapter: `Adapter for loopback traffic capture`
- Capture filter: `udp port 53`

```powershell
Resolve-DnsName blocked-1.example -Type A    -Server 127.0.0.1 -DnsOnly
Resolve-DnsName blocked-1.example -Type AAAA -Server 127.0.0.1 -DnsOnly
```

Save as `C:\ogk-labs\l1.pcapng`. Display filter:

```
dns.flags.response == 1 && dns.qry.name == "blocked-1.example"
```

There is one response for A and one for AAAA. Select the A response and open **Domain Name System (response)**. Click a field: Wireshark marks its bytes below.

| Look for | Value | Meaning |
|---|---|---|
| Transaction ID | the same as in the question | Connects the answer to the question |
| Flags | `0x8180` | Response, recursion desired and available, no error |
| Answer, Name | bytes `c0 0c` | Pointer to byte 12, where the name already stands: 2 bytes instead of 19 |
| Time to live | 60 | Cached for a short time only, so unblocking works soon |
| Address | `0.0.0.0` (`::` for AAAA) | An address that leads nowhere |

**Picture:** the response with `c0 0c` marked in the bytes pane, TTL and address visible.

---

## 2. L2 and L3: DNS leaves the PC, and SafeSearch

**L2 shows:** an allowed name goes on to the outside resolver, readable. **L3 shows:** Google is sent to its SafeSearch
address.

**Before you start:** these labs need DNS in clear text on port 53. This must print nothing, or `dot_mode = "off"`; with another
value the questions leave inside TLS on port 853 and the filter below sees nothing:

```powershell
Select-String dot_mode C:\ProgramData\OGK\config.toml
```

Record **two adapters into one file**:

- Adapters: hold **Ctrl** and select the loopback adapter **and** `<CARD>`
- Capture filter: `udp port 53 and (host 127.0.0.1 or host <ME>)` for both. It leaves other devices out

```powershell
Resolve-DnsName lab-a1.example.com -Type A -Server 127.0.0.1 -DnsOnly
Resolve-DnsName lab-a2.example.com -Type A -Server 127.0.0.1 -DnsOnly
Resolve-DnsName lab-a3.example.com -Type A -Server 127.0.0.1 -DnsOnly
Resolve-DnsName www.google.com -Type A -Server 127.0.0.1 -DnsOnly
```

The three `lab-` names do not exist, so an error message is **normal**: only the question matters. If you repeat this,
use new names (`lab-b1` and so on): the proxy answers a repeated name from its cache, and nothing leaves the PC. Save as `C:\ogk-labs\l23.pcapng`.

**L2, inside the PC:**

```
dns.qry.name contains "lab-" && ip.addr == 127.0.0.1
```

**L2, leaving the PC:**

```
dns.qry.name contains "lab-" && !(ip.addr == 127.0.0.1)
```

| Look for | Meaning |
|---|---|
| The same name in both lists | First program → proxy, then proxy → outside resolver |
| The name is readable in the second list | Anyone on that network path can read it |
| Source port of the outside question is not 53 | A client uses a temporary port; 53 is the port of the server |

**L3, the answer to the PC:**

```
dns.cname == "forcesafesearch.google.com"
```

Open **Answers**: `www.google.com` has a CNAME to `forcesafesearch.google.com`, followed by its address.

**L3, leaving the PC:**

```
dns.qry.name contains "google" && !(ip.addr == 127.0.0.1)
```

The A question is for `forcesafesearch.google.com`, not for `www.google.com`.

**Pictures:** both L2 lists, the CNAME answer, and the last list.

---

## 3. L8: ARP

**Shows:** how the PC finds the MAC address of the gateway.

- Adapter: `<CARD>` (not loopback: ARP exists only on the real network)
- Capture filter: `arp host <GW> and arp host <ME>`

Look at the entry first. If its `State` is `Permanent`, someone set it by hand: do not delete it, skip this lab on this PC.

```powershell
Get-NetNeighbor -IPAddress <GW> -InterfaceIndex <IDX>
```

Start the recording, then:

```powershell
Remove-NetNeighbor -IPAddress <GW> -InterfaceIndex <IDX> -Confirm:$false
ping -n 1 <GW>
```

The first command deletes one entry; Windows learns it again at once. Save as `C:\ogk-labs\l8.pcapng`. Display filter:
`arp`

| Packet | Look for | Meaning |
|---|---|---|
| Request | Destination `ff:ff:ff:ff:ff:ff`, opcode 1, "Who has `<GW>`?" | Sent to everyone, because the MAC address is unknown |
| Reply | Destination is the MAC address of this PC, opcode 2 | Sent to the asker only |

**Picture:** both packets, with the request opened.

---

## 4. L9a: the name of a DoH server

**Shows:** a browser cannot find its DNS-over-HTTPS server, because OGK blocks the name.

- Adapter: loopback
- Capture filter: `udp port 53`

```powershell
Resolve-DnsName cloudflare-dns.com -Type A -Server 127.0.0.1 -DnsOnly
```

Save as `C:\ogk-labs\l9a.pcapng`. Display filter: `dns.qry.name == "cloudflare-dns.com"`. The answer must be `0.0.0.0`.

---

## 5. L9b: the address of a DoH server

**Shows:** Windows Firewall stops the connection even when a program already knows the address.

**The installed OGK does not switch these firewall rules on by itself**; the team made that a separate lab step. You
switch them on for this lab and off again afterwards.

**5.1 Control run, without the rules.** This must be 0. If it is not, the rules were switched on earlier: ask the team before you
continue, because 5.3 removes all of them:

```powershell
@(Get-NetFirewallRule -DisplayName "OGK block *" -ErrorAction SilentlyContinue).Count
```

- Adapter: `<CARD>`
- Capture filter: `host 1.1.1.1 and tcp port 443`

```powershell
C:\Windows\System32\curl.exe --disable --noproxy "*" -s -o NUL --max-time 8 --resolve cloudflare-dns.com:443:1.1.1.1 -H "accept: application/dns-json" "https://cloudflare-dns.com/dns-query?name=example.com&type=A"
$LASTEXITCODE
```

`--resolve` gives curl the address directly, so DNS is not used. `--disable` ignores a curl settings file. The code must be `0`.
Save as `C:\ogk-labs\l9b-control.pcapng`.

**5.2 Blocked run, with the rules:**

```powershell
& "C:\Program Files\OGK\ogk-service\ogk-service.exe" doh-apply
Get-NetFirewallRule -DisplayName "OGK block DoH*" | Select-Object DisplayName, Enabled, Action
```

It prints `rules=… policies=…`, and the list contains `OGK block DoH cloudflare-dns.com TCP 443`. The command also adds rules
against DNS over TLS and against DNS around the proxy, and browser policies; 5.3 undoes all of it.

Wireshark cannot save an **empty** capture, so record this one with `dumpcap`, which comes with it. Find the number of `<CARD>`,
then start a recording of 30 seconds:

```powershell
& "C:\Program Files\Wireshark\dumpcap.exe" -D
& "C:\Program Files\Wireshark\dumpcap.exe" -i <NUMBER> -f "host 1.1.1.1 and tcp port 443" -a duration:30 -w C:\ogk-labs\l9b-blocked.pcapng
```

Within these 30 seconds type the **same** curl command and `$LASTEXITCODE` in a second administrator PowerShell window. The code must
be `7` (could not connect). **Write it down.** `dumpcap` must end with `Packets captured: 0`.

**5.3 Switch the rules off. Do not skip this:**

```powershell
& "C:\Program Files\OGK\ogk-service\ogk-service.exe" doh-restore
$LASTEXITCODE                                                                                # 0
@(Get-NetFirewallRule -DisplayName "OGK block *" -ErrorAction SilentlyContinue).Count      # 0
```

`restored=…` without an error means that the browser policies are back as well. If you see an error, run it again.

| Capture | Look for |
|---|---|
| Control, filter `tcp.port == 443` | SYN, SYN-ACK, ACK, then ClientHello. In it: **Extension: server_name** = `cloudflare-dns.com` |
| Blocked | No packet: the firewall acts before the first SYN |

**Pictures:** both captures side by side, and the two curl codes in PowerShell.

---

## 6. What to write in the report

For each lab: goal → setup → result with the numbers of **your** capture → analysis → limits.

| Lab | Main point | Limit to admit |
|---|---|---|
| L1 | The proxy answers on the PC with `0.0.0.0` | A program may keep its own cache |
| L2 | Allowed names go out in clear text on UDP 53 | Everyone on the path can read them; DNS over TLS would hide them |
| L3 | SafeSearch through a CNAME, without decrypting HTTPS | No effect on a program that does not ask the OGK proxy |
| L8 | Broadcast question, unicast answer, IP → MAC | ARP has no authentication, so it can be spoofed |
| L9a | Blocked at layer 7 (DNS) | A program that knows the address skips it |
| L9b | Blocked at layers 3 and 4 (firewall) | Address lists become outdated; the rules are not on by default |

**Trap question:** "The blocked capture is empty, so the firewall works?" Not by that alone: a wrong adapter also gives
an empty list. The control run with the same adapter and filter proves that the capture point works.

---

## 7. Optional: let the project's checker judge the files

On a Mac or Linux machine with Wireshark and the repository, in the root folder of the repository. Copy the files to
`~/ogk-labs` first, and put your own values for `<GW>` and `<ME>`.

```bash
export PATH="$PATH:/Applications/Wireshark.app/Contents/MacOS"      # Mac only
L=~/ogk-labs
check() { uv run python apps/agent/devkit/lab_check.py "$@"; }
check l1 --loopback $L/l1.pcapng --name blocked-1.example
check l1 --loopback $L/l1.pcapng --name blocked-1.example --qtype AAAA
check l2 --loopback $L/l23.pcapng --upstream $L/l23.pcapng --name lab-a1.example.com --name lab-a2.example.com --name lab-a3.example.com
check l3 --loopback $L/l23.pcapng --upstream $L/l23.pcapng --name www.google.com --target forcesafesearch.google.com
check l8 --capture $L/l8.pcapng --gateway <GW> --client-ip <ME>
check l9a --loopback $L/l9a.pcapng --host cloudflare-dns.com
check l9b --blocked $L/l9b-blocked.pcapng --control $L/l9b-control.pcapng --ip 1.1.1.1 --blocked-curl-exit <CODE>     # the code you wrote down in 5.2
```

`PASS`: the facts are in the file. `INCONCLUSIVE`: record that lab again. The checker reads IPv4 only: if your outside DNS server has
an IPv6 address, L2 and L3 stay `INCONCLUSIVE`; then judge them by eye.

---

## 8. Clean up

1. Section 5.3 was done: both numbers there were `0`.
2. After the report is finished: `Remove-Item -Recurse C:\ogk-labs`.
3. On the dashboard, put back the rules you changed for the labs.
4. Never commit captures: `*.pcap` and `*.pcapng` are git-ignored on purpose.

## 9. Problems

| You see | Cause |
|---|---|
| No loopback adapter in Wireshark | Npcap is missing or was installed without loopback support: install it again |
| `blocked-1.example` gives an error instead of `0.0.0.0` | The parent is logged in instead of the child, no tray icon, or the rule is not saved |
| L2: nothing leaves the PC | The name was in the cache: use new names. Or the wrong card was selected, `dot_mode` is not `off`, or the outside DNS server has an IPv6 address: then use the capture filter `udp port 53` |
| L3: only the loopback part is there | The same causes as for L2, except the cache |
| L9b control does not give 0 | The rules are still on (5.3), or this network blocks `1.1.1.1` |
| L9b blocked gives 28 instead of 7 | A timeout proves nothing: check that the rule is in the list, repeat |
| `doh-apply` prints an error | Wait a few seconds and run it again; the window must be an administrator window |
