# Traffic generator for the Wireshark labs (F2.3, F2.5, F2.6 / T-056).
#
# What this script does:
# It sends a small, fixed set of network requests for ONE lab, so the lab owner has
# something to look at in the capture. The owner records the capture in another window
# with dumpcap or Wireshark. This script NEVER captures packets itself and writes
# nothing to disk.
#
# Why a script and not typing the commands by hand:
# Every run sends exactly the same requests, so the answer sheet in the lab guide can
# say "look for this packet" and a grader gets the same result as the author.
#
# Safety:
#   * Every external host comes from the fixed list at the top of this file.
#   * Demo names must end in .example or .test (reserved names, never real sites);
#     the fresh-name zone may also be example.com (reserved by IANA).
#   * Commands are built as argument arrays. No text from parameters is ever run as code.
#   * The only request that leaves the machine to a public provider is the L9b DoH
#     attempt (and its control run), to an address already listed in data/doh_endpoints.csv.
#
# Exit codes: 0 = the commands ran (the CAPTURE is what is judged, not this script),
#             2 = bad parameters. Note: a -Lab value outside the list below is rejected by
#             PowerShell itself before the script starts, and that error exits with 1.
#
# Usage examples (Windows PowerShell 5.1, run from a normal prompt):
#   .\lab_traffic.ps1 -Lab L1
#   .\lab_traffic.ps1 -Lab L8 -GatewayIp 192.168.1.1 -InterfaceIndex 12
#   .\lab_traffic.ps1 -Lab L9b-blocked -DohIp 1.1.1.1
#
# Order for L8 (the one lab with a manual step): start the capture FIRST, then remove the gateway
# neighbour entry in an elevated window, then press Enter here. The capture must already be
# running when the entry is removed, otherwise the ARP request is sent before anyone listens.
#
# Owner: SV-Client - Task: T-056

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet(
        'L1',
        'L2',
        'L3',
        'L8',
        'L9a',
        'L9b-blocked',
        'L9b-control'
    )]
    [string]$Lab,

    # A name the demo policy blocks (L1). demo_run.ps1 blocks blocked-1.example.
    [string]$BlockedName = 'blocked-1.example',

    # A name the demo policy allows (L1).
    [string]$AllowedName = 'allowed.example',

    # Zone under which L2 invents fresh labels. example.com is reserved, so it is safe.
    [string]$FreshZone = 'example.com',

    # Gateway IPv4 address, required for L8 only. Find it with: Get-NetRoute -DestinationPrefix 0.0.0.0/0
    [string]$GatewayIp = '',

    # Interface index of the adapter that holds the gateway route, optional for L8. It is only
    # used to print the exact removal command; the script never removes anything itself.
    [ValidateRange(0, 2147483647)]
    [int]$InterfaceIndex = 0,

    # DoH server address, required for L9b-blocked and L9b-control. Must be in $DohAllowedIps below.
    [string]$DohIp = ''
)

$ErrorActionPreference = 'Continue'

# ---------------------------------------------------------------------------
# Fixed allowlist: the ONLY hosts this script can talk to (besides the demo names above).
# A unit test (test_t056_script_targets_are_allowlisted) reads this file and fails if a
# host appears that is not allowed.
# ---------------------------------------------------------------------------
$ProxyAddress = '127.0.0.1'                # the OGK DNS proxy on this machine
$GoogleName = 'www.google.com'             # L3: a SafeSearch engine name
$DohHostName = 'cloudflare-dns.com'        # L9: one of the five DoH hosts the agent blocks
$DohQueryName = 'example.com'              # L9b: the name asked inside the DoH request
# The same IPv4 addresses that data/doh_endpoints.csv lists for cloudflare-dns.com.
$DohAllowedIps = @(
    '1.1.1.1',
    '1.0.0.1',
    '104.16.248.249',
    '104.16.249.249'
)

# A demo name: letters, digits and dashes in labels, ending in .example or .test.
$DemoNamePattern = '^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+(example|test)$'

# A gateway is a dotted unicast IPv4 address: four decimal parts, the first 1-223 but not 127
# (no 0.x, loopback, multicast or broadcast). [0-9], not \d: in .NET \d also matches non-ASCII digits.
$GatewayIpv4Pattern = '^(22[0-3]|2[01][0-9]|1[3-9][0-9]|12[0-689]|1[01][0-9]|[1-9][0-9]?)(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$'

function Stop-WithBadParameter {
    param([string]$Message)
    # Exit code 2 means "bad parameters", so a wrapper can tell it apart from a normal run.
    Write-Output "ERROR: $Message"
    exit 2
}

function Send-DnsQuery {
    param(
        [string]$Name,
        [string]$Type
    )
    # Always ask the local proxy (-Server), skip LLMNR and NetBIOS (-DnsOnly) and name the
    # record type explicitly, so the capture contains exactly one clean query per call.
    Write-Output ("About to send: DNS {0} query for {1} to {2}" -f $Type, $Name, $ProxyAddress)
    $dnsErr = $null
    $answer = Resolve-DnsName -Name $Name -Server $ProxyAddress -DnsOnly -Type $Type -ErrorAction SilentlyContinue -ErrorVariable dnsErr
    if ($answer) {
        $texts = @($answer | ForEach-Object { if ($_.IPAddress) { $_.IPAddress } elseif ($_.NameHost) { $_.NameHost } })
        Write-Output ("  Result: answer {0}" -f ($texts -join ', '))
    } else {
        # NXDOMAIN and timeouts both land here; the capture shows which one it was.
        Write-Output '  Result: no usable answer (an error reply or a timeout; check the capture)'
    }
}

function Test-GatewayAddress {
    param([string]$Text)
    # Check the form first: [ipaddress]::TryParse alone accepts shorthand such as "1" (0.0.0.1).
    if ($Text -notmatch $GatewayIpv4Pattern) {
        return $false
    }
    # [ipaddress] is the built-in short name of the .NET IP address type.
    $parsed = $null
    if (-not [ipaddress]::TryParse($Text, [ref]$parsed)) {
        return $false
    }
    # 'InterNetwork' is the .NET name for IPv4.
    return ($parsed.AddressFamily.ToString() -eq 'InterNetwork')
}

function Test-DefaultGateway {
    param([string]$Address)
    # The echo must go to this PC's own gateway, never to an arbitrary host: the address has to be
    # the next hop of an IPv4 default route (on -InterfaceIndex when it is given).
    $routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
    if ($InterfaceIndex -gt 0) {
        $routes = @($routes | Where-Object { $_.InterfaceIndex -eq $InterfaceIndex })
    }
    return (@($routes | ForEach-Object { $_.NextHop }) -contains $Address)
}

function Invoke-Lab1 {
    # The blocked name gets an A and an AAAA query; the allowed name gets one A query.
    Send-DnsQuery -Name $BlockedName -Type 'A'
    Send-DnsQuery -Name $BlockedName -Type 'AAAA'
    Send-DnsQuery -Name $AllowedName -Type 'A'
}

function Invoke-Lab2 {
    # Three fresh labels, so the proxy has never seen them: nothing can be answered from
    # its cache and each query must leave for the upstream server. Several queries let the
    # guide list the source ports of the upstream queries side by side.
    for ($i = 1; $i -le 3; $i++) {
        $hex = [guid]::NewGuid().ToString('N').Substring(0, 8)
        $fresh = 'lab-' + $hex + '.' + $FreshZone
        Send-DnsQuery -Name $fresh -Type 'A'
    }
}

function Invoke-Lab3 {
    # SafeSearch: the proxy should answer with a CNAME to the SafeSearch target. Only the A
    # query is sent, so the capture holds exactly one query for the name and the answer sheet
    # can point at it.
    # We do NOT flush the Windows resolver cache here (that needs admin rights). For a
    # known cache state the guide asks the owner to restart the OGK proxy before this lab.
    Send-DnsQuery -Name $GoogleName -Type 'A'
}

function Invoke-Lab8 {
    # ARP: Windows asks "who has the gateway?" only when it has no neighbour entry for it.
    # Removing that entry needs admin rights, so this script only PRINTS the command and never
    # removes anything itself. The capture must be running BEFORE the entry is removed.
    Write-Output 'Step 1: start the capture now (in another window), then continue.'
    Write-Output 'Step 2: in an ELEVATED PowerShell window run:'
    if ($InterfaceIndex -gt 0) {
        Write-Output ('  Remove-NetNeighbor -IPAddress {0} -InterfaceIndex {1} -Confirm:$false' -f $GatewayIp, $InterfaceIndex)
    } else {
        Write-Output ('  Remove-NetNeighbor -IPAddress {0} -InterfaceIndex <idx> -Confirm:$false' -f $GatewayIp)
        Write-Output '  Take <idx> from: Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4).InterfaceMetric } | Select-Object -First 1'
        Write-Output '  (the InterfaceIndex column of that line), or pass -InterfaceIndex to this script.'
    }
    Write-Output ('  (or: arp -d {0})' -f $GatewayIp)
    Read-Host 'Press Enter when the entry is removed' | Out-Null
    Write-Output ("About to send: one ICMP echo to the gateway {0}" -f $GatewayIp)
    # One echo is enough to make Windows resolve the gateway MAC address with ARP.
    $reached = Test-Connection -ComputerName $GatewayIp -Count 1 -Quiet -ErrorAction SilentlyContinue
    Write-Output ("  Result: gateway answered = {0}" -f $reached)
}

function Invoke-Lab9a {
    # DNS layer only: the proxy should sinkhole the DoH host name to 0.0.0.0.
    Send-DnsQuery -Name $DohHostName -Type 'A'
}

function Invoke-Lab9b {
    # Firewall layer: --resolve pins the host name to the listed IP, so the DNS proxy is
    # skipped and only the firewall rule can stop the connection. The same command is run
    # for the blocked run and the control run; only the firewall state differs. A Windows
    # outbound firewall block is applied when curl calls connect(), so the blocked run may put
    # NO packet on the wire at all: the curl exit code is the evidence to write down.
    # '--disable' must stay the first argument: curl only skips a user .curlrc if it comes first.
    # '--noproxy *' stops a proxy environment variable from redirecting the connection, so the
    # SYN packets really go to the pinned address and only the firewall can stop them.
    $curlArgs = @(
        '--disable',
        '--noproxy', '*',
        '--silent',
        '--show-error',
        '--max-time', '8',
        '--resolve', ('{0}:443:{1}' -f $DohHostName, $DohIp),
        ('https://{0}/dns-query?name={1}&type=A' -f $DohHostName, $DohQueryName),
        '-H', 'accept: application/dns-json'
    )
    # Run the curl.exe that ships with Windows (10 1803 and later), by its full path. A bare
    # "curl.exe" is looked up on PATH, which may find a Git or MSYS2 copy first; plain "curl"
    # is even worse, an alias for Invoke-WebRequest in Windows PowerShell 5.1.
    # A 32-bit PowerShell on 64-bit Windows is redirected from System32 to SysWOW64; the name
    # Sysnative reaches the real System32 from there.
    $systemFolder = 'System32'
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        $systemFolder = 'Sysnative'
    }
    $curlPath = Join-Path $env:SystemRoot (Join-Path $systemFolder 'curl.exe')
    if (-not (Test-Path -LiteralPath $curlPath -PathType Leaf)) {
        Stop-WithBadParameter ("the built-in curl.exe was not found at {0} (Windows 10 1803 or later ships it)" -f $curlPath)
    }
    Write-Output ("About to send: one DoH request over HTTPS to {0} (host {1}) with {2}" -f $DohIp, $DohHostName, $curlPath)
    # $LASTEXITCODE keeps the code of the last native program that ran. Clear it, so a curl.exe
    # that cannot start (for example blocked by application control) never reports an old code.
    $global:LASTEXITCODE = $null
    try {
        $output = & $curlPath @curlArgs 2>&1
    } catch {
        Stop-WithBadParameter ("{0} could not be started: {1}" -f $curlPath, $_.Exception.Message)
    }
    $curlExit = $global:LASTEXITCODE
    if ($null -eq $curlExit) {
        Stop-WithBadParameter ("{0} did not run, so there is no exit code to record" -f $curlPath)
    }
    Write-Output ("  Result: curl.exe exit code {0} (0 = request completed, 28 = timeout, 7 = refused)" -f $curlExit)
    Write-Output 'Write this exit code down: in the blocked run 7 means the firewall refused the connection; any other non-zero code (28 included) proves nothing about the firewall. The control run must print 0.'
    if ($curlExit -eq 0) {
        Write-Output ("  Reply bytes received: {0}" -f (($output | Out-String).Length))
    }
}

# --- Parameter checks that need the lab name (exit 2 on error) ---------------------------
if ($Lab -eq 'L1') {
    if ($BlockedName -notmatch $DemoNamePattern -or $AllowedName -notmatch $DemoNamePattern) {
        Stop-WithBadParameter 'BlockedName and AllowedName must end in .example or .test'
    }
}
if ($Lab -eq 'L2') {
    if ($FreshZone -ne 'example.com' -and $FreshZone -notmatch $DemoNamePattern) {
        Stop-WithBadParameter 'FreshZone must be example.com or end in .example or .test'
    }
}
if ($Lab -eq 'L8') {
    if (-not (Test-GatewayAddress -Text $GatewayIp)) {
        Stop-WithBadParameter 'L8 needs -GatewayIp with the gateway IPv4 address'
    }
    if (-not (Test-DefaultGateway -Address $GatewayIp)) {
        Stop-WithBadParameter 'GatewayIp is not the next hop of an IPv4 default route here (Get-NetRoute -DestinationPrefix 0.0.0.0/0)'
    }
}
if ($Lab -like 'L9b-*') {
    if ($DohAllowedIps -notcontains $DohIp) {
        Stop-WithBadParameter ('L9b needs -DohIp, one of: {0}' -f ($DohAllowedIps -join ', '))
    }
}

# --- Run the chosen lab -------------------------------------------------------------------
Write-Output ("Lab {0}: start the capture in another window first, then watch it while this runs." -f $Lab)
switch ($Lab) {
    'L1' { Invoke-Lab1 }
    'L2' { Invoke-Lab2 }
    'L3' { Invoke-Lab3 }
    'L8' { Invoke-Lab8 }
    'L9a' { Invoke-Lab9a }
    'L9b-blocked' { Invoke-Lab9b }
    'L9b-control' { Invoke-Lab9b }
}
Write-Output 'Done. Stop the capture now.'
exit 0
