# DoH verification script for the Windows test machine (F2.6, T-031 / T-052).
#
# Why this script exists:
# Browsers can bypass local DNS filtering by sending DNS queries over HTTPS (DoH).
# OGK closes these side doors in four ways:
#   1. The Firefox canary domain (use-application-dns.net) returns NXDOMAIN.
#   2. Well-known DoH provider domains are blocked by the local DNS proxy (127.0.0.1).
#   3. Windows group-policy registry keys disable DoH in Chrome, Edge and Firefox.
#   4. Windows Defender Firewall rules ("OGK block DoH*") block outbound packets to DoH IPs.
#
# Privileges:
# No Administrator privileges are required to run these read-only checks.
# Note: on some locked-down Windows machines, `Get-NetFirewallRule` may require reading
# system firewall store policies; if it fails for a standard user, run from an elevated prompt.
#
# Owner: SV-Client - Task: T-031 / T-052

$ErrorActionPreference = 'Continue'
$passCount = 0
$failCount = 0

function Record-Result {
    param(
        [bool]$Condition,
        [string]$Description
    )
    if ($Condition) {
        Write-Output "PASS: $Description"
        $script:passCount++
    } else {
        Write-Output "FAIL: $Description"
        $script:failCount++
    }
}

# 1. Canary domain use-application-dns.net must answer NXDOMAIN through 127.0.0.1.
# When Firefox gets NXDOMAIN for this canary, it automatically turns off its built-in DoH.
$canaryBlocked = $false
$canaryResult = Resolve-DnsName -Name 'use-application-dns.net' -Server '127.0.0.1' -Type A -DnsOnly -ErrorAction SilentlyContinue
if (-not $canaryResult) {
    $canaryBlocked = $true
} else {
    $ips = @($canaryResult | Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
    if ($ips -contains '0.0.0.0' -or $ips -contains '::') {
        $canaryBlocked = $true
    }
}
Record-Result -Condition $canaryBlocked -Description 'Canary use-application-dns.net answers NXDOMAIN through 127.0.0.1'

# 2. Each of the five DoH hosts must be blocked through 127.0.0.1 (NXDOMAIN or 0.0.0.0 / ::).
$dohHosts = @(
    'dns.google',
    'cloudflare-dns.com',
    'dns.quad9.net',
    'doh.opendns.com',
    'dns.adguard-dns.com'
)

foreach ($dohHost in $dohHosts) {
    $hostBlocked = $false
    $dnsAns = Resolve-DnsName -Name $dohHost -Server '127.0.0.1' -Type A -DnsOnly -ErrorAction SilentlyContinue
    if (-not $dnsAns) {
        $hostBlocked = $true
    } else {
        $ips = @($dnsAns | Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
        if ($ips -contains '0.0.0.0' -or $ips -contains '::') {
            $hostBlocked = $true
        }
    }
    Record-Result -Condition $hostBlocked -Description "DoH host $dohHost is blocked through 127.0.0.1"
}

# 3. Registry browser policies under HKLM:\SOFTWARE\Policies.
# Chrome and Edge read DnsOverHttpsMode = "off"; Firefox reads DNSOverHTTPS Enabled = 0 and Locked = 1.
$chromeMode = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Google\Chrome' -Name 'DnsOverHttpsMode' -ErrorAction SilentlyContinue).DnsOverHttpsMode
Record-Result -Condition ($chromeMode -eq 'off') -Description 'Chrome policy HKLM:\SOFTWARE\Policies\Google\Chrome DnsOverHttpsMode equals off'

$edgeMode = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -Name 'DnsOverHttpsMode' -ErrorAction SilentlyContinue).DnsOverHttpsMode
Record-Result -Condition ($edgeMode -eq 'off') -Description 'Edge policy HKLM:\SOFTWARE\Policies\Microsoft\Edge DnsOverHttpsMode equals off'

$ffKey = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS' -ErrorAction SilentlyContinue
$ffEnabledOk = ($null -ne $ffKey) -and ($ffKey.Enabled -eq 0)
$ffLockedOk = ($null -ne $ffKey) -and ($ffKey.Locked -eq 1)
Record-Result -Condition ($ffEnabledOk -and $ffLockedOk) -Description 'Firefox policy HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS has Enabled=0 and Locked=1'

# 4. Windows Defender Firewall rules blocking DoH endpoints.
$fwRules = @(Get-NetFirewallRule -DisplayName 'OGK block DoH*' -ErrorAction SilentlyContinue)
Record-Result -Condition ($fwRules.Count -gt 0) -Description 'Firewall rule count for Get-NetFirewallRule -DisplayName "OGK block DoH*" is greater than 0'

# 5. Live DoH probe with curl.exe: must fail (non-zero exit code) within 8 seconds.
& curl.exe --silent --show-error --max-time 8 --doh-url 'https://cloudflare-dns.com/dns-query' 'https://example.com' > $null 2>&1
$curlExit = $LASTEXITCODE
Record-Result -Condition ($curlExit -ne 0) -Description 'curl.exe --doh-url https://cloudflare-dns.com/dns-query https://example.com fails (exit code not 0)'

# Summary and final exit code.
$total = $passCount + $failCount
Write-Output "Summary: $passCount/$total passed, $failCount failed."
if ($failCount -eq 0) {
    exit 0
} else {
    exit 1
}
