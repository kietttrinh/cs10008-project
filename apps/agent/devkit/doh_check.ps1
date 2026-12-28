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
# First of all, the script checks that the DnsGuard proxy is actually alive on 127.0.0.1:53
# by resolving a known allowed domain from data/test_domains.csv (wikipedia.org). If the
# proxy is dead or unreachable, the script prints FAIL and exits with code 1 immediately so
# a dead proxy can never masquerade as "all domains blocked".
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

function Test-DnsBlockedOnLocalGuard {
    param(
        [string]$DomainName
    )
    # A domain counts as blocked ONLY when Resolve-DnsName -Server 127.0.0.1 -Type A
    # returns an explicit NXDOMAIN error (DNS_ERROR_RCODE_NAME_ERROR / status 9003 /
    # "DNS name does not exist") OR returns an A record with IP 0.0.0.0.
    # Timeouts, refused queries, or unreachable servers return IsBlocked = $false
    # with Reason = "no answer from 127.0.0.1:53".
    $dnsErr = $null
    $dnsAns = Resolve-DnsName -Name $DomainName -Server '127.0.0.1' -Type A -DnsOnly -ErrorAction SilentlyContinue -ErrorVariable dnsErr
    if ($dnsAns) {
        $ips = @($dnsAns | Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
        if ($ips -contains '0.0.0.0') {
            return @{ IsBlocked = $true; Reason = 'A 0.0.0.0' }
        }
        return @{ IsBlocked = $false; Reason = 'resolved to allowed IP' }
    }
    $errText = ($dnsErr | Out-String)
    $isNxdomain = $false
    if ($errText -match 'DNS_ERROR_RCODE_NAME_ERROR' -or $errText -match '\b9003\b' -or $errText -match 'DNS name does not exist') {
        $isNxdomain = $true
    }
    foreach ($rec in $dnsErr) {
        if ($null -ne $rec.Exception -and $rec.Exception.HResult -eq 9003) {
            $isNxdomain = $true
        }
        if ($null -ne $rec.CategoryInfo -and $rec.CategoryInfo.Reason -match '9003|NAME_ERROR') {
            $isNxdomain = $true
        }
    }
    if ($isNxdomain) {
        return @{ IsBlocked = $true; Reason = 'NXDOMAIN (9003)' }
    }
    return @{ IsBlocked = $false; Reason = 'no answer from 127.0.0.1:53' }
}

# 0. Pre-flight check: the guard answers on 127.0.0.1:53 for a known allowed domain (wikipedia.org).
$guardErr = $null
$guardAns = Resolve-DnsName -Name 'wikipedia.org' -Server '127.0.0.1' -Type A -DnsOnly -ErrorAction SilentlyContinue -ErrorVariable guardErr
$guardIps = @()
if ($guardAns) {
    $guardIps = @($guardAns | Where-Object { $_.IPAddress -and $_.IPAddress -ne '0.0.0.0' } | ForEach-Object { $_.IPAddress })
}
if ($guardIps.Count -eq 0) {
    Write-Output 'FAIL: the guard answers on 127.0.0.1:53 for wikipedia.org (no answer from 127.0.0.1:53)'
    exit 1
}
Record-Result -Condition $true -Description 'the guard answers on 127.0.0.1:53 for wikipedia.org'

# 1. Canary domain use-application-dns.net must answer NXDOMAIN (or A 0.0.0.0) through 127.0.0.1.
# When Firefox gets NXDOMAIN for this canary, it automatically turns off its built-in DoH.
$canaryCheck = Test-DnsBlockedOnLocalGuard -DomainName 'use-application-dns.net'
if ($canaryCheck.IsBlocked) {
    Record-Result -Condition $true -Description 'Canary use-application-dns.net answers NXDOMAIN through 127.0.0.1'
} else {
    Record-Result -Condition $false -Description "Canary use-application-dns.net answers NXDOMAIN through 127.0.0.1 ($($canaryCheck.Reason))"
}

# 2. Each of the five DoH hosts must be blocked through 127.0.0.1 (NXDOMAIN or A 0.0.0.0).
$dohHosts = @(
    'dns.google',
    'cloudflare-dns.com',
    'dns.quad9.net',
    'doh.opendns.com',
    'dns.adguard-dns.com'
)

foreach ($dohHost in $dohHosts) {
    $hostCheck = Test-DnsBlockedOnLocalGuard -DomainName $dohHost
    if ($hostCheck.IsBlocked) {
        Record-Result -Condition $true -Description "DoH host $dohHost is blocked through 127.0.0.1"
    } else {
        Record-Result -Condition $false -Description "DoH host $dohHost is blocked through 127.0.0.1 ($($hostCheck.Reason))"
    }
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
# Only enabled rules block anything: `doh-apply` creates its rules disabled and enables them at the end.
$fwRules = @(Get-NetFirewallRule -DisplayName 'OGK block DoH*' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' })
Record-Result -Condition ($fwRules.Count -gt 0) -Description 'Enabled firewall rules named "OGK block DoH*": more than 0'

# 5. Live DoH probe with curl.exe: must fail (non-zero exit code) within 8 seconds, and fail if curl.exe is missing.
$curlCmd = Get-Command -Name 'curl.exe' -ErrorAction SilentlyContinue
if ($null -eq $curlCmd) {
    Record-Result -Condition $false -Description 'curl.exe --doh-url https://cloudflare-dns.com/dns-query https://example.com (curl.exe not found)'
} else {
    & curl.exe --silent --show-error --max-time 8 --doh-url 'https://cloudflare-dns.com/dns-query' 'https://example.com' > $null 2>&1
    $curlExit = $LASTEXITCODE
    Record-Result -Condition ($curlExit -ne 0) -Description 'curl.exe --doh-url https://cloudflare-dns.com/dns-query https://example.com fails (exit code not 0)'
}

# Summary and final exit code.
$total = $passCount + $failCount
Write-Output "Summary: $passCount/$total passed, $failCount failed."
if ($failCount -eq 0) {
    exit 0
} else {
    exit 1
}
