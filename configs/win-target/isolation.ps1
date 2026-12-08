# Agentic Home SOC Lab - win-target network isolation (Step 4E)
#
# Runs ONLY through the bot's forced SSH command (administrators_authorized_keys):
# whatever the bot sends arrives here as $env:SSH_ORIGINAL_COMMAND, and only three
# words are accepted: isolate, release, status. Anything else is refused.
#
# Isolation = two Windows Firewall BLOCK rules (block beats allow), on every network card:
#   outgoing: everything except siem (192.168.50.30), so logs keep reaching Splunk
#   incoming: everything except case-bot (192.168.50.40), so the bot can still send "release"
#   plus: all IPv6 blocked both ways
#
# Emergency undo without the bot: log in on the VMware console, admin PowerShell:
#   $env:SSH_ORIGINAL_COMMAND = 'release'; & C:\SOC\isolation.ps1

$ErrorActionPreference = 'Stop'
$Group   = 'SOC-Isolation'
$Siem    = '192.168.50.30'
$CaseBot = '192.168.50.40'
$LogFile = 'C:\SOC\isolation.log'
$Action  = "$env:SSH_ORIGINAL_COMMAND".Trim().ToLower()

function Write-Log([string]$Text) {
    "$(Get-Date -Format 's') action=$Action $Text" | Add-Content -Path $LogFile
}

# Every IPv4 address except one, written as two ranges: 0.0.0.0-x.x.x.(n-1) and x.x.x.(n+1)-255.255.255.255
function Get-AllExcept([string]$Ip) {
    $parts = $Ip.Split('.')
    $last  = [int]$parts[3]
    $start = ($parts[0..2] -join '.')
    @("0.0.0.0-$start.$($last - 1)", "$start.$($last + 1)-255.255.255.255")
}

# Every IPv4 address except two (both in the same x.x.x.0/24, the lower one first).
# Used so win-target can still REPLY to case-bot's SSH (needed for Release) as well as reach siem.
function Get-AllExceptTwo([string]$IpLow, [string]$IpHigh) {
    $a = $IpLow.Split('.'); $b = $IpHigh.Split('.')
    $prefix = ($a[0..2] -join '.')
    $la = [int]$a[3]; $hb = [int]$b[3]
    @(
        "0.0.0.0-$prefix.$($la - 1)",
        "$prefix.$($la + 1)-$prefix.$($hb - 1)",
        "$prefix.$($hb + 1)-255.255.255.255"
    )
}

function Get-IsolationRules {
    @(Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue)
}

try {
    switch ($Action) {
        'status' {
            $count = (Get-IsolationRules).Count
            if ($count -gt 0) { "ISOLATED rules=$count" } else { 'NOT-ISOLATED' }
        }
        'isolate' {
            if ((Get-IsolationRules).Count -gt 0) { 'ALREADY-ISOLATED'; break }
            # An attacker may have switched the firewall off (MITRE T1562.004): switch it back on.
            Set-NetFirewallProfile -All -Enabled True
            $common = @{ Group = $Group; Profile = 'Any'; Action = 'Block'; Enabled = 'True' }
            # Outbound allowed to siem (keep sending logs) AND case-bot (so win-target can reply
            # to the bot's SSH, which Release needs). Siem (.30) is the lower address, case-bot (.40) the higher.
            New-NetFirewallRule @common -DisplayName 'SOC isolation: block outgoing (except siem and case-bot)' `
                -Direction Outbound -RemoteAddress (Get-AllExceptTwo $Siem $CaseBot) | Out-Null
            New-NetFirewallRule @common -DisplayName 'SOC isolation: block incoming (except case-bot)' `
                -Direction Inbound -RemoteAddress (Get-AllExcept $CaseBot) | Out-Null
            New-NetFirewallRule @common -DisplayName 'SOC isolation: block IPv6 outgoing' `
                -Direction Outbound -RemoteAddress '::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff' | Out-Null
            New-NetFirewallRule @common -DisplayName 'SOC isolation: block IPv6 incoming' `
                -Direction Inbound -RemoteAddress '::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff' | Out-Null
            $count = (Get-IsolationRules).Count
            if ($count -ne 4) { throw "expected 4 rules, found $count" }
            "ISOLATED rules=$count"
        }
        'release' {
            if ((Get-IsolationRules).Count -eq 0) { 'NOT-ISOLATED'; break }
            Remove-NetFirewallRule -Group $Group
            if ((Get-IsolationRules).Count -ne 0) { throw 'rules still present after release' }
            'RELEASED'
        }
        default {
            Write-Log 'result=REFUSED'
            'REFUSED'
            exit 2
        }
    }
    Write-Log 'result=ok'
    exit 0
}
catch {
    Write-Log "result=FAILED error=$($_.Exception.Message)"
    "FAILED $($_.Exception.Message)"
    exit 1
}
