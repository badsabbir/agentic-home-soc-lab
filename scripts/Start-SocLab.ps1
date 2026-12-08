<#
.SYNOPSIS
  Starts the Agentic Home SOC Lab (5 VMs) and checks that everything really works.

.DESCRIPTION
  1. Starts the 5 lab VMs one by one (siem first, so no logs are lost), in the background,
     and waits until each one answers on SSH before starting the next (the laptop is short
     on memory, so starting all at once could freeze it).
  2. Starts Caldera on Kali if it is not already running.
  3. Checks every service and shows a summary.
     "ALL SYSTEMS ONLINE" appears ONLY if every check passed.
     A check that cannot run counts as a failure: unknown is not online.
  4. The ONLY automatic fix: if win-target's logs are not reaching Splunk, the Splunk
     forwarder on win-target is restarted once (the known recurring problem), then checked again.
     Everything else is reported, never guessed at.

  Needs: SSH keys on all 5 VMs (ssh -o BatchMode=yes <vm> works without a password),
  and the read-only Splunk account in ~/soc-console/.env on ai-mw.
  No password is stored in this script.

.PARAMETER CheckOnly
  Do not start anything (no VMs, no Caldera); only run the checks.

.PARAMETER NoBrowser
  Do not open Splunk, IRIS and Caldera in the browser at the end.

.EXAMPLE
  .\Start-SocLab.ps1              # start everything, check everything
  .\Start-SocLab.ps1 -CheckOnly   # only check (safe to run any time)
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$NoBrowser
)

# ---------------------------------------------------------------- lab settings
# Start order matters: siem first, so it is ready to receive logs from the others.
$Vms = @(
    [pscustomobject]@{ Name = 'siem';       Ssh = 'siem'; Ip = '192.168.50.30'; Vmx = 'D:\Ubuntu desktop\Ubuntu 64-bit.vmx' }
    [pscustomobject]@{ Name = 'ai-mw';      Ssh = 'ai';   Ip = '192.168.50.20'; Vmx = "$HOME\VMware\Ubuntu 64-bit.vmx" }
    [pscustomobject]@{ Name = 'case-bot';   Ssh = 'bot';  Ip = '192.168.50.40'; Vmx = 'D:\Ubuntu server\Ubuntu 64-bit.vmx' }
    [pscustomobject]@{ Name = 'win-target'; Ssh = 'win';  Ip = '192.168.50.10'; Vmx = 'D:\Win10\Windows 10 x64.vmx' }
    [pscustomobject]@{ Name = 'kali';       Ssh = 'kali'; Ip = '192.168.50.50'; Vmx = "$HOME\VMware\kali\Ubuntu 64-bit.vmx" }
)

# Splunk's API certificate, checked from both sides on 2026-12-08 (see docs/06).
# If Splunk's certificate is ever replaced, the log check fails until this is updated.
$SplunkFingerprint = 'sha256 Fingerprint=A2:1D:C8:BB:77:12:CF:2C:CC:8C:E2:53:18:FF:F3:D7:3A:28:8B:58:98:66:94:C2:8F:C2:65:F3:D4:04:11:3D'

# Caldera runs with the Python inside its own virtual environment (~/caldera/.venv),
# which holds the packages it needs. Plain 'python3' does not have them.
$CalderaPython = '.venv/bin/python'

# Full path to VMware's vmrun.exe. Leave empty to let the script search for it.
$VmrunPath = 'D:\Project Linux\vmrun.exe'

$Pages = @(
    'http://192.168.50.30:8000'    # Splunk
    'https://192.168.50.40'        # DFIR-IRIS
    'http://192.168.50.50:8888'    # Caldera
)

# ---------------------------------------------------------------- helpers
function Write-Step([string]$Text) { Write-Host "`n== $Text" -ForegroundColor Cyan }

function Find-Vmrun {
    if ($VmrunPath -and (Test-Path -LiteralPath $VmrunPath)) { return $VmrunPath }
    $cmd = Get-Command vmrun.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($p in @("${env:ProgramFiles(x86)}\VMware\VMware Workstation\vmrun.exe",
                     "$env:ProgramFiles\VMware\VMware Workstation\vmrun.exe")) {
        if (Test-Path -LiteralPath $p) { return $p }
    }
    return $null
}

# Is a network port open? (quick, with a short time limit)
function Test-Port([string]$Ip, [int]$Port, [int]$TimeoutMs = 2000) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync($Ip, $Port)
        return ($task.Wait($TimeoutMs) -and $client.Connected)
    } catch {
        return $false
    } finally {
        $client.Dispose()
    }
}

# Run ssh with a HARD time limit, so one stuck check can never freeze the whole run.
# Returns the output as text, or $null if SSH could not connect/log in or the time ran out.
$SshExe = (Get-Command ssh.exe -ErrorAction SilentlyContinue).Source
function Invoke-Ssh([string]$SshName, [string]$Command, [string]$StdIn = $null, [int]$TimeoutSec = 30) {
    if (-not $SshExe) { return $null }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $SshExe
    # BatchMode: never ask for a password. ConnectTimeout: give up if the VM does not pick up.
    # ServerAlive: give up if the VM picks up and then freezes.
    $psi.Arguments = "-o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 $SshName `"$Command`""
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    if ($StdIn) { $p.StandardInput.Write($StdIn) }
    $p.StandardInput.Close()
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $null = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
        try { $p.Kill() } catch { }
        return $null                                  # time ran out
    }
    $p.WaitForExit()
    if ($p.ExitCode -eq 255) { return $null }         # 255 = SSH could not connect / log in
    return $outTask.Result.Trim()
}

# Run ONE short command on a lab VM. Keep commands free of double quotes.
function Invoke-Lab([string]$SshName, [string]$Command, [int]$TimeoutSec = 30) {
    return Invoke-Ssh -SshName $SshName -Command $Command -TimeoutSec $TimeoutSec
}

# Run a small bash SCRIPT on a Linux lab VM (sent through stdin, so quotes are safe).
function Invoke-LabScript([string]$SshName, [string]$Script, [int]$TimeoutSec = 60) {
    return Invoke-Ssh -SshName $SshName -Command "tr -d '\r' | bash -s" -StdIn $Script -TimeoutSec $TimeoutSec
}

# Repeat a test until it passes or the time runs out.
function Wait-Until([scriptblock]$Test, [int]$TimeoutSec, [int]$EverySec = 10) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ($true) {
        if (& $Test) { return $true }
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Seconds $EverySec
    }
}

$Results = New-Object System.Collections.Generic.List[object]
function Add-Result([string]$Check, [string]$State, [string]$Detail) {
    $Results.Add([pscustomobject]@{ Check = $Check; State = $State; Detail = $Detail })
    $color = @{ OK = 'Green'; FAIL = 'Red'; UNKNOWN = 'Yellow' }[$State]
    Write-Host ('  [{0,-7}] {1} - {2}' -f $State, $Check, $Detail) -ForegroundColor $color
}

# ---------------------------------------------------------------- log of this run
$logDir = Join-Path $PSScriptRoot 'logs'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$logFile = Join-Path $logDir ('startup-{0:yyyy-MM-dd_HH-mm}.log' -f (Get-Date))
Start-Transcript -Path $logFile | Out-Null

# ---------------------------------------------------------------- 1. start the VMs
if (-not $CheckOnly) {
    Write-Step 'Starting the lab VMs, one by one'
    $vmrun = Find-Vmrun
    if (-not $vmrun) {
        Write-Host '  vmrun.exe not found - VMs were NOT started.' -ForegroundColor Red
        Add-Result 'VMware vmrun' 'FAIL' 'vmrun.exe not found, so no VM was started. Set $VmrunPath at the top of the script.'
    } else {
        $running = (& $vmrun -T ws list) -join "`n"
        foreach ($vm in $Vms) {
            if (-not (Test-Path -LiteralPath $vm.Vmx)) {
                Write-Host "  $($vm.Name): VM file not found: $($vm.Vmx) (is the D: drive connected?)" -ForegroundColor Red
                continue
            }
            if ($running.ToLower().Contains($vm.Vmx.ToLower())) {
                Write-Host "  $($vm.Name): already running"
            } else {
                Write-Host "  $($vm.Name): starting..."
                & $vmrun -T ws start $vm.Vmx nogui | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    Write-Host "  $($vm.Name): VMware could not start it" -ForegroundColor Red
                    continue
                }
            }
            Write-Host "  $($vm.Name): waiting for it to answer (up to 5 min)..."
            $ip = $vm.Ip
            if (Wait-Until -TimeoutSec 300 -Test { Test-Port $ip 22 }) {
                Write-Host "  $($vm.Name): up" -ForegroundColor Green
            } else {
                Write-Host "  $($vm.Name): did not answer within 5 minutes" -ForegroundColor Red
            }
        }
    }

    Write-Step 'Starting Caldera on Kali (if not running)'
    # The [s] trick: the pattern does not match this check's own command line.
    # Matches both 'python3 server.py' (started by hand) and '.venv/bin/python server.py' (started here).
    $state = Invoke-Lab 'kali' "pgrep --full 'python3? [s]erver.py' >/dev/null && echo RUNNING || echo STOPPED"
    if ($state -eq 'STOPPED') {
        $null = Invoke-Lab 'kali' "cd ~/caldera && setsid nohup $CalderaPython server.py > ~/caldera/caldera-startup.log 2>&1 < /dev/null &"
        Write-Host '  caldera: started (it needs 1-2 minutes to be ready)'
    } elseif ($state -eq 'RUNNING') {
        Write-Host '  caldera: already running'
    } else {
        Write-Host '  caldera: could not reach Kali over SSH' -ForegroundColor Red
    }
}

# ---------------------------------------------------------------- 2. checks
Write-Step 'Checking the VMs'
foreach ($vm in $Vms) {
    if (Test-Port $vm.Ip 22) { Add-Result "VM $($vm.Name)" 'OK' "answers at $($vm.Ip)" }
    else                     { Add-Result "VM $($vm.Name)" 'FAIL' "no answer at $($vm.Ip)" }
}

Write-Step 'Checking the services (each one gets a few minutes after a fresh start)'

# Splunk website (on siem itself)
$code = $null
$ok = Wait-Until -TimeoutSec 180 -Test {
    $script:code = Invoke-Lab 'siem' "curl --silent --max-time 5 --output /dev/null --write-out '%{http_code}' http://127.0.0.1:8000/"
    $script:code -in @('200', '303')
}
if ($ok)                 { Add-Result 'Splunk website' 'OK' "answers (HTTP $code)" }
elseif ($null -eq $code) { Add-Result 'Splunk website' 'UNKNOWN' 'could not reach siem over SSH' }
else                     { Add-Result 'Splunk website' 'FAIL' "no good answer (HTTP '$code'). On siem: sudo /opt/splunk/bin/splunk status" }

# Triage app + local AI (health check on ai-mw itself)
$health = $null
$ok = Wait-Until -TimeoutSec 180 -Test {
    $raw = Invoke-Lab 'ai' 'curl --silent --max-time 5 http://192.168.50.20:8000/health'
    $script:health = $null
    if ($raw) { try { $script:health = $raw | ConvertFrom-Json } catch { } }
    $script:health -and $script:health.app -eq 'ok' -and $script:health.ollama -eq 'ok'
}
if ($null -eq $health) {
    Add-Result 'Triage app'       'FAIL'    'no answer from /health. On ai-mw: systemctl status triage-app'
    Add-Result 'Local AI (Ollama)' 'UNKNOWN' 'cannot tell: the triage app did not answer'
} else {
    if ($health.app -eq 'ok')    { Add-Result 'Triage app' 'OK' "/health ok, $($health.queued) alert(s) waiting" }
    else                         { Add-Result 'Triage app' 'FAIL' "/health says app=$($health.app)" }
    if ($health.ollama -eq 'ok') { Add-Result 'Local AI (Ollama)' 'OK' "models: $($health.models -join ', ')" }
    else                         { Add-Result 'Local AI (Ollama)' 'FAIL' "/health says ollama=$($health.ollama)" }
}

# DFIR-IRIS (on case-bot itself)
$code = $null
$ok = Wait-Until -TimeoutSec 300 -Test {
    $script:code = Invoke-Lab 'bot' "curl --silent --insecure --max-time 5 --output /dev/null --write-out '%{http_code}' https://192.168.50.40/login"
    $script:code -in @('200', '302', '308')
}
if ($ok)                 { Add-Result 'DFIR-IRIS' 'OK' "answers (HTTP $code)" }
elseif ($null -eq $code) { Add-Result 'DFIR-IRIS' 'UNKNOWN' 'could not reach case-bot over SSH' }
else                     { Add-Result 'DFIR-IRIS' 'FAIL' "no good answer (HTTP '$code'). On case-bot: docker compose ps (in the IRIS folder)" }

# Discord bot (service on case-bot)
$state = $null
$ok = Wait-Until -TimeoutSec 120 -Test {
    $script:state = Invoke-Lab 'bot' 'systemctl is-active soc-bot'
    $script:state -eq 'active'
}
if ($ok)                  { Add-Result 'Discord bot' 'OK' 'soc-bot service is running' }
elseif ($null -eq $state) { Add-Result 'Discord bot' 'UNKNOWN' 'could not reach case-bot over SSH' }
else                      { Add-Result 'Discord bot' 'FAIL' "soc-bot service is '$state'. On case-bot: systemctl status soc-bot" }

# Caldera (on Kali itself; it listens only on Kali's lab address, not on 127.0.0.1)
$code = $null
$ok = Wait-Until -TimeoutSec 240 -Test {
    $script:code = Invoke-Lab 'kali' "curl --silent --max-time 5 --output /dev/null --write-out '%{http_code}' http://192.168.50.50:8888/"
    $script:code -in @('200', '302')
}
if ($ok)                 { Add-Result 'Caldera' 'OK' "answers (HTTP $code)" }
elseif ($null -eq $code) { Add-Result 'Caldera' 'UNKNOWN' 'could not reach Kali over SSH' }
elseif ($CheckOnly)      { Add-Result 'Caldera' 'FAIL' 'not running (check-only mode does not start it)' }
else                     { Add-Result 'Caldera' 'FAIL' 'no answer on port 8888. On Kali: tail ~/caldera/caldera-startup.log' }

# win-target logs reaching Splunk.
# Runs ON ai-mw: checks Splunk's certificate fingerprint first (no --insecure trust),
# then searches with the read-only account. The password never leaves ai-mw and is
# never put on a command line (curl reads it from stdin).
$LogCheckScript = @"
fp=`$(openssl s_client -connect 192.168.50.30:8089 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null)
if [ "`$fp" != '$SplunkFingerprint' ]; then echo BADCERT; exit 0; fi
if [ ! -r ~/soc-console/.env ]; then echo NOENV; exit 0; fi
. ~/soc-console/.env
printf 'user = "%s:%s"\n' "`$SPLUNK_USER" "`$SPLUNK_PASSWORD" | curl --silent --insecure --max-time 30 --config - \
  https://192.168.50.30:8089/services/search/jobs/export \
  --data-urlencode 'search=search (index=sysmon OR index=wineventlog) host=win-target earliest=-10m | stats count by index' \
  --data output_mode=csv
"@

function Get-WinTargetLogCounts {
    # Returns a hashtable like @{ sysmon = 120; wineventlog = 30 }, or a string with the problem.
    $raw = Invoke-LabScript 'ai' $LogCheckScript
    if ($null -eq $raw)      { return 'could not reach ai-mw over SSH' }
    if ($raw -eq 'BADCERT')  { return "Splunk's certificate fingerprint CHANGED - not trusting it (see docs/06)" }
    if ($raw -eq 'NOENV')    { return 'no ~/soc-console/.env on ai-mw (read-only Splunk account)' }
    if ($raw -match 'Unauthorized|Login failed') { return 'Splunk refused the read-only account (password?)' }
    $counts = @{ sysmon = 0; wineventlog = 0 }
    foreach ($line in ($raw -split "`n")) {
        $parts = $line.Trim().Trim('"') -split '"?,"?'
        if ($parts.Count -eq 2 -and $counts.ContainsKey($parts[0])) { $counts[$parts[0]] = [int]$parts[1] }
    }
    return $counts
}

$counts = $null
$ok = Wait-Until -TimeoutSec 240 -EverySec 20 -Test {
    $script:counts = Get-WinTargetLogCounts
    ($script:counts -is [hashtable]) -and $script:counts.sysmon -gt 0
}
if ($ok) {
    Add-Result 'win-target logs in Splunk' 'OK' "last 10 min: sysmon $($counts.sysmon), wineventlog $($counts.wineventlog)"
} elseif ($counts -isnot [hashtable]) {
    Add-Result 'win-target logs in Splunk' 'UNKNOWN' $counts
} else {
    # The known recurring problem: splunk-winevtlog stops while the service still says Running.
    Write-Host '  win-target: no new logs in Splunk - restarting the Splunk forwarder once (known problem)...' -ForegroundColor Yellow
    $svc = Invoke-Lab 'win' 'Restart-Service SplunkForwarder; (Get-Service SplunkForwarder).Status'
    if ($null -eq $svc) {
        Add-Result 'win-target logs in Splunk' 'FAIL' 'no new logs, and could not reach win-target over SSH to fix it'
    } else {
        $ok = Wait-Until -TimeoutSec 180 -EverySec 20 -Test {
            $script:counts = Get-WinTargetLogCounts
            ($script:counts -is [hashtable]) -and $script:counts.sysmon -gt 0
        }
        if ($ok) { Add-Result 'win-target logs in Splunk' 'OK' "FIXED by restarting the forwarder (sysmon $($counts.sysmon) in last 10 min)" }
        else     { Add-Result 'win-target logs in Splunk' 'FAIL' "still no new logs after restarting the forwarder (service: $svc)" }
    }
}

# ---------------------------------------------------------------- 3. summary
Write-Step 'Summary'
$Results | Format-Table -AutoSize | Out-String | Write-Host
$problems = @($Results | Where-Object { $_.State -ne 'OK' })
if ($problems.Count -eq 0) {
    Write-Host '   ALL SYSTEMS ONLINE   ' -ForegroundColor Black -BackgroundColor Green
} else {
    Write-Host "   NOT ONLINE: $($problems.Count) problem(s)   " -ForegroundColor White -BackgroundColor Red
    foreach ($p in $problems) { Write-Host "   - $($p.Check): $($p.Detail)" -ForegroundColor Red }
}

if (-not $NoBrowser) {
    foreach ($page in $Pages) { Start-Process $page }
}

Write-Host "`nLog of this run: $logFile"
Stop-Transcript | Out-Null
if ($problems.Count -eq 0) { exit 0 } else { exit 1 }
