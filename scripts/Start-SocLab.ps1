<#
.SYNOPSIS
  Starts the Agentic Home SOC Lab (5 VMs) and checks that everything really works.

.DESCRIPTION
  1. Starts the 5 lab VMs one by one (siem first, so no logs are lost), in the background,
     and waits until each one answers on SSH before starting the next (the laptop is short
     on memory, so starting all at once could freeze it).
     Every VMware command has a time limit: a VM that gets stuck or does not answer is
     SKIPPED, and the script moves on to the next VM. When all VMs had their turn, it goes
     back to the ones that had a problem, tries each once more, and if it still fails it
     looks for the reason (VMware window question, lock folder, vmware.log) and says it.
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

.PARAMETER NoTerminals
  Do not open the SSH terminals at the end. (Normally, when ALL SYSTEMS ONLINE, one
  Windows Terminal window opens with one tab per VM, already logged in over SSH.)

.PARAMETER Demo
  For the final demo recording (docs/09-final-demo.md): a title at the start, the local AI warmed up, and at
  READY one key press opens everything together: the SOC Console, Splunk, IRIS, Caldera, Discord and the
  SSH terminals.

.EXAMPLE
  .\Start-SocLab.ps1              # start everything, check everything
  .\Start-SocLab.ps1 -CheckOnly   # only check (safe to run any time)
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$NoBrowser,
    [switch]$NoTerminals,
    [switch]$Demo
)
if ($Demo) { $NoTerminals = $true }     # a clean screen for the recording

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
    'https://192.168.50.20:8080'   # SOC Console (HTTPS, own certificate)
)
# Demo mode: ask Ollama on ai-mw to load the model and keep it 30 minutes (no prompt = load only).
$WarmAiScript = @'
curl --silent --max-time 140 http://127.0.0.1:11434/api/generate -d '{"model":"llama3.1:8b","keep_alive":"30m"}' > /dev/null && echo WARM || echo COLD
'@

# Demo mode (final demo recording): EVERYTHING opens together after the key press (Sabbir, 2026-12-22):
# the SOC Console first, then Splunk, IRIS and Caldera, then the Discord app ("discord://").
$DemoPages = @('https://192.168.50.20:8080') + @($Pages | Where-Object { $_ -ne 'https://192.168.50.20:8080' }) + @('discord://')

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
# $script:SshProblem then says which: 'timeout' (it connected but took too long) or 'ssh'.
$script:SshProblem = ''
$SshExe = (Get-Command ssh.exe -ErrorAction SilentlyContinue).Source
function Invoke-Ssh([string]$SshName, [string]$Command, [string]$StdIn = $null, [int]$TimeoutSec = 30) {
    $script:SshProblem = ''
    if (-not $SshExe) { $script:SshProblem = 'ssh'; return $null }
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
        $script:SshProblem = 'timeout'
        return $null                                  # time ran out
    }
    $p.WaitForExit()
    if ($p.ExitCode -eq 255) { $script:SshProblem = 'ssh'; return $null }   # 255 = could not connect / log in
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
if ($Demo) {
    Clear-Host
    Write-Host ''
    Write-Host '   AGENTIC HOME SOC LAB   ' -ForegroundColor Black -BackgroundColor Cyan
    Write-Host '   5 machines: siem, ai-mw, case-bot, win-target, kali - waking up and checking every service'
}

# ---------------------------------------------------------------- 1. start the VMs
# Run vmrun with a HARD time limit, like Invoke-Ssh, so one VM that hangs can never freeze the
# whole run. (Seen 2026-12-10: siem's "start ... gui" waited forever, most likely on a question
# box in its VMware window.) Stopping vmrun does NOT stop the VM - it only stops the waiting.
function Invoke-Vmrun([string[]]$VmrunArgs, [int]$TimeoutSec) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $vmrun
    $psi.Arguments = ($VmrunArgs | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
        try { $p.Kill() } catch { }
        return [pscustomobject]@{ Code = -1; Text = ''; TimedOut = $true }
    }
    # (no second WaitForExit() here: it could wait for VMware's window to close)
    # VMware's own window can keep the output pipe open, so never wait long for the text.
    $text = ''
    if ($outTask.Wait(3000)) { $text += $outTask.Result }
    if ($errTask.Wait(1000)) { $text += $errTask.Result }
    return [pscustomobject]@{ Code = $p.ExitCode; Text = $text.Trim(); TimedOut = $false }
}

function Test-VmRunning($Vm) {
    $r = Invoke-Vmrun @('-T', 'ws', 'list') 30
    return ($r.Text.ToLower().Contains($Vm.Vmx.ToLower()))
}

# Try to switch a VM on: first in the background, then with its VMware window.
# Returns '' if VMware accepted, otherwise a plain-English reason.
function Start-LabVm($Vm) {
    $r = Invoke-Vmrun @('-T', 'ws', 'start', $Vm.Vmx, 'nogui') 90
    if (-not $r.TimedOut -and $r.Code -eq 0) { return '' }
    $why = if ($r.TimedOut) { 'got no answer within 90 s' } else { "refused ($($r.Text))" }
    Write-Host "  $($Vm.Name): background start $why - retrying with its VMware window..." -ForegroundColor Yellow
    $r = Invoke-Vmrun @('-T', 'ws', 'start', $Vm.Vmx, 'gui') 120
    if ($r.TimedOut)     { return 'start got stuck (no answer from VMware within 2 min)' }
    if ($r.Code -ne 0)   { return "VMware could not start it: $($r.Text)" }
    return ''
}

# Look for the reason a VM did not come up, and say it in plain words. Reads only; changes nothing.
function Get-VmDiagnosis($Vm, [string]$WhatHappened) {
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("what happened: $WhatHappened")
    if (-not (Test-Path -LiteralPath $Vm.Vmx)) {
        $lines.Add("its VM file is missing: $($Vm.Vmx) - is the D: drive connected?")
        return $lines
    }
    $folder = Split-Path -Parent $Vm.Vmx
    $running = Test-VmRunning $Vm
    if ($running) {
        $lines.Add('VMware says it IS switched on, but it does not answer on the network (SSH port 22).')
        $lines.Add('-> look at its VMware window: stuck while booting, a disk check, or a network problem?')
    } else {
        $lines.Add('VMware says it is NOT switched on.')
        $lines.Add('-> look at its VMware window for a question box, e.g. "Did you move or copy it?"')
        $lines.Add('   or "cannot get exclusive access" - answer it, then run the script again.')
        $locks = @(Get-ChildItem -LiteralPath $folder -Filter '*.lck' -Directory -ErrorAction SilentlyContinue)
        if ($locks.Count -gt 0) {
            $lines.Add("lock folder(s) found although it is off: $(($locks | ForEach-Object { $_.Name }) -join ', ')")
            $lines.Add('   VMware may think it is still open from an earlier start. Close VMware completely and')
            $lines.Add('   try again; if it stays, ask before deleting anything.')
        }
    }
    $log = Join-Path $folder 'vmware.log'
    if (Test-Path -LiteralPath $log) {
        $item = Get-Item -LiteralPath $log
        if ($item.LastWriteTime -gt (Get-Date).AddMinutes(-30)) {
            $hits = @(Select-String -LiteralPath $log -Pattern 'Msg_Post|msg\.[A-Za-z]+\.|\berror\b' -ErrorAction SilentlyContinue |
                      Select-Object -Last 3)
            if ($hits.Count -gt 0) {
                $lines.Add("last messages in its vmware.log ($('{0:HH:mm}' -f $item.LastWriteTime)):")
                foreach ($h in $hits) {
                    $t = $h.Line.Trim()
                    if ($t.Length -gt 160) { $t = $t.Substring(0, 160) + '...' }
                    $lines.Add("   $t")
                }
            } else {
                $lines.Add('its vmware.log was written recently but shows no error lines.')
            }
        } else {
            $lines.Add("its vmware.log was not written in the last 30 min (last: $('{0:yyyy-MM-dd HH:mm}' -f $item.LastWriteTime)), so VMware never really started it.")
        }
    }
    return $lines
}

# VMs that had a problem in round 1: name -> what happened. Filled below, used by the checks.
$VmProblems = [ordered]@{}
$VmDiagnosis = @{}

if (-not $CheckOnly) {
    Write-Step 'Starting the lab VMs, one by one (a VM that gets stuck is skipped and retried at the end)'
    $vmrun = Find-Vmrun
    if (-not $vmrun) {
        Write-Host '  vmrun.exe not found - VMs were NOT started.' -ForegroundColor Red
        Add-Result 'VMware vmrun' 'FAIL' 'vmrun.exe not found, so no VM was started. Set $VmrunPath at the top of the script.'
    } else {
        $ErrorActionPreference = 'Continue'
        # ---- round 1: every VM once; a problem never blocks the next VM
        foreach ($vm in $Vms) {
            if (-not (Test-Path -LiteralPath $vm.Vmx)) {
                Write-Host "  $($vm.Name): VM file not found: $($vm.Vmx) (is the D: drive connected?)" -ForegroundColor Red
                $VmProblems[$vm.Name] = 'VM file not found'
                continue
            }
            if (Test-VmRunning $vm) {
                Write-Host "  $($vm.Name): already running"
            } else {
                Write-Host "  $($vm.Name): starting..."
                $why = Start-LabVm $vm
                if ($why) {
                    Write-Host "  $($vm.Name): $why - skipping it for now, will come back to it" -ForegroundColor Red
                    $VmProblems[$vm.Name] = $why
                    continue
                }
            }
            Write-Host "  $($vm.Name): waiting for it to answer (up to 5 min)..."
            $ip = $vm.Ip
            if (Wait-Until -TimeoutSec 300 -Test { Test-Port $ip 22 }) {
                Write-Host "  $($vm.Name): up" -ForegroundColor Green
            } else {
                Write-Host "  $($vm.Name): did not answer within 5 minutes - will come back to it" -ForegroundColor Red
                $VmProblems[$vm.Name] = 'switched on, but did not answer within 5 minutes'
            }
        }

        # ---- round 2: go back to the VMs that had a problem
        if ($VmProblems.Count -gt 0) {
            Write-Step "Going back to the VM(s) that had a problem: $($VmProblems.Keys -join ', ')"
            foreach ($name in @($VmProblems.Keys)) {
                $vm = $Vms | Where-Object { $_.Name -eq $name }
                $ip = $vm.Ip
                if (Test-Port $ip 22) {
                    Write-Host "  $($name): it came up late - fine now" -ForegroundColor Green
                    $VmProblems.Remove($name)
                    continue
                }
                if (-not (Test-Path -LiteralPath $vm.Vmx)) { $VmDiagnosis[$name] = Get-VmDiagnosis $vm $VmProblems[$name]; continue }
                if (-not (Test-VmRunning $vm)) {
                    Write-Host "  $($name): second try..."
                    $why = Start-LabVm $vm
                    if ($why) { $VmProblems[$name] = "$($VmProblems[$name]); second try: $why" }
                }
                if (Test-VmRunning $vm) {
                    Write-Host "  $($name): waiting for it to answer (up to 3 min)..."
                    if (Wait-Until -TimeoutSec 180 -Test { Test-Port $ip 22 }) {
                        Write-Host "  $($name): up on the second try" -ForegroundColor Green
                        $VmProblems.Remove($name)
                        continue
                    }
                }
                Write-Host "  $($name): still not working. What I found:" -ForegroundColor Red
                $VmDiagnosis[$name] = Get-VmDiagnosis $vm $VmProblems[$name]
                foreach ($line in $VmDiagnosis[$name]) { Write-Host "     $line" -ForegroundColor Yellow }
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
    elseif ($VmDiagnosis.ContainsKey($vm.Name)) {
        Add-Result "VM $($vm.Name)" 'FAIL' "no answer at $($vm.Ip) - see 'What I found' above"
    }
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

# SOC Console (service on ai-mw, HTTPS; /health says only "alive", no login needed).
# --cacert: trust exactly the console's own certificate and check it properly (no --insecure).
$raw = $null
$ok = Wait-Until -TimeoutSec 120 -Test {
    $script:raw = Invoke-Lab 'ai' 'curl --silent --max-time 5 --cacert /home/sabbir/soc-console/tls/console-cert.pem https://192.168.50.20:8080/health'
    $script:raw -match '"app"\s*:\s*"ok"'
}
if ($ok)                { Add-Result 'SOC Console' 'OK' 'answers (/health ok)' }
elseif ($null -eq $raw) { Add-Result 'SOC Console' 'UNKNOWN' 'could not reach ai-mw over SSH' }
else                    { Add-Result 'SOC Console' 'FAIL' 'no answer on port 8080. On ai-mw: systemctl status soc-console' }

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

function Test-WinLogs { $script:counts = Get-WinTargetLogCounts; ($script:counts -is [hashtable]) -and $script:counts.sysmon -gt 0 }
function Get-ForwarderStatus { Invoke-Lab 'win' '(Get-Service SplunkForwarder).Status' }

# After a fresh boot the forwarder is a "delayed start" service and can take several minutes.
# Seen 2026-12-08: it hung in 'StartPending' (Windows event 7022: "did not respond on starting")
# and only reached 'Running' minutes later - so first WAIT for it, restart only if really needed.
$counts = $null
$fixNote = ''
$ok = Wait-Until -TimeoutSec 240 -EverySec 20 -Test { Test-WinLogs }

if (-not $ok -and ($counts -is [hashtable])) {
    $svc = Get-ForwarderStatus
    if ($svc -eq 'StartPending') {
        Write-Host '  win-target: forwarder is still STARTING (StartPending) - waiting for it (up to 5 min)...' -ForegroundColor Yellow
        $null = Wait-Until -TimeoutSec 300 -EverySec 20 -Test { (Get-ForwarderStatus) -ne 'StartPending' }
        $ok = Wait-Until -TimeoutSec 180 -EverySec 20 -Test { Test-WinLogs }
        if ($ok) { $fixNote = ' (forwarder was slow to start after boot)' }
    }
}

if (-not $ok -and ($counts -is [hashtable])) {
    # The known recurring problem: logs stop while the service still says Running.
    Write-Host '  win-target: no new logs in Splunk - restarting the Splunk forwarder once (known problem)...' -ForegroundColor Yellow
    $svc = Invoke-Lab 'win' 'Restart-Service SplunkForwarder -Force; (Get-Service SplunkForwarder).Status' -TimeoutSec 180
    if ($null -eq $svc -and $SshProblem -eq 'ssh') {
        Write-Host '  win-target: could not log in over SSH to restart it' -ForegroundColor Red
    } elseif ($null -eq $svc) {
        Write-Host '  win-target: the restart took longer than 3 minutes - checking the logs anyway' -ForegroundColor Yellow
    }
    $ok = Wait-Until -TimeoutSec 180 -EverySec 20 -Test { Test-WinLogs }
    if ($ok) { $fixNote = ' - FIXED by restarting the forwarder' }
    else     { $fixNote = " - still none after restarting the forwarder (service now: $(Get-ForwarderStatus))" }
}

if ($ok) {
    Add-Result 'win-target logs in Splunk' 'OK' "last 10 min: sysmon $($counts.sysmon), wineventlog $($counts.wineventlog)$fixNote"
} elseif ($counts -isnot [hashtable]) {
    Add-Result 'win-target logs in Splunk' 'UNKNOWN' $counts
} else {
    Add-Result 'win-target logs in Splunk' 'FAIL' "no new logs$fixNote. On win-target: Get-Service SplunkForwarder"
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

if ($Demo -and $problems.Count -eq 0) {
    # Final demo: load the AI model now and keep it ready for 30 minutes, so the first alarm on camera gets its
    # card in about 1 minute instead of 3-4 (2026-12-22: cold 3 min 32 s, warm 62 s). A "load only" request:
    # no prompt, the AI answers nothing.
    Write-Step 'Warming up the local AI (loads the model and keeps it ready for 30 minutes)'
    $warm = Invoke-LabScript 'ai' $WarmAiScript -TimeoutSec 150
    if ($warm -eq 'WARM') { Write-Host '  the local AI is loaded and ready' -ForegroundColor Green }
    else { Write-Host '  could not warm up the AI (the first alarm will take 3-4 minutes)' -ForegroundColor Yellow }
}
if ($Demo) {
    Write-Host ''
    Write-Host '   AGENTIC HOME SOC LAB - READY   ' -ForegroundColor Black -BackgroundColor Cyan
    # nothing opens yet: in demo mode everything opens together after the key press (below)
} elseif (-not $NoBrowser) {
    foreach ($page in $Pages) { Start-Process $page }
}

# One terminal per VM, already logged in over SSH (key, no password), plus one for the laptop.
function Open-LabTerminals {
    Write-Step 'Opening an SSH terminal for each VM'
    $repoDir = Split-Path -Path $PSScriptRoot -Parent       # the laptop tab starts in the repo folder
    $wt = Get-Command wt.exe -ErrorAction SilentlyContinue
    if ($wt) {
        # Windows Terminal: one window, one tab per VM + a 6th tab for the laptop itself.
        # ';' separates the tabs for wt; '\;' is a real ';' inside one tab's command.
        # 'exit 0' after ssh: when the connection ends (VM shut down by Stop-SocLab, or you type
        # exit), the tab ends "successfully", so Windows Terminal closes it by itself instead of
        # leaving a dead tab. The laptop tab stays open on purpose.
        $tabs = @($Vms | ForEach-Object { "new-tab --title $($_.Name) powershell.exe -NoProfile -Command ssh $($_.Ssh)\; exit 0" })
        $tabs += "new-tab --title laptop --startingDirectory `"$repoDir`" powershell.exe"
        Start-Process -FilePath $wt.Source -ArgumentList ($tabs -join ' ; ')
        Write-Host '  opened Windows Terminal: a tab for each VM + one for the laptop'
    } else {
        # No Windows Terminal: one PowerShell window per VM + one for the laptop.
        foreach ($vm in $Vms) {
            # No -NoExit: the window closes by itself when the SSH connection ends.
            Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile', '-Command', "`$Host.UI.RawUI.WindowTitle = '$($vm.Name)'; ssh $($vm.Ssh)"
        }
        Start-Process -FilePath 'powershell.exe' -WorkingDirectory $repoDir -ArgumentList '-NoExit', '-Command', "`$Host.UI.RawUI.WindowTitle = 'laptop'"
        Write-Host '  opened one PowerShell window per VM + one for the laptop'
    }
}

# Only when everything is online.
if ($problems.Count -eq 0 -and -not $NoTerminals) { Open-LabTerminals }

# Demo mode (final demo recording): the presenter opens the "control room" with one key press.
if ($Demo) {
    if ($problems.Count -eq 0) {
        Write-Host ''
        Write-Host '   Press any key to open the SOC Console, Splunk, IRIS, Caldera, Discord and the SSH terminals...' -ForegroundColor Cyan
        [void][System.Console]::ReadKey($true)
        # everything together (Sabbir's correction 2026-12-22): SOC Console, Discord, then the terminals
        if (-not $NoBrowser) {
            foreach ($page in $DemoPages) {
                try { Start-Process $page } catch { Write-Host "  could not open $page ($($_.Exception.Message))" -ForegroundColor Yellow }
            }
        }
        Open-LabTerminals
    } else {
        Write-Host ''
        Write-Host '   Not everything is online, so no terminals. Read the problems above.' -ForegroundColor Yellow
        Write-Host '   Press any key to close this window...'
        [void][System.Console]::ReadKey($true)
    }
}

Write-Host "`nLog of this run: $logFile"
Stop-Transcript | Out-Null
if ($problems.Count -eq 0) { exit 0 } else { exit 1 }
