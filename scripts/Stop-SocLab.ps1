<#
.SYNOPSIS
  Shuts down the Agentic Home SOC Lab (5 VMs) cleanly, one by one.

.DESCRIPTION
  1. Stops Caldera on Kali gently first.
  2. Asks each VM to shut down cleanly (like choosing "Shut down" inside it), in REVERSE start order:
     kali -> win-target -> case-bot -> ai-mw -> siem. siem goes last, so Splunk keeps receiving
     logs until the end. A clean shutdown lets Splunk, IRIS and the databases save their work.
  3. Waits until each VM is really off before the next one.
  4. Shows a summary. "ALL LAB VMs ARE OFF" appears ONLY if every VM is really off.

  It never pulls the plug on its own. Only with -Force (and after you type YES) does it hard
  power-off a VM that refused to shut down cleanly - like pulling the power cable, which can
  damage data. Windows Server 2019 (not part of the lab) is never touched.

  Keep the VM list below in step with Start-SocLab.ps1.

.PARAMETER Force
  Allow a hard power-off for a VM that does not shut down cleanly within 3 minutes.
  You are asked to type YES first.

.EXAMPLE
  .\Stop-SocLab.ps1           # clean shutdown of the whole lab
  .\Stop-SocLab.ps1 -Force    # same, but allow pulling the plug on a stuck VM
#>
[CmdletBinding()]
param(
    [switch]$Force
)

# ---------------------------------------------------------------- lab settings
# REVERSE of the start order: siem last.
$Vms = @(
    [pscustomobject]@{ Name = 'kali';       Ssh = 'kali'; Vmx = "$HOME\VMware\kali\Ubuntu 64-bit.vmx" }
    [pscustomobject]@{ Name = 'win-target'; Ssh = 'win';  Vmx = 'D:\Win10\Windows 10 x64.vmx' }
    [pscustomobject]@{ Name = 'case-bot';   Ssh = 'bot';  Vmx = 'D:\Ubuntu server\Ubuntu 64-bit.vmx' }
    [pscustomobject]@{ Name = 'ai-mw';      Ssh = 'ai';   Vmx = "$HOME\VMware\Ubuntu 64-bit.vmx" }
    [pscustomobject]@{ Name = 'siem';       Ssh = 'siem'; Vmx = 'D:\Ubuntu desktop\Ubuntu 64-bit.vmx' }
)
$VmrunPath = 'D:\Project Linux\vmrun.exe'

# ---------------------------------------------------------------- helpers
function Write-Step([string]$Text) { Write-Host "`n== $Text" -ForegroundColor Cyan }

# Run ssh with a hard time limit (same idea as in Start-SocLab.ps1). Returns output or $null.
$SshExe = (Get-Command ssh.exe -ErrorAction SilentlyContinue).Source
function Invoke-Lab([string]$SshName, [string]$Command, [int]$TimeoutSec = 30) {
    if (-not $SshExe) { return $null }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $SshExe
    $psi.Arguments = "-o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 $SshName `"$Command`""
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.StandardInput.Close()
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $null = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutSec * 1000)) { try { $p.Kill() } catch { }; return $null }
    $p.WaitForExit()
    if ($p.ExitCode -eq 255) { return $null }
    return $outTask.Result.Trim()
}

function Test-VmRunning([string]$Vmx) {
    $list = (& $VmrunPath -T ws list 2>&1 | Out-String).ToLower()
    return $list.Contains($Vmx.ToLower())
}

function Wait-Until([scriptblock]$Test, [int]$TimeoutSec, [int]$EverySec = 5) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ($true) {
        if (& $Test) { return $true }
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Seconds $EverySec
    }
}

$Results = New-Object System.Collections.Generic.List[object]
function Add-Result([string]$Vm, [string]$State, [string]$Detail) {
    $Results.Add([pscustomobject]@{ VM = $Vm; State = $State; Detail = $Detail })
    $color = @{ OFF = 'Green'; FORCED = 'Yellow'; FAIL = 'Red' }[$State]
    Write-Host ('  [{0,-6}] {1} - {2}' -f $State, $Vm, $Detail) -ForegroundColor $color
}

# ---------------------------------------------------------------- log of this run
$logDir = Join-Path $PSScriptRoot 'logs'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$logFile = Join-Path $logDir ('shutdown-{0:yyyy-MM-dd_HH-mm}.log' -f (Get-Date))
Start-Transcript -Path $logFile | Out-Null

if (-not (Test-Path -LiteralPath $VmrunPath)) {
    Write-Host "vmrun.exe not found at $VmrunPath - nothing was shut down." -ForegroundColor Red
    Stop-Transcript | Out-Null
    exit 1
}

if ($Force) {
    Write-Host "`n-Force: a VM that does not shut down cleanly within 3 minutes will be powered off HARD" -ForegroundColor Yellow
    Write-Host '(like pulling the power cable - unsaved data in that VM can be lost or damaged).' -ForegroundColor Yellow
    $answer = Read-Host 'Type YES to allow this'
    if ($answer -cne 'YES') {
        Write-Host 'Not allowed - continuing with clean shutdowns only.'
        $Force = $false
    }
}

# ---------------------------------------------------------------- 1. Caldera
Write-Step 'Stopping Caldera on Kali (gently)'
if (Test-VmRunning $Vms[0].Vmx) {
    # SIGINT = the same as pressing Ctrl+C in Caldera's window, so it can close cleanly.
    $null = Invoke-Lab 'kali' "pkill --signal INT --full 'python3? [s]erver.py'; sleep 5; pgrep --full 'python3? [s]erver.py' >/dev/null && echo STILL || echo STOPPED"
    Write-Host '  caldera: asked to stop'
} else {
    Write-Host '  kali is already off'
}

# ---------------------------------------------------------------- 2. the VMs
Write-Step 'Shutting down the lab VMs, one by one (siem last)'
foreach ($vm in $Vms) {
    if (-not (Test-VmRunning $vm.Vmx)) {
        Add-Result $vm.Name 'OFF' 'was already off'
        continue
    }

    Write-Host "  $($vm.Name): asking it to shut down cleanly..."
    $ErrorActionPreference = 'Continue'
    # 'soft' = a clean shutdown through VMware Tools inside the VM.
    $msg = (& $VmrunPath -T ws stop $vm.Vmx soft 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        Write-Host "  $($vm.Name): VMware's clean shutdown was refused ($msg)" -ForegroundColor Yellow
        if ($vm.Name -eq 'win-target') {
            # Windows: labadmin may shut it down over SSH instead.
            Write-Host '  win-target: asking Windows itself to shut down over SSH...'
            $null = Invoke-Lab 'win' 'Stop-Computer -Force'
        }
    }

    $vmx = $vm.Vmx
    if (Wait-Until -TimeoutSec 180 -Test { -not (Test-VmRunning $vmx) }) {
        Add-Result $vm.Name 'OFF' 'shut down cleanly'
    } elseif ($Force) {
        Write-Host "  $($vm.Name): still running after 3 minutes - powering off HARD (-Force)" -ForegroundColor Yellow
        & $VmrunPath -T ws stop $vm.Vmx hard 2>&1 | Out-Null
        if (Wait-Until -TimeoutSec 60 -Test { -not (Test-VmRunning $vmx) }) {
            Add-Result $vm.Name 'FORCED' 'did not shut down cleanly - powered off hard'
        } else {
            Add-Result $vm.Name 'FAIL' 'still running even after a hard power-off'
        }
    } else {
        Add-Result $vm.Name 'FAIL' 'still running after 3 minutes. Shut it down from its own window, or run Stop-SocLab.cmd -Force'
    }
}

# ---------------------------------------------------------------- 3. summary
Write-Step 'Summary'
$Results | Format-Table -AutoSize | Out-String | Write-Host
$stillOn = @($Results | Where-Object { $_.State -eq 'FAIL' })
$forced  = @($Results | Where-Object { $_.State -eq 'FORCED' })
if ($stillOn.Count -eq 0) {
    Write-Host '   ALL LAB VMs ARE OFF   ' -ForegroundColor Black -BackgroundColor Green
    if ($forced.Count -gt 0) {
        Write-Host "   Note: $($forced.Count) VM(s) had to be powered off hard - check them at the next start." -ForegroundColor Yellow
    }
} else {
    Write-Host "   NOT ALL OFF: $($stillOn.Count) VM(s) still running   " -ForegroundColor White -BackgroundColor Red
    foreach ($v in $stillOn) { Write-Host "   - $($v.VM): $($v.Detail)" -ForegroundColor Red }
}

Write-Host "`nLog of this run: $logFile"
Stop-Transcript | Out-Null
if ($stillOn.Count -eq 0) { exit 0 } else { exit 1 }
