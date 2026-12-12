# LAB ONLY - SOC Console Demo button gatekeeper. Accepts exactly: start, stop, status.
# Lives on win-target at C:\SocLab\demo-agent.ps1 (folder locked to Administrators + SYSTEM).
# The console's demo key is forced to run ONLY this script (command="..." in
# C:\ProgramData\ssh\administrators_authorized_keys, from="192.168.50.20", no-pty, no forwarding).
$task  = 'SocLab-CalderaAgent'
$agent = 'C:\CalderaAgent\splunkd.exe'
$log   = 'C:\SocLab\demo-agent.log'
$cmd   = "$env:SSH_ORIGINAL_COMMAND".Trim().ToLower()
$from  = ("$env:SSH_CLIENT" -split ' ')[0]
function Agent { Get-Process -Name splunkd -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $agent } }
switch ($cmd) {
  'status' { $s = (Get-ScheduledTask -TaskName $task).State
             $p = Agent
             $out = "task=$s agent=" + $(if ($p) { "running pid $($p.Id)" } else { 'stopped' }) }
  'start'  { Start-ScheduledTask -TaskName $task; Start-Sleep -Seconds 3
             $out = 'started: ' + $(if (Agent) { 'agent running' } else { 'agent NOT running' }) }
  'stop'   { Stop-ScheduledTask -TaskName $task
             Agent | Stop-Process -Force; Start-Sleep -Seconds 2
             $out = 'stopped: ' + $(if (Agent) { 'agent STILL running' } else { 'agent off' }) }
  default  { $out = 'refused: only start, stop, status' }
}
Add-Content -Path $log -Value ("{0} from={1} cmd='{2}' -> {3}" -f (Get-Date -Format s), $from, $cmd, $out)
Write-Output $out
if ($out -like 'refused*') { exit 1 }
