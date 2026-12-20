# Phase 1: VM setup

Full step-by-step runbook: build order SIEM → Windows target → AI & Middleware → Case & Bot → Kali.

## Lab network (VMware)

- VMnet8 (NAT): internet for updates. Only this card has a gateway.
- VMnet2 (host-only, `soc-lab`): `192.168.50.0/24`, no DHCP, host adapter at `192.168.50.1`.
- Laptop firewall: VMnet2 adapter set to Public network.

## Checklist

- [x] Each VM pings the SIEM at 192.168.50.30 (2026-12-20: siem, ai-mw, case-bot, kali by ping; win-target proven by its forwarder sending to the SIEM every day)
- [x] Each VM pings 1.1.1.1 through NAT (2026-12-20: the four Linux VMs by ping; win-target proven by the T1105 internet download test, card #57)
- [x] One default route per VM, via the NAT card (2026-12-20: all five have exactly one, via 192.168.10.2 on the NAT card - win-target checked with Get-NetRoute)
- [x] No bridged adapters (2026-12-20: all five .vmx files have only `nat` + `custom` = VMnet2)
- [x] A clean base snapshot on all five VMs (checked 2026-12-20 with `vmrun listSnapshots`; the names differ from
      the plan's `base-clean`): siem `Zero Baseline`, ai-mw `Zero Baseline` + `After net config`,
      case-bot `Base after net config`, win-target `Zero Baseline`, kali `Zero Baseline` + `After net config`

## Notes

_Write what went wrong and how you fixed it here. Interviewers love this part._

### 2026-11-19: Phase 1 build log

| VM | Lab IP | Network tool | Result |
| --- | --- | --- | --- |
| siem | 192.168.50.30 | NetworkManager (nmcli) | OK |
| win-target | 192.168.50.10 | Windows static IP | OK |
| ai-mw | 192.168.50.20 | NetworkManager (nmcli) | OK |
| case-bot | 192.168.50.40 | netplan (Ubuntu Server) | OK |
| soc-attacker (Kali) | 192.168.50.50 | NetworkManager (nmcli) | OK |

**Problems and fixes**
- VMs got 'Destination Host Unreachable' pinging the laptop: VMnet2 had no host adapter. Fixed by ticking 'Connect a host virtual adapter' in the Virtual Network Editor.
- netplan file had no effect on siem: the VM uses NetworkManager. Set the static IP with nmcli instead.
- case-bot had no nmcli: it is Ubuntu Server, so used a separate netplan file for the lab card only.
- Kali eth0 had no connection and no internet: created a DHCP connection for eth0, made eth1 the static lab connection.
- Windows Test-Connection gave 'lack of resources': target VM (SIEM) was powered off. Plain ping gives clearer errors.
- Laptop protected from the lab with a Windows Firewall block rule on the VMnet2 adapter, verified with nc (ports 445/135 timed out).

### 2026-11-21: SSH on the Windows target

- OpenSSH Server was not installed (no `sshd` service). Installed with `Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0` in an **admin** PowerShell (a normal one fails with "requires elevation").
- `sshd` set to start automatically; firewall rule `OpenSSH-Server-In-TCP` limited to `192.168.50.0/24`.
- Default SSH shell set to PowerShell (registry `HKLM:\SOFTWARE\OpenSSH\DefaultShell`).
- Login: see the labadmin note below (shortcut `ssh win`).
- The account Windows was set up with is a Microsoft-account login with only a PIN, so SSH could not use it (`net user` failed with system error 8646). Created a local admin `labadmin` for the lab instead: `ssh labadmin@192.168.50.10`. Reason: credential-dumping tests must never touch a real personal account.
