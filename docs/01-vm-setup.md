# Phase 1: VM setup

Full step-by-step runbook: build order SIEM → Windows target → AI & Middleware → Case & Bot → Kali.

## Lab network (VMware)

- VMnet8 (NAT): internet for updates. Only this card has a gateway.
- VMnet2 (host-only, `soc-lab`): `192.168.50.0/24`, no DHCP, host adapter at `192.168.50.1`.
- Laptop firewall: VMnet2 adapter set to Public network.

## Checklist

- [ ] Each VM pings the SIEM at 192.168.50.30
- [ ] Each VM pings 1.1.1.1 through NAT
- [ ] One default route per VM, via the NAT card
- [ ] No bridged adapters
- [ ] `base-clean` snapshot on all five VMs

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
