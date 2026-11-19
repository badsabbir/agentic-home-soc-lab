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
