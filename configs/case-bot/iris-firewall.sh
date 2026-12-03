#!/bin/sh
# Agentic Home SOC Lab - case-bot: who may reach IRIS (port 443)?
# Docker opens its ports past ufw, so the rules go in Docker's own list DOCKER-USER,
# which Docker checks before its own rules. Run at every Docker start (iris-firewall.service).
set -e
LAB_CARD=ens37          # the card with 192.168.50.40
LAPTOP=192.168.50.1     # the analyst's browser
AI_MW=192.168.50.20     # the triage app

iptables --flush DOCKER-USER
# --ctorigdstport: the port the visitor asked for (443), before Docker forwards it to the container
iptables --append DOCKER-USER --in-interface "$LAB_CARD" --protocol tcp -m conntrack --ctorigdstport 443 --source "$LAPTOP" --jump RETURN
iptables --append DOCKER-USER --in-interface "$LAB_CARD" --protocol tcp -m conntrack --ctorigdstport 443 --source "$AI_MW" --jump RETURN
iptables --append DOCKER-USER --in-interface "$LAB_CARD" --protocol tcp -m conntrack --ctorigdstport 443 --jump DROP
iptables --append DOCKER-USER --jump RETURN
