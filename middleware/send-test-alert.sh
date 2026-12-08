#!/bin/bash
# Send a saved test alert to the triage app, without running a real attack.
# The test alerts live next to the app (NOT in /tmp, which is wiped on every reboot).
#
#   ./send-test-alert.sh              list the available test alerts
#   ./send-test-alert.sh T1087        send that one
set -e
cd "$(dirname "$0")"

available=$(ls test-alerts/*.json 2>/dev/null | xargs -n1 basename | sed 's/\.json$//' | tr '\n' ' ')
name="${1:-}"
if [ -z "$name" ]; then
    echo "Usage: $0 <alert>"
    echo "Available: $available"
    exit 1
fi

file="test-alerts/$name.json"
if [ ! -f "$file" ]; then
    echo "No such test alert: $name"
    echo "Available: $available"
    exit 1
fi

# The webhook secret is read from .env and never printed.
token=$(grep WEBHOOK_SECRET .env | cut --delimiter='=' --fields=2)
curl --silent --show-error --request POST \
     "http://192.168.50.20:8000/webhook/splunk?token=$token" \
     --header "Content-Type: application/json" --data @"$file"
echo
