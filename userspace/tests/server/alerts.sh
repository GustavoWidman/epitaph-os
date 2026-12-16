# The Alertmanager keeps an alert it is sent.
PATH=$PATH:/run/current-system/sw/bin
address=http://127.0.0.1:9093/api/v2/alerts
curl -sSf -H 'Content-Type: application/json' "$address" \
    -d '[{"labels": {"alertname": "Tested", "severity": "none"}}]' || exit 1
said=$(curl -sSf "$address")
echo "$said"
[ "$(echo "$said" | jq -r '.[].labels.alertname')" = Tested ]
