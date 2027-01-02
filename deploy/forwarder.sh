#!/usr/bin/env bash
# Runs one of the helpers that read the event log as a service, on a server that
# deploy/setup.sh has set up. The first run writes its settings file and stops;
# fill it in and run again. Run as root.
#   sudo bash /opt/trapman/deploy/forwarder.sh siem|federation|wazuh|blocklist
set -euo pipefail
cd "$(dirname "$0")/.."
APP=/opt/trapman ENV=/etc/trapman.env
die() { echo "Stopped: $*" >&2; exit 1; }
kind=${1:-}
case $kind in siem|federation|wazuh|blocklist) ;; *) die "say which: siem, federation, wazuh or blocklist" ;; esac
[ "$(id -u)" = 0 ] || die "run this with sudo"
[ "$PWD" = "$APP" ] || die "this is for the server, with the files in $APP"
[ -f "$ENV" ] || die "run deploy/setup.sh first"
NAME=trapman-$kind CONF=/etc/trapman-$kind.env STATE=/var/lib/trapman-$kind
events=$APP/data/events-v1/events.jsonl

# The settings of a helper that is not there yet, readable by root only.
settings() {
  local sensor
  sensor=$(sed -n 's/^TRAP_SENSOR_ID=//p' "$ENV")
  case $kind in
    siem)
      echo "TRAP_SIEM_URL="
      echo "TRAP_SIEM_TOKEN="
      echo "TRAP_SIEM_FORMAT=ecs"
      echo "TRAP_SIEM_MIN_SEVERITY="
      echo "# Addresses it may reach, such as 192.0.2.10 or 10.0.0.0/8, with spaces between."
      echo "# any: no limit, for a service whose addresses change."
      echo "TRAP_FORWARD_ALLOW=" ;;
    federation)
      echo "TRAP_FEDERATION_URL="
      echo "TRAP_FEDERATION_SECRET="
      echo "TRAP_SENSOR_ID=${sensor:-local}"
      echo "# Addresses it may reach, as 192.0.2.10 or 10.0.0.0/8. any: no limit."
      echo "TRAP_FORWARD_ALLOW=" ;;
    wazuh)
      echo "TRAP_WAZUH_MAX_MB=64" ;;
    blocklist)
      echo "TRAP_BLOCKLIST_INTERVAL_MS=60000"
      echo "TRAP_BLOCKLIST_DAYS=7"
      echo "TRAP_BLOCKLIST_MIN_ATTACKS=3"
      echo "# Your own addresses, so they are never listed."
      echo "TRAP_BLOCKLIST_ALLOW=" ;;
  esac
}
if [ ! -f "$CONF" ]; then
  (umask 077; settings > "$CONF")
  echo "Settings are in $CONF (see README-NEXT.md). Fill them in and run this again."
  exit 0
fi

value() { sed -n "s/^$1=//p" "$CONF" | tr -d "\"'"; }
net=
case $kind in
  siem) script=siem-forwarder.js
    [ -n "$(value TRAP_SIEM_URL)" ] || die "TRAP_SIEM_URL is empty in $CONF"
    fixed="TRAP_SIEM_SOURCE=$events TRAP_SIEM_STATE=$STATE/cursor" ;;
  federation) script=federation-forwarder.js
    [ -n "$(value TRAP_FEDERATION_URL)" ] && [ -n "$(value TRAP_FEDERATION_SECRET)" ] || die "fill in the URL and the secret in $CONF"
    fixed="TRAP_FEDERATION_SOURCE=$events TRAP_FEDERATION_STATE=$STATE/cursor" ;;
  wazuh) script=siem-forwarder.js
    fixed="TRAP_SIEM_FORMAT=wazuh-jsonl TRAP_SIEM_SOURCE=$events TRAP_SIEM_STATE=$STATE/cursor TRAP_WAZUH_FILE=$STATE/trapman.json"
    net="PrivateNetwork=true" ;;
  blocklist) script=blocklist.js
    fixed="TRAP_BLOCKLIST_SOURCE=$events TRAP_BLOCKLIST_OUTPUT=$STATE/blocklist.txt"
    net="PrivateNetwork=true" ;;
esac
if [ -z "$net" ]; then
  allow=$(value TRAP_FORWARD_ALLOW)
  [ -n "$allow" ] || die "TRAP_FORWARD_ALLOW is empty in $CONF"
  if [ "$allow" != any ]; then
    [[ $allow =~ ^[0-9a-fA-F:./\ ]+$ ]] || die "TRAP_FORWARD_ALLOW takes addresses, not names"
    # localhost stays open for the local name resolver.
    net=$'IPAddressDeny=any\n'"IPAddressAllow=localhost $allow"
  fi
fi

cat > "/etc/systemd/system/$NAME.service" <<UNIT
[Unit]
Description=Trapman $kind
After=network-online.target trapman.service
Wants=network-online.target

[Service]
User=trapman
WorkingDirectory=$APP
EnvironmentFile=$CONF
Environment=$fixed
ExecStart=$(command -v node) scripts/$script
Restart=always
RestartSec=5
MemoryMax=256M
StateDirectory=$NAME
# It reads the events, and nothing else of the trap's own files.
ProtectSystem=strict
InaccessiblePaths=-$APP/data/secret -$APP/data/dashboard-token -$APP/data/capture
NoNewPrivileges=true
CapabilityBoundingSet=
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
$net

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable -q "$NAME"
systemctl restart "$NAME"
sleep 3
systemctl is-active -q "$NAME" || { journalctl -u "$NAME" -n 20 --no-pager; die "$NAME does not stay up"; }
echo "Ready: $NAME is running. Its log: journalctl -u $NAME"
case $kind in
  wazuh) echo "Point the Wazuh agent at $STATE/trapman.json" ;;
  blocklist) echo "The list is $STATE/blocklist.txt" ;;
esac
