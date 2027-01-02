#!/usr/bin/env bash
# Adds the protocol decoys to a server that deploy/setup.sh has set up. It opens
# seven TCP ports and one UDP port to whoever reaches the server, so it is a step
# of its own. The decoys run as their own user, which may answer but never start
# a connection. Run as root; it can be run again.
#   sudo bash /opt/trapman/deploy/decoys.sh [a trapman-decoys program built elsewhere]
set -euo pipefail
given=${1:-}
[ -z "$given" ] || given=$(realpath -e "$given")
cd "$(dirname "$0")/.."
APP=/opt/trapman ENV=/etc/trapman.env RULES=/etc/trapman-decoys.nft
BIN=/usr/local/bin/trapman-decoys LOGS=/var/log/trapman-decoys USR=trapman-decoys
die() { echo "Stopped: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run this with sudo"
[ "$PWD" = "$APP" ] || die "this is for the server, with the files in $APP"
[ -f "$ENV" ] || die "run deploy/setup.sh first"
domain=$(sed -n 's/^TRAP_DOMAIN=//p' "$ENV")
[ -n "$domain" ] || die "$ENV has no TRAP_DOMAIN"

echo "This opens 2222, 2525, 1143, 13306, 1502, 25432 and 26379 (TCP) and 5353 (UDP) on all"
echo "addresses of this server, unless a firewall in front of it keeps them closed."
read -rp "Type yes to go on: " sure
[ "$sure" = yes ] || die "nothing was changed"

echo "== Packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -yq nftables
[ -n "$given" ] || apt-get install -yq cargo

echo "== Program"
if [ -n "$given" ]; then
  install -m 755 "$given" "$BIN"
else
  build=$(mktemp -d)
  CARGO_TARGET_DIR=$build cargo build --release --locked --manifest-path protocol-emulators/Cargo.toml \
    || die "this system's Rust could not build the decoys. Build them on another machine of the same kind (cargo build --release in protocol-emulators) and run: sudo bash $APP/deploy/decoys.sh <the program>"
  install -m 755 "$build/release/trapman-decoys" "$BIN"
  rm -rf -- "$build"
fi

echo "== Service"
id "$USR" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$USR"
# Trapman reads what the decoys write: the folder hands its group on to each new file.
install -d -o "$USR" -g trapman -m 2750 "$LOGS"
cat > "$RULES" <<RULESET
table inet trapman_decoys
delete table inet trapman_decoys
table inet trapman_decoys {
  chain out {
    type filter hook output priority 0; policy accept;
    meta skuid "$USR" ct state new drop
  }
}
RULESET
cat > /etc/systemd/system/trapman-decoys.service <<UNIT
[Unit]
Description=Trapman protocol decoys
After=network.target nftables.service

[Service]
User=$USR
Environment=DECOY_BIND=0.0.0.0
Environment=DECOY_HOSTNAME=mail.$domain
Environment=DECOY_LOG=$LOGS/decoys.jsonl
# The rule that keeps the decoys from starting connections is there before they are.
ExecStartPre=+$(command -v nft) -f $RULES
ExecStart=$BIN
Restart=always
RestartSec=3
MemoryMax=96M
TasksMax=128
UMask=0027
RestrictAddressFamilies=AF_INET AF_INET6
NoNewPrivileges=true
CapabilityBoundingSet=
ProtectSystem=strict
ReadWritePaths=$LOGS
InaccessiblePaths=-$APP/data
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable -q trapman-decoys
systemctl restart trapman-decoys
grep -q '^TRAP_DECOY_LOG=' "$ENV" || echo "TRAP_DECOY_LOG=$LOGS/decoys.jsonl" >> "$ENV"
systemctl restart trapman

echo "== Check"
ok=
for _ in $(seq 20); do
  if grep -q NOAUTH <<<"$(timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/26379 && printf "PING\r\nQUIT\r\n" >&3 && cat <&3' 2>/dev/null)"; then ok=1; break; fi
  sleep 1
done
[ -n "$ok" ] || { journalctl -u trapman-decoys -n 20 --no-pager; die "the decoys do not answer"; }
if runuser -u "$USR" -- timeout 5 bash -c 'exec 3<>/dev/tcp/deb.debian.org/80' 2>/dev/null; then
  systemctl disable --now trapman-decoys
  die "the decoys could open a connection, so they are switched off again"
fi
echo "Ready: the decoys answer, and cannot connect anywhere. Off again with:"
echo "  sudo systemctl disable --now trapman-decoys"
