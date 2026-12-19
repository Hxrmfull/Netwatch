#!/bin/bash
set -euo pipefail

if [[ "${1:-}" == --help ]]; then
    printf '%s\n' 'Usage: capture --peer PEER_IPV4 [--port TCP_PORT]'
    exit 0
fi
[[ "$#" = 2 || "$#" = 4 ]] && [[ "$1" == --peer ]] || exit 2
if [[ "$#" = 4 && "$3" != --port ]]; then exit 2; fi
peer="$(python3 -c 'from ipaddress import IPv4Address; import sys; print(IPv4Address(sys.argv[1]))' "$2" 2>/dev/null)" ||
    { echo 'Provide a valid peer IPv4 address.' >&2; exit 2; }
port="${4:-443}"
[[ "$port" =~ ^[0-9]{1,5}$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 )) ||
    { echo 'Provide a TCP port from 1 to 65535.' >&2; exit 2; }
[[ "$(id -u)" = 0 ]] || { echo 'Run as root.' >&2; exit 1; }
[[ -x /usr/bin/tcpdump ]] || { echo 'Install the tcpdump package first.' >&2; exit 1; }

dist="$(dirname "$(realpath -- "$0")")"
unit=netwatch-packet-capture.service
program=/usr/local/lib/netwatch-packet-capture.py
systemd="/etc/systemd/system/$unit"
config=/etc/netwatch/packet-capture.env
for target in "$program" "$systemd" "$config"; do
    if [[ -e "$target" || -L "$target" ]]; then
        printf 'Capture installation already present at %s\n' "$target" >&2
        exit 1
    fi
done
rollback() {
    systemctl disable --now "$unit" || true
    rm -f -- "$program" "$systemd" "$config"
    systemctl daemon-reload || true
}
trap rollback ERR
install -D -m 0644 "$dist/netwatch_packet_capture.py" "$program"
install -D -m 0644 "$dist/$unit" "$systemd"
mkdir -p -- "$(dirname "$config")"
(umask 077; printf 'NETWATCH_CAPTURE_PEER=%s\nNETWATCH_CAPTURE_PORT=%s\n' "$peer" "$((10#$port))" > "$config")
systemctl daemon-reload
systemctl enable --now "$unit"
sleep 2
systemctl is-active --quiet "$unit"
test -s /var/lib/netwatch-packets/headers.sqlite
trap - ERR
printf 'Netwatch TCP header capture active for %s:%s\n' "$peer" "$port"
