#!/bin/bash
# Install Netwatch from an unpacked release.
set -euo pipefail
DIST="$(cd "$(dirname "$0")" && pwd)"

usage() {
  printf '%s\n' "Usage: $0 --node NAME --peer HOST --ports PORT[,PORT...] [--families 4|6|4,6] [--refs HOST:PORT,...] [--activate]"
}

node=''
peer=''
ports=''
families=4,6
refs=''
activate=false
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --activate) activate=true; shift ;;
    --node|--peer|--ports|--families|--refs)
      [ "$#" -ge 2 ] || { usage >&2; exit 2; }
      field="${1#--}"
      printf -v "$field" '%s' "$2"
      shift 2
      ;;
    *) usage >&2; exit 2 ;;
  esac
done

[[ "$node" =~ ^[[:alnum:].:%_][[:alnum:].:%_-]*$ && "$peer" =~ ^[[:alnum:].:%_][[:alnum:].:%_-]*$ &&
   "$ports" =~ ^[0-9]+(,[0-9]+)*$ && "$families" =~ ^(4|6|4,6)$ &&
   "$refs" =~ ^[][[:alnum:].:%_,+-]*$ ]] || { usage >&2; exit 2; }
args=(--node "$node" --peer "$peer" --ports "$ports" --families "$families" "--refs=$refs")

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
/usr/bin/python3 "$DIST/netwatch.py" --check-config "${args[@]}"
PKG="$DIST/../vpnbot"
for f in __init__.py config.py panel.py netwatch_panel.py netwatch_history.py netwatch_wire.py mtproto.py netwatch_proxy.py; do
  test -r "$PKG/$f" || { echo "missing $PKG/$f" >&2; exit 1; }
done
install -d -m 755 /usr/local/lib/netwatch/vpnbot
for f in __init__.py config.py panel.py netwatch_panel.py netwatch_history.py netwatch_wire.py mtproto.py netwatch_proxy.py; do
  install -m 644 "$PKG/$f" "/usr/local/lib/netwatch/vpnbot/$f"
done
install -m 755 "$DIST/netwatch.py" /usr/local/sbin/netwatch
if [ ! -e /etc/default/netwatch ]; then
  (umask 077; printf 'NETWATCH_ARGS="%s"\n' "${args[*]}" > /etc/default/netwatch)
else
  printf '%s\n' 'Keeping existing /etc/default/netwatch.'
fi
install -m 644 "$DIST/netwatch.service" /etc/systemd/system/
if "$activate"; then
  systemctl daemon-reload
  systemctl enable netwatch.service
  systemctl restart netwatch.service
  systemctl --no-pager -n 5 status netwatch.service
fi
