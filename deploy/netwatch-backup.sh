#!/bin/bash
# Keep the Netwatch executable, configuration and unit recoverable independently of its data.
set -euo pipefail

operation="${1:-}"
destination="${2:-}"
root="${3:-/}"
[ "$#" -le 3 ] || exit 2
if [ "$root" = / ]; then
  [ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
else
  root="$(realpath -e -- "$root")"
  marker="$root/.netwatch-rollout-sandbox"
  [ "$root" != / ] && [ -f "$marker" ] && [ ! -L "$marker" ] || {
    echo "expected an isolated Netwatch rehearsal directory" >&2
    exit 2
  }
fi

files=(
  usr/local/sbin/netwatch
  etc/default/netwatch
  etc/systemd/system/netwatch.service
  etc/systemd/system/netwatch.service.d/90-vpnbot-netwatch.conf
  etc/systemd/system/netwatch.service.d/90-vpnbot-netwatch.env
  usr/local/lib/netwatch/vpnbot/__init__.py
  usr/local/lib/netwatch/vpnbot/config.py
  usr/local/lib/netwatch/vpnbot/panel.py
  usr/local/lib/netwatch/vpnbot/netwatch_panel.py
  usr/local/lib/netwatch/vpnbot/netwatch_history.py
  usr/local/lib/netwatch/vpnbot/netwatch_wire.py
  usr/local/lib/netwatch/vpnbot/mtproto.py
  usr/local/lib/netwatch/vpnbot/netwatch_proxy.py
  etc/systemd/system/netwatch.service.d/85-netwatch-telegram-proxy.conf
  etc/netwatch/credentials/telegram_proxy
)
tree=etc/systemd/system/netwatch.service.d

case "$operation" in
  backup)
    [ -z "$destination" ] || { echo "use an empty second argument for backup" >&2; exit 2; }
    umask 077
    parent="${root%/}/var/backups/netwatch"
    install -d -m 700 -- "$parent"
    destination="$(mktemp -d -- "$parent/$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")"
    mkdir -- "$destination/files"
    (
      cd "$root"
      for file in "${files[@]}" "$tree"; do
        if [ "$file" = "$tree" ] && [ -d "$tree" ] && [ ! -L "$tree" ]; then
          cp -a --parents -- "$tree" "$destination/files"
        elif [ -f "$file" ] || [ -L "$file" ]; then
          cp -a --parents -- "$file" "$destination/files"
        fi
      done
    )
    if [ "$root" = / ]; then
      systemctl show netwatch.service -p ActiveState -p UnitFileState -p FragmentPath -p DropInPaths \
        > "$destination/unit-state"
    fi
    printf '%s\n' 'netwatch-backup-v1' > "$destination/format"
    printf '%s\n' "$destination"
    ;;
  restore)
    [ -n "$destination" ] && [ -d "$destination/files" ] && [ -f "$destination/format" ] &&
      [ "$(cat -- "$destination/format")" = netwatch-backup-v1 ] || {
        echo "invalid or incomplete Netwatch backup" >&2
        exit 2
      }
    destination="$(realpath -e -- "$destination")"
    [[ "$destination" = "${root%/}/var/backups/netwatch/"* ]] || {
      echo "backup is outside the Netwatch backup directory" >&2
      exit 2
    }
    if [ "$root" = / ]; then
      [ "$(stat -c '%u %a' -- "$destination")" = '0 700' ] || {
        echo "backup must be root-owned and private" >&2
        exit 2
      }
    fi
    for file in "${files[@]}"; do
      current="${root%/}/$file"
      saved="$destination/files/$file"
      if [ -f "$saved" ] || [ -L "$saved" ]; then
        mkdir -p -- "$(dirname -- "$current")"
        cp -aT --remove-destination -- "$saved" "$current"
      elif [ -f "$current" ] || [ -L "$current" ]; then
        rm -f -- "$current"
      fi
    done
    if [ -d "$destination/files/$tree" ]; then
      install -d -- "${root%/}/$tree"
      cp -a -- "$destination/files/$tree/." "${root%/}/$tree/"
    fi
    printf '%s\n' 'Netwatch files restored. Service state and diagnostic data left intact.'
    ;;
  *)
    echo "usage: $0 backup [empty sandbox-root] | restore BACKUP [sandbox-root]" >&2
    exit 2
    ;;
esac
