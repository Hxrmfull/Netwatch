#!/usr/bin/env python3
"""Build a self-contained Netwatch and VPNBot installer for a GitHub Release."""

import argparse
import base64
import gzip
import hashlib
import io
from pathlib import Path
import tarfile


ROOT = Path(__file__).resolve().parents[1]
FILES = (
    "deploy/netwatch-install.sh",
    "deploy/netwatch-backup.sh",
    "deploy/netwatch-setup.py",
    "deploy/netwatch_pair.py",
    "deploy/netwatch_pair_tasks.py",
    "deploy/netwatch.py",
    "deploy/netwatch-proxy.py",
    "deploy/netwatch-proxy-control.py",
    "deploy/netwatch_proxy_bootstrap.py",
    "deploy/netwatch_proxy_lifecycle.py",
    "deploy/netwatch_proxy_setup.py",
    "deploy/tproxy-slots.py",
    "deploy/netwatch.service",
    "deploy/netwatch_packet_capture.py",
    "deploy/netwatch-packet-capture.service",
    "deploy/netwatch-capture-install.sh",
    "deploy/vpnbot-generic.service",
    "vpnbot/__init__.py",
    "vpnbot/__main__.py",
    "vpnbot/agentrx.py",
    "vpnbot/bot.py",
    "vpnbot/config.py",
    "vpnbot/deliver.py",
    "vpnbot/demo.py",
    "vpnbot/ha.py",
    "vpnbot/monitor.py",
    "vpnbot/mtproto.py",
    "vpnbot/netwatch_history.py",
    "vpnbot/netwatch_panel.py",
    "vpnbot/netwatch_proxy.py",
    "vpnbot/netwatch_receiver.py",
    "vpnbot/netwatch_view.py",
    "vpnbot/netwatch_wire.py",
    "vpnbot/proxy_keys.py",
    "vpnbot/panel.py",
    "vpnbot/rich.py",
    "vpnbot/screens.py",
    "vpnbot/store.py",
    "vpnbot/texts.py",
    "vpnbot/tg.py",
    "vpnbot/util.py",
    "vpnbot/views.py",
    "vpnbot/widgets/__init__.py",
)


def build():
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w") as archive:
            for name in FILES:
                # Windows worktrees can use CRLF, including for files with a shebang.
                data = (ROOT / name).read_bytes().replace(b"\r\n", b"\n")
                info = tarfile.TarInfo(name)
                info.mode = 0o644
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))

    payload = buffer.getvalue()
    digest = hashlib.sha256(payload).hexdigest()
    encoded = base64.encodebytes(payload).decode("ascii")
    return f"""#!/bin/bash
# Netwatch installer. Download from the project's published GitHub Release.
set -euo pipefail
umask 077
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

base64 -d > "$work/netwatch.tar.gz" <<'NETWATCH_PACKAGE'
{encoded}NETWATCH_PACKAGE
printf '%s  %s\\n' '{digest}' "$work/netwatch.tar.gz" | sha256sum --status -c
tar -xzf "$work/netwatch.tar.gz" -C "$work"
case "${{1:-}}" in
    install) shift; bash "$work/deploy/netwatch-install.sh" "$@" ;;
    proxy) shift; /usr/bin/python3 "$work/deploy/netwatch-proxy.py" "$@" ;;
    capture) shift; bash "$work/deploy/netwatch-capture-install.sh" "$@" ;;
    pair)
        NETWATCH_INSTALLER_PATH="$(realpath -- "$0")" /usr/bin/python3 "$work/deploy/netwatch-setup.py" "$@" ;;
    bot|upgrade-bot|register|revoke|node|_pair-worker|--help|-h|"")
        /usr/bin/python3 "$work/deploy/netwatch-setup.py" "$@" ;;
    --*) bash "$work/deploy/netwatch-install.sh" "$@" ;;
    *) printf '%s\\n' 'Unknown command. Run with --help.' >&2; exit 2 ;;
esac
""".encode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    asset = build()
    with args.output.open("xb") as file:
        file.write(asset)
    print(f"{hashlib.sha256(asset).hexdigest()}  {args.output.name}")


if __name__ == "__main__":
    main()
