#!/usr/bin/env python3
"""Install and monitor Telegram WEB proxies."""

import argparse
import fcntl
import grp
import json
import os
from pathlib import Path
import runpy
import re
import stat
import subprocess
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from vpnbot.netwatch_history import read_report
from vpnbot.netwatch_proxy import probe, validate
from vpnbot.config import webproxy_link
from deploy.netwatch_proxy_setup import install as install_proxy
from deploy.netwatch_proxy_bootstrap import bootstrap, preflight
from deploy.netwatch_proxy_lifecycle import receipt_for, remove, upgrade

CONTROL = Path("/usr/local/lib/netwatch-proxy")
CONTROL_SOCKET = "netwatch-proxy-keys.socket"
CONTROL_SOCKET_PATH = "/run/netwatch-proxy/keys.sock"
CONTROL_UNIT = Path("/etc/systemd/system") / CONTROL_SOCKET
CONTROL_SERVICE = CONTROL_UNIT.with_name("netwatch-proxy-keys@.service")


def helpers():
    return SimpleNamespace(**runpy.run_path(str(ROOT / "deploy/netwatch-setup.py")))


def credentials(relay, profiles, name):
    conf = json.loads(relay.read_bytes())
    entries = json.loads(profiles.read_bytes())["profiles"]
    profile, = (entry for entry in entries if entry["name"] == name)
    if profile.get("carrier_mode", "https") not in {"https", "https-lanes"}:
        raise ValueError("the monitor supports HTTPS carriers")
    result = {"host": conf["public_hostname"], "path": conf.get("base_path", "").strip("/"),
              "secret": profile["secret"]}
    validate(result)
    return result


def adopt(args):
    setup = helpers()
    if not setup.NW_UNIT.is_file() or not setup.NW_CONFIG.is_file() or not setup.active("netwatch.service"):
        raise ValueError("start the existing Netwatch service first")
    data = credentials(args.relay_config, args.profiles, args.profile)
    result = probe(data)
    print(json.dumps(result), flush=True)
    if not result["ok"]:
        raise ValueError("the end-to-end probe failed before installation")
    secret = setup.NW_CREDENTIALS / "telegram_proxy"
    drop_in = setup.NW_DROP_IN.with_name("85-netwatch-telegram-proxy.conf")
    modules = [setup.NW_LIB / name for name in ("mtproto.py", "netwatch_proxy.py")]
    try:
        with setup.restore_on_error((secret, drop_in, setup.NW_BIN, *modules)):
            for path in modules:
                setup.write(path, (ROOT / "vpnbot" / path.name).read_bytes(), 0o644)
            setup.write(setup.NW_BIN, (ROOT / "deploy/netwatch.py").read_bytes(), 0o755)
            setup.write(secret, json.dumps(data).encode())
            setup.write(drop_in, (f"[Service]\nEnvironment=NETWATCH_TELEGRAM_PROXY=1\n"
                                  f"LoadCredential=telegram_proxy:{secret}\n").encode(), 0o644)
            setup.restart("netwatch.service")
    except BaseException:
        setup.restart("netwatch.service")
        raise


def install_control(args):
    setup = helpers()
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", args.group):
        raise ValueError("invalid socket group")
    grp.getgrnam(args.group)
    if not all(Path(path).is_file() for path in ("/root/tproxy/slots.key", "/root/tproxy/legacy.secret",
                                                "/etc/tproxy-server/slots.json")):
        raise ValueError("initialize managed proxy slots first")
    files = ("deploy/netwatch-proxy-control.py", "deploy/tproxy-slots.py", "deploy/netwatch-setup.py")
    files += tuple(str(path.relative_to(ROOT)) for path in (ROOT / "vpnbot").glob("*.py"))
    with setup.restore_on_error((CONTROL_UNIT, CONTROL_SERVICE, *(CONTROL / name for name in files))):
        for name in files:
            setup.write(CONTROL / name, (ROOT / name).read_bytes(), 0o644)
        setup.write(CONTROL_UNIT, ("[Unit]\nDescription=Netwatch key management socket\n[Socket]\n"
                                   f"ListenStream={CONTROL_SOCKET_PATH}\nAccept=yes\n"
                                   f"SocketGroup={args.group}\nSocketMode=0660\n"
                                   "RemoveOnStop=yes\nMaxConnections=4\n"
                                   "[Install]\nWantedBy=sockets.target\n").encode(), 0o644)
        setup.write(CONTROL_SERVICE, ("[Unit]\nDescription=Netwatch key management request\n"
                                      "[Service]\nType=exec\nStandardInput=socket\nStandardOutput=socket\n"
                                      "StandardError=journal\nEnvironment=PYTHONDONTWRITEBYTECODE=1\n"
                                      "UMask=0077\nNoNewPrivileges=yes\nProtectHome=read-only\n"
                                      "RuntimeMaxSec=90\n"
                                      f"ExecStart=/usr/bin/python3 {CONTROL}/deploy/netwatch-proxy-control.py\n").encode(),
                    0o644)
        setup.restart(CONTROL_SOCKET)
        setup.command("systemctl", "enable", CONTROL_SOCKET)


def register(args):
    setup = helpers()
    if not setup.CONFIG.is_file() or not (setup.BOT / "vpnbot/proxy_keys.py").exists():
        raise ValueError("install or upgrade VPNBot with this installer first")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}", args.node):
        raise ValueError("invalid node name")
    if not args.socket and not args.ha_peer and not args.server:
        raise ValueError("supply a control socket, an HA peer or a public proxy endpoint")
    raw = json.loads(setup.CONFIG.read_bytes())
    if args.socket:
        if not re.fullmatch(r"/run/netwatch-proxy(?:-client)?/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,61}\.sock", args.socket):
            raise ValueError("invalid socket path")
        if not stat.S_ISSOCK(Path(args.socket).stat().st_mode):
            raise ValueError("key control socket is unavailable")
        sockets = raw.setdefault("proxy_control", {})
        if len(sockets) >= 8 and args.node not in sockets:
            raise ValueError("VPNBot accepts up to eight control nodes")
        sockets[args.node] = args.socket
    elif args.ha_peer:
        sockets = raw.setdefault("proxy_control", {})
        other = {name: path for name, path in sockets.items() if name != args.node}
        if not (raw.get("ha") or {}).get("enabled") or CONTROL_SOCKET_PATH not in other.values():
            raise ValueError("configure VPNBot HA and register the local key control socket first")
        if len(other) >= 8 or "ha-peer" in other.values():
            raise ValueError("VPNBot accepts one HA proxy peer and up to eight control nodes")
        sockets[args.node] = "ha-peer"
    drop_in = setup.BOT_DROP_INS / f"88-netwatch-proxy-{args.node}.conf"
    files = {}
    loads = []
    if args.server:
        manager = SimpleNamespace(**runpy.run_path(str(ROOT / "deploy/tproxy-slots.py")))
        if args.import_keys:
            import getpass
            if not sys.stdin.isatty():
                raise ValueError("import proxy keys in an interactive terminal")
            key = getpass.getpass("Slot master key: ").strip().lower()
            legacy = getpass.getpass("Shared proxy secret: ").strip().lower()
            if not manager.HEX64.fullmatch(key) or not manager.HEX32.fullmatch(legacy):
                raise ValueError("invalid master key or proxy secret")
            if not 1 <= args.slot_count <= manager.MAX_SLOTS:
                raise ValueError("invalid slot count")
            slot_state = {"count": args.slot_count}
        else:
            key = manager.load_key()
            slot_state = manager.load_state()
            legacy = Path(manager.P["legacy"]).read_text(encoding="utf-8").strip()
        validate({"host": args.server, "path": args.base_path, "secret": legacy})
        if not args.base_path:
            raise ValueError("supply the public proxy base path")
        slug_name, secret_name = (f"netwatch_proxy_{kind}_{args.node}" for kind in ("path", "secret"))
        proxies = raw.setdefault("proxies", [])
        if not any(item.get("server") == args.server and item.get("slug_secret") == slug_name for item in proxies):
            proxies.append({"title": args.title or args.node, "server": args.server, "slug_secret": slug_name,
                            "secret_name": secret_name})
        for name, value in ((slug_name, args.base_path), (secret_name, legacy)):
            path = setup.bot_secret(name)
            files[path] = value.encode()
            loads.append(f"LoadCredential={name}:{path}")
        slots = setup.bot_secret("proxy_slots")
        current = json.loads(manager.build_bot_slots(key, slot_state))
        if slots.exists():
            saved = json.loads(slots.read_bytes())
            expected = {str(n): manager.slot_secret(key, n) for n in range(1, slot_state["count"] + 1)}
            if any(expected.get(slot) != value for slot, value in saved.items()):
                raise ValueError("this proxy does not use the VPNBot slot pool")
        else:
            files[slots] = json.dumps(current).encode()
            loads.append(f"LoadCredential=proxy_slots:{slots}")
        # A second registration can add a socket to a node without changing its credentials.
        if drop_in.exists():
            loads += [line for line in drop_in.read_text(encoding="utf-8").splitlines()
                      if line.startswith("LoadCredential=") and line not in loads]
        files[drop_in] = ("[Service]\n" + "\n".join(loads) + "\n").encode()
    try:
        with setup.restore_on_error((setup.CONFIG, *files)):
            for path, content in files.items():
                setup.write(path, content, 0o644 if path == drop_in else 0o600)
            setup.write_config(raw)
            setup.restart("vpnbot.service")
    except BaseException:
        setup.restart("vpnbot.service")
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("adopt", "probe", "link"):
        command = actions.add_parser(action)
        command.add_argument("--relay-config", default="/etc/tproxy-server/config.json", type=Path)
        command.add_argument("--profiles", default="/etc/tproxy-server/profiles.json", type=Path)
        command.add_argument("--profile", default="default")
    actions.add_parser("status")
    quick = actions.add_parser("bootstrap", help="install a standalone proxy, nginx and HTTPS")
    quick.add_argument("--domain", required=True, help="public DNS name pointing at this server")
    quick.add_argument("--check", action="store_true", help="run read-only local preflight checks")
    update = actions.add_parser("upgrade", help="update a Netwatch-managed proxy")
    update.add_argument("--rebuild", action="store_true", help="reinstall even if the pinned revisions match")
    removal = actions.add_parser("remove", help="remove a Netwatch-managed proxy and keep a private backup")
    removal.add_argument("--domain", required=True, help="confirm the domain of the installed proxy")
    control = actions.add_parser("enable-key-control")
    control.add_argument("--group", default="vpnbot")
    registration = actions.add_parser("register")
    registration.add_argument("--node", required=True)
    transport = registration.add_mutually_exclusive_group()
    transport.add_argument("--socket")
    transport.add_argument("--ha-peer", action="store_true", help="use the configured VPNBot HA peer")
    registration.add_argument("--server")
    registration.add_argument("--base-path", default="")
    registration.add_argument("--title")
    registration.add_argument("--import-keys", action="store_true")
    registration.add_argument("--slot-count", type=int, default=15)
    fresh = actions.add_parser("setup")
    fresh.add_argument("--server", required=True)
    fresh.add_argument("--base-path", required=True)
    fresh.add_argument("--nginx-include", required=True, type=Path)
    fresh.add_argument("--site-port", type=int, default=3000)
    fresh.add_argument("--relay-port", type=int, default=8080)
    fresh.add_argument("--admin-port", type=int, default=8081)
    fresh.add_argument("--relay-binary", required=True, type=Path)
    fresh.add_argument("--relay-sha256", required=True)
    fresh.add_argument("--mtproxy-binary", type=Path)
    fresh.add_argument("--mtproxy-sha256")
    fresh.add_argument("--forward-port", type=int)
    fresh.add_argument("--slot-count", type=int, default=15)
    fresh.add_argument("--import-keys", action="store_true")
    args = parser.parse_args()
    try:
        if args.action == "bootstrap" and args.check:
            preflight(args.domain, helpers(), report=True)
        elif args.action == "status":
            report = read_report("/run/netwatch/report.json") or {}
            sample = report.get("telegram_proxy")
            if sample is None:
                raise ValueError("no proxy sample in the local Netwatch report")
            print(json.dumps(sample))
        elif args.action == "probe":
            result = probe(credentials(args.relay_config, args.profiles, args.profile))
            print(json.dumps(result))
            return 0 if result["ok"] else 1
        else:
            if os.geteuid() != 0:
                raise ValueError("run this action as root")
            with open("/run/netwatch-setup.lock", "a", encoding="utf-8") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if args.action == "adopt":
                    adopt(args)
                elif args.action == "enable-key-control":
                    install_control(args)
                elif args.action == "register":
                    register(args)
                elif args.action == "link":
                    profile = credentials(args.relay_config, args.profiles, args.profile)
                    print(webproxy_link(profile["host"], profile["path"], profile["secret"]))
                elif args.action == "bootstrap":
                    manager = SimpleNamespace(**runpy.run_path(str(ROOT / "deploy/tproxy-slots.py")))
                    setup = helpers()
                    bootstrap(args.domain, setup, manager, adopt,
                              lambda domain, cert_name, renewal: receipt_for(domain, setup, cert_name, renewal))
                    if sys.stdout.isatty():
                        profile = credentials(Path("/etc/tproxy-server/config.json"),
                                              Path("/etc/tproxy-server/profiles.json"), "default")
                        print(webproxy_link(profile["host"], profile["path"], profile["secret"]))
                    else:
                        print("Retrieve the Telegram URL with: sudo bash install-vpn-stack.sh proxy link")
                elif args.action == "upgrade":
                    upgrade(helpers(), rebuild=args.rebuild)
                elif args.action == "remove":
                    remove(helpers(), domain=args.domain)
                elif args.action == "setup":
                    manager = SimpleNamespace(**runpy.run_path(str(ROOT / "deploy/tproxy-slots.py")))
                    install_proxy(args, helpers(), manager, adopt)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Netwatch proxy: {error}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
