#!/usr/bin/env python3
"""Install VPNBot or pair a Netwatch node without exposing panel credentials."""

import argparse
from contextlib import contextmanager
import fcntl
import getpass
import grp
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from vpnbot.config import ConfigError, PanelConfig
from vpnbot.netwatch_panel import PanelInventory
from vpnbot.netwatch_wire import NODE, UPLOAD_TOKEN, is_loopback, private_url
from vpnbot.panel import Panel, PanelError
from vpnbot.tg import Telegram, TelegramError


BOT = Path("/opt/vpnbot")
CONFIG = Path("/etc/vpnbot/config.json")
BOT_UNIT = Path("/etc/systemd/system/vpnbot.service")
BOT_DROP_INS = BOT_UNIT.with_name("vpnbot.service.d")
NW_CONFIG = Path("/etc/default/netwatch")
NW_UNIT = Path("/etc/systemd/system/netwatch.service")
NW_BIN = Path("/usr/local/sbin/netwatch")
NW_LIB = Path("/usr/local/lib/netwatch/vpnbot")
NW_CREDENTIALS = Path("/etc/netwatch/credentials")
NW_DROP_IN = Path("/etc/systemd/system/netwatch.service.d/80-netwatch-pairing.conf")


def command(*args):
    subprocess.run(args, check=True, timeout=90)


def write(path, data, mode=0o600, uid=0, gid=0):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(data)
            os.fchmod(file.fileno(), mode)
            os.fchown(file.fileno(), uid, gid)
            file.flush()
            os.fsync(file.fileno())
            file.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


@contextmanager
def restore_on_error(paths):
    saved = {}
    for path in paths:
        if path.is_symlink():
            raise ValueError(f"refusing to replace symbolic link: {path}")
        if path.exists():
            st = path.stat()
            saved[path] = (path.read_bytes(), st.st_mode & 0o777, st.st_uid, st.st_gid)
        else:
            saved[path] = None
    try:
        yield
    except BaseException:
        for path, before in saved.items():
            if before is None:
                path.unlink(missing_ok=True)
            else:
                write(path, *before)
        raise


def active(unit):
    return subprocess.run(("systemctl", "is-active", "--quiet", unit), timeout=12).returncode == 0


def restart(unit):
    command("systemctl", "daemon-reload")
    command("systemctl", "restart", unit)
    time.sleep(2)
    command("systemctl", "is-active", "--quiet", unit)


def hidden(prompt, *, default=None):
    value = getpass.getpass(prompt).strip() or default
    if not value or any(not 33 <= ord(c) <= 126 for c in value):
        raise ValueError("empty or invalid credential")
    return value


def bot_secret(name):
    return CONFIG.parent / "secrets" / name


def bot_group():
    return grp.getgrnam("vpnbot").gr_gid


def write_config(raw):
    write(CONFIG, (json.dumps(raw, ensure_ascii=False, indent=2) + "\n").encode(), 0o640,
          gid=bot_group())


def copy_bot():
    if not BOT.exists():
        BOT.mkdir(parents=True)
        BOT.chmod(0o755)
    code = BOT / "vpnbot"
    # Keep the prior tree outside the import path for recovery.
    with tempfile.TemporaryDirectory(prefix=".staging-", dir=BOT) as directory:
        staging = Path(directory) / "vpnbot"
        ignore = shutil.ignore_patterns("__pycache__", "*.pyc")
        if code.exists():
            shutil.copytree(code, staging, ignore=ignore)
        shutil.copytree(ROOT / "vpnbot", staging, dirs_exist_ok=True, ignore=ignore)
        for file in staging.rglob("*.py"):
            file.chmod(0o644)
        for path in (staging, *[p for p in staging.rglob("*") if p.is_dir()]):
            path.chmod(0o755)
        previous = None
        if code.exists():
            archive = Path(tempfile.mkdtemp(prefix=".backup-", dir=BOT))
            previous = archive / "vpnbot"
            code.rename(previous)
        try:
            staging.rename(code)
        except BaseException:
            if previous:
                previous.rename(code)
            raise
    return previous


def restore_code(previous):
    code = BOT / "vpnbot"
    if code.exists():
        shutil.rmtree(code)
    if previous:
        previous.rename(code)


def install_bot(args):
    upgrade = args.action == "upgrade-bot"
    if upgrade != CONFIG.is_file() or upgrade != BOT_UNIT.is_file():
        raise ValueError("use bot for a new VPNBot, upgrade-bot for an installed VPNBot")
    if upgrade and not (BOT / "vpnbot").is_dir():
        raise ValueError("unrecognized VPNBot code location")
    was_active = active("vpnbot.service")
    if not upgrade:
        if args.admin_id < 1:
            raise ValueError("provide a numeric Telegram administrator ID")
        token = hidden("Telegram bot token: ")
        Telegram(token).get_me()
        try:
            pwd.getpwnam("vpnbot")
        except KeyError:
            command("useradd", "--system", "--user-group", "--home-dir", "/nonexistent",
                    "--shell", "/usr/sbin/nologin", "vpnbot")
        CONFIG.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
        os.chown(CONFIG.parent, 0, bot_group())
        CONFIG.parent.chmod(0o750)
        bot_secret("bot_token").parent.mkdir(mode=0o700, exist_ok=True)
    previous = copy_bot()
    touched = () if upgrade else (CONFIG, BOT_UNIT, bot_secret("bot_token"))
    try:
        with restore_on_error(touched):
            if not upgrade:
                write(bot_secret("bot_token"), token.encode())
                write_config({"admin_ids": [args.admin_id], "panels": {}, "allow_empty_panels": True,
                              "credentials_dir": str(bot_secret("bot_token").parent)})
                write(BOT_UNIT, (ROOT / "deploy/vpnbot-generic.service").read_bytes(), 0o644)
            if was_active or not upgrade:
                restart("vpnbot.service")
            if not upgrade:
                command("systemctl", "enable", "vpnbot.service")
    except BaseException:
        restore_code(previous)
        if not upgrade:
            subprocess.run(("systemctl", "disable", "--now", "vpnbot.service"), check=False)
        if was_active:
            restart("vpnbot.service")
        else:
            command("systemctl", "daemon-reload")
        raise
    if previous:
        print("Previous VPNBot code:", previous)


def management_panel(args, token):
    url = private_url(args.panel_url or hidden("3x-ui management URL: ")).rstrip("/") + "/"
    if args.tls_name:
        if (not is_loopback(urlsplit(url).hostname) or not url.startswith("https:")
                or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", args.tls_name)):
            raise ValueError("TLS name is supported for a loopback HTTPS connection")
    return PanelConfig(args.node, args.title, url, token, tls_verify=True,
                       strict_transport=True, tls_name=args.tls_name)


def register(args, *, management_token=None, upload_token=None):
    if not (BOT / "vpnbot/netwatch_receiver.py").is_file() or not CONFIG.is_file():
        raise ValueError("install or upgrade VPNBot before registering a server")
    raw = json.loads(CONFIG.read_bytes())
    nodes = raw.setdefault("netwatch_nodes", {})
    panels = raw["panels"]
    existing = args.node in nodes
    if args.action == "revoke":
        if not existing:
            raise ValueError("unknown Netwatch node")
        del nodes[args.node]
        del panels[args.node]
        if not panels:
            raw["allow_empty_panels"] = True
    elif existing or args.node in panels:
        raise ValueError("the panel ID already exists")
    else:
        if len(panels) >= 32:
            raise ValueError("this release supports up to 32 panels per VPNBot")
        if not 1 <= len(args.title.strip()) <= 48:
            raise ValueError("title must contain 1–48 characters")
        admin_token = management_token or hidden("3x-ui management token: ")
        panel = management_panel(args, admin_token)
        Panel(panel).clients(force=True)
        token = upload_token or getpass.getpass("Upload token from the other bot host, or Enter to generate: ").strip()
        token = token or secrets.token_urlsafe(32)
        if not UPLOAD_TOKEN.fullmatch(token):
            raise ValueError("invalid upload token")
        for key in nodes:
            if bot_secret(f"netwatch_{key}").read_text(encoding="utf-8").strip() == token:
                raise ValueError("upload token is already assigned to another node")
        raw["panels"][args.node] = {"title": panel.title, "url": panel.url, "tls_verify": True,
                                    "strict_transport": True, "tls_name": panel.tls_name,
                                    "token_secret": f"panel_{args.node}_token"}
        nodes[args.node] = {"token_secret": f"netwatch_{args.node}"}

    panel_file = bot_secret(f"panel_{args.node}_token")
    transfer_file = bot_secret(f"netwatch_{args.node}")
    drop_in = BOT_DROP_INS / f"80-netwatch-{args.node}.conf"
    running = active("vpnbot.service")
    try:
        with restore_on_error((CONFIG, panel_file, transfer_file, drop_in)):
            if args.action == "revoke":
                for path in (panel_file, transfer_file, drop_in):
                    path.unlink(missing_ok=True)
            else:
                panel_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                write(panel_file, admin_token.encode())
                write(transfer_file, token.encode())
                write(drop_in, (f"[Service]\nLoadCredential={panel_file.name}:{panel_file}\n"
                                f"LoadCredential={transfer_file.name}:{transfer_file}\n").encode(), 0o644)
            write_config(raw)
            if running:
                restart("vpnbot.service")
            else:
                command("systemctl", "daemon-reload")
    except BaseException:
        if running:
            restart("vpnbot.service")
        raise
    if args.action != "revoke" and upload_token is None:
        print(f"Netwatch report token for {args.node}: {token}")


def node_files():
    modules = ("__init__.py", "config.py", "panel.py", "netwatch_panel.py", "netwatch_history.py",
               "netwatch_wire.py", "mtproto.py", "netwatch_proxy.py")
    return (NW_CONFIG, NW_DROP_IN, NW_UNIT, NW_CREDENTIALS / "panel_token", NW_CREDENTIALS / "report_token",
            NW_BIN, *(NW_LIB / name for name in modules))


def install_node(args, *, diagnostic_token=None, upload_token=None):
    if NW_CONFIG.exists() or NW_DROP_IN.exists() or NW_UNIT.exists():
        raise ValueError("Netwatch configuration already exists. Review the existing service before pairing it.")
    if not 1 <= len(args.report_url) <= 2:
        raise ValueError("provide one or two report endpoint URLs")
    urls = [private_url(url) for url in args.report_url]
    if any(not urlsplit(url).path.endswith("/netwatch-reports/" + args.node) for url in urls):
        raise ValueError("end each report URL with /netwatch-reports/" + args.node)
    panel_url = private_url(args.panel_url or hidden("Local 3x-ui URL: "), loopback_only=True)
    token = diagnostic_token or hidden("3x-ui diagnostic token: ")
    report_token = upload_token or hidden("Netwatch report token: ")
    if not UPLOAD_TOKEN.fullmatch(report_token):
        raise ValueError("invalid upload token")
    sample, _ = PanelInventory(panel_url, token, secrets.token_bytes(32), args.tls_name).collect()
    if not sample:
        raise ValueError("the diagnostic token cannot read profiles and Xray configuration")
    panel_file = NW_CREDENTIALS / "panel_token"
    report_file = NW_CREDENTIALS / "report_token"
    try:
        with restore_on_error(node_files()):
            command("bash", str(ROOT / "deploy/netwatch-install.sh"), "--node", args.node, "--peer", args.peer,
                    "--ports", args.ports, "--families", args.families, "--refs", args.refs)
            NW_CREDENTIALS.mkdir(mode=0o700, parents=True, exist_ok=True)
            write(panel_file, token.encode())
            write(report_file, report_token.encode())
            # Escape dollar and backtick for systemd's double-quoted EnvironmentFile values.
            env = {"NETWATCH_PANEL_URL": panel_url, "NETWATCH_PANEL_TLS_NAME": args.tls_name,
                   "NETWATCH_UPLOAD_URLS": " ".join(urls)}
            with NW_CONFIG.open("a", encoding="utf-8") as file:
                for key, value in env.items():
                    escaped = value.replace("$", "\\$").replace("`", "\\`")
                    file.write(f'{key}="{escaped}"\n')
            write(NW_DROP_IN, (f"[Service]\nLoadCredential=panel_token:{panel_file}\n"
                               f"LoadCredential=report_token:{report_file}\n").encode(), 0o644)
            restart("netwatch.service")
            command("systemctl", "enable", "netwatch.service")
    except BaseException:
        subprocess.run(("systemctl", "stop", "netwatch.service"), check=False)
        command("systemctl", "daemon-reload")
        raise


def node_id(value):
    if not NODE.fullmatch(value):
        raise argparse.ArgumentTypeError("use 1–16 lowercase ASCII letters, digits or hyphens, beginning with a letter")
    return value


def main():
    if sys.argv[1:] == ["_pair-worker"]:
        if os.geteuid() != 0:
            return 1
        from netwatch_pair import worker
        return worker(sys.modules[__name__])
    parser = argparse.ArgumentParser(description=__doc__, epilog="See proxy --help for Telegram WEB proxy commands and capture --help for TCP diagnostics.")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("bot").add_argument("--admin-id", type=int, required=True)
    commands.add_parser("upgrade-bot")
    registration = commands.add_parser("register")
    registration.add_argument("--title", required=True)
    revoke = commands.add_parser("revoke")
    revoke.add_argument("--node", type=node_id, required=True)
    node = commands.add_parser("node")
    for target in (registration, node):
        target.add_argument("--node", type=node_id, required=True)
        target.add_argument("--panel-url")
        target.add_argument("--tls-name", default="")
    node.add_argument("--peer", required=True)
    node.add_argument("--ports", required=True)
    node.add_argument("--families", default="4,6", choices=["4", "6", "4,6"], metavar="4|6|4,6")
    node.add_argument("--refs", default="")
    node.add_argument("--report-url", action="append", required=True)
    from netwatch_pair import add_pair_arguments
    add_pair_arguments(commands.add_parser("pair", help="configure SSH tunnels and register a new panel"))
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.exit(1, "Run this command as root.\n")
    try:
        if args.action == "pair":
            from netwatch_pair import pair
            pair(args, sys.modules[__name__])
            return 0
        with open("/run/netwatch-setup.lock", "a", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args.action in {"bot", "upgrade-bot"}:
                install_bot(args)
            elif args.action == "node":
                install_node(args)
            else:
                register(args)
    except (OSError, ValueError, ConfigError, PanelError, TelegramError, subprocess.SubprocessError) as error:
        if isinstance(error, (PanelError, TelegramError)):
            parser.exit(1, "API check failed. Verify the endpoint and its token.\n")
        parser.exit(1, f"Setup failed: {error}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
