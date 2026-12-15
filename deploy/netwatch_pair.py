"""Pair a new panel with local VPNBot and, optionally, a standby."""

import base64
from contextlib import ExitStack, redirect_stdout
from dataclasses import dataclass
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit


BOOTSTRAP = """
import base64, hashlib, json, os, pathlib, subprocess, sys, tempfile
os.umask(0o077)
request = json.load(sys.stdin)
asset = base64.b64decode(request.pop("asset"), validate=True)
if hashlib.sha256(asset).hexdigest() != sys.argv[1]:
    raise SystemExit("installer checksum mismatch")
with tempfile.TemporaryDirectory(prefix="netwatch-bootstrap-") as directory:
    path = pathlib.Path(directory) / "installer.sh"
    path.write_bytes(asset)
    raise SystemExit(subprocess.run(["bash", str(path), "_pair-worker"],
                                   input=json.dumps(request).encode()).returncode)
"""


def port(value):
    number = int(value)
    if not 0 < number <= 65535:
        raise ValueError("invalid TCP port")
    return number


def host(value):
    value = value.removeprefix("[").removesuffix("]")
    if "%" in value:
        raise ValueError("use an IP address without a scope ID or a DNS name")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?", value):
            raise ValueError("invalid SSH host")
        return value


def ed25519(line):
    fields = line.split()
    if len(fields) < 2 or fields[0] != "ssh-ed25519":
        raise ValueError("expected an Ed25519 SSH public key")
    blob = base64.b64decode(fields[1], validate=True)
    if len(blob) != 51 or blob[:19] != b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20":
        raise ValueError("invalid Ed25519 SSH public key")
    fingerprint = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return " ".join(fields[:2]), "SHA256:" + fingerprint


@dataclass(frozen=True)
class SSH:
    user: str
    address: str
    port: int

    @classmethod
    def parse(cls, value, number):
        user, separator, address = value.partition("@")
        if not separator or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]{0,31}", user):
            raise ValueError("specify SSH addresses as user@host")
        return cls(user, host(address), port(number))

    def pin(self, label, directory):
        scan = subprocess.run(("ssh-keyscan", "-T", "5", "-t", "ed25519", "-p", str(self.port),
                               self.address), capture_output=True, text=True, timeout=16)
        keys = {ed25519(line.split(None, 1)[1]) for line in scan.stdout.splitlines()
                if line.strip() and not line.startswith("#")}
        if len(keys) != 1:
            raise ValueError(f"{label}: expected exactly one Ed25519 host key")
        key, fingerprint = keys.pop()
        print(f"{label} {self.address}:{self.port} {fingerprint}", flush=True)
        print("Сверьте отпечаток через доверенную консоль: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub")
        if input("Введите проверенный отпечаток SHA256: ").strip() != fingerprint:
            raise ValueError(f"{label}: SSH host key was not confirmed")
        known = directory / label
        known.write_text(f"{label} {key}\n", encoding="ascii")
        return known, key

    def call(self, known, asset, request):
        options = ("ssh", "-F", "/dev/null", "-T", "-p", str(self.port), "-l", self.user,
                   "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=20",
                   "-o", "ServerAliveCountMax=3", "-o", "StrictHostKeyChecking=yes",
                   "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", f"HostKeyAlias={known.name}",
                   "-o", f"UserKnownHostsFile={known}", "-o", "GlobalKnownHostsFile=/dev/null", self.address)
        sudo = [] if self.user == "root" else ["sudo", "-n"]
        remote = shlex.join([*sudo, "/usr/bin/python3", "-c", BOOTSTRAP, hashlib.sha256(asset).hexdigest()])
        payload = json.dumps({**request, "asset": base64.b64encode(asset).decode()}).encode()
        result = subprocess.run((*options, remote), input=payload, capture_output=True, timeout=140)
        for line in reversed(result.stdout.splitlines()):
            if line.startswith(b"NETWATCH_PAIR "):
                reply = json.loads(line[len(b"NETWATCH_PAIR "):])
                if result.returncode == 0 and reply["ok"]:
                    return reply["value"]
                raise ValueError(f'{known.name}: {reply["error"]}')
        raise ValueError(f"{known.name}: SSH bootstrap failed (exit {result.returncode}); check key login and sudo -n")


def add_pair_arguments(parser):
    parser.add_argument("--node", required=True)
    parser.add_argument("--title", required=True)
    parser.add_argument("--panel-ssh", required=True, metavar="USER@HOST")
    parser.add_argument("--panel-ssh-port", default=22, type=int)
    parser.add_argument("--primary-report-base", required=True)
    parser.add_argument("--standby-ssh", metavar="USER@HOST")
    parser.add_argument("--standby-ssh-port", default=22, type=int)
    parser.add_argument("--standby-report-base")
    parser.add_argument("--tls-name", default="")
    parser.add_argument("--panel-url", help="override discovery from standard local 3x-ui settings")
    parser.add_argument("--peer", help="probe target (default: primary report hostname)")
    parser.add_argument("--ports", help="probe ports (default: primary HTTPS port)")


def pair(args, setup):
    from netwatch_pair_tasks import dispatch

    if not re.fullmatch(r"[a-z][a-z0-9-]{0,15}", args.node):
        raise ValueError("use 1–16 lowercase letters, digits or hyphens for the node ID, beginning with a letter")
    if not 1 <= len(args.title.strip()) <= 48:
        raise ValueError("title must contain 1–48 characters")
    if bool(args.standby_ssh) != bool(args.standby_report_base):
        raise ValueError("specify both the standby SSH address and its report base")
    bases = [args.primary_report_base]
    if args.standby_report_base:
        bases.append(args.standby_report_base)
    bases = [setup.private_url(value.rstrip("/")) for value in bases]
    if len(set(bases)) != len(bases) or any(urlsplit(url).scheme != "https" for url in bases):
        raise ValueError("use a distinct HTTPS report address for each VPNBot host")
    if not sys.stdin.isatty():
        raise ValueError("pair requires an interactive terminal for host fingerprints and tokens")
    path = os.environ.get("NETWATCH_INSTALLER_PATH")
    if not path:
        raise ValueError("run pair from the packaged installer")
    asset = Path(path).read_bytes()
    panel = SSH.parse(args.panel_ssh, args.panel_ssh_port)
    standby = SSH.parse(args.standby_ssh, args.standby_ssh_port) if args.standby_ssh else None
    if panel == standby:
        raise ValueError("the panel and standby SSH addresses must differ")
    common = {"node": args.node, "tx": secrets.token_hex(16)}
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="netwatch-pair-")))
        panel_known, panel_key = panel.pin("panel-host", directory)
        standby_known, _ = standby.pin("standby-host", directory) if standby else (None, None)

        def local(action, **data):
            with open("/run/netwatch-setup.lock", "a", encoding="utf-8") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return dispatch(setup, action, {**common, **data})

        def on_panel(action, **data):
            return panel.call(panel_known, asset, {"action": action, "args": {**common, **data}})

        def on_standby(action, **data):
            return standby.call(standby_known, asset, {"action": action, "args": {**common, **data}})

        bots = [on_standby, local] if standby else [local]
        info = on_panel("discover", panel_url=args.panel_url or "")
        tls_name = args.tls_name or (panel.address if info["scheme"] == "https" else "")
        if tls_name and (info["scheme"] != "https" or ":" in tls_name):
            raise ValueError("use the panel certificate name for HTTPS")
        primary = urlsplit(bases[0])
        report_urls = [url + "/netwatch-reports/" + args.node for url in bases]
        node_args = {"panel_url": info["url"], "tls_name": tls_name, "report_url": report_urls,
                     "peer": args.peer or primary.hostname, "ports": args.ports or str(primary.port or 443)}
        for bot in bots:
            bot("preflight_bot")
        on_panel("preflight_panel", **node_args)
        management = setup.hidden("3x-ui: токен управления клиентами: ")
        diagnostic = setup.hidden("3x-ui: токен диагностики (Enter — использовать токен управления): ",
                                  default=management)
        on_panel("check_panel", panel_url=info["url"], tls_name=tls_name, diagnostic=diagnostic)
        upload = secrets.token_urlsafe(32)
        attempted_bots = []
        attempted_panel = False
        try:
            identities = []
            for bot in bots:
                attempted_bots.append(bot)
                identities.append(bot("prepare_bot", server=panel.address, ssh_port=panel.port, panel_key=panel_key,
                                      panel_address=info["address"], panel_port=info["port"]))
            attempted_panel = True
            on_panel("grant_panel", keys=identities, address=info["address"], port=info["port"])
            for bot in bots:
                bot("check_tunnel", panel_url=info["url"], tls_name=tls_name, title=args.title,
                    management=management)
            for bot in bots:
                bot("register_bot", panel_url=info["url"], tls_name=tls_name, title=args.title,
                    management=management, upload=upload)
            on_panel("install_node", **node_args, diagnostic=diagnostic, upload=upload)
            deadline = time.monotonic() + 150
            pending = bots
            print("Netwatch запущен. Проверяю доставку первого отчёта.", flush=True)
            while pending and time.monotonic() < deadline:
                pending = [bot for bot in pending if not bot("has_report")]
                if pending:
                    time.sleep(5)
            if pending:
                raise ValueError("первый отчёт не дошёл до всех хостов VPNBot")
        except BaseException:
            targets = [(bot, "rollback_bot") for bot in reversed(attempted_bots)]
            if attempted_panel:
                targets.append((on_panel, "rollback_panel"))
            for operation, action in targets:
                for attempt in range(3):
                    try:
                        operation(action)
                        break
                    except (ValueError, OSError, subprocess.SubprocessError) as error:
                        if attempt == 2:
                            print(f"Не удалось автоматически откатить {action}: {error}", file=sys.stderr)
                        else:
                            time.sleep(2)
            raise
        print(f"{args.node}: панель зарегистрирована, отчёт получен на {len(bots)} хостах VPNBot.")


def worker(setup):
    from netwatch_pair_tasks import dispatch

    try:
        request = json.load(sys.stdin)
        with redirect_stdout(sys.stderr), open("/run/netwatch-setup.lock", "a", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = dispatch(setup, request["action"], request["args"])
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        print("NETWATCH_PAIR " + json.dumps({"ok": False, "error": str(error)}))
        return 1
    print("NETWATCH_PAIR " + json.dumps({"ok": True, "value": result}))
    return 0
