"""Root-side setup steps used through the installer over authenticated SSH."""

import json
import os
from pathlib import Path
import pwd
import re
import shutil
import socket
import sqlite3
import stat
import subprocess
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

from netwatch_pair import ed25519, host, port
from vpnbot.netwatch_history import read_report
from vpnbot.netwatch_panel import PanelInventory
from vpnbot.netwatch_wire import NODE, private_url
from vpnbot.panel import Panel, PanelError


STATE = Path("/var/lib/netwatch-pairing")
HOME_ROOT = Path("/var/lib")
TUNNELS = Path("/etc/vpnbot/panel-tunnels")
UNITS = Path("/etc/systemd/system")
SSHD_CONFIG = Path("/etc/ssh/sshd_config")
PANEL_DB = Path("/etc/x-ui/x-ui.db")


def forwarding_policy(user, node, transaction, destination):
    return (
        f"\n# Netwatch pairing {node} {transaction}\n"
        f"Match User {user}\n"
        "    AuthenticationMethods publickey\n"
        "    PasswordAuthentication no\n"
        "    KbdInteractiveAuthentication no\n"
        "    AllowTcpForwarding local\n"
        "    AllowStreamLocalForwarding no\n"
        f"    PermitOpen {destination}\n"
        "    MaxSessions 0\n"
        "    PermitTTY no\n"
        "    PermitUserRC no\n"
        "    PermitTunnel no\n"
        f"# End Netwatch pairing {node} {transaction}\n"
    )


class Pairing:
    def __init__(self, setup, data):
        self.setup = setup
        self.data = data
        self.node = data["node"]
        self.tx = data["tx"]
        if not NODE.fullmatch(self.node) or not re.fullmatch(r"[a-f0-9]{32}", self.tx):
            raise ValueError("invalid connection ID")
        self.bot_state = STATE / f"bot-{self.node}.json"
        self.panel_state = STATE / "panel.json"
        self.directory = TUNNELS / self.node
        self.unit = UNITS / f"vpnbot-panel-{self.node}.service"
        self.user = f"nwp-{self.node}"
        self.home = HOME_ROOT / f"netwatch-ssh-{self.node}"

    def claim(self, path, **fields):
        if path.exists():
            raise ValueError("this host already has an enrolment or a pending recovery")
        self.save(path, fields)

    def save(self, path, fields):
        STATE.mkdir(mode=0o700, exist_ok=True)
        value = {**fields, "tx": self.tx, "node": self.node}
        self.setup.write(path, json.dumps(value).encode())

    def state(self, path, *, required=True):
        if path.is_file():
            state = json.loads(path.read_bytes())
            if state["tx"] == self.tx and state["node"] == self.node:
                return state
        if required:
            raise ValueError("connection does not belong to this installer session")
        return None

    def discover(self):
        url = self.data["panel_url"]
        if not url:
            with sqlite3.connect(PANEL_DB.as_uri() + "?mode=ro", uri=True) as db:
                settings = dict(db.execute("SELECT key,value FROM settings"))
            address = "[::1]" if settings.get("webListen") == "::1" else "127.0.0.1"
            scheme = "https" if settings.get("webCertFile") and settings.get("webKeyFile") else "http"
            base = (settings.get("webBasePath") or "/").strip("/")
            url = f"{scheme}://{address}:{port(settings.get('webPort') or 2053)}/{base}"
        parsed = urlsplit(private_url(url, loopback_only=True))
        address = "[::1]" if parsed.hostname == "::1" else "127.0.0.1"
        return {"url": url, "address": address, "port": parsed.port or (443 if parsed.scheme == "https" else 80),
                "scheme": parsed.scheme}

    def preflight_bot(self):
        if not self.setup.active("vpnbot.service") or not (self.setup.BOT / "vpnbot/netwatch_receiver.py").is_file():
            raise ValueError("install and start VPNBot with Netwatch report support first")
        settings = json.loads(self.setup.CONFIG.read_bytes())
        panels = settings["panels"]
        if (self.node in panels or self.node in (settings.get("netwatch_nodes") or {})
                or self.bot_state.exists() or self.directory.exists() or self.unit.exists()
                or self.setup.bot_secret(f"panel_{self.node}_token").exists()
                or self.setup.bot_secret(f"netwatch_{self.node}").exists()
                or (self.setup.BOT_DROP_INS / f"80-netwatch-{self.node}.conf").exists()):
            raise ValueError("this panel ID or tunnel is already registered on this host")
        if len(panels) >= 32:
            raise ValueError("VPNBot already has 32 panels")
        for program in ("ssh", "ssh-keygen"):
            if not shutil.which(program):
                raise ValueError(f"install {program} on the VPNBot host first")

    def preflight_panel(self):
        if self.panel_state.exists() or any(path.exists() or path.is_symlink() for path in self.setup.node_files()):
            raise ValueError("automatic setup requires a panel host without an existing Netwatch installation")
        for program in ("bash", "ip", "ss", "getent", "ping", "mtr", "sshd"):
            if not shutil.which(program):
                raise ValueError(f"install the package providing {program} on the panel host first")
        self.ssh_service()
        self.setup.command("/usr/bin/python3", str(self.setup.ROOT / "deploy/netwatch.py"), "--check-config",
                           "--node", self.node, "--peer", self.data["peer"], "--ports", self.data["ports"], "--refs=")

    def check_panel(self):
        try:
            inventory = PanelInventory(self.data["panel_url"], self.data["diagnostic"],
                                       os.urandom(32), self.data["tls_name"])
            sample, _ = inventory.collect()
        except ValueError:
            sample = None
        if not sample:
            raise ValueError("could not read local 3x-ui configuration; check the diagnostic token and TLS name")

    def prepare_bot(self):
        self.preflight_bot()
        address = host(self.data["server"])
        key, _ = ed25519(self.data["panel_key"])
        remote = self.data["panel_address"]
        if remote not in {"127.0.0.1", "[::1]"}:
            raise ValueError("the panel must be forwarded to loopback")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            local = reserve.getsockname()[1]
        self.claim(self.bot_state, local_port=local, registering=False)
        self.directory.mkdir(mode=0o700, parents=True)
        identity = self.directory / "id_ed25519"
        self.setup.command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(identity))
        self.setup.write(self.directory / "known_hosts", f"netwatch-{self.node} {key}\n".encode())
        self.setup.write(self.unit, f"""[Unit]
Description=VPNBot panel tunnel for {self.node}
After=network-online.target
Wants=network-online.target

[Service]
User=vpnbot
LoadCredential=identity:{identity}
LoadCredential=known_hosts:{self.directory / "known_hosts"}
ExecStart=/usr/bin/ssh -F /dev/null -NT -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile=%d/known_hosts -o HostKeyAlias=netwatch-{self.node} -o HostKeyAlgorithms=ssh-ed25519 -o ExitOnForwardFailure=yes -o ServerAliveInterval=20 -o ServerAliveCountMax=3 -i %d/identity -p {port(self.data["ssh_port"])} -L 127.0.0.1:{local}:{remote}:{port(self.data["panel_port"])} {self.user}@{address}
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
PrivateTmp=yes
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
""".encode(), 0o644)
        public, _ = ed25519(identity.with_suffix(".pub").read_text())
        return public

    def ssh_service(self):
        for name in ("ssh.service", "sshd.service"):
            if self.setup.active(name):
                return name
        raise ValueError("an active OpenSSH systemd service is required")

    def grant_panel(self):
        if self.panel_state.exists() or self.home.exists():
            raise ValueError("a managed connection already exists on this panel host")
        try:
            pwd.getpwnam(self.user)
        except KeyError:
            pass
        else:
            raise ValueError("the restricted SSH account already exists")
        address = self.data["address"]
        if address not in {"127.0.0.1", "[::1]"}:
            raise ValueError("the panel must listen on loopback")
        keys = [ed25519(key)[0] for key in self.data["keys"]]
        if not 1 <= len(set(keys)) == len(keys) <= 2:
            raise ValueError("each VPNBot host needs a distinct SSH key")
        destination = f'{address}:{port(self.data["port"])}'
        block = forwarding_policy(self.user, self.node, self.tx, destination)
        service = self.ssh_service()
        self.claim(self.panel_state, block=block, installing=False)
        self.setup.command("useradd", "--system", "--user-group", "--create-home", "--home-dir",
                           str(self.home), "--shell", "/usr/sbin/nologin", self.user)
        account = pwd.getpwnam(self.user)
        directory = self.home / ".ssh"
        directory.mkdir(mode=0o700)
        os.chown(directory, account.pw_uid, account.pw_gid)
        allowed = "".join(f'restrict,port-forwarding,permitopen="{destination}" {key}\n' for key in keys)
        self.setup.write(directory / "authorized_keys", allowed.encode(), uid=account.pw_uid, gid=account.pw_gid)
        with self.setup.restore_on_error((SSHD_CONFIG,)):
            self.write_sshd(SSHD_CONFIG.read_bytes() + block.encode())
            effective = subprocess.run(("/usr/sbin/sshd", "-T", "-C",
                                        f"user={self.user},host=localhost,addr=127.0.0.1"),
                                       capture_output=True, text=True, check=True, timeout=15).stdout.splitlines()
            wanted = {"allowtcpforwarding local", "allowstreamlocalforwarding no", "maxsessions 0",
                      "passwordauthentication no", f"permitopen {destination}"}
            if not wanted <= set(effective):
                raise ValueError("the existing OpenSSH policy conflicts with restricted panel forwarding")
            self.setup.command("systemctl", "reload", service)

    def write_sshd(self, content):
        metadata = SSHD_CONFIG.stat()
        self.setup.write(SSHD_CONFIG, content, stat.S_IMODE(metadata.st_mode), metadata.st_uid, metadata.st_gid)
        self.setup.command("/usr/sbin/sshd", "-t")

    def bot_args(self):
        local = self.state(self.bot_state)["local_port"]
        remote = urlsplit(self.data["panel_url"])
        url = f"{remote.scheme}://127.0.0.1:{local}{remote.path}"
        return SimpleNamespace(action="register", node=self.node, title=self.data["title"],
                               panel_url=url, tls_name=self.data["tls_name"])

    def check_tunnel(self):
        self.setup.command("systemctl", "daemon-reload")
        self.setup.command("systemctl", "enable", "--now", self.unit.name)
        panel = self.setup.management_panel(self.bot_args(), self.data["management"])
        for attempt in range(3):
            try:
                Panel(panel).clients(force=True)
                return
            except PanelError:
                if attempt < 2:
                    time.sleep(2)
        raise ValueError("panel API did not respond through the verified SSH tunnel; check its admin token")

    def register_bot(self):
        state = self.state(self.bot_state)
        self.save(self.bot_state, {**state, "registering": True})
        try:
            self.setup.register(self.bot_args(), management_token=self.data["management"],
                                upload_token=self.data["upload"])
        except PanelError:
            raise ValueError("could not verify the management API through the SSH tunnel") from None
        self.save(self.bot_state, {**state, "registering": True, "registered_at": time.time()})

    def install_node(self):
        state = self.state(self.panel_state)
        self.save(self.panel_state, {**state, "installing": True})
        args = SimpleNamespace(action="node", node=self.node, families="4,6", refs="",
                               **{key: self.data[key] for key in (
                                   "panel_url", "tls_name", "peer", "ports", "report_url")})
        self.setup.install_node(args, diagnostic_token=self.data["diagnostic"], upload_token=self.data["upload"])

    def has_report(self):
        state = self.state(self.bot_state)
        config = json.loads(self.setup.CONFIG.read_bytes())
        report = Path(config.get("db_path", "/var/lib/vpnbot/bot.db")).parent / "netwatch-nodes" / f"{self.node}.json"
        try:
            fresh = report.stat().st_mtime >= state["registered_at"]
        except FileNotFoundError:
            return False
        value = read_report(report)
        return fresh and value is not None and value.get("source") == self.node

    def rollback_bot(self):
        state = self.state(self.bot_state, required=False)
        if not state:
            return
        config = json.loads(self.setup.CONFIG.read_bytes())
        if state["registering"] and self.node in (config.get("netwatch_nodes") or {}):
            self.setup.register(SimpleNamespace(action="revoke", node=self.node))
        if self.unit.exists():
            self.setup.command("systemctl", "disable", "--now", self.unit.name)
            self.unit.unlink()
            self.setup.command("systemctl", "daemon-reload")
        if self.directory.exists():
            shutil.rmtree(self.directory)
        self.bot_state.unlink()

    def rollback_panel(self):
        state = self.state(self.panel_state, required=False)
        if not state:
            return
        if state["installing"] and self.setup.NW_CONFIG.is_file():
            self.setup.command("systemctl", "disable", "--now", "netwatch.service")
            for file in self.setup.node_files():
                file.unlink(missing_ok=True)
            self.setup.command("systemctl", "daemon-reload")
        block = state["block"].encode()
        previous = SSHD_CONFIG.read_bytes()
        if block in previous:
            with self.setup.restore_on_error((SSHD_CONFIG,)):
                self.write_sshd(previous.replace(block, b"", 1))
                self.setup.command("systemctl", "reload", self.ssh_service())
        try:
            pwd.getpwnam(self.user)
        except KeyError:
            pass
        else:
            self.setup.command("userdel", self.user)
        if self.home.exists():
            shutil.rmtree(self.home)
        self.panel_state.unlink()


def dispatch(setup, action, data):
    pair = Pairing(setup, data)
    tasks = {
        "discover": pair.discover, "preflight_bot": pair.preflight_bot, "preflight_panel": pair.preflight_panel,
        "check_panel": pair.check_panel, "prepare_bot": pair.prepare_bot, "grant_panel": pair.grant_panel,
        "check_tunnel": pair.check_tunnel, "register_bot": pair.register_bot, "install_node": pair.install_node,
        "has_report": pair.has_report, "rollback_bot": pair.rollback_bot, "rollback_panel": pair.rollback_panel,
    }
    return tasks[action]()
