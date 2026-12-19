"""Provision a new relay on a dedicated HTTPS endpoint."""

import getpass
import hashlib
import json
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
from types import SimpleNamespace
import urllib.request

from vpnbot.netwatch_proxy import NoRedirect, probe, validate


CONF = Path("/etc/tproxy-server")
SYSTEMD = Path("/etc/systemd/system")
MTCONF = Path("/etc/mtproxy")
RELAY = "tproxy-server.service"
MTPROXY = "mtproxy.service"
FIREWALL = "netwatch-mtproxy-firewall.service"


def binary(path, digest):
    if path is None or digest is None or not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
        raise ValueError("supply the binary and its trusted SHA-256 digest")
    data = path.read_bytes()
    if not data.startswith(b"\x7fELF") or hashlib.sha256(data).hexdigest() != digest.lower():
        raise ValueError("binary format or checksum mismatch")
    return data


def upstream_file(name):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(f"https://core.telegram.org/{name}", timeout=12) as response:
        contents = response.read(1048577)
    if not 16 <= len(contents) <= 1048576:
        raise ValueError("unexpected Telegram configuration size")
    return contents


def json_bytes(value):
    return (json.dumps(value, indent=2) + "\n").encode()


def mtproxy_files(manager, key, legacy, state, binary_data):
    env = (f"MTPROXY_SECRET={legacy}\nMTPROXY_WORKERS=1\nMTPROXY_MAX_CONNECTIONS=1024\n"
           "MTPROXY_NAT_ARGS=\n")
    unit = """[Unit]
Description=Telegram MTProxy backend
Wants=network-online.target
Requires=netwatch-mtproxy-firewall.service
After=network-online.target netwatch-mtproxy-firewall.service
[Service]
Type=simple
EnvironmentFile=/etc/mtproxy/mtproxy.env
ExecStart=/opt/MTProxy/objs/bin/mtproto-proxy -u mtproxy -p 8888 -H 2398 -S ${MTPROXY_SECRET} $MTPROXY_EXTRA_ARGS $MTPROXY_NAT_ARGS --aes-pwd /etc/mtproxy/proxy-secret /etc/mtproxy/proxy-multi.conf -M ${MTPROXY_WORKERS} -C ${MTPROXY_MAX_CONNECTIONS}
Restart=on-failure
RestartSec=2
ProtectHome=yes
ProtectSystem=strict
[Install]
WantedBy=multi-user.target
"""
    firewall = """[Unit]
Description=Restrict MTProxy ports to loopback
After=nftables.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/tproxy-server/firewall.nft
ExecStop=/usr/sbin/nft delete table inet netwatch_mtproxy
"""
    rules = """table inet netwatch_mtproxy {
    chain input {
        type filter hook input priority -5;
        iifname != "lo" tcp dport { 2398, 8888 } drop
    }
}
"""
    return {
        Path("/opt/MTProxy/objs/bin/mtproto-proxy"): (binary_data, 0o755),
        MTCONF / "proxy-secret": (upstream_file("getProxySecret"), 0o600),
        MTCONF / "proxy-multi.conf": (upstream_file("getProxyConfig"), 0o600),
        MTCONF / "mtproxy.env": (manager.build_mtproxy_env(env, key, state).encode(), 0o600),
        SYSTEMD / MTPROXY: (unit.encode(), 0o644),
        SYSTEMD / FIREWALL: (firewall.encode(), 0o644),
        CONF / "firewall.nft": (rules.encode(), 0o644),
    }


def install(args, setup, manager, adopt, *, receipt=None):
    data = binary(args.relay_binary, args.relay_sha256)
    host, slug = args.server, args.base_path
    if not slug:
        raise ValueError("supply a dedicated --base-path")
    validate({"host": host, "path": slug, "secret": "0" * 32})
    for port in (args.relay_port, args.admin_port, args.site_port, args.forward_port or 2398):
        if not 1024 <= port <= 65535:
            raise ValueError("invalid loopback port")
    if len({args.relay_port, args.admin_port, args.site_port, args.forward_port or 2398}) != 4:
        raise ValueError("relay, admin, site and backend ports must differ")
    if args.forward_port is None and 8888 in (args.relay_port, args.admin_port, args.site_port):
        raise ValueError("port 8888 is reserved for local MTProxy statistics")
    if args.forward_port is not None and (args.mtproxy_binary is not None or not args.import_keys):
        raise ValueError("entry mode needs the existing loopback forward and --import-keys")
    if not 1 <= args.slot_count <= manager.MAX_SLOTS:
        raise ValueError("slot count must be between 1 and 15")
    include = args.nginx_include
    if include.parent.resolve() != Path("/etc/nginx") or not re.fullmatch(r"netwatch-[a-zA-Z0-9_-]+\.conf", include.name):
        raise ValueError("choose a dedicated /etc/nginx/netwatch-NAME.conf include")
    if include.exists() and include.read_bytes().strip():
        raise ValueError("the nginx include must be empty")
    if (CONF / "config.json").exists() or setup.active(RELAY):
        raise ValueError("a relay already exists; use proxy adopt")
    if args.forward_port is None and (setup.active(MTPROXY) or not Path("/usr/sbin/nft").exists()):
        raise ValueError("local MTProxy must be absent and nftables must be installed")
    if args.forward_port is None and subprocess.run(
        ("/usr/sbin/nft", "list", "table", "inet", "netwatch_mtproxy"),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
    ).returncode == 0:
        raise ValueError("the Netwatch MTProxy firewall table already exists")
    for port in (args.site_port, *((args.forward_port,) if args.forward_port else ())):
        with socket.create_connection(("127.0.0.1", port), timeout=3):
            pass

    key = secrets.token_hex(32)
    legacy = secrets.token_hex(16)
    if args.import_keys:
        if not sys.stdin.isatty():
            raise ValueError("import proxy keys in an interactive terminal")
        key = getpass.getpass("Slot master key: ").strip().lower()
        legacy = getpass.getpass("Shared proxy secret: ").strip().lower()
        if not manager.HEX64.fullmatch(key) or not manager.HEX32.fullmatch(legacy):
            raise ValueError("invalid master key or proxy secret")
    state = {"count": args.slot_count, "off": [], "legacy": True}
    profile = {"backend": f"127.0.0.1:{args.forward_port or 2398}", "carrier_mode": "https"}
    profiles = manager.build_profiles(key, state, legacy, profile)
    relay_config = {"public_hostname": host, "base_path": slug, "listen": f"127.0.0.1:{args.relay_port}",
                    "admin_listen": f"127.0.0.1:{args.admin_port}", "public_upstream": f"http://127.0.0.1:{args.site_port}",
                    "token_key_file": f"/run/credentials/{RELAY}/token.key",
                    "profiles_file": f"/run/credentials/{RELAY}/profiles.json", "static_routes": "exact"}
    relay_unit = """[Unit]
Description=Telegram WEB relay
Wants=network-online.target
After=network-online.target
[Service]
DynamicUser=yes
LoadCredential=config.json:/etc/tproxy-server/config.json
LoadCredential=profiles.json:/etc/tproxy-server/profiles.json
LoadCredential=token.key:/etc/tproxy-server/token.key
ExecStart=/usr/local/bin/tproxy-server -config /run/credentials/tproxy-server.service/config.json
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
UMask=0077
[Install]
WantedBy=multi-user.target
"""
    nginx = f"""location ^~ /{slug}/ {{
    proxy_pass http://127.0.0.1:{args.relay_port};
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header Connection "";
    client_max_body_size 4m;
    proxy_read_timeout 90s;
    proxy_send_timeout 90s;
    proxy_buffering off;
    proxy_request_buffering off;
    access_log off;
}}
"""
    relay_bin = Path(manager.P["relay_bin"])
    files = {
        relay_bin: (data, 0o755),
        CONF / "config.json": (json_bytes(relay_config), 0o644),
        CONF / "profiles.json": (json_bytes(profiles), 0o400),
        CONF / "slots.json": (json_bytes(state), 0o600),
        CONF / "token.key": (secrets.token_bytes(32), 0o400),
        Path(manager.P["key"]): ((key + "\n").encode(), 0o400),
        Path(manager.P["legacy"]): ((legacy + "\n").encode(), 0o400),
        SYSTEMD / RELAY: (relay_unit.encode(), 0o644),
        include: (nginx.encode(), 0o644),
    }
    units = [RELAY]
    if args.forward_port is None:
        files.update(mtproxy_files(manager, key, legacy, state, binary(args.mtproxy_binary, args.mtproxy_sha256)))
        units.insert(0, MTPROXY)
    if (receipt and (receipt[0].exists() or receipt[0].is_symlink())) or any(
        path.exists() or path.is_symlink() for path in files if path != include
    ):
        raise ValueError("an installation target already exists; refusing to overwrite it")

    started = False
    try:
        with setup.restore_on_error((*files, *((receipt[0],) if receipt else ()))):
            if args.forward_port is None:
                configured_user = subprocess.run(("getent", "passwd", "mtproxy"), stdout=subprocess.DEVNULL,
                                                 timeout=5).returncode == 0
                if not configured_user:
                    setup.command("useradd", "--system", "--user-group", "--no-create-home",
                                  "--shell", "/usr/sbin/nologin", "mtproxy")
            for path, (content, mode) in files.items():
                setup.write(path, content, mode)
            setup.command("nginx", "-t")
            started = True
            for unit in units:
                setup.restart(unit)
            setup.command("systemctl", "reload", "nginx.service")
            for secret in (legacy, manager.slot_secret(key, 1)):
                result = probe({"host": host, "path": slug, "secret": secret}, timeout=6)
                if not result["ok"]:
                    raise ValueError(f"new proxy failed verification at {result['stage']} ({result['error']})")
            setup.command("systemctl", "enable", *units)
            if receipt:
                path, write_receipt = receipt
                write_receipt(path)
            adopt(SimpleNamespace(relay_config=CONF / "config.json", profiles=CONF / "profiles.json", profile="default"))
    except BaseException:
        if started:
            subprocess.run(("systemctl", "disable", "--now", *reversed(units)), timeout=25, check=False)
            if args.forward_port is None:
                subprocess.run(("systemctl", "stop", FIREWALL), timeout=12, check=False)
                subprocess.run(("/usr/sbin/nft", "delete", "table", "inet", "netwatch_mtproxy"), timeout=12, check=False,
                               stderr=subprocess.DEVNULL)
            setup.command("systemctl", "daemon-reload")
            setup.command("systemctl", "reload", "nginx.service")
        raise
    print(f"Proxy and monitoring enabled at https://{host}/{slug}/")
