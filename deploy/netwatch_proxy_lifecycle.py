"""Maintain installations created by the domain-only proxy installer."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

from deploy.netwatch_proxy_bootstrap import MTPROXY_REV, RELAY_REV, build_components, hostname, site_paths
from deploy.netwatch_proxy_setup import CONF, FIREWALL, MTCONF, MTPROXY, RELAY, SYSTEMD, json_bytes
from vpnbot.netwatch_proxy import probe


RECEIPT = CONF / "netwatch-managed.json"
RELAY_BIN = Path("/usr/local/bin/tproxy-server")
BACKEND_BIN = Path("/opt/MTProxy/objs/bin/mtproto-proxy")
VERSIONS = {"relay": RELAY_REV, "mtproxy": MTPROXY_REV}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def static_files(domain):
    _, webroot, site, include = site_paths(domain)
    return (site, include, webroot / "index.html", CONF / "config.json", CONF / "firewall.nft",
            SYSTEMD / RELAY, SYSTEMD / MTPROXY, SYSTEMD / FIREWALL)


def receipt_for(domain, setup, cert_name, new_renewal):
    def write(path):
        setup.write(path, json_bytes({"schema": 1, "domain": domain, "versions": VERSIONS,
                                     "cert_name": cert_name, "renewal": new_renewal,
                                     "layout": {str(file): digest(file) for file in static_files(domain)}}))
    return RECEIPT, write


def owned_files():
    if RECEIPT.is_symlink() or not RECEIPT.is_file():
        raise ValueError("this proxy was not installed with a Netwatch ownership receipt")
    owner = RECEIPT.stat()
    if owner.st_uid != 0 or owner.st_mode & 0o077:
        raise ValueError("invalid ownership receipt permissions")
    record = json.loads(RECEIPT.read_bytes())
    domain = hostname(record["domain"])
    files = static_files(domain)
    if record.get("schema") != 1 or set(record["layout"]) != {str(p) for p in files}:
        raise ValueError("unexpected ownership receipt layout")
    for path in files:
        if path.is_symlink() or not path.is_file() or record["layout"][str(path)] != digest(path):
            raise ValueError(f"managed file changed: {path}")
    return domain, files, record


def active_profile(domain):
    config = json.loads((CONF / "config.json").read_bytes())
    profiles = json.loads((CONF / "profiles.json").read_bytes())["profiles"]
    profile = next((p for p in profiles if p.get("name") == "default"), None)
    profile = profile or next(iter(profiles), None)
    if not profile:
        raise ValueError("no enabled proxy profile to verify")
    return {"host": domain, "path": config["base_path"], "secret": profile["secret"]}


def verify(profile):
    for attempt in range(3):
        sample = probe(profile, timeout=5)
        if sample["ok"]:
            return
        if attempt < 2:
            time.sleep(2)
    raise ValueError(f"proxy verification failed at {sample['stage']} ({sample['error']})")


def upgrade(setup, *, rebuild=False):
    domain, _, record = owned_files()
    if record["versions"] == VERSIONS and not rebuild:
        print("The installer contains the same component revisions. Use --rebuild to reinstall them.")
        return
    profile = active_profile(domain)
    verify(profile)
    with tempfile.TemporaryDirectory(prefix="netwatch-upgrade-") as work:
        relay, backend = build_components(Path(work), setup)
        try:
            with setup.restore_on_error((RELAY_BIN, BACKEND_BIN, RECEIPT)):
                setup.write(RELAY_BIN, relay.read_bytes(), 0o755)
                setup.write(BACKEND_BIN, backend.read_bytes(), 0o755)
                setup.restart(MTPROXY)
                setup.restart(RELAY)
                verify(profile)
                record["versions"] = VERSIONS
                setup.write(RECEIPT, json_bytes(record))
        except BaseException:
            setup.restart(MTPROXY)
            setup.restart(RELAY)
            raise
    print("Proxy components updated and verified.")


def removal_files(setup, domain, static, record):
    identity, _, _, _ = site_paths(domain)
    cert_name = record["cert_name"]
    if not re.fullmatch(re.escape(identity) + r"(?:-[a-f0-9]{8})?", cert_name):
        raise ValueError("unexpected certificate name in ownership receipt")
    renewal = Path("/etc/letsencrypt/renewal") / (cert_name + ".conf")
    return (*static, RECEIPT, RELAY_BIN, BACKEND_BIN, CONF / "profiles.json", CONF / "slots.json",
            CONF / "token.key", MTCONF / "mtproxy.env", MTCONF / "proxy-secret", MTCONF / "proxy-multi.conf",
            Path("/root/tproxy/slots.key"), Path("/root/tproxy/legacy.secret"),
            setup.NW_DROP_IN.with_name("85-netwatch-telegram-proxy.conf"),
            setup.NW_CREDENTIALS / "telegram_proxy", *((renewal,) if record.get("renewal") is True else ()))


def remove(setup, *, domain):
    installed, static, record = owned_files()
    if hostname(domain) != installed:
        raise ValueError("the supplied domain does not match the installed proxy")
    files = removal_files(setup, installed, static, record)
    units = (RELAY, MTPROXY, FIREWALL)
    running = {unit for unit in units if setup.active(unit)}
    enabled = {unit for unit in units[:2] if subprocess.run(
        ("systemctl", "is-enabled", "--quiet", unit), timeout=10).returncode == 0}
    nginx = setup.active("nginx.service")
    netwatch = setup.active("netwatch.service")
    if any(path.is_symlink() or (path.exists() and not path.is_file()) for path in files):
        raise ValueError("a managed file has an unexpected type")
    backup = Path(tempfile.mkdtemp(prefix="netwatch-proxy-removed-", dir="/var/backups"))
    for path in files:
        if path.is_file():
            setup.write(backup.joinpath(*path.parts[1:]), path.read_bytes())
    try:
        with setup.restore_on_error(files):
            setup.command("systemctl", "disable", "--now", RELAY, MTPROXY)
            setup.command("systemctl", "stop", FIREWALL)
            for path in files:
                path.unlink(missing_ok=True)
            setup.command("systemctl", "daemon-reload")
            setup.command("nginx", "-t")
            if nginx:
                setup.command("systemctl", "reload", "nginx.service")
            if netwatch:
                setup.restart("netwatch.service")
    except BaseException:
        setup.command("systemctl", "daemon-reload")
        for unit in reversed(units):
            if unit in enabled:
                setup.command("systemctl", "enable", unit)
            if unit in running:
                setup.command("systemctl", "start", unit)
        if nginx:
            setup.command("systemctl", "reload", "nginx.service")
        if netwatch:
            setup.restart("netwatch.service")
        raise
    print(f"Proxy removed. Its private backup is in {backup}.")
