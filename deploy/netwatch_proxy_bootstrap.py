"""Install a standalone Telegram WEB proxy on a dedicated public hostname."""

import hashlib
import glob
import http.client
import os
from pathlib import Path
import platform
import re
import secrets
import socket
import subprocess
import tempfile
import time
from types import SimpleNamespace
import urllib.request

from deploy.netwatch_proxy_setup import CONF, MTPROXY, RELAY, install
from vpnbot.netwatch_proxy import NoRedirect


RELAY_REV = "c8adb8b7c6b7fc46c12ae3acb68be9070c26a8e8"
MTPROXY_REV = "96cfd2faeeb6f0c98a79b5d2c5f1dc94fdff3806"
SOURCES = {
    "relay": (
        f"https://codeload.github.com/telegramdesktop/tproxy-server/tar.gz/{RELAY_REV}",
        "a78b48f536180143dd7005785ca397310c36ee0b132e19949a45d64f586ab549",
        2_000_000,
    ),
    "mtproxy": (
        f"https://codeload.github.com/TelegramMessenger/MTProxy/tar.gz/{MTPROXY_REV}",
        "7fe4696efbd5b0601b0e3fb823b698369a5a9d5eff83da20db7e4afb19d8483c",
        4_000_000,
    ),
    "go": (
        "https://dl.google.com/go/go1.27.5.linux-amd64.tar.gz",
        "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91",
        80_000_000,
    ),
}
NGINX = Path("/etc/nginx")
WEBROOT = Path("/var/lib/netwatch-proxy-web")
NETWATCH = "netwatch.service"


def hostname(value):
    domain = value.lower().removesuffix(".")
    labels = domain.split(".")
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if (len(domain) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or any(not re.fullmatch(label, part) for part in labels)):
        raise ValueError("use a public DNS hostname, such as proxy.example.org")
    return domain


def fetch_archive(url, digest, limit, destination):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    sha = hashlib.sha256()
    size = 0
    with opener.open(url, timeout=30) as response, destination.open("xb") as file:
        while chunk := response.read(1024 * 1024):
            size += len(chunk)
            if size > limit:
                raise ValueError(f"{destination.name} exceeds its download limit")
            sha.update(chunk)
            file.write(chunk)
    if sha.hexdigest() != digest:
        raise ValueError(f"SHA-256 mismatch for {destination.name}")


def build_components(work, setup):
    import pwd

    for name, (url, digest, limit) in SOURCES.items():
        archive = work / (name + ".tar.gz")
        fetch_archive(url, digest, limit, archive)
        dest = work / name
        dest.mkdir()
        setup.command("tar", "-xzf", str(archive), "--no-same-owner", "--strip-components=1", "-C", str(dest))
        archive.unlink()
    makefile = work / "mtproxy/Makefile"
    # GitHub's source archive has no .git directory. Record the verified revision in the build.
    content, replacements = re.subn(r"(?m)^COMMIT\s*:=.*$", f"COMMIT := {MTPROXY_REV}",
                                    makefile.read_text(encoding="utf-8"))
    if replacements != 1:
        raise ValueError("the MTProxy archive has an unexpected Makefile")
    makefile.write_text(content, encoding="utf-8")
    user = "nwbuild-" + secrets.token_hex(4)
    setup.command("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", user)
    try:
        account = pwd.getpwnam(user)
        for directory in (work, work / "relay", work / "mtproxy"):
            os.chown(directory, account.pw_uid, account.pw_gid)
        for source in (work / "relay", work / "mtproxy"):
            for path in source.rglob("*"):
                os.chown(path, account.pw_uid, account.pw_gid, follow_symlinks=False)
        env = ("runuser", "-u", user, "--", "/usr/bin/env", "-i", "PATH=/usr/bin:/bin",
               f"GOPATH={work / 'gopath'}", f"GOCACHE={work / 'gocache'}", "GOENV=off",
               "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOPROXY=https://proxy.golang.org", "GOSUMDB=sum.golang.org")
        relay = work / "relay" / "tproxy-server"
        subprocess.run((*env, str(work / "go/bin/go"), "build", "-p=2", "-mod=readonly", "-trimpath",
                        "-o", str(relay), "./cmd/tproxy-server"), cwd=work / "relay", check=True, timeout=420)
        subprocess.run((*env, "/usr/bin/make", "-s", "-j2", "CC=gcc -fcommon"),
                       cwd=work / "mtproxy", check=True, timeout=420)
        backend = work / "mtproxy/objs/bin/mtproto-proxy"
        for path in (relay, backend):
            if path.is_symlink() or not path.is_file() or path.read_bytes()[:4] != b"\x7fELF":
                raise ValueError(f"build did not produce the expected ELF binary: {path.name}")
        return relay, backend
    finally:
        setup.command("userdel", user)


def vhost(domain, webroot, site_port, include, certificate=None, ipv6=False):
    listen6 = "    listen [::]:80;\n" if ipv6 else ""
    http = f"""server {{
    listen 80;
{listen6}    server_name {domain};
    location ^~ /.well-known/acme-challenge/ {{
        root {webroot};
        try_files $uri =404;
    }}
"""
    if certificate is None:
        return http + "    location / { return 404; }\n}\n"
    listen6_tls = "    listen [::]:443 ssl;\n" if ipv6 else ""
    return http + f"""    location / {{ return 301 https://{domain}$request_uri; }}
}}
server {{
    listen 443 ssl;
{listen6_tls}    server_name {domain};
    ssl_certificate {certificate}/fullchain.pem;
    ssl_certificate_key {certificate}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    include {include};
    root {webroot};
    location / {{ try_files $uri $uri/ =404; }}
}}
server {{
    listen 127.0.0.1:{site_port};
    server_name {domain};
    root {webroot};
    location / {{ try_files $uri $uri/ =404; }}
}}
"""


def nginx_config():
    return subprocess.check_output(("nginx", "-T"), stderr=subprocess.STDOUT, text=True, timeout=10)


def read_nginx_config():
    pending = [NGINX / "nginx.conf"]
    seen = set()
    chunks = []
    while pending:
        path = pending.pop()
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if len(seen) > 1024 or not resolved.is_file():
            raise ValueError(f"cannot inspect nginx include: {path}")
        content = re.sub(r"(?m)#.*$", "", resolved.read_text(encoding="utf-8"))
        chunks.append(content)
        for value in re.findall(r"\binclude\s+([^;]+);", content):
            pattern = NGINX / value.strip().strip("'\"")
            pending.extend(Path(name) for name in glob.glob(str(pattern)))
    return "\n".join(chunks)


def install_packages():
    packages = ("nginx", "certbot", "ca-certificates", "build-essential", "libssl-dev", "zlib1g-dev",
                "nftables", "python3-cryptography", "iproute2", "iputils-ping", "mtr-tiny")
    missing = []
    for package in packages:
        result = subprocess.run(("dpkg-query", "-W", "-f=${db:Status-Abbrev}", package),
                                capture_output=True, text=True, timeout=10)
        if result.stdout.strip() != "ii":
            missing.append(package)
    if missing:
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        subprocess.run(("apt-get", "-o", "Acquire::Retries=2", "update"), env=env, check=True, timeout=600)
        subprocess.run(("apt-get", "-y", "--no-install-recommends", "install", *missing),
                       env=env, check=True, timeout=600)


def ensure_free_hostname(domain, config):
    config = re.sub(r"(?m)#.*$", "", config)
    for record in re.findall(r"\bserver_name\s+([^;]+);", config):
        names = {name.strip("'\"").rstrip(".").lower() for name in record.split()}
        if domain in names:
            raise ValueError("nginx already serves this hostname; use a different hostname or manual setup")


def check_webroot(domain, webroot, setup):
    token = secrets.token_hex(16)
    route = f"/.well-known/acme-challenge/{token}"
    challenge = webroot / route.lstrip("/")
    for directory in (challenge.parent.parent, challenge.parent):
        directory.mkdir(mode=0o755, exist_ok=True)
        directory.chmod(0o755)
    setup.write(challenge, token.encode(), 0o644)
    try:
        for _ in range(5):
            connection = http.client.HTTPConnection("127.0.0.1", 80, timeout=2)
            try:
                connection.request("GET", route, headers={"Host": domain})
                response = connection.getresponse()
                if response.status == 200 and response.read(100) == token.encode():
                    return
            except (OSError, http.client.HTTPException):
                pass
            finally:
                connection.close()
            time.sleep(0.5)
        raise ValueError("nginx did not serve the ACME challenge for the new hostname")
    finally:
        challenge.unlink()


def site_paths(domain):
    identity = "netwatch-" + hashlib.sha256(domain.encode()).hexdigest()[:16]
    return identity, WEBROOT / identity, NGINX / "conf.d" / (identity + ".conf"), NGINX / (identity + ".conf")


def listening_ports():
    ports = set()
    for path in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
        if path.exists():
            for line in path.read_text().splitlines()[1:]:
                fields = line.split()
                if fields[3] == "0A":
                    ports.add(int(fields[1].rsplit(":", 1)[1], 16))
    return ports


def preflight(domain, setup, *, report=False):
    domain = hostname(domain)
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("automatic setup supports Linux x86-64, as required by the upstream MTProxy build")
    if platform.freedesktop_os_release().get("ID") not in {"debian", "ubuntu"}:
        raise ValueError("automatic setup supports Debian and Ubuntu with apt and systemd")
    if not Path("/run/systemd/system").is_dir():
        raise ValueError("automatic setup requires a running systemd instance")
    if (CONF / "config.json").exists() or setup.active(RELAY) or setup.active(MTPROXY):
        raise ValueError("a proxy already exists; use proxy adopt")
    try:
        resolved = socket.getaddrinfo(domain, 80, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        raise ValueError(f"{domain} does not resolve; configure its public DNS record first") from error
    ipv6 = any(item[0] == socket.AF_INET6 for item in resolved)
    existing_netwatch = setup.NW_CONFIG.exists() or setup.NW_UNIT.exists()
    if existing_netwatch and not setup.active(NETWATCH):
        raise ValueError("start the existing Netwatch service before setting up the proxy")
    if (setup.NW_DROP_IN.with_name("85-netwatch-telegram-proxy.conf").exists()
            or (setup.NW_CREDENTIALS / "telegram_proxy").exists()):
        raise ValueError("this Netwatch already has a proxy monitor")

    _, webroot, site, include = site_paths(domain)
    index = webroot / "index.html"
    if any(path.exists() or path.is_symlink() for path in (site, include, index)):
        raise ValueError("a site for this hostname is already present")
    if (NGINX / "nginx.conf").is_file():
        ensure_free_hostname(domain, read_nginx_config())
    ports = listening_ports()
    if report:
        print(f"DNS {domain}: " + ", ".join(sorted({item[4][0] for item in resolved})))
        for port in (80, 443, 2398, 8888):
            print(f"TCP {port}: {'listening' if port in ports else 'no listener'}")
    if ports & {2398, 8888}:
        raise ValueError("the MTProxy listener or statistics port is already in use")
    if ports & {80, 443} and not setup.active("nginx.service"):
        raise ValueError("TCP port 80 or 443 has a listener and system nginx is inactive")
    if report:
        print("Local checks passed. Public reachability and certificate issuance are checked during installation.")
    return domain, ipv6, existing_netwatch


def bootstrap(domain, setup, manager, adopt, receipt):
    domain, ipv6, existing_netwatch = preflight(domain, setup)
    identity, webroot, site, include = site_paths(domain)
    index = webroot / "index.html"
    cert_name = identity
    renewals = Path("/etc/letsencrypt/renewal")
    certificates = Path("/etc/letsencrypt/live")
    if (certificates / cert_name).exists() and not (renewals / (cert_name + ".conf")).exists():
        cert_name += "-" + secrets.token_hex(4)
    renewal = renewals / (cert_name + ".conf")
    new_renewal = not renewal.exists()
    install_packages()
    ensure_free_hostname(domain, nginx_config())
    # Hold the temporary port reservations until all three ports have been chosen.
    with socket.socket() as relay, socket.socket() as admin, socket.socket() as origin:
        for listener in (relay, admin, origin):
            listener.bind(("127.0.0.1", 0))
        relay_port, admin_port, site_port = (s.getsockname()[1] for s in (relay, admin, origin))

    with tempfile.TemporaryDirectory(prefix="netwatch-build-") as directory:
        relay_bin, mtproxy_bin = build_components(Path(directory), setup)
        files = (site, include, index, *(() if existing_netwatch else setup.node_files()))
        netwatch_started = False
        try:
            with setup.restore_on_error(files):
                for directory in (WEBROOT, webroot):
                    if not directory.exists():
                        directory.mkdir(mode=0o755)
                        directory.chmod(0o755)
                setup.write(index, b"<!doctype html><meta charset=utf-8><title>Proxy</title><p>Proxy service</p>\n", 0o644)
                setup.write(include, b"", 0o644)
                setup.write(site, vhost(domain, webroot, site_port, include, ipv6=ipv6).encode(), 0o644)
                if f"# configuration file {site}:" not in nginx_config():
                    raise ValueError("nginx does not load the generated site from conf.d")
                if not setup.active("nginx.service"):
                    setup.command("systemctl", "enable", "--now", "nginx.service")
                else:
                    setup.command("systemctl", "reload", "nginx.service")
                check_webroot(domain, webroot, setup)
                subprocess.run(("certbot", "certonly", "--webroot", "--webroot-path", str(webroot), "-d", domain,
                                "--cert-name", cert_name, "--non-interactive", "--agree-tos",
                                "--register-unsafely-without-email", "--keep-until-expiring",
                                "--deploy-hook", "/usr/bin/systemctl reload nginx.service"), check=True, timeout=240)
                certificate = certificates / cert_name
                setup.write(site, vhost(domain, webroot, site_port, include, certificate, ipv6).encode(), 0o644)
                setup.command("nginx", "-t")
                setup.command("systemctl", "reload", "nginx.service")
                setup.command("systemctl", "enable", "--now", "certbot.timer")
                if not existing_netwatch:
                    netwatch_started = True
                    setup.command("bash", str(setup.ROOT / "deploy/netwatch-install.sh"), "--node", "proxy",
                                  "--peer", domain, "--ports", "443", "--activate")
                install(SimpleNamespace(
                    server=domain, base_path="telegram", nginx_include=include, site_port=site_port,
                    relay_port=relay_port, admin_port=admin_port, relay_binary=relay_bin, mtproxy_binary=mtproxy_bin,
                    relay_sha256=hashlib.sha256(relay_bin.read_bytes()).hexdigest(),
                    mtproxy_sha256=hashlib.sha256(mtproxy_bin.read_bytes()).hexdigest(),
                    forward_port=None, slot_count=15, import_keys=False,
                ), setup, manager, adopt, receipt=receipt(domain, cert_name, new_renewal))
        except BaseException:
            if netwatch_started:
                subprocess.run(("systemctl", "disable", "--now", NETWATCH), check=False, timeout=50)
                subprocess.run(("systemctl", "daemon-reload"), check=False, timeout=15)
            if setup.active("nginx.service"):
                subprocess.run(("systemctl", "reload", "nginx.service"), check=False, timeout=15)
            raise
