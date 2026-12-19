#!/usr/bin/env python3
"""Независимые сетевые проверки и диагностика Netwatch."""
import argparse
import collections
import errno
import http.client
import ipaddress
import json
import os
import signal
import ssl
import sqlite3
import threading
import uuid
from pathlib import Path
import concurrent.futures as cf
import re
import socket
import struct
import subprocess
import sys
import time

TICK = 5
WINDOW = 6              # проверок в окне (30 с)
DOWN_AFTER = 3          # столько провалов подряд — обрыв
LOSSY_AFTER = 3         # или столько провалов в окне — связь с потерями
CAPTURE_EVERY = 120
LONG_CAPTURE_EVERY = 1800
BASELINE_EVERY = 3600

NSTAT = ("TcpRetransSegs", "TcpExtTCPTimeouts", "TcpExtTCPLostRetransmit", "TcpAttemptFails",
         "TcpEstabResets", "TcpExtTCPSynRetrans", "UdpRcvbufErrors", "UdpSndbufErrors")


def log(msg):
    print(msg, flush=True)


def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout,
                           env={**os.environ, "LC_ALL": "C"})
        return (p.stdout + p.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"{cmd[0]}: {e.__class__.__name__}"


def read_counters(snmp="/proc/net/snmp", netstat="/proc/net/netstat"):
    """Счётчики ядра вида {'TcpRetransSegs': 123, 'TcpExtTCPTimeouts': 4}."""
    res = {}
    for path in (snmp, netstat):
        try:
            lines = Path(path).read_text().splitlines()
        except OSError:
            continue
        for names, values in zip(lines[::2], lines[1::2]):
            prefix, names = names.split(":", 1)
            for n, v in zip(names.split(), values.split(":", 1)[1].split()):
                try:
                    res[prefix + n] = int(v)
                except ValueError:
                    pass
    return res


def read_cpu(path="/proc/stat"):
    """Счётчики строки `cpu` (user nice system idle iowait irq softirq steal) в тиках."""
    try:
        with open(path) as file:
            for line in file:
                if line.startswith("cpu "):
                    return [int(x) for x in line.split()[1:9]]
    except OSError:
        pass
    return []


def read_net(path="/proc/net/dev"):
    """(принято байт, отправлено байт, отброшено при приёме, при отправке) по всем интерфейсам, кроме lo."""
    rx = tx = rxd = txd = 0
    try:
        for line in Path(path).read_text().splitlines()[2:]:
            name, data = line.split(":", 1)
            if name.strip() == "lo":
                continue
            f = [int(x) for x in data.split()]
            rx, rxd, tx, txd = rx + f[0], rxd + f[3], tx + f[8], txd + f[11]
    except (OSError, ValueError, IndexError):
        pass
    return rx, tx, rxd, txd


def fmt_load(cpu0, cpu1, net0, net1, secs):
    """«cpu 34% (si 12% steal 3%) | сеть ↓12.3 ↑11.8 Мбит/с» — загрузка за промежуток."""
    parts = []
    if cpu0 and cpu1:
        d = [b - a for a, b in zip(cpu0, cpu1)]
        total = sum(d) or 1
        busy = total - d[3] - d[4]
        parts.append(f"cpu {100 * busy / total:.0f}% (si {100 * d[6] / total:.0f}% steal {100 * d[7] / total:.0f}%)")
    if secs > 0:
        rx, tx = ((b - a) * 8 / secs / 1e6 for a, b in zip(net0[:2], net1[:2]))
        drops = (net1[2] - net0[2]) + (net1[3] - net0[3])
        parts.append(f"сеть ↓{rx:.1f} ↑{tx:.1f} Мбит/с" + (f" отброшено {drops}" if drops else ""))
    return " | ".join(parts)


def delta(old, new, keys=NSTAT):
    return {k: new[k] - old[k] for k in keys if k in new and k in old and new[k] != old[k]}


def fmt_delta(d):
    return " ".join(f"{k}+{v}" for k, v in d.items()) or "—"


def mtr_hops(report):
    """Адреса хопов из `mtr -r`: ['10.0.0.1', '???', '1.2.3.4']."""
    return re.findall(r"^\s*\d+\.\|--\s+(\S+)", report, re.M)


class Peer:
    """Окно последних проверок соседа и его состояние: ok / lossy / down."""

    def __init__(self):
        self.window = collections.deque(maxlen=WINDOW)
        self.state = "ok"

    def add(self, ok):
        """Добавляет проверку; возвращает новое состояние, если оно сменилось, иначе None."""
        self.window.append(ok)
        w = list(self.window)
        if len(w) >= DOWN_AFTER and not any(w[-DOWN_AFTER:]):
            new = "down"
        elif w.count(False) >= LOSSY_AFTER:
            new = "lossy"
        elif self.state != "ok" and (len(w) < WINDOW or not all(w)):
            new = self.state if self.state != "down" else "lossy"  # из обрыва — только через потери
        else:
            new = "ok"
        if new != self.state:
            self.state = new
            return new
        return None


ERRORS = {
    errno.ECONNREFUSED: "CONNECTION_REFUSED", errno.ECONNRESET: "TCP_RESET",
    errno.EHOSTUNREACH: "HOST_UNREACHABLE", errno.ENETUNREACH: "NETWORK_UNREACHABLE",
    errno.ETIMEDOUT: "TCP_TIMEOUT", errno.EADDRNOTAVAIL: "LOCAL_ADDRESS_UNAVAILABLE",
    10051: "NETWORK_UNREACHABLE", 10065: "HOST_UNREACHABLE",
    10061: "CONNECTION_REFUSED", 10054: "TCP_RESET", 10060: "TCP_TIMEOUT",
}


def literal(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def resolve(host, family):
    """NSS lookup in a separate process, so a stuck resolver cannot hang a probe."""
    command = ["getent", "ahostsv4" if family == 4 else "ahostsv6", host]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=2)
    except subprocess.TimeoutExpired:
        return (), "DNS_TIMEOUT"
    except OSError:
        return (), "PROBE_UNAVAILABLE"
    addresses = []
    for line in result.stdout.splitlines():
        fields = line.split()
        address = literal(fields[0]) if fields else None
        if address and address.version == family and not getattr(address, "ipv4_mapped", None):
            addresses.append(str(address))
    return tuple(dict.fromkeys(addresses))[:4], ("DNS_FAILURE" if result.returncode else "DNS_NO_ADDRESS")


def dns_udp(address, family, port, timeout):
    transaction = os.urandom(2)
    query = transaction + bytes.fromhex("010000010000000000000000020001")
    with socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_DGRAM) as conn:
        conn.settimeout(timeout)
        conn.connect((address, port))
        conn.send(query)
        reply = conn.recv(4096)
    if len(reply) < 12 or reply[:2] != transaction:
        return "PROTOCOL_FAILURE"
    flags, questions = struct.unpack_from("!HH", reply, 2)
    if flags & 0xF800 != 0x8000 or questions != 1 or reply[12:17] != query[12:17]:
        return "PROTOCOL_FAILURE"
    return "OK" if flags & 15 == 0 else "DNS_APPLICATION_ERROR"


def probe(kind, host, family, addresses, port, timeout=2):
    result = ("PROBE_UNAVAILABLE", None, None)
    for address in addresses[:2]:
        started = time.monotonic()
        phase = "tcp"
        try:
            if kind == "udp_dns":
                code = dns_udp(address, family, port, timeout)
                if code == "OK":
                    return "OK", round((time.monotonic() - started) * 1000, 2), address
                result = code, None, address
                continue
            if kind == "icmp":
                output = run(["ping", f"-{family}", "-n", "-c1", "-W2", address], timeout=3)
                match = re.search(r"time[=<]([\d.]+) ms", output)
                if match:
                    return "OK", float(match[1]), address
                code = "ICMP_NO_REPLY"
                if "Network is unreachable" in output:
                    code = "NETWORK_UNREACHABLE"
                elif "Host Unreachable" in output:
                    code = "HOST_UNREACHABLE"
                elif "FileNotFoundError" in output or "permitted" in output:
                    code = "PROBE_UNAVAILABLE"
                result = code, None, address
                continue
            with socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_STREAM) as conn:
                conn.settimeout(timeout)
                conn.connect((address, port))
                if kind in {"tls", "https"}:
                    phase = "tls"
                    with ssl.create_default_context().wrap_socket(conn, server_hostname=host) as secured:
                        if kind == "https":
                            phase = "http"
                            authority = f"[{host}]" if ":" in host else host
                            request = f"HEAD / HTTP/1.1\r\nHost: {authority}:{port}\r\nConnection: close\r\n\r\n"
                            secured.sendall(request.encode("ascii"))
                            with http.client.HTTPResponse(secured, method="HEAD") as reply:
                                reply.begin()
                                if not 200 <= reply.status < 400:
                                    result = "HTTP_STATUS_FAILURE", None, address
                                    continue
                return "OK", round((time.monotonic() - started) * 1000, 2), address
        except ssl.SSLError:
            result = "TLS_FAILURE", None, address
        except TimeoutError:
            code = "UDP_NO_REPLY" if kind == "udp_dns" else {
                "tcp": "TCP_TIMEOUT", "tls": "TLS_TIMEOUT", "http": "HTTP_TIMEOUT",
            }[phase]
            result = code, None, address
        except http.client.HTTPException:
            result = "HTTP_PROTOCOL_ERROR", None, address
        except OSError as exc:
            result = ERRORS.get(exc.errno, "SOCKET_ERROR"), None, address
    return result


class Watch:
    def __init__(self, args, ports, tls_ports, refs):
        self.args = args
        self.families = tuple(map(int, args.families.split(",")))
        self.targets = {(args.peer, family): [("icmp", 0), *[("tcp", p) for p in ports],
                                             *[("tls", p) for p in tls_ports]]
                        for family in self.families if not literal(args.peer) or literal(args.peer).version == family}
        for ip in args.peer_ip:
            if ip.version in self.families:
                self.targets[str(ip), ip.version] = [("icmp", 0), *[("tcp", p) for p in ports]]
        self.peer_targets = frozenset(self.targets)
        self.discovery = set()
        for host, port in refs:
            ip = literal(host)
            for family in (ip.version,) if ip else self.families:
                checks = self.targets.setdefault((host, family), [])
                if ("tcp", port) not in checks:
                    checks.append(("tcp", port))
        for kind, raw in (("udp_dns", args.udp_dns_refs), ("https", args.https_refs)):
            for host, port in parse_refs(raw):
                ip = literal(host)
                for family in (ip.version,) if ip else self.families:
                    checks = self.targets.setdefault((host, family), [])
                    if (kind, port) not in checks:
                        checks.append((kind, port))
        self.stop = threading.Event()
        self.windows = collections.defaultdict(Peer)
        self.active = {}
        self.samples = collections.defaultdict(collections.Counter)
        self.ring = collections.deque(maxlen=4096)
        self.resolved = {}
        self.routes = {}
        self.latest = {}
        self.snapshot_keys = collections.deque()
        self.recovery_snapshots = {}
        self.last_snapshot = 0
        self.next_minute = self.next_routes = 0
        self.local_state = None
        self.history = None
        self.inventory = None
        self.upload_token = None
        if getattr(args, "upload_urls", None):
            from vpnbot.netwatch_wire import UPLOAD_TOKEN
            try:
                value = (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "report_token").read_text(
                    encoding="utf-8").strip()
                if not UPLOAD_TOKEN.fullmatch(value):
                    raise ValueError
                self.upload_token = value
            except (OSError, KeyError, ValueError):
                self.event("report_upload_credential_unavailable")
        if args.state_dir:
            from vpnbot.netwatch_history import History
            try:
                self.history = History(args.state_dir)
            except (OSError, sqlite3.Error) as error:
                self.event("storage_error", error=type(error).__name__)
            if self.history:
                self.refresh_discovery()
            for record in self.history.active() if self.history else ():
                key = record["destination"], record["family"], record["check"], record.get("port") or 0
                if key[:2] in self.targets and (key[2:] in self.targets[key[:2]] or key[2] == "dns"):
                    self.active[key] = {field: record[field] for field in
                                        ("id", "started", "outcome", *self.endpoint(key))}
                    self.windows[key].state = "down"
        if args.panel_url and self.history:
            try:
                self.inventory = self.make_inventory(args)
            except (OSError, ValueError) as error:
                self.event("panel_settings_error", error=type(error).__name__)

    @staticmethod
    def make_inventory(args):
        from vpnbot.netwatch_panel import PanelInventory
        credential_dir = os.environ.get("CREDENTIALS_DIRECTORY")
        if not credential_dir:
            raise ValueError("panel_url requires a state directory and systemd credentials")
        keyfile = Path(args.state_dir) / "inventory.key"
        if not keyfile.exists():
            fd = os.open(keyfile, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "wb") as file:
                file.write(os.urandom(32))
        credential = (Path(credential_dir) / "panel_token").read_text(encoding="utf-8").strip()
        return PanelInventory(args.panel_url, credential, keyfile.read_bytes(), args.panel_tls_name)

    def event(self, event_type, _state=None, **fields):
        record = {"schema": 1, "ts": time.time(), "source": self.args.node, "type": event_type, **fields}
        log(json.dumps(record, ensure_ascii=False))
        if self.history:
            try:
                self.history.record(record, state=_state)
            except (OSError, ValueError, sqlite3.Error) as error:
                log(json.dumps({"type": "storage_error", "error": type(error).__name__}))
        return record

    def poll_panel(self):
        sample, stats = self.inventory.collect()
        if sample:
            version, inventory = sample
            previous = self.history.get("inventory")
            if not previous or previous["version"] != version:
                old = previous["config"] if previous else {}
                self.event("config_change", previous=previous["version"] if previous else None,
                           current=version, sections=[field for field in inventory if old.get(field) != inventory[field]],
                           _state=("inventory", {"version": version, "config": inventory}))
        previous_stats = self.history.get("panel") or {}
        for field in ("xray", "panel_version", "unavailable"):
            old, new = previous_stats.get(field), stats.get(field)
            if old != new:
                self.event("service_change", service=field, previous=old, current=new)
        previous_profiles = {row["id"]: row for row in previous_stats.get("traffic", []) if row["id"] is not None}
        activity = []
        for row in stats.get("traffic", []):
            prior = previous_profiles.get(row["id"])
            if prior is None:
                continue
            changes = {}
            for field in ("up", "down", "online_clients"):
                before, after = prior.get(field), row.get(field)
                if before is not None and after is not None and before != after:
                    if after < before and field != "online_clients":
                        changes[field + "_counter_reset"] = True
                    else:
                        changes[field + "_delta"] = after - before
            if changes:
                activity.append({"profile_id": row["id"], **changes})
        if activity:
            self.event("profile_activity", profiles=activity, previous_sample=previous_stats.get("ts"))
        self.event("panel_sample", **stats, _state=("panel", {**stats, "ts": time.time()}))
        return bool(stats["unavailable"]) and not sample

    def publish(self):
        if self.history and self.args.report:
            from vpnbot.netwatch_history import publish
            try:
                report = self.history.report(self.args.node, list(self.latest.values()))
                proxy = self.history.get("telegram_proxy")
                if proxy and os.environ.get("NETWATCH_TELEGRAM_PROXY") == "1":
                    report["telegram_proxy"] = proxy
                publish(self.args.report, {**report, "peer_target": self.args.peer,
                                           "peer_ips": list(map(str, self.args.peer_ip))})
                return True
            except (OSError, ValueError, sqlite3.Error) as error:
                log(json.dumps({"type": "report_error", "error": type(error).__name__}))
        return False

    def poll_telegram_proxy(self):
        from vpnbot.netwatch_proxy import probe
        try:
            path = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "telegram_proxy"
            result = probe(json.loads(path.read_bytes()))
        except (OSError, KeyError, ValueError):
            result = {"ok": False, "stage": "configuration", "error": "credential_unavailable", "latency_ms": 0}
        now = time.time()
        previous = self.history.get("telegram_proxy") or {}
        failures = 0 if result["ok"] else previous.get("consecutive_failures", 0) + 1
        result.update(ts=now, consecutive_failures=failures, last_ok=now if result["ok"] else previous.get("last_ok"))
        result["incident_since"] = (None if result["ok"] else
                                    previous.get("incident_since") or (now if failures >= 3 else None))
        self.event("telegram_proxy_sample", **result, _state=("telegram_proxy", result))

    def upload_report(self):
        from vpnbot.netwatch_history import REPORT_LIMIT
        from vpnbot.netwatch_wire import send_report
        try:
            with open(self.args.report, "rb") as file:
                body = file.read(REPORT_LIMIT + 1)
            if len(body) > REPORT_LIMIT:
                raise ValueError
            results = send_report(self.args.upload_urls, self.upload_token, body)
            if any(code != 204 for code in results):
                self.event("report_upload_failed", statuses=results)
        except (OSError, ValueError) as error:
            self.event("report_upload_failed", error=type(error).__name__)

    @staticmethod
    def endpoint(key):
        host, family, kind, port = key
        return {"destination": host, "family": family, "check": kind, "port": port or None,
                "address_type": "ip" if literal(host) else "dns"}

    def observe(self, key, result, observed):
        code, rtt, address = result
        data = {"ts": observed, **self.endpoint(key), "outcome": code, "rtt_ms": rtt, "address": address}
        self.latest[key] = data
        self.samples[key][code] += 1
        self.ring.append(data)
        if code in {"DNS_NO_ADDRESS", "PROBE_UNAVAILABLE", "UDP_NO_REPLY"}:
            return
        state = self.windows[key].add(code == "OK")
        if state and state != "ok" and key not in self.active:
            incident = {"id": uuid.uuid4().hex, "started": observed, **self.endpoint(key)}
            self.active[key] = {**incident, "outcome": code}
            if result[2] and key[2] in {"tcp", "icmp", "tls"} and key not in self.snapshot_keys:
                self.snapshot_keys.appendleft(key)
            recent = [item for item in self.ring if observed - item["ts"] <= 60
                      and all(item[field] == value for field, value in self.endpoint(key).items())]
            self.event("incident_open", **incident, outcome=code, state=state, recent=recent[-20:])
        elif state == "ok" and key in self.active:
            incident = self.active.pop(key)
            if result[2] and key[2] in {"tcp", "icmp", "tls"} and key not in self.snapshot_keys:
                self.snapshot_keys.appendleft(key)
            self.recovery_snapshots[key] = incident["id"]
            self.event("incident_close", **incident, ended=observed, duration_s=observed - incident["started"])

    def diagnostics(self, key, address, previous, incident_id):
        host, family, kind, port = key
        family_flag = f"-{family}"
        cmd = ["mtr", family_flag, "-n", "-r", "-w", "-c", "4", "-G", "1"]
        if kind != "icmp":
            cmd += ["--tcp", "-P", str(port)]
        report = run(cmd + [address], timeout=18)
        hops = mtr_hops(report)
        comparable = (len(hops) == len(previous) and hops and hops[-1] == address == previous[-1])
        if comparable and any(a != b and "???" not in (a, b) for a, b in zip(previous, hops)):
            self.event("route_change", **self.endpoint(key), previous=previous, current=hops)
        fields = {"mtr": report[:6000], "route": run(["ip", family_flag, "route", "get", address], 3)[:1000]}
        if incident_id:
            for label, command in (
                ("sockets", ["ss", "-s"]), ("queues", ["tc", "-s", "qdisc", "show"]),
                ("interfaces", ["ip", "-s", "link"]),
                ("services", ["systemctl", "show", "-p", "Id,ActiveState,NRestarts,ExecMainStartTimestamp",
                              "x-ui.service", "ssh.service"]),
            ):
                fields[label] = run(command, 3)[:4000]
            for label, filename in (
                ("load", "/proc/loadavg"), ("memory", "/proc/meminfo"), ("boot_id", "/proc/sys/kernel/random/boot_id"),
                ("conntrack_count", "/proc/sys/net/netfilter/nf_conntrack_count"),
                ("conntrack_max", "/proc/sys/net/netfilter/nf_conntrack_max"),
            ):
                try:
                    with open(filename) as file:
                        fields[label] = file.read(1600).strip()
                except OSError:
                    pass
            if kind == "icmp":
                fields["path_mtu"] = run(["tracepath", family_flag, "-n", "-m", "15", address], 6)[:2500]
            fields["kernel_counters"] = {k: v for k, v in read_counters().items() if k in NSTAT}
        self.event("diagnostic_snapshot", **self.endpoint(key), address=address, incident_id=incident_id, **fields)
        return key, hops

    def refresh_discovery(self):
        if not self.history:
            return
        inventory = self.history.get("inventory")
        if not inventory:
            return
        for host, family in self.peer_targets:
            checks = self.targets[host, family]
            candidates = {host.lower().rstrip("."), *self.resolved.get((host, family), (0, ()))[1]}
            ports = set()
            for outbound in inventory["config"]["outbounds"]:
                if (outbound["protocol"] in {"vless", "vmess", "trojan", "shadowsocks", "socks", "http"}
                        and outbound["network"] in {"", "tcp", "raw", "ws", "grpc", "xhttp", "httpupgrade"}):
                    for destination in outbound["destinations"]:
                        port = destination.get("port")
                        if destination["host"] in candidates and port and 0 < port <= 65535:
                            ports.add(port)
            ports = set(sorted(ports)[:8])
            added = [port for port in sorted(ports) if ("tcp", port) not in checks]
            removed = {key[3] for key in self.discovery if key[:2] == (host, family) and key[3] not in ports}
            for port in added:
                checks.append(("tcp", port))
                self.discovery.add((host, family, "tcp", port))
            for port in sorted(removed):
                key = host, family, "tcp", port
                checks.remove(("tcp", port))
                self.discovery.remove(key)
                self.latest.pop(key, None)
                self.samples.pop(key, None)
                self.windows.pop(key, None)
                removed_incident = self.active.pop(key, None)
                if removed_incident:
                    observed = time.time()
                    self.event("incident_close", **removed_incident, ended=observed, resolution="endpoint_removed",
                               duration_s=observed - removed_incident["started"])

    def tick(self, pool):
        now = time.monotonic()
        lookups = {}
        for (host, family), checks in self.targets.items():
            ip = literal(host)
            if ip:
                self.resolved[host, family] = (float("inf"), (str(ip),))
            elif now >= self.resolved.get((host, family), (0, ()))[0]:
                lookups[host, family] = pool.submit(resolve, host, family)
        for (host, family), future in lookups.items():
            addresses, code = future.result()
            self.resolved[host, family] = (now + (60 if addresses else 30), addresses)
            self.observe((host, family, "dns", 0), ("OK" if addresses else code, None, None), time.time())
        pending = {}
        for target, checks in self.targets.items():
            host, family = target
            addresses = self.resolved[target][1]
            if not addresses:
                continue
            for kind, port in checks:
                pending[host, family, kind, port] = pool.submit(
                    probe, kind, host, family, addresses, port, self.args.timeout,
                )
        for key, future in pending.items():
            self.observe(key, future.result(), time.time())

    def local_services(self):
        services = run(["systemctl", "show", "-p", "Id,ActiveState,NRestarts,ExecMainStartTimestamp",
                        "netwatch.service", "x-ui.service", "ssh.service"], 3)
        interfaces = run(["ss", "-H", "-lntu"], 3)
        listeners = []
        for line in interfaces.splitlines():
            fields = line.split()
            if len(fields) >= 5 and (fields[0], fields[1]) in {("tcp", "LISTEN"), ("udp", "UNCONN")}:
                address, _, port = fields[4].rpartition(":")
                if port.isdecimal():
                    listeners.append({"protocol": fields[0], "address": address, "port": int(port)})
        v6_addresses = run(["ip", "-6", "-o", "address", "show", "scope", "global"], 3)
        v6_default = run(["ip", "-6", "route", "show", "default"], 3)
        stable = {"state": services[:3000], "ipv6_addresses": v6_addresses[:2000],
                  "ipv6_default": v6_default[:1000], "listeners": sorted(listeners, key=lambda row:
                                                                   (row["protocol"], row["address"], row["port"]))[:256]}
        if self.history and self.history.get("local_services") != stable:
            self.event("service_change", service="local_services", _state=("local_services", stable),
                       count=len(listeners))
        return None, []

    def schedule_snapshot(self, executor, job, now):
        if job is not None:
            if not job.done():
                return job
            key, hops = job.result()
            if hops and key is not None:
                self.routes[key] = hops
        if self.local_state is None or now - self.local_state >= 300:
            self.local_state = now
            return executor.submit(self.local_services)
        if not self.snapshot_keys:
            short = any(time.time() - row["started"] < 1200 for row in self.active.values())
            interval = self.args.snapshot_interval if short else max(self.args.snapshot_interval, LONG_CAPTURE_EVERY)
            if self.active and now - self.last_snapshot >= interval:
                self.snapshot_keys.extend(self.active)
                self.last_snapshot = now
            elif now >= self.next_routes:
                self.snapshot_keys.extend(key for key in self.latest
                                          if key[:2] in self.peer_targets and key[2] in {"tcp", "icmp"})
                self.next_routes = now + BASELINE_EVERY
        while self.snapshot_keys:
            key = self.snapshot_keys.popleft()
            address = self.latest.get(key, {}).get("address")
            recovery_id = self.recovery_snapshots.pop(key, None)
            if address and key[2] in {"tcp", "icmp", "tls"}:
                incident_id = self.active.get(key, {}).get("id") or recovery_id
                return executor.submit(self.diagnostics, key, address, self.routes.get(key, []), incident_id)
        return None

    def loop(self):
        cpu, net, counters = read_cpu(), read_net(), read_counters()
        last = time.monotonic()
        self.next_minute = last + 60
        self.event("started")
        with (cf.ThreadPoolExecutor(max_workers=12) as pool, cf.ThreadPoolExecutor(max_workers=1) as slow,
              cf.ThreadPoolExecutor(max_workers=1) as panel_pool,
              cf.ThreadPoolExecutor(max_workers=1) as upload_pool,
              cf.ThreadPoolExecutor(max_workers=1) as proxy_pool):
            job = panel_job = upload_job = proxy_job = None
            next_panel = next_proxy = 0
            panel_interval = self.args.panel_interval
            while not self.stop.is_set():
                started = time.monotonic()
                self.tick(pool)
                job = self.schedule_snapshot(slow, job, time.monotonic())
                now = time.monotonic()
                if proxy_job and proxy_job.done():
                    try:
                        proxy_job.result()
                    except (OSError, ValueError, sqlite3.Error):
                        self.event("telegram_proxy_poll_error")
                    proxy_job = None
                if (self.history and os.environ.get("NETWATCH_TELEGRAM_PROXY") == "1"
                        and proxy_job is None and now >= next_proxy):
                    proxy_job = proxy_pool.submit(self.poll_telegram_proxy)
                    next_proxy = now + 120
                if panel_job and panel_job.done():
                    try:
                        unavailable = panel_job.result()
                    except (OSError, ValueError, sqlite3.Error, RecursionError) as error:
                        self.event("panel_poll_error", error=type(error).__name__)
                        unavailable = True
                    panel_interval = min(900, max(panel_interval, 60) * 2) if unavailable else self.args.panel_interval
                    next_panel, panel_job = now + panel_interval, None
                    if not unavailable:
                        self.refresh_discovery()
                if self.inventory and panel_job is None and now >= next_panel:
                    panel_job = panel_pool.submit(self.poll_panel)
                if now >= self.next_minute:
                    new_cpu, new_net, new_counters = read_cpu(), read_net(), read_counters()
                    self.event("minute", checks=[{**self.latest[k], "counts": dict(counts)}
                                                for k, counts in self.samples.items()],
                               load=fmt_load(cpu, new_cpu, net, new_net, now - last),
                               kernel_delta=delta(counters, new_counters))
                    cpu, net, counters = new_cpu, new_net, new_counters
                    self.samples.clear()
                    if self.publish() and self.upload_token and (upload_job is None or upload_job.done()):
                        upload_job = upload_pool.submit(self.upload_report)
                    last, self.next_minute = now, now + 60
                delay = max(0.25, self.args.interval - (time.monotonic() - started))
                waiting = time.monotonic()
                stopping = self.stop.wait(delay)
                overrun = time.monotonic() - waiting - delay
                if not stopping and overrun > 1.5:
                    self.event("scheduler_delay", delay_s=round(overrun, 3))
        if self.history:
            self.publish()
            self.history.close()


def parse_refs(s):
    res = []
    for item in filter(None, s.split(",")):
        host, _, port = item.rpartition(":")
        res.append((host.removeprefix("[").removesuffix("]"), int(port)))
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--peer", required=True)
    ap.add_argument("--ports", required=True, help="TCP-порты соседа через запятую")
    ap.add_argument("--refs", default="1.1.1.1:443", help="опорные адреса host:port через запятую")
    ap.add_argument("--peer-ip", action="append", default=[], type=ipaddress.ip_address)
    ap.add_argument("--families", choices=("4", "6", "4,6"), default="4,6", metavar="{4|6|4,6}")
    ap.add_argument("--tls-ports", default="", help="Порты с обычным TLS и проверкой сертификата")
    ap.add_argument("--interval", type=float, default=TICK)
    ap.add_argument("--timeout", type=float, default=2, help="Тайм-аут операций TCP, TLS и UDP")
    ap.add_argument("--snapshot-interval", type=float, default=CAPTURE_EVERY)
    ap.add_argument("--node", default=socket.gethostname())
    ap.add_argument("--state-dir", default=os.environ.get("STATE_DIRECTORY", ""))
    ap.add_argument("--https-refs", default="", help="Контролируемые HTTPS-сервисы host:port")
    ap.add_argument("--udp-dns-refs", default="", help="Контролируемые UDP DNS-рекурсоры host:port")
    ap.add_argument("--panel-url", default=os.environ.get("NETWATCH_PANEL_URL", ""))
    ap.add_argument("--panel-tls-name", default=os.environ.get("NETWATCH_PANEL_TLS_NAME", ""))
    ap.add_argument("--panel-interval", type=float, default=120)
    ap.add_argument("--upload-url", dest="upload_urls", action="append", default=None)
    ap.add_argument("--check-config", action="store_true", help="проверить аргументы и завершиться")
    ap.add_argument("--report", default=os.path.join(os.environ["RUNTIME_DIRECTORY"], "report.json")
                    if "RUNTIME_DIRECTORY" in os.environ else "")
    a = ap.parse_args(argv)
    a.upload_urls = a.upload_urls or os.environ.get("NETWATCH_UPLOAD_URLS", "").split()
    if a.state_dir or a.panel_url or a.upload_urls:
        sys.path.insert(0, os.environ.get("NETWATCH_LIB_DIR", str(Path(__file__).resolve().parents[1])))
    try:
        ports = tuple(dict.fromkeys(map(int, a.ports.split(","))))
        tls_ports = tuple(dict.fromkeys(map(int, filter(None, a.tls_ports.split(",")))))
        refs = tuple(dict.fromkeys(parse_refs(a.refs)))
        app_refs = parse_refs(a.udp_dns_refs) + parse_refs(a.https_refs)
        if len(app_refs) > 8 or any(not 0 < port <= 65535 or not re.fullmatch(r"[a-zA-Z0-9.:%_][a-zA-Z0-9.:%_-]{0,252}", host)
                                    for host, port in app_refs):
            raise ValueError
        if not (1 <= len(ports) <= 16 and len(refs) <= 8 and len(a.peer_ip) <= 4
                and all(0 < p <= 65535 for p in (*ports, *tls_ports, *(p for _, p in refs)))
                and set(tls_ports) <= set(ports) and a.interval >= 2 and a.snapshot_interval >= 60
                and a.interval <= 300 and a.snapshot_interval <= 86400 and 0.25 <= a.timeout <= 5
                and 30 <= a.panel_interval <= 900
                and all(re.fullmatch(r"[a-zA-Z0-9.:%_-]{1,253}", h) for h in (a.peer, a.node, *(h for h, _ in refs)))
                and all(not h.startswith("-") for h in (a.peer, *(h for h, _ in refs)))):
            raise ValueError
        if a.upload_urls:
            from vpnbot.netwatch_wire import NODE, private_url
            if not (a.state_dir and a.report and NODE.fullmatch(a.node) and len(a.upload_urls) <= 2):
                raise ValueError
            a.upload_urls = [private_url(url) for url in a.upload_urls]
    except ValueError:
        ap.error("некорректная комбинация адресов, портов или интервалов")
    if a.check_config:
        return 0
    try:
        watcher = Watch(a, ports, tls_ports, refs)
    except (OSError, ValueError, ImportError, sqlite3.Error) as error:
        ap.exit(1, f"Netwatch initialization failed: {type(error).__name__}\n")
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: watcher.stop.set())
    watcher.loop()


if __name__ == "__main__":
    sys.exit(main())
