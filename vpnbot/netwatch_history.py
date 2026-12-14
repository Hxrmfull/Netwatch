"""Local Netwatch history and bounded reports shared with the administrative UI."""
import collections
import json
from pathlib import Path
import sqlite3
import threading
import time

SCHEMA = 1
REPORT_LIMIT = 1024 * 1024
WINDOWS = (30, 60, 300, 900, 1800, 3600)


def category(event):
    return {
        "TCP_TIMEOUT": "TCP_TIMEOUT", "TCP_RESET": "TCP_RESET",
        "DNS_TIMEOUT": "DNS_FAILURE", "DNS_FAILURE": "DNS_FAILURE",
        "TLS_TIMEOUT": "TLS_FAILURE", "TLS_FAILURE": "TLS_FAILURE",
        "PROTOCOL_FAILURE": "PROTOCOL_FAILURE", "DNS_APPLICATION_ERROR": "PROTOCOL_FAILURE",
        "HTTP_STATUS_FAILURE": "PROTOCOL_FAILURE", "HTTP_PROTOCOL_ERROR": "PROTOCOL_FAILURE",
        "HTTP_TIMEOUT": "DATA_STALL",
        "CONNECTION_REFUSED": "PORT_FAILURE", "HOST_UNREACHABLE": "IP_UNREACHABLE",
        "NETWORK_UNREACHABLE": "IP_UNREACHABLE",
    }.get(event.get("outcome"), "UNKNOWN")


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


class History:
    def __init__(self, directory):
        root = Path(directory)
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.lock = threading.Lock()
        self.db = sqlite3.connect(root / "history.sqlite", timeout=3, check_same_thread=False)
        version = self.db.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, SCHEMA):
            self.db.close()
            raise ValueError("unsupported Netwatch schema")
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA journal_size_limit=4194304;
            PRAGMA max_page_count=32768;
            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS events_by_type ON events(kind, ts);
            CREATE INDEX IF NOT EXISTS events_by_time ON events(ts);
            CREATE TABLE IF NOT EXISTS open_incidents (
                id TEXT PRIMARY KEY, data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS configurations (
                version TEXT PRIMARY KEY, discovered REAL NOT NULL, data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS legacy_incidents (
                id TEXT PRIMARY KEY, started REAL NOT NULL, data TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS legacy_by_start ON legacy_incidents(started);
            CREATE TABLE IF NOT EXISTS state (
                key TEXT PRIMARY KEY, data TEXT NOT NULL
            );
            PRAGMA user_version=1;
        """)
        self.last_prune = 0

    def close(self):
        self.db.close()

    def active(self):
        with self.lock:
            return [json.loads(data) for data, in self.db.execute("SELECT data FROM open_incidents")]

    def import_incidents(self, rows):
        with self.lock, self.db:
            for row in rows:
                self.db.execute("""
                    INSERT INTO legacy_incidents VALUES (?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET data=excluded.data
                    WHERE json_extract(excluded.data, '$.ended') IS NOT NULL
                """, (row["id"], row["started"], encode(row)))
            self.db.execute("DELETE FROM legacy_incidents WHERE id IN ("
                            "SELECT id FROM legacy_incidents ORDER BY started DESC LIMIT -1 OFFSET 20000)")

    def historical(self, source, limit=12):
        with self.lock:
            rows = self.db.execute(
                "SELECT data FROM legacy_incidents WHERE json_extract(data, '$.source') = ? "
                "ORDER BY started DESC LIMIT ?", (source, limit),
            ).fetchall()
        return [json.loads(data) for data, in rows]

    def get(self, key):
        with self.lock:
            row = self.db.execute("SELECT data FROM state WHERE key=?", (key,)).fetchone()
            return json.loads(row[0]) if row else None

    def record(self, record, state=None):
        data = encode(record)
        if len(data.encode("utf-8")) > 256 * 1024:
            raise ValueError("Netwatch event too large")
        with self.lock, self.db:
            now = time.time()
            if now - self.last_prune > 600:
                self.db.execute("DELETE FROM events WHERE ts < ?", (now - 14 * 86400,))
                self.db.execute("DELETE FROM configurations WHERE version IN ("
                                "SELECT version FROM configurations ORDER BY discovered DESC LIMIT -1 OFFSET 64)")
                pages = self.db.execute("PRAGMA page_count").fetchone()[0]
                unused = self.db.execute("PRAGMA freelist_count").fetchone()[0]
                if pages - unused > 20000:
                    self.db.execute("DELETE FROM events WHERE seq IN (SELECT seq FROM events ORDER BY seq LIMIT 5000)")
                self.last_prune = now
            kind = record["type"]
            self.db.execute("INSERT INTO events(ts,kind,data) VALUES (?,?,?)", (record["ts"], kind, data))
            if kind == "incident_open":
                self.db.execute("INSERT OR REPLACE INTO open_incidents VALUES (?,?)", (record["id"], data))
            elif kind == "incident_close":
                self.db.execute("DELETE FROM open_incidents WHERE id=?", (record["id"],))
            if state is not None:
                key, value = state
                self.db.execute("INSERT OR REPLACE INTO state VALUES (?,?)", (key, encode(value)))
                if key == "inventory":
                    self.db.execute("INSERT OR REPLACE INTO configurations VALUES (?,?,?)",
                                    (value["version"], record["ts"], encode(value["config"])))

    def recent(self, kinds, limit, since=None, until=None):
        placeholders = ",".join("?" for _ in kinds)
        with self.lock:
            rows = self.db.execute(
                f"SELECT data FROM events WHERE kind IN ({placeholders}) AND ts >= ? AND ts <= ? ORDER BY ts DESC, seq DESC LIMIT ?",
                (*kinds, 0 if since is None else since, time.time() if until is None else until, limit),
            ).fetchall()
        return [json.loads(data) for data, in rows]

    def correlations(self, started):
        events = self.recent(("config_change", "route_change", "service_change", "profile_activity",
                              "incident_open", "minute", "diagnostic_snapshot"),
                             512, started - max(WINDOWS), started + max(WINDOWS))
        groups = {}
        for window in WINDOWS:
            before, after = collections.Counter(), collections.Counter()
            profiles = set()
            for event in events:
                offset = event["ts"] - started
                if abs(offset) > window:
                    continue
                side = before if offset < 0 else after
                kind = event["type"]
                if kind == "minute":
                    if not event.get("kernel_delta"):
                        continue
                    kind = "kernel_counter_change"
                if kind == "profile_activity":
                    profiles.update(row["profile_id"] for row in event["profiles"])
                side[kind] += 1
            groups[str(window)] = {"before": dict(before), "after": dict(after), "profiles": sorted(profiles)}
        return groups

    def report(self, source, checks):
        now = time.time()
        daily = collections.defaultdict(collections.Counter)
        for minute in self.recent(("minute",), 1441, now - 86400):
            for check in minute.get("checks", []):
                key = (check["destination"], check["family"], check["check"], check["port"])
                daily[key].update(check["counts"])
        current = []
        for check in checks:
            key = (check["destination"], check["family"], check["check"], check["port"])
            counts = daily[key]
            current.append({**check, "counts_24h": counts, "stale": now - check["ts"] > 180})
        active = self.active()
        incidents = active[:32] + self.recent(("incident_close",), 12)
        for incident in incidents:
            incident.pop("recent", None)
            incident["category"] = category(incident)
            incident["duration_s"] = max(0, (incident.get("ended") or now) - incident["started"])
            incident["correlations"] = self.correlations(incident["started"])
            if incident.get("ended"):
                incident["recovery_correlations"] = self.correlations(incident["ended"])
            incident["confidence"] = "observed_probe_only"
            incident["hypotheses"] = ["local_or_remote_service", "network_path", "measurement_limitations"]
        return {"schema": SCHEMA, "ts": now, "source": source, "checks": current, "incidents": incidents,
                "active_count": len(active), "legacy_incidents": self.historical(source),
                "inventory": self.get("inventory"), "panel": self.get("panel"),
                "local_services": self.get("local_services"),
                "changes": self.recent(("config_change", "route_change", "service_change"), 12),
                "snapshots": self.recent(("diagnostic_snapshot",), 8)}


def publish(path, report):
    target = Path(path)
    text = encode(report).encode("utf-8")
    if len(text) > REPORT_LIMIT:
        report = {**report, "snapshots": [], "inventory": None, "details_omitted": True}
        text = encode(report).encode("utf-8")
    if len(text) > REPORT_LIMIT:
        raise ValueError("Netwatch report too large")
    temp = target.with_suffix(".tmp")
    with temp.open("wb") as file:
        file.write(text)
    temp.chmod(0o640)
    temp.replace(target)


def read_report(path):
    try:
        with open(path, "rb") as file:
            body = file.read(REPORT_LIMIT + 1)
        if len(body) > REPORT_LIMIT:
            return None
        report = json.loads(body)
        if isinstance(report, dict) and report.get("schema") == SCHEMA:
            return report
    except (OSError, ValueError):
        pass
    return None
