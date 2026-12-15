"""Приём отчётов агента с домашнего ПК.

HTTP только на 127.0.0.1; снаружи доступен через nginx по секретному пути на публичном HTTPS-сайте. Авторизация — Bearer-токен агента. Одиночный поток (HTTPServer), поэтому одно
соединение SQLite безопасно.
"""
import hmac
import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List, Optional, Tuple

from .store import Store

log = logging.getLogger("vpnbot.agentrx")

SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT, agent TEXT NOT NULL, ts INTEGER NOT NULL,
    received INTEGER NOT NULL, body TEXT NOT NULL
);
"""
MAX_BODY = 64 * 1024


def agent_enabled(store: Store) -> bool:
    return store.get("agent:enabled", "1") == "1"


def latest_reports(store: Store) -> Dict[str, Dict[str, Any]]:
    """Последний отчёт каждого агента: {agent: {id, ts, received, body(dict)}}."""
    if not store.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_reports'").fetchone():
        return {}
    out = {}
    for rid, agent, ts, received, body in store.db.execute(
            "SELECT id, agent, ts, received, body FROM agent_reports WHERE id IN "
            "(SELECT MAX(id) FROM agent_reports GROUP BY agent)"):
        try:
            out[agent] = {"id": rid, "ts": ts, "received": received, "body": json.loads(body)}
        except ValueError:
            continue
    return out


def validate(report: Any) -> Optional[str]:
    if not isinstance(report, dict):
        return "not an object"
    if not isinstance(report.get("agent"), str) or not (0 < len(report["agent"]) <= 32):
        return "bad agent"
    if not isinstance(report.get("results", []), list) or len(report.get("results", [])) > 200:
        return "bad results"
    for r in report.get("results", []):
        if not isinstance(r, dict) or not isinstance(r.get("key"), str) or len(r["key"]) > 80:
            return "bad result"
    return None


class AgentReceiver:
    def __init__(self, listen: str, token: str, store: Store, clock=time.time):
        host, _, port = listen.rpartition(":")
        self.addr = (host or "127.0.0.1", int(port))
        self.token = token
        self.store = store
        self.store.db.executescript(SCHEMA)
        self.clock = clock

    # Логика отделена от HTTP, чтобы её можно было тестировать без сокетов.
    def handle(self, method: str, path: str, auth: str, body: bytes) -> Tuple[int, Dict[str, Any]]:
        if not self.token or not hmac.compare_digest(auth or "", "Bearer " + self.token):
            return 404, {}
        if method == "GET" and path == "/config":
            return 200, {"enabled": agent_enabled(self.store)}
        if method == "POST" and path == "/report":
            if len(body) > MAX_BODY:
                return 413, {}
            try:
                report = json.loads(body.decode("utf-8"))
            except ValueError:
                return 400, {"error": "bad json"}
            err = validate(report)
            if err:
                return 400, {"error": err}
            now = int(self.clock())
            ts = int(report.get("ts") or now)
            self.store.db.execute("INSERT INTO agent_reports (agent, ts, received, body) VALUES (?,?,?,?)",
                                  (report["agent"], ts, now, json.dumps(report, ensure_ascii=False)))
            self.store.db.execute("DELETE FROM agent_reports WHERE received<?", (now - 86400 * 7,))
            return 200, {"ok": True, "enabled": agent_enabled(self.store)}
        return 404, {}

    def serve(self) -> threading.Thread:
        rx = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "nginx"
            sys_version = ""

            def _go(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(min(length, MAX_BODY + 1)) if length else b""
                try:
                    code, obj = rx.handle(method, self.path.split("?", 1)[0], self.headers.get("Authorization", ""), body)
                except Exception:
                    log.exception("agent request failed")
                    code, obj = 500, {}
                data = json.dumps(obj).encode() if obj else b""
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):  # noqa: N802
                self._go("GET")

            def do_POST(self):  # noqa: N802
                self._go("POST")

            def log_message(self, fmt, *args):  # без адресов и путей в журнале
                return

        srv = HTTPServer(self.addr, Handler)
        t = threading.Thread(target=srv.serve_forever, name="agentrx", daemon=True)
        t.start()
        log.info("agent receiver on %s:%s", *self.addr)
        return t


def results_of(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [r for r in report.get("results", []) if r.get("ok") in (True, False)]
