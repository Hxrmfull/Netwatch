"""Два экземпляра бота: основной и резервный. Запуск вместо `python3 -m vpnbot`:
    python3 -m vpnbot.ha -c /etc/vpnbot/config.json

Смотритель держит самого бота дочерним процессом, пока его узел ведущий:
- основной (primary): при старте спрашивает соседа. Если запасной сейчас работает, забирает у него свежую
  базу и останавливает его, потом запускается сам. Пока работает, раз в sync_interval отправляет запасному
  копию базы. Если видит, что запасной тоже работает (связь между узлами пропадала), останавливает его.
- запасной (standby): раз в check_interval спрашивает основного. Если тот fail_threshold раз подряд не отвечает
  или не работает, поднимает бота на последней полученной копии базы. Уступает, когда основной снова работает,
  и сам выходит, если Telegram отвечает 409 (опрашивает другой экземпляр).
Между узлами — HTTPS через nginx по секретному пути (ha_slug), запросы подписаны HMAC (ha_token).
Telegram не даёт опрашивать один токен двум процессам, поэтому работает всегда ровно один бот.
"""
import argparse
import gzip
import hashlib
import hmac
import json
import logging
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import re
import secrets
from contextlib import closing
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional, Tuple

from .netwatch_history import REPORT_LIMIT, encode, publish, read_report
from .config import Config, ConfigError, load
from .netwatch_proxy import NoRedirect
from .proxy_keys import change_at

log = logging.getLogger("vpnbot.ha")

EXIT_CONFLICT = 75       # бот вышел: Telegram опрашивает другой экземпляр (bot.EXIT_CONFLICT)
SIG_WINDOW = 300         # допустимое расхождение часов узлов, с
MAX_BODY = 64 << 20      # предел снимка базы
TICK = 5                 # как часто смотреть на дочерний процесс, с
CONFLICT_HOLD = 1800     # после 409 запасной не поднимается столько секунд (связь между экземплярами потеряна)
SQLITE_MAGIC = b"SQLite format 3\x00"
PROXY_CONTROL_LIMIT = 1024
PROXY_CONTROL_SOCKET = "/run/netwatch-proxy/keys.sock"


# --- подпись запросов -------------------------------------------------------

def sign(token: str, method: str, path: str, ts: str, body: bytes) -> str:
    msg = f"{method}\n{path}\n{ts}\n{hashlib.sha256(body).hexdigest()}".encode()
    return hmac.new(token.encode(), msg, hashlib.sha256).hexdigest()


def verify(token: str, method: str, path: str, ts: str, sig: str, body: bytes, now: float) -> bool:
    try:
        t = int(ts)
    except (TypeError, ValueError):
        return False
    if abs(now - t) > SIG_WINDOW:
        return False
    return hmac.compare_digest(sign(token, method, path, ts, body), sig or "")


# --- снимки базы --------------------------------------------------------------

def make_snapshot(db_path: str) -> bytes:
    """Согласованная копия базы (sqlite backup — работает, пока бот пишет), сжатая gzip."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(db_path) or ".", suffix=".snap")
    os.close(fd)
    try:
        src, dst = sqlite3.connect(db_path, timeout=30), sqlite3.connect(tmp)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        with open(tmp, "rb") as f:
            return gzip.compress(f.read(), 6)
    finally:
        for p in (tmp, tmp + "-wal", tmp + "-shm"):
            if os.path.exists(p):
                os.remove(p)


def import_snapshot(db_path: str, gz: bytes) -> None:
    """Подменить базу снимком. Вызывать, только когда бот остановлен."""
    raw = gzip.decompress(gz)
    if not raw.startswith(SQLITE_MAGIC):
        raise ValueError("снимок — не база SQLite")
    tmp = db_path + ".import"
    with open(tmp, "wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    try:
        c = sqlite3.connect(tmp)
        try:
            ok = c.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            c.close()
        if ok != "ok":
            raise ValueError(f"снимок повреждён: {ok}")
    except Exception:
        os.remove(tmp)
        raise
    finally:
        for suf in ("-wal", "-shm"):
            if os.path.exists(tmp + suf):
                os.remove(tmp + suf)
    for suf in ("-wal", "-shm"):
        if os.path.exists(db_path + suf):
            os.remove(db_path + suf)
    os.replace(tmp, db_path)


# --- сосед ------------------------------------------------------------------

class Peer:
    def __init__(self, base: str, slug: str, token: str, timeout: float = 15):
        self.base = base.rstrip("/") + "/" + slug.strip("/") + "/"
        self.token = token
        self.timeout = timeout
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _req(self, method: str, name: str, body: bytes = b"", timeout: Optional[float] = None, limit=MAX_BODY,
             opener=None) -> Tuple[int, bytes]:
        ts = str(int(time.time()))
        req = urllib.request.Request(self.base + name, data=body if method == "POST" else None, method=method,
                                     headers={"X-HA-Ts": ts, "X-HA-Sig": sign(self.token, method, "/" + name, ts, body),
                                              "Content-Type": "application/octet-stream"})
        with (opener or self._opener).open(req, timeout=timeout or self.timeout) as resp:
            return resp.status, resp.read(limit + 1)

    def proxy_key_change(self, action, slots):
        body = json.dumps({"action": action, "slots": slots, "nonce": secrets.token_hex(16)}).encode()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        try:
            code, answer = self._req("POST", "proxy-keys", body, timeout=8 if action == "check" else 36,
                                     limit=PROXY_CONTROL_LIMIT, opener=opener)
            return code == 200 and json.loads(answer) == {"ok": True}
        except (OSError, ValueError):
            return False


    def status(self) -> Optional[Dict[str, Any]]:
        try:
            code, body = self._req("GET", "status")
            return json.loads(body.decode()) if code == 200 else None
        except (urllib.error.URLError, OSError, ValueError) as e:
            log.info("сосед: статус недоступен (%s)", type(getattr(e, "reason", e)).__name__)
            return None

    def netwatch_report(self, local: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        try:
            method, payload = ("POST", encode(local).encode("utf-8")) if local is not None else ("GET", b"")
            try:
                code, body = self._req(method, "netwatch", payload, timeout=3, limit=REPORT_LIMIT)
            except urllib.error.HTTPError as error:
                if method != "POST" or error.code not in (404, 405):
                    raise
                code, body = self._req("GET", "netwatch", timeout=3, limit=REPORT_LIMIT)
            if code == 200 and len(body) <= REPORT_LIMIT:
                report = json.loads(body)
                if isinstance(report, dict) and report.get("schema") == 1:
                    return report
        except (OSError, ValueError):
            pass
        return None

    def push(self, gz: bytes) -> bool:
        try:
            return self._req("POST", "db", gz, timeout=60)[0] == 200
        except (urllib.error.URLError, OSError) as e:
            log.info("сосед: копия базы не принята (%s)", e)
            return False

    def release(self) -> Tuple[bool, Optional[bytes]]:
        """Попросить соседа остановить бота. Ответ — снимок его базы (если он работал)."""
        try:
            code, body = self._req("POST", "release", timeout=90)
            return code == 200, (body or None)
        except (urllib.error.URLError, OSError) as e:
            log.info("сосед: release не выполнен (%s)", e)
            return False, None


# --- смотритель ---------------------------------------------------------------

class Supervisor:
    def __init__(self, cfg: Config, config_path: str, peer: Peer, clock: Callable[[], float] = time.time,
                 spawn: Optional[Callable[[], Any]] = None, notify: Optional[Callable[[str], None]] = None):
        self.cfg, self.ha = cfg, cfg.ha
        self.config_path = config_path
        self.peer = peer
        self.clock = clock
        self._spawn = spawn or self._spawn_child
        self._notify = notify or self._notify_admins
        self.lock = threading.RLock()
        self.child = None
        self.active = False
        self.since = clock()
        self.fails = 0
        self.last_sync = 0.0
        self.last_check = 0.0
        self.hold_until = 0.0
        self.started = False

    # дочерний процесс
    def _spawn_child(self):
        env = dict(os.environ)
        if self.ha.role == "standby":
            env["VPNBOT_EXIT_ON_CONFLICT"] = "1"
        return subprocess.Popen([sys.executable, "-m", "vpnbot", "-c", self.config_path], env=env)

    def _stop_child(self, timeout: float = 20) -> None:
        ch, self.child = self.child, None
        if ch is None or ch.poll() is not None:
            return
        ch.terminate()
        try:
            ch.wait(timeout)
        except subprocess.TimeoutExpired:
            ch.kill()
            ch.wait(5)

    def _notify_admins(self, text: str) -> None:
        from .tg import Telegram, TelegramError
        tg = Telegram(self.cfg.bot_token, proxy=self.cfg.telegram_proxy)
        for aid in self.cfg.admin_ids:
            try:
                tg.send(aid, text)
            except TelegramError as e:
                log.warning("уведомление админу: %s", e)

    def notify(self, text: str) -> None:
        threading.Thread(target=self._notify, args=(text,), daemon=True).start()

    # переходы
    def become_active(self, why: str) -> None:
        with self.lock:
            if self.active:
                return
            self.child = self._spawn()
            self.active, self.since, self.fails = True, self.clock(), 0
            log.info("ведущий: %s", why)

    def become_passive(self, why: str) -> None:
        with self.lock:
            self._stop_child()
            self.active, self.since, self.fails = False, self.clock(), 0
            log.info("ведомый: %s", why)

    # обработчики соседа
    def h_status(self) -> Dict[str, Any]:
        with self.lock:
            alive = self.child is not None and self.child.poll() is None
            return {"node": self.ha.node, "role": self.ha.role, "active": bool(self.active and alive),
                    "since": int(self.since)}

    def store_peer_netwatch(self, report: Any) -> bool:
        path = self.cfg.monitor.netwatch_peer_report
        if not path or not isinstance(report, dict) or report.get("schema") != 1:
            return False
        source, timestamp = report.get("source"), report.get("ts")
        if (not isinstance(source, str) or not source or source == self.ha.node
                or (self.ha.peer_node and source != self.ha.peer_node)
                or type(timestamp) not in (int, float) or not 0 < timestamp <= self.clock() + 300):
            return False
        with self.lock:
            cached = read_report(path)
            cached_ts = cached.get("ts") if cached and cached.get("source") == source else None
            if type(cached_ts) in (int, float) and cached_ts >= timestamp:
                return True
            try:
                publish(path, report)
                return True
            except (OSError, ValueError) as error:
                log.warning("Netwatch peer report unavailable (%s)", type(error).__name__)
                return False

    def h_db(self, gz: bytes) -> Tuple[int, str]:
        with self.lock:
            if self.active:
                return 409, "этот узел сейчас ведущий"
            try:
                raw = gzip.decompress(gz)
            except (OSError, EOFError):
                return 400, "не gzip"
            if not raw.startswith(SQLITE_MAGIC):
                return 400, "не база SQLite"
            tmp = self.ha.snapshot_path + ".tmp"
            with open(tmp, "wb") as f:
                f.write(gz)
            os.replace(tmp, self.ha.snapshot_path)
            return 200, "ok"

    def h_release(self) -> bytes:
        with self.lock:
            if not self.active:
                return b""
            self._stop_child()
            try:
                gz = make_snapshot(self.cfg.db_path)
            except (OSError, sqlite3.Error) as e:
                log.warning("снимок при передаче: %s", e)
                gz = b""
            self.active, self.since, self.fails = False, self.clock(), 0
            log.info("ведомый: сосед забрал работу")
        return gz  # о возврате сообщит забравший

    # главный цикл
    def step(self) -> None:
        now = self.clock()
        with self.lock:
            died = self.active and self.child is not None and self.child.poll() is not None
            code = self.child.returncode if died else None
        if died:
            if code == EXIT_CONFLICT and self.ha.role == "standby":
                self.become_passive("Telegram опрашивает другой экземпляр (409)")
                self.hold_until = now + CONFLICT_HOLD
                self.notify(f"ℹ️ Бот работает на другом сервере — запасной на {self.ha.node} остановлен.")
            else:
                log.warning("бот вышел с кодом %s — перезапуск", code)
                with self.lock:
                    self.child = self._spawn()
        if self.started and now - self.last_check < self.ha.check_interval:
            return
        self.last_check = now
        if self.ha.role == "primary":
            self._step_primary(now)
        else:
            self._step_standby(now)
        monitor = self.cfg.monitor
        if monitor.netwatch_report and monitor.netwatch_peer_report:
            local = read_report(monitor.netwatch_report)
            report = self.peer.netwatch_report(local)
            if report:
                self.store_peer_netwatch(report)

    def _step_primary(self, now: float) -> None:
        st = self.peer.status()
        if not self.active:
            took = False
            if st and st.get("active"):
                ok, gz = self.peer.release()
                if gz:
                    try:
                        import_snapshot(self.cfg.db_path, gz)
                        took = True
                    except (OSError, ValueError, sqlite3.Error) as e:
                        log.warning("база от соседа не подошла (%s) — работаю на своей", e)
            self.started = True
            self.become_active("старт" + (" — база забрана у запасного" if took else ""))
            if took:
                self.notify(f"✅ Бот снова работает на {self.ha.node}: запасной на {self.ha.peer_node} остановлен, "
                            f"его база перенесена.")
            return
        if st and st.get("active"):
            log.warning("запасной тоже работает — останавливаю его")
            self.peer.release()
            return
        if st is not None and now - self.last_sync >= self.ha.sync_interval:
            try:
                if self.peer.push(make_snapshot(self.cfg.db_path)):
                    self.last_sync = now
            except (OSError, sqlite3.Error) as e:
                log.warning("снимок для соседа: %s", e)

    def _step_standby(self, now: float) -> None:
        self.started = True
        st = self.peer.status()
        primary_up = bool(st and st.get("active"))
        if self.active:
            if primary_up:
                self.become_passive("основной снова работает")
                self.notify(f"ℹ️ {self.ha.peer_node or 'Основной сервер'} снова работает — запасной на "
                            f"{self.ha.node} остановлен.")
            return
        self.fails = 0 if primary_up else self.fails + 1
        if self.fails < self.ha.fail_threshold or now < self.hold_until:
            return
        note = "копии базы нет — работаю на прежней"
        p = self.ha.snapshot_path
        if os.path.exists(p):
            try:
                with open(p, "rb") as f:
                    import_snapshot(self.cfg.db_path, f.read())
                note = "данные на " + time.strftime("%d.%m %H:%M", time.localtime(os.path.getmtime(p)))
            except (OSError, ValueError, sqlite3.Error) as e:
                note = f"копия базы не подошла ({e}) — работаю на прежней"
        minutes = self.fails * self.ha.check_interval // 60
        self.become_active(f"основной не отвечает {self.fails} раз подряд")
        self.notify(f"⚠️ {self.ha.peer_node or 'Основной сервер'} не отвечает {minutes} мин — бот работает на "
                    f"запасном ({self.ha.node}); {note}. Изменения после этого времени не перенесены.")

    def shutdown(self) -> None:
        with self.lock:
            self._stop_child()


def proxy_request(cfg, body, now):
    request = json.loads(body)
    if not isinstance(request, dict) or set(request) != {"action", "slots", "nonce"}:
        raise ValueError("invalid proxy control request")
    nonce = request["nonce"]
    if not isinstance(nonce, str) or not re.fullmatch(r"[a-f0-9]{32}", nonce):
        raise ValueError("invalid request nonce")
    path = os.path.join(os.path.dirname(cfg.db_path), "proxy-key-requests.sqlite")
    with closing(sqlite3.connect(path, timeout=2)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS requests(nonce TEXT PRIMARY KEY, received REAL NOT NULL)")
        db.execute("DELETE FROM requests WHERE received < ?", (now - SIG_WINDOW * 2 - 60,))
        accepted = db.execute("INSERT OR IGNORE INTO requests VALUES(?, ?)", (nonce, now)).rowcount
    return bool(accepted) and change_at(PROXY_CONTROL_SOCKET, request["action"], request["slots"])


def make_handler(sup: Supervisor):
    token, prefix = sup.ha.token, "/" + sup.ha.slug.strip("/")

    def endpoint(raw: str) -> str:
        """/status — и когда nginx срезал секретный путь, и когда запрос пришёл с ним."""
        path = raw.split("?", 1)[0]
        if prefix != "/" and path.startswith(prefix + "/"):
            path = path[len(prefix):]
        return path

    class Handler(BaseHTTPRequestHandler):
        def _auth(self, body: bytes) -> bool:
            return verify(token, self.command, endpoint(self.path), self.headers.get("X-HA-Ts", ""),
                          self.headers.get("X-HA-Sig", ""), body, time.time())

        def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if not self._auth(b""):
                return self._send(401, b"{}")
            if endpoint(self.path) == "/status":
                return self._send(200, json.dumps(sup.h_status()).encode())
            if endpoint(self.path) == "/netwatch" and sup.cfg.monitor.netwatch_peer_report:
                report = read_report(sup.cfg.monitor.netwatch_report)
                if report:
                    return self._send(200, encode(report).encode("utf-8"))
            self._send(404, b"{}")

        def do_POST(self) -> None:
            path = endpoint(self.path)
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._send(400, b"{}")
            if n < 0:
                return self._send(400, b"{}")
            limits = {"/netwatch": REPORT_LIMIT, "/proxy-keys": PROXY_CONTROL_LIMIT}
            if n > limits.get(path, MAX_BODY):
                return self._send(413, b"{}")
            if path == "/proxy-keys":
                self.connection.settimeout(4)
            body = self.rfile.read(n) if n else b""
            if not self._auth(body):
                return self._send(401, b"{}")
            if path == "/proxy-keys" and "ha-peer" in sup.cfg.proxy_control.values():
                try:
                    accepted = proxy_request(sup.cfg, body, time.time())
                except (OSError, ValueError, RecursionError, sqlite3.Error):
                    accepted = False
                return self._send(200 if accepted else 409, json.dumps({"ok": accepted}).encode())
            if path == "/netwatch" and sup.cfg.monitor.netwatch_peer_report:
                try:
                    peer_report = json.loads(body)
                except (ValueError, RecursionError):
                    return self._send(400, b"{}")
                if not sup.store_peer_netwatch(peer_report):
                    return self._send(400, b"{}")
                local = read_report(sup.cfg.monitor.netwatch_report)
                return self._send(200, encode(local or {}).encode("utf-8"))
            if path == "/db":
                code, msg = sup.h_db(body)
                return self._send(code, json.dumps({"msg": msg}, ensure_ascii=False).encode())
            if path == "/release":
                return self._send(200, sup.h_release(), "application/octet-stream")
            self._send(404, b"{}")

        def log_message(self, fmt: str, *args: Any) -> None:
            log.debug("http: " + fmt, *args)

    return Handler


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vpnbot.ha")
    ap.add_argument("-c", "--config", default="/etc/vpnbot/config.json")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        cfg = load(args.config)
    except ConfigError as e:
        print(f"config: {e}", file=sys.stderr)
        return 2
    if not cfg.ha.enabled:
        print("config: раздел ha выключен — запускайте python3 -m vpnbot", file=sys.stderr)
        return 2
    if cfg.prefer_ipv4:
        from .__main__ import prefer_ipv4
        prefer_ipv4()
    receiver = None
    if cfg.netwatch_tokens:
        from .netwatch_receiver import start_receiver
        receiver = start_receiver(cfg)
    sup = Supervisor(cfg, args.config, Peer(cfg.ha.peer_base, cfg.ha.slug, cfg.ha.token))
    host, port = cfg.ha.listen.rsplit(":", 1)
    srv = ThreadingHTTPServer((host, int(port)), make_handler(sup))
    threading.Thread(target=srv.serve_forever, name="ha-http", daemon=True).start()
    stop = threading.Event()

    def on_term(signum, frame):
        stop.set()

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    log.info("смотритель: узел %s, роль %s, сосед %s", cfg.ha.node, cfg.ha.role, cfg.ha.peer_node)
    try:
        while not stop.is_set():
            try:
                sup.step()
            except Exception:
                log.exception("шаг смотрителя")
            stop.wait(TICK)
    finally:
        sup.shutdown()
        srv.shutdown()
        if receiver:
            receiver.shutdown()
            receiver.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
