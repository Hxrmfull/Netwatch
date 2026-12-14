"""Мониторинг: проверки, состояния, тревоги, статус и суточная сводка.

Работает в отдельном потоке со своим соединением SQLite и своими объектами Panel,
поэтому долгие проверки не задерживают ответы бота.
"""
import datetime as dt
import hashlib
import json
import logging
import random
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import mtproto, screens, views, widgets
from .agentrx import agent_enabled, latest_reports, results_of
from .config import Config
from .deliver import Out
from .panel import Panel, PanelError
from .store import Store
from .tg import Telegram, TelegramError
from .util import client_name, esc, human_bytes

log = logging.getLogger("vpnbot.monitor")
RESERVE_PREFIX = "🛟"  # запасные выходы RU (bot_route): только для бота, не каскад людей
HIST_SLOT = 3600   # с: ячейка истории в виджете статуса
HIST_SLOTS = 24    # ячеек на полосе (сутки)

MON_SCHEMA = """
CREATE TABLE IF NOT EXISTS mon_state (
    key TEXT PRIMARY KEY, ok INTEGER NOT NULL, fails INTEGER NOT NULL,
    since INTEGER NOT NULL, alerted INTEGER NOT NULL, last_alert INTEGER NOT NULL,
    title TEXT NOT NULL, detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS mon_log (ts INTEGER NOT NULL, text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS mon_seen (h TEXT PRIMARY KEY, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS mon_hist (slot INTEGER NOT NULL, key TEXT NOT NULL, bad INTEGER NOT NULL,
    PRIMARY KEY (slot, key));
"""

LOGIN_RE = re.compile(r'(failed login|logged in successfully): username="?([^",]*)"?, IP="?([^",]*)"?'
                      r'(?:, reason="?([^",]*)"?)?')


@dataclass
class Result:
    key: str
    ok: bool
    title: str
    detail: str = ""
    group: str = ""
    threshold: int = 0  # сколько неудач подряд до тревоги; 0 — fail_threshold из конфига


@dataclass
class Cycle:
    results: List[Result] = field(default_factory=list)
    events: List[str] = field(default_factory=list)   # разовые сообщения (вход в панель, смена версии)
    snapshot: Dict[str, Any] = field(default_factory=dict)


def apply_cost(costs: List[Dict[str, Any]], tag: str) -> float:
    for c in costs or []:
        m = str(c.get("match", ""))
        hit = re.search(m, tag) is not None if c.get("regexp") else m == tag
        if hit:
            return float(c.get("value", 1))
    return 1.0


def pick_active(chans: List[Dict[str, Any]], fallback: str = "") -> str:
    """Какой канал выберет leastLoad: живые по возрастанию cost, затем задержки.

    При большой разнице cost влияние разброса RTT менее существенно."""
    alive = [c for c in chans if c.get("alive")]
    if not alive:
        return fallback
    alive.sort(key=lambda c: (c.get("cost", 1.0), c.get("delay", 0)))
    return alive[0]["tag"]


PING_FAIL_RE = re.compile(r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) WARNING - XRAY: app/observatory/burst: "
                          r"error ping \S+ with (.+?): [A-Za-z]+ \"")


def _zone(name: str):
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name)
    except Exception:
        return None


def find_blackouts(lines: List[str], channels: List[str], log_tz: str = "UTC",
                   min_minutes: int = 2) -> List[Tuple[int, int, int]]:
    """Короткие обрывы всего каскада по журналу проверок Xray (проба каждые ~10 с).

    Минута «тёмная», если в ней не ответили почти все каналы (все, кроме одного; при двух — оба).
    Тёмные минуты с промежутком не больше 2 минут склеиваются. Возвращает
    [(начало, конец, сколько каналов падало в худшую минуту)] в unix-времени, конец — конец последней минуты."""
    chans = set(channels)
    if not chans:
        return []
    need = max(2, len(chans) - 1) if len(chans) > 2 else len(chans)
    tz = _zone(log_tz)
    minutes: Dict[int, set] = {}
    for line in lines:
        m = PING_FAIL_RE.match(line)
        if not m or m.group(2) not in chans:
            continue
        try:
            t = dt.datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S").replace(tzinfo=tz or dt.timezone.utc)
        except ValueError:
            continue
        minutes.setdefault(int(t.timestamp()) // 60, set()).add(m.group(2))
    dark = sorted(mi for mi, s in minutes.items() if len(s) >= need)
    out: List[Tuple[int, int, int]] = []
    group: List[int] = []
    for mi in dark + [None]:
        if group and (mi is None or mi - group[-1] > 3):
            if len(group) >= min_minutes:
                out.append((group[0] * 60, group[-1] * 60 + 60, max(len(minutes[g]) for g in group)))
            group = []
        if mi is not None:
            group.append(mi)
    return out


class Monitor:
    def __init__(self, cfg: Config, tg: Telegram, panels: Dict[str, Panel], store: Store,
                 clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep):
        self.cfg = cfg
        self.m = cfg.monitor
        self.tg = tg
        self.panels = panels
        self.order = [k for k in cfg.panel_order if k in panels] or list(panels)
        self.store = store
        self.store.db.executescript(MON_SCHEMA)
        self.clock = clock
        self.sleep = sleep
        self._last_run: Dict[str, float] = {}
        self._balancer_cache: Tuple[float, Dict[str, Any]] = (0.0, {})
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.out = Out(tg, store, cfg.ui_rich, cfg.is_quiet, clock)

    # =================================================================
    # Цикл
    # =================================================================

    def thread(self) -> threading.Thread:
        t = threading.Thread(target=self.run_forever, name="monitor", daemon=True)
        t.start()
        return t

    def run_forever(self) -> None:
        log.info("monitor started, interval %ss", self.m.interval)
        next_at = 0.0
        while True:
            try:
                next_at = self._step(next_at)
            except Exception:
                # Поток мониторинга не должен умирать ни при каких ошибках.
                log.exception("monitor step failed")
                next_at = self.clock() + self.m.interval
            try:
                self.sleep(2)
            except SystemExit:
                return

    def _step(self, next_at: float) -> float:
        now = self.clock()
        req = self.store.get("mon:run_now", "")
        if now < next_at and not req:
            return next_at
        try:
            self.process(self.run_once(force=bool(req)))
        except Exception:
            log.exception("monitor cycle failed")
        if req:
            self.store.put("mon:run_now", "")
            self._reply_status(req)
        try:
            self.daily()
        except Exception:
            log.exception("daily summary failed")
        return now + self.m.interval * random.uniform(0.8, 1.2)

    def _due(self, group: str, every: float, force: bool) -> bool:
        """Проверки, видимые снаружи, идут не по ровному таймеру: интервал ±25 %."""
        now = self.clock()
        if force or now >= self._last_run.get(group, 0.0):
            self._last_run[group] = now + every * random.uniform(0.75, 1.25)
            return True
        return False

    def run_once(self, force: bool = False) -> Cycle:
        cyc = Cycle(snapshot={"ts": int(self.clock()), "servers": {}, "cascade": {}, "checks": {}})
        plan = [
            (True, self.check_panels),
            (bool(self.m.balancer_panel), self.check_cascade),
            (bool(self.m.balancer_panel) and self._due("blackouts", 120, force), self.check_blackouts),
            (bool(self.m.relays), self.check_relays),
            (bool(self.m.mtproxy) and self._due("mtproxy", 300, force), self.check_mtproxy),
            (bool(self.m.domains) and self._due("sites", 1800, force), self.check_sites),
            (bool(self.m.ports) and self._due("ports", 1800, force), self.check_ports),
            (True, self.check_logins),
            (True, self.check_agents),
        ]
        for enabled, fn in plan:
            if not enabled:
                continue
            try:
                fn(cyc)
            except Exception:
                # Ошибка в одной группе не должна ломать остальные проверки.
                log.exception("check %s failed", fn.__name__)
        return cyc

    # =================================================================
    # Проверки
    # =================================================================

    def check_panels(self, cyc: Cycle) -> None:
        for k in self.order:
            p = self.panels[k]
            srv: Dict[str, Any] = {"title": p.title}
            try:
                st = p.status()
            except PanelError as e:
                cyc.results.append(Result(f"panel:{k}", False, f"Панель {p.title}", str(e), "servers"))
                srv["error"] = str(e)
                cyc.snapshot["servers"][k] = srv
                continue
            cyc.results.append(Result(f"panel:{k}", True, f"Панель {p.title}", "", "servers"))
            xray = st.get("xray") or {}
            state, ver = str(xray.get("state", "")), str(xray.get("version", ""))
            cyc.results.append(Result(f"xray:{k}", state == "running", f"Xray {p.title}",
                                      state if state != "running" else ver, "servers"))
            prev = self.store.get(f"mon:xrayver:{k}", "")
            if ver and prev and ver != prev:
                note = " — 26.9.x ломает sing-box-клиенты (Hiddify, NekoBox, Karing)" if ver.lstrip("v").startswith("26.9") else ""
                cyc.events.append(f"🔄 Xray на {esc(p.title)}: {esc(prev)} → <b>{esc(ver)}</b>{note}")
            if ver:
                self.store.put(f"mon:xrayver:{k}", ver)
            disk = st.get("disk") or {}
            pct = 100.0 * float(disk.get("current", 0)) / float(disk.get("total") or 1)
            cyc.results.append(Result(f"disk:{k}", pct < self.m.disk_warn_pct, f"Диск {p.title}",
                                      f"{pct:.0f}%", "servers"))
            mem = st.get("mem") or {}
            try:
                online = len(p.onlines())
            except PanelError:
                online = None
            srv.update({
                "xray": ver, "state": state, "cpu": round(float(st.get("cpu", 0)), 1),
                "mem": round(100.0 * float(mem.get("current", 0)) / float(mem.get("total") or 1)),
                "disk": round(pct), "uptime": int(st.get("uptime", 0)), "online": online,
            })
            cyc.snapshot["servers"][k] = srv

    def _balancer(self, p: Panel) -> Dict[str, Any]:
        at, cached = self._balancer_cache
        if cached and self.clock() - at < 600:
            return cached
        conf = p.config_json()
        bals = ((conf.get("routing") or {}).get("balancers")) or []
        bal = next((b for b in bals if not self.m.balancer_tag or b.get("tag") == self.m.balancer_tag), {})
        info = {
            "tag": bal.get("tag", ""),
            "selector": list(bal.get("selector") or []),
            "fallback": bal.get("fallbackTag", ""),
            "costs": ((bal.get("strategy") or {}).get("settings") or {}).get("costs") or [],
        }
        self._balancer_cache = (self.clock(), info)
        return info

    def check_cascade(self, cyc: Cycle) -> None:
        p = self.panels.get(self.m.balancer_panel)
        if not p:
            return
        try:
            bal = self._balancer(p)
            obs = {o.get("tag"): o for o in p.observatory()}
        except PanelError as e:
            cyc.results.append(Result("cascade", False, "Каскад", f"нет данных: {e}", "cascade"))
            return
        tags = bal["selector"] or sorted(obs)
        chans = []
        for t in tags:
            o = obs.get(t)
            alive = bool(o and o.get("alive"))
            delay = int(o.get("delay", 0)) if o else 0
            chans.append({"tag": t, "alive": alive, "delay": delay, "cost": apply_cost(bal["costs"], t),
                          "known": o is not None})
        active = pick_active(chans, bal["fallback"])
        alive_cost = [c["cost"] for c in chans if c["alive"] and c["tag"] == active]
        # Каналы ниже используемого по приоритету трафик сейчас не несут: их короткие сбои — не повод будить.
        quiet = max(self.m.fail_threshold, -(-self.m.standby_quiet_min * 60 // self.m.interval))
        for c in chans:
            t = c["tag"]
            if t.startswith(RESERVE_PREFIX):
                continue  # запасные выходы (🛟…) видны на экране, но тревог по ним нет — это не каскад до FI
            standby = bool(alive_cost) and c["cost"] > alive_cost[0]
            cyc.results.append(Result(f"chan:{t}", c["alive"], f"Канал «{t}»",
                                      f"{c['delay']} мс" if c["alive"] else ("нет данных" if not c["known"] else "не отвечает"),
                                      "cascade", quiet if standby else 0))
        for c in chans:
            c.pop("known")
        any_alive = any(c["alive"] for c in chans if not c["tag"].startswith(RESERVE_PREFIX))
        cyc.results.append(Result("cascade", any_alive, "Каскад RU → FI",
                                  "" if any_alive else "все каналы не отвечают", "cascade"))
        cyc.snapshot["cascade"] = {"active": active, "chans": chans, "balancer": bal["tag"]}
        # Смена активного канала — после двух одинаковых наблюдений подряд.
        prev = self.store.get("mon:active", "")
        cand, n = self.store.get("mon:active_cand", ""), int(self.store.get("mon:active_cand_n", "0") or 0)
        n = n + 1 if cand == active else 1
        self.store.put("mon:active_cand", active)
        self.store.put("mon:active_cand_n", str(n))
        if active and active != prev and n >= self.m.fail_threshold:
            if prev:
                best = min(chans, key=lambda c: c["cost"])["tag"] if chans else ""
                icon = "✅" if active == best else "🔀"
                cyc.events.append(f"{icon} Каскад: <b>{esc(prev)}</b> → <b>{esc(active)}</b>")
            self.store.put("mon:active", active)

    def check_blackouts(self, cyc: Cycle) -> None:
        """Короткие обрывы всего каскада, которые минутные проверки пропускают. Сообщаем после окончания:
        во время обрыва связи RU ↔ FI бот до панели RU обычно и не достаёт."""
        p = self.panels.get(self.m.balancer_panel)
        if not p:
            return
        try:
            bal = self._balancer(p)
            lines = p.logs(3000, "warning")
        except PanelError:
            return
        chans = [t for t in bal["selector"] if not t.startswith(RESERVE_PREFIX)]
        now = int(self.clock())
        done = [b for b in find_blackouts(lines, chans, self.m.log_tz) if b[1] <= now - 180]
        seen = int(self.store.get("mon:blackout_seen", "0") or 0)
        if not seen:  # первый запуск: старое не присылаем
            self.store.put("mon:blackout_seen", str(max([now - 180] + [b[1] for b in done])))
            return
        tz = _zone(self.m.show_tz)
        label = {"Europe/Moscow": "МСК"}.get(self.m.show_tz, self.m.show_tz if tz else "UTC")
        for start, end, worst in done:
            if start < seen:
                continue
            a, b = (dt.datetime.fromtimestamp(x, tz or dt.timezone.utc) for x in (start, end))
            span = f"{a:%H:%M}–{b:%H:%M}" if a.date() == b.date() else f"{a:%d.%m %H:%M}–{b:%d.%m %H:%M}"
            cyc.events.append(f"⚡ Обрыв каскада RU → FI: {span} {label} (~{(end - start) // 60} мин), "
                              f"не отвечали до {worst} из {len(chans)} каналов")
            seen = end
            for slot in range(start // HIST_SLOT, (end - 1) // HIST_SLOT + 1):
                self._hist(slot, "blackout", True)
        self.store.put("mon:blackout_seen", str(seen))

    def _http_ok(self, url: str, timeout: float = 6) -> Tuple[bool, str]:
        try:
            with self._opener.open(urllib.request.Request(url, headers={"User-Agent": "vpnbot-monitor"}),
                                   timeout=timeout) as r:
                body = r.read(200).decode("utf-8", "replace").strip()
                return r.status == 200, body[:40]
        except urllib.error.HTTPError as e:
            return False, f"HTTP {e.code}"
        except Exception as e:
            return False, type(getattr(e, "reason", e)).__name__

    def check_relays(self, cyc: Cycle) -> None:
        for name, url in self.m.relays.items():
            ok, body = self._http_ok(url)
            ok = ok and "ready" in body
            cyc.results.append(Result(f"relay:{name}", ok, f"Relay Telegram-прокси {name}",
                                      "" if ok else body, "tgproxy"))

    def check_mtproxy(self, cyc: Cycle) -> None:
        if not self.m.mtproxy_secret:
            return
        for name, addr in self.m.mtproxy.items():
            host, _, port = addr.rpartition(":")
            try:
                ok, spent, why = mtproto.handshake(host, int(port), self.m.mtproxy_secret)
            except Exception as e:
                ok, why = False, f"ошибка проверки ({type(e).__name__})"
            if not ok and why.startswith("нет python3"):
                return
            cyc.results.append(Result(f"mtproxy:{name}", ok, f"MTProxy {name}", why, "tgproxy"))

    def check_sites(self, cyc: Cycle) -> None:
        ctx = ssl.create_default_context()
        for d in self.m.domains:
            days: Optional[int] = None
            try:
                with socket.create_connection((d, 443), timeout=8) as s:
                    with ctx.wrap_socket(s, server_hostname=d) as ts:
                        cert = ts.getpeercert()
                        exp = ssl.cert_time_to_seconds(cert["notAfter"])
                        days = int((exp - self.clock()) // 86400)
                        ts.sendall(f"GET / HTTP/1.1\r\nHost: {d}\r\nUser-Agent: Mozilla/5.0\r\n"
                                   f"Connection: close\r\n\r\n".encode())
                        head = ts.recv(64).decode("latin-1", "replace")
                code = head.split(" ")[1] if head.startswith("HTTP/") else "?"
                cyc.results.append(Result(f"site:{d}", code == "200", f"Сайт {d}",
                                          f"HTTP {code}", "sites"))
            except ssl.SSLCertVerificationError as e:
                cyc.results.append(Result(f"site:{d}", False, f"Сайт {d}", f"сертификат: {e.reason}", "sites"))
            except Exception as e:
                cyc.results.append(Result(f"site:{d}", False, f"Сайт {d}", type(e).__name__, "sites"))
            if days is not None:
                cyc.results.append(Result(f"cert:{d}", days >= self.m.cert_warn_days,
                                          f"Сертификат {d}", f"{days} дн", "sites"))

    def check_ports(self, cyc: Cycle) -> None:
        for port in self.m.ports:
            t0 = time.monotonic()
            try:
                with socket.create_connection((self.m.ports_host, port), timeout=6):
                    ok, why = True, f"{(time.monotonic() - t0) * 1000:.0f} мс"
            except Exception as e:
                ok, why = False, type(e).__name__
            cyc.results.append(Result(f"port:{port}", ok, f"Порт {self.m.ports_host}:{port}", why, "ports"))

    def check_agents(self, cyc: Cycle) -> None:
        """Отчёты агента с ПК. Молчание ПК — не тревога; новые отчёты идут в общую машину состояний."""
        if not agent_enabled(self.store):
            return
        for name, rep in latest_reports(self.store).items():
            key = f"mon:agent_done:{name}"
            if int(self.store.get(key, "0") or 0) >= rep["id"]:
                continue
            self.store.put(key, str(rep["id"]))
            body = rep["body"]
            if not body.get("internet", True):
                continue  # у ПК нет интернета — это не проблема VPN
            for r in results_of(body):
                cyc.results.append(Result("pc:" + str(r["key"])[:80], bool(r["ok"]),
                                          "ПК: " + str(r.get("title", r["key"]))[:80],
                                          str(r.get("detail", ""))[:120], "pc"))

    def check_logins(self, cyc: Cycle) -> None:
        for k in self.order:
            p = self.panels[k]
            try:
                lines = p.logs(200, "info")
            except PanelError:
                continue
            init = self.store.get(f"mon:logins_init:{k}", "") == "1"
            for line in lines:
                mt = LOGIN_RE.search(line)
                if not mt:
                    continue
                h = hashlib.sha256(f"{k}|{line}".encode()).hexdigest()
                if self.store.db.execute("SELECT 1 FROM mon_seen WHERE h=?", (h,)).fetchone():
                    continue
                self.store.db.execute("INSERT OR IGNORE INTO mon_seen (h, ts) VALUES (?,?)", (h, int(self.clock())))
                if not init:
                    continue  # первый запуск: старые строки не присылаем
                kind, user, ip, reason = mt.group(1), mt.group(2), mt.group(3), mt.group(4) or ""
                if kind == "failed login":
                    cyc.events.append(f"⚠️ Неудачный вход в панель {esc(p.title)}: «{esc(user)}», IP {esc(ip)}"
                                      + (f", {esc(reason)}" if reason else ""))
                else:
                    cyc.events.append(f"🔑 Вход в панель {esc(p.title)}: «{esc(user)}», IP {esc(ip)}")
            self.store.put(f"mon:logins_init:{k}", "1")
        self.store.db.execute("DELETE FROM mon_seen WHERE ts<?", (int(self.clock()) - 86400 * 14,))

    # =================================================================
    # Состояния и тревоги
    # =================================================================

    def _hist(self, slot: int, key: str, bad: bool) -> None:
        """История для виджета статуса: в часовой ячейке — был ли хоть один сбой."""
        self.store.db.execute("INSERT INTO mon_hist (slot, key, bad) VALUES (?,?,?) "
                              "ON CONFLICT(slot, key) DO UPDATE SET bad=MAX(bad, excluded.bad)", (slot, key, int(bad)))

    def muted_until(self) -> int:
        return int(self.store.get("mon:mute_until", "0") or 0)

    def process(self, cyc: Cycle) -> None:
        now = int(self.clock())
        problems, recovered, reminders = [], [], []
        for r in cyc.results:
            row = self.store.db.execute("SELECT ok, fails, since, alerted, last_alert FROM mon_state WHERE key=?",
                                        (r.key,)).fetchone()
            ok, fails, since, alerted, last_alert = row if row else (1, 0, now, 0, 0)
            if r.ok:
                if alerted:
                    recovered.append((r, now - since))
                ok, fails, alerted = 1, 0, 0
                since = now if not row or not row[0] else since
            else:
                if ok:
                    since = now
                ok, fails = 0, fails + 1
                if fails >= (r.threshold or self.m.fail_threshold) and not alerted:
                    problems.append(r)
                    alerted, last_alert = 1, now
                elif alerted and self.m.remind_hours and now - last_alert >= self.m.remind_hours * 3600:
                    reminders.append((r, now - since))
                    last_alert = now
            self.store.db.execute(
                "INSERT OR REPLACE INTO mon_state (key, ok, fails, since, alerted, last_alert, title, detail) "
                "VALUES (?,?,?,?,?,?,?,?)", (r.key, ok, fails, since, alerted, last_alert, r.title, r.detail))
            cyc.snapshot["checks"][r.key] = {"ok": r.ok, "title": r.title, "detail": r.detail, "group": r.group}
        self.store.put("mon:last", json.dumps(cyc.snapshot, ensure_ascii=False))
        slot = now // HIST_SLOT
        for r in cyc.results:
            if r.group in ("servers", "cascade", "tgproxy"):
                self._hist(slot, r.key, not r.ok)
        for c in (cyc.snapshot.get("cascade") or {}).get("chans", []):
            if c["tag"].startswith(RESERVE_PREFIX):
                self._hist(slot, "chan:" + c["tag"], not c["alive"])
        self.store.db.execute("DELETE FROM mon_hist WHERE slot<?", (slot - HIST_SLOTS * 3,))

        if not (problems or reminders or recovered or cyc.events):
            return
        v = views.alert([(r.title, r.detail) for r in problems],
                        [(r.title, _dur(d)) for r, d in reminders],
                        [(r.title, _dur(d)) for r, d in recovered], cyc.events)
        self.store.db.execute("INSERT INTO mon_log (ts, text) VALUES (?,?)", (now, v.classic[:2000]))
        self.store.db.execute("DELETE FROM mon_log WHERE ts<?", (now - 86400 * 30,))
        if now < self.muted_until():
            return
        for aid in self.cfg.admin_ids:
            self.out.notify(aid, v)

    def _reply_status(self, req: str) -> None:
        try:
            r = json.loads(req)
            chat, mid = int(r["chat"]), int(r["mid"])
        except (ValueError, KeyError, TypeError):
            return
        if widgets.enabled(self.cfg, self.store, chat):
            try:
                widgets.show(self.tg, self.store, chat, mid, "st", status_data(self.store, self.cfg, self.clock()),
                             status_kb(agent_enabled(self.store)))
                return
            except TelegramError as e:
                log.warning("status widget: %s — обычный экран", e.description[:80])
        self.out.show(chat, mid, views.View(screens.status(self.store, self.m.enabled),
                                            render_status(self.store, self.cfg),
                                            status_kb(agent_enabled(self.store))))

    # =================================================================
    # Суточная сводка
    # =================================================================

    def daily(self) -> None:
        now = self.clock()
        # Время сводки — в том же поясе, что и тихие часы (по умолчанию Москва), а не по часам сервера.
        lt = time.gmtime(now + self.cfg.quiet_utc_offset * 3600)
        today = time.strftime("%Y-%m-%d", lt)
        hh, mm = (int(x) for x in self.m.daily_at.split(":"))
        if (lt.tm_hour, lt.tm_min) < (hh, mm) or self.store.get("mon:daily_date", "") == today:
            return
        self.store.put("mon:daily_date", today)
        self.send_daily()

    def send_daily(self) -> None:
        now = int(self.clock())
        traffic, expiring = [], []
        wtr: List[List[Any]] = []  # трафик для виджета — в байтах: [сервер, всего, активных, [[имя, байт]…]]
        all_names: Dict[Tuple[str, str], str] = {}
        for k in self.order:
            p = self.panels[k]
            try:
                clients = p.clients(force=True)
            except PanelError as e:
                traffic.append({"title": p.title, "error": str(e)})
                wtr.append([p.title, -1, 0, [], str(e)[:60]])
                continue
            names = {c["email"]: client_name(c, c["email"]) for c in clients}
            all_names.update({(k, e): n for e, n in names.items()})
            for c in clients:
                exp = int(c.get("expiryTime") or 0)
                if exp > 0 and 0 < exp / 1000 - now <= 7 * 86400:
                    expiring.append((p.title, names[c["email"]], exp))
            cur = {c["email"]: int((c.get("traffic") or {}).get("up") or 0) + int((c.get("traffic") or {}).get("down") or 0)
                   for c in clients}
            prev_raw = self.store.get(f"mon:traf:{k}", "")
            self.store.put(f"mon:traf:{k}", json.dumps({"ts": now, "v": cur}))
            if not prev_raw:
                traffic.append({"title": p.title, "first": True})
                wtr.append([p.title, -2, 0, []])
                continue
            prev = json.loads(prev_raw).get("v", {})
            delta = {e: (v - prev.get(e, 0)) if v >= prev.get(e, 0) else v for e, v in cur.items()}
            top = [(names.get(e, e), human_bytes(v)) for e, v in sorted(delta.items(), key=lambda x: -x[1])[:5] if v > 0]
            traffic.append({"title": p.title, "total": human_bytes(sum(delta.values())),
                            "active": sum(1 for v in delta.values() if v > 1024 * 1024), "top": top})
            wtr.append([p.title, sum(delta.values()), sum(1 for v in delta.values() if v > 1024 * 1024),
                        [[names.get(e, e)[:20], v] for e, v in sorted(delta.items(), key=lambda x: -x[1])[:6] if v > 0]])
        n = self.store.db.execute("SELECT COUNT(*) FROM mon_log WHERE ts>?", (now - 86400,)).fetchone()[0]
        ip_top = []
        if self.store.get("iplog", "1") == "1":
            stats = self.store.ip_stats(now - 7 * 86400, time.strftime("%Y-%m-%d", time.localtime(now - 7 * 86400)))
            for (pk, em), st in sorted(stats.items(), key=lambda kv: (-kv[1][1], -kv[1][2], -kv[1][0]))[:5]:
                if pk in self.panels and st[1] >= 2:
                    ip_top.append((self.panels[pk].title, all_names.get((pk, em), em), st))
        v = views.daily(screens.status(self.store, self.m.enabled),
                        render_status(self.store, self.cfg, header=False), traffic, n, sorted(expiring, key=lambda x: x[2]),
                        ip_top)
        data = daily_data(self.store, wtr, n, sorted(expiring, key=lambda x: x[2]), ip_top)
        kb = [[{"text": "📊 Состояние", "callback_data": "a:st"}, {"text": "🧭 Меню", "callback_data": "a:m"}]]
        for aid in self.cfg.admin_ids:
            if widgets.enabled(self.cfg, self.store, aid):
                try:
                    widgets.post(self.tg, self.store, aid, "dy", data, kb, "📋 Сводка за сутки",
                                 silent=self.out.silent_now())
                    continue
                except TelegramError as e:
                    log.warning("daily widget: %s — обычная сводка", e.description[:80])
            self.out.notify(aid, v)


def daily_data(store: Store, traffic: List[List[Any]], events: int, expiring: Sequence[Tuple[str, str, int]],
               ip_top: Sequence[Tuple[str, str, Tuple[int, int, int]]]) -> str:
    """chat_data сводки: трафик по серверам (байты), тревог за сутки, что сейчас не работает, истекающие, сети."""
    from .widgets import fits, pack
    raw = store.get("mon:last", "")
    bad = [c["title"] for c in (json.loads(raw).get("checks", {}).values() if raw else []) if not c.get("ok")]
    obj: Dict[str, Any] = {"tr": traffic, "ev": events, "bad": [b[:40] for b in bad[:6]],
                           "ex": [[e[:20], t, x] for t, e, x in expiring[:5]],
                           "ip": [[e[:20], t, st[1], st[2]] for t, e, st in ip_top[:5]]}
    while not fits(obj):
        tops = [t for t in obj["tr"] if t[3]]
        if tops:
            max(tops, key=lambda t: len(t[3]))[3].pop()
        elif obj["ip"]:
            obj["ip"].pop()
        elif obj["ex"]:
            obj["ex"].pop()
        else:
            obj["bad"] = obj["bad"][:-1] if obj["bad"] else []
            if not obj["bad"]:
                break
    return pack(obj)


# =====================================================================
# Отрисовка статуса (используется и ботом, и монитором)
# =====================================================================

def _dur(sec: int) -> str:
    sec = int(sec)
    if sec < 3600:
        return f"{max(1, sec // 60)} мин"
    if sec < 86400 * 2:
        return f"{sec // 3600} ч {sec % 3600 // 60} мин"
    return f"{sec // 86400} дн"


def status_kb(pc_on: bool = True) -> list:
    """pc_on — включён ли мониторинг с ПК: кнопка показывает состояние, нажатие переключает."""
    return [[{"text": "🔄 Проверить сейчас", "callback_data": "a:st:run"},
             {"text": f"💻 ПК: {'вкл' if pc_on else 'выкл'}", "callback_data": "a:st:pc"}],
            [{"text": "🔕 Тишина 1 ч", "callback_data": "a:st:m1"},
             {"text": "🔕 8 ч", "callback_data": "a:st:m8"},
             {"text": "🔔 Снять", "callback_data": "a:st:m0"}],
            [{"text": "⬅️ Меню", "callback_data": "a:m"}]]


def render_status(store: Store, cfg: Config, header: bool = True) -> str:
    raw = store.get("mon:last", "")
    if not raw:
        return "Мониторинг ещё не провёл ни одной проверки." if cfg.monitor.enabled else "Мониторинг выключен в конфиге."
    snap = json.loads(raw)
    checks: Dict[str, Dict[str, Any]] = snap.get("checks", {})
    now = time.time()

    def mark(key: str) -> str:
        c = checks.get(key)
        return "▫️" if c is None else ("✅" if c["ok"] else "❌")

    out = []
    if header:
        out.append(f"<b>Состояние</b> · проверено {int(now - snap.get('ts', now))} с назад")
    for k, s in snap.get("servers", {}).items():
        if s.get("error"):
            out.append(f"❌ <b>{esc(s['title'])}</b>: {esc(s['error'])}")
            continue
        online = "" if s.get("online") is None else f" · онлайн {s['online']}"
        out.append(f"{mark('xray:' + k)} <b>{esc(s['title'])}</b>: Xray {esc(s.get('xray'))} · CPU {s.get('cpu')}% · "
                   f"RAM {s.get('mem')}% · диск {s.get('disk')}% · аптайм {_dur(s.get('uptime', 0))}{online}")
    cas = snap.get("cascade") or {}
    if cas.get("chans"):
        out.append(f"\n🔀 <b>Каскад</b>: сейчас через <b>{esc(cas.get('active') or '—')}</b>")
        for c in sorted(cas["chans"], key=lambda c: c.get("cost", 1)):
            out.append(f"  {'✅' if c['alive'] else '❌'} {esc(c['tag'])}" + (f" — {c['delay']} мс" if c["alive"] else ""))
    groups = [("tgproxy", "✈️ <b>Telegram-прокси</b>"), ("sites", "🌐 <b>Сайты и сертификаты</b>"),
              ("ports", "🔌 <b>Порты RU снаружи</b>")]
    # Результаты редких проверок берём из последнего сохранённого состояния.
    rows = store.db.execute("SELECT key, ok, title, detail FROM mon_state").fetchall() \
        if _has_table(store, "mon_state") else []
    by_prefix: Dict[str, List[Tuple[str, int, str, str]]] = {}
    for key, ok, title, detail in rows:
        by_prefix.setdefault(key.split(":", 1)[0], []).append((key, ok, title, detail))
    prefixes = {"tgproxy": ("relay", "mtproxy"), "sites": ("site", "cert"), "ports": ("port",)}
    for g, title in groups:
        items = [r for p in prefixes[g] for r in sorted(by_prefix.get(p, []))]
        if not items:
            continue
        if g == "ports":
            bad = [t.rsplit(":", 1)[-1] for _, ok, t, _ in items if not ok]
            out.append(f"\n{title}: " + ("✅ все" if not bad else "❌ " + ", ".join(esc(b) for b in bad)))
            continue
        out.append(f"\n{title}")
        out += [f"  {'✅' if ok else '❌'} {esc(t)}" + (f" — {esc(d)}" if d else "") for _, ok, t, d in items]
    out += _render_agents(store, rows, now)
    mu = int(store.get("mon:mute_until", "0") or 0)
    if mu > now:
        out.append(f"\n🔕 Тишина до {time.strftime('%H:%M', time.localtime(mu))}")
    return "\n".join(out)


def _render_agents(store: Store, rows, now: float) -> List[str]:
    reps = latest_reports(store)
    if not agent_enabled(store):
        return ["\n💻 <b>ПК</b>: мониторинг выключен"]
    out = []
    for name, rep in reps.items():
        b = rep["body"]
        ago = int(now - rep["received"])
        head = f"\n💻 <b>ПК «{esc(name)}»</b> · отчёт {_dur(ago)} назад"
        if not b.get("internet", True):
            out.append(head + "\n  нет интернета у ПК — проверки пропущены")
            continue
        res = results_of(b)
        bad = [r for r in res if not r["ok"]]
        prof = [r for r in res if str(r["key"]).startswith("profile:")]
        prof_ok = sum(1 for r in prof if r["ok"])
        line = head + f"\n  профили {prof_ok}/{len(prof)}"
        if b.get("tun"):
            line += " · VPN на ПК включён, прямые проверки пропущены"
        out.append(line)
        out += [f"  ❌ {esc(r.get('title', r['key']))}" + (f" — {esc(r.get('detail'))}" if r.get("detail") else "")
                for r in bad[:10]]
        if not bad:
            out.append("  ✅ всё в порядке")
    return out


def _has_table(store: Store, name: str) -> bool:
    return bool(store.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())


def status_data(store: Store, cfg: Config, now: Optional[float] = None) -> str:
    """chat_data виджета статуса: группы строк [имя, ok, пояснение, история за сутки по часам].
    История — строка из HIST_SLOTS символов: 1 — был сбой, 0 — без сбоев, «.» — нет данных; последний — текущий час."""
    from .widgets import fits, pack
    raw = store.get("mon:last", "")
    snap = json.loads(raw) if raw else {}
    checks: Dict[str, Dict[str, Any]] = snap.get("checks", {})
    slot = int(now if now is not None else time.time()) // HIST_SLOT
    hist: Dict[str, Dict[int, int]] = {}
    if _has_table(store, "mon_hist"):
        for sl, key, bad in store.db.execute("SELECT slot, key, bad FROM mon_hist WHERE slot>?", (slot - HIST_SLOTS,)):
            hist.setdefault(key, {})[sl] = bad

    def h(*keys: str) -> str:
        out = []
        for sl in range(slot - HIST_SLOTS + 1, slot + 1):
            vals = [v for v in (hist.get(k, {}).get(sl) for k in keys) if v is not None]
            out.append("." if not vals else str(max(vals)))
        return "".join(out)

    groups: List[List[Any]] = []
    rows: List[List[Any]] = []
    for k, sv in snap.get("servers", {}).items():
        if sv.get("error"):
            rows.append([sv.get("title", k), 0, str(sv["error"])[:40], h("panel:" + k, "xray:" + k)])
            continue
        ok = checks.get("xray:" + k, {}).get("ok", True) and checks.get("disk:" + k, {}).get("ok", True)
        online = "" if sv.get("online") is None else f" · онлайн {sv['online']}"
        rows.append([sv.get("title", k), int(bool(ok)), f"CPU {sv.get('cpu')}% · диск {sv.get('disk')}%{online}",
                     h("panel:" + k, "xray:" + k)])
    if rows:
        groups.append(["Серверы", rows])
    cas = snap.get("cascade") or {}
    if cas.get("chans"):
        main = [c for c in cas["chans"] if not c["tag"].startswith(RESERVE_PREFIX)]
        rows = [["Каскад RU → FI", int(any(c["alive"] for c in main)), "", h("cascade", "blackout")]]
        for c in sorted(cas["chans"], key=lambda c: c.get("cost", 1)):
            rows.append([c["tag"], int(c["alive"]), f"{c['delay']} мс" if c["alive"] else "не отвечает",
                         h("chan:" + c["tag"])])
        groups.append(["Каскад · сейчас " + str(cas.get("active") or "—"), rows])
    state = store.db.execute("SELECT key, ok, title, detail FROM mon_state").fetchall() \
        if _has_table(store, "mon_state") else []
    rows = [[title.replace("Relay Telegram-прокси", "Web-прокси"), int(ok), str(detail or "")[:24], h(key)]
            for key, ok, title, detail in sorted(state) if key.startswith(("relay:", "mtproxy:"))]
    if rows:
        groups.append(["Telegram-прокси", rows])
    rows = []
    for title, prefixes in (("Сайты и сертификаты", ("site:", "cert:")), ("Порты RU снаружи", ("port:",))):
        items = [(k, ok) for k, ok, _, _ in state if k.startswith(prefixes)]
        if items:
            bad = [k.split(":", 1)[1] for k, ok in items if not ok]
            rows.append([title, int(not bad), ("сбой: " + ", ".join(bad))[:40] if bad else "", ""])
    if rows:
        groups.append(["Прочее", rows])
    obj: Dict[str, Any] = {"t": int(snap.get("ts", 0)), "m": int(store.get("mon:mute_until", "0") or 0), "g": groups}
    if not raw:
        obj["x"] = "Мониторинг ещё не провёл ни одной проверки." if cfg.monitor.enabled else "Мониторинг выключен."
    for trim in ("detail", "hist", "hist2"):
        if fits(obj):
            break
        for _, rs in groups:
            for r in rs:
                if trim == "detail":
                    r[2] = ""
                else:
                    r[3] = r[3][-12:] if trim == "hist" else ""
    return pack(obj)
