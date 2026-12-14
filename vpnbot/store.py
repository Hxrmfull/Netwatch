"""SQLite-хранилище бота: привязки, приглашения, неизвестные, лимиты, состояния."""
import hashlib
import json
import secrets
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    tg_id INTEGER PRIMARY KEY,
    username TEXT, first_name TEXT,
    first_seen INTEGER, last_seen INTEGER,
    blocked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS bindings (
    panel TEXT NOT NULL, email TEXT NOT NULL,
    tg_id INTEGER NOT NULL, created_at INTEGER NOT NULL,
    PRIMARY KEY (panel, email, tg_id)
);
CREATE INDEX IF NOT EXISTS bindings_tg ON bindings (tg_id);
CREATE TABLE IF NOT EXISTS invites (
    code_hash TEXT PRIMARY KEY,
    panel TEXT NOT NULL, email TEXT NOT NULL,
    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
    used_at INTEGER, used_by INTEGER
);
CREATE TABLE IF NOT EXISTS unknown (
    tg_id INTEGER PRIMARY KEY,
    first_at INTEGER NOT NULL, last_at INTEGER NOT NULL,
    hits INTEGER NOT NULL DEFAULT 1, notified INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS mutes (
    tg_id INTEGER PRIMARY KEY, until INTEGER NOT NULL, reason TEXT
);
CREATE TABLE IF NOT EXISTS hits (
    key TEXT NOT NULL, ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS hits_key ON hits (key, ts);
CREATE TABLE IF NOT EXISTS states (
    tg_id INTEGER PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS support (
    admin_chat INTEGER NOT NULL, admin_msg INTEGER NOT NULL, user_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL, PRIMARY KEY (admin_chat, admin_msg)
);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ip_log (
    panel TEXT NOT NULL, email TEXT NOT NULL, ip TEXT NOT NULL,
    first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL, PRIMARY KEY (panel, email, ip)
);
CREATE TABLE IF NOT EXISTS ip_peak (
    panel TEXT NOT NULL, email TEXT NOT NULL, day TEXT NOT NULL, peak INTEGER NOT NULL,
    PRIMARY KEY (panel, email, day)
);
CREATE TABLE IF NOT EXISTS proxy_slots (
    slot INTEGER PRIMARY KEY, tg_id INTEGER NOT NULL,
    assigned_at INTEGER NOT NULL, retired_at INTEGER
);
CREATE TABLE IF NOT EXISTS broadcasts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, created_at INTEGER NOT NULL,
    admin_id INTEGER NOT NULL, recipients INTEGER NOT NULL,
    delivered INTEGER NOT NULL, failed INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS widgets (
    chat_id INTEGER NOT NULL, message_id INTEGER NOT NULL, kind TEXT NOT NULL, created_at INTEGER NOT NULL,
    PRIMARY KEY (chat_id, message_id)
);
"""


def ip_net(ip: str) -> str:
    """«Сеть» адреса для подсчёта: IPv4 — первые два числа (/16), IPv6 — первые три группы (/48).
    У мобильных операторов адрес меняется часто, но обычно в пределах немногих сетей."""
    if ":" in ip:
        return ":".join(ip.split(":")[:3])
    return ".".join(ip.split(".")[:2])


def _hash(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


class Store:
    def __init__(self, path: str, clock=time.time, thread_owned_elsewhere: bool = False):
        # thread_owned_elsewhere: соединение создаётся в одном потоке, а используется в другом
        # (монитор). Внутри потока оно одно и не разделяется — так безопасно.
        self.db = sqlite3.connect(path, isolation_level=None, timeout=10,
                                  check_same_thread=not thread_owned_elsewhere)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self._migrate()
        self.clock = clock

    def _migrate(self) -> None:
        """v0.4 → v0.5: привязки «многие ко многим» (раньше один клиент — один аккаунт)."""
        pk = [r[1] for r in self.db.execute("PRAGMA table_info(bindings)") if r[5]]
        if "tg_id" in pk:
            return
        self.db.executescript("""
            BEGIN;
            CREATE TABLE bindings_v5 (
                panel TEXT NOT NULL, email TEXT NOT NULL,
                tg_id INTEGER NOT NULL, created_at INTEGER NOT NULL,
                PRIMARY KEY (panel, email, tg_id));
            INSERT OR IGNORE INTO bindings_v5 SELECT panel, email, tg_id, created_at FROM bindings;
            DROP TABLE bindings;
            ALTER TABLE bindings_v5 RENAME TO bindings;
            CREATE INDEX IF NOT EXISTS bindings_tg ON bindings (tg_id);
            COMMIT;
        """)

    def now(self) -> int:
        return int(self.clock())

    # --- пользователи ----------------------------------------------------

    def touch_user(self, tg_id: int, username: Optional[str], first_name: Optional[str]) -> None:
        now = self.now()
        self.db.execute(
            "INSERT INTO users (tg_id, username, first_name, first_seen, last_seen) VALUES (?,?,?,?,?) "
            "ON CONFLICT(tg_id) DO UPDATE SET username=excluded.username, "
            "first_name=excluded.first_name, last_seen=excluded.last_seen",
            (tg_id, username, first_name, now, now))

    def user(self, tg_id: int) -> Optional[Dict[str, Any]]:
        r = self.db.execute("SELECT tg_id, username, first_name, first_seen, last_seen, blocked "
                            "FROM users WHERE tg_id=?", (tg_id,)).fetchone()
        if not r:
            return None
        return dict(zip(("tg_id", "username", "first_name", "first_seen", "last_seen", "blocked"), r))

    def set_blocked(self, tg_id: int, blocked: bool) -> None:
        self.db.execute("INSERT INTO users (tg_id, first_seen, last_seen, blocked) VALUES (?,?,?,?) "
                        "ON CONFLICT(tg_id) DO UPDATE SET blocked=excluded.blocked",
                        (tg_id, self.now(), self.now(), int(blocked)))
        if blocked:
            self.db.execute("DELETE FROM unknown WHERE tg_id=?", (tg_id,))

    def is_blocked(self, tg_id: int) -> bool:
        r = self.db.execute("SELECT blocked FROM users WHERE tg_id=?", (tg_id,)).fetchone()
        return bool(r and r[0])

    def blocked_users(self) -> List[int]:
        return [r[0] for r in self.db.execute("SELECT tg_id FROM users WHERE blocked=1 ORDER BY tg_id")]

    # --- привязки --------------------------------------------------------

    def bind(self, tg_id: int, panel: str, email: str) -> None:
        """Добавить привязку. Один аккаунт — много клиентов, один клиент — много аккаунтов."""
        self.db.execute("INSERT OR IGNORE INTO bindings (panel, email, tg_id, created_at) VALUES (?,?,?,?)",
                        (panel, email, tg_id, self.now()))
        self.db.execute("DELETE FROM unknown WHERE tg_id=?", (tg_id,))

    def unbind(self, panel: str, email: str, tg_id: Optional[int] = None) -> List[int]:
        """Снять привязку одного аккаунта (tg_id) или всех; вернуть отвязанные аккаунты."""
        if tg_id is None:
            ids = self.bound_users_of(panel, email)
            self.db.execute("DELETE FROM bindings WHERE panel=? AND email=?", (panel, email))
            return ids
        self.db.execute("DELETE FROM bindings WHERE panel=? AND email=? AND tg_id=?", (panel, email, tg_id))
        return [tg_id]

    def bindings_of(self, tg_id: int) -> List[Tuple[str, str]]:
        return [(r[0], r[1]) for r in self.db.execute(
            "SELECT panel, email FROM bindings WHERE tg_id=? ORDER BY created_at", (tg_id,))]

    def bound_users_of(self, panel: str, email: str) -> List[int]:
        return [r[0] for r in self.db.execute(
            "SELECT tg_id FROM bindings WHERE panel=? AND email=? ORDER BY created_at", (panel, email))]

    def bound_users(self) -> Dict[int, List[Tuple[str, str]]]:
        out: Dict[int, List[Tuple[str, str]]] = {}
        for tg_id, panel, email in self.db.execute(
                "SELECT tg_id, panel, email FROM bindings ORDER BY email"):
            out.setdefault(tg_id, []).append((panel, email))
        return out

    # --- приглашения -----------------------------------------------------

    def create_invite(self, panel: str, email: str, ttl_seconds: int) -> Tuple[str, int]:
        """Одноразовое приглашение. Несколько приглашений одного клиента живут одновременно
        (например, для нескольких аккаунтов одной семьи); отозвать — revoke_invites()."""
        now = self.now()
        code = secrets.token_urlsafe(16)  # 128 бит
        expires = now + ttl_seconds
        self.db.execute("INSERT INTO invites (code_hash, panel, email, created_at, expires_at) VALUES (?,?,?,?,?)",
                        (_hash(code), panel, email, now, expires))
        return code, expires

    def active_invites(self, panel: str, email: str) -> int:
        return self.db.execute("SELECT COUNT(*) FROM invites WHERE panel=? AND email=? AND used_at IS NULL "
                               "AND expires_at>=?", (panel, email, self.now())).fetchone()[0]

    def revoke_invites(self, panel: str, email: str) -> int:
        n = self.active_invites(panel, email)
        self.db.execute("DELETE FROM invites WHERE panel=? AND email=? AND used_at IS NULL", (panel, email))
        return n

    def invite_used_by(self, code: str) -> Optional[int]:
        """Кем уже использовано приглашение (None — не использовано или не существует)."""
        if not code or len(code) > 64:
            return None
        r = self.db.execute("SELECT used_by FROM invites WHERE code_hash=?", (_hash(code),)).fetchone()
        return r[0] if r else None

    def prune_reminder_keys(self, older_than_ms: int) -> int:
        """Удалить отметки напоминаний (remind:/expired:) для дат окончания старше older_than_ms."""
        dead = []
        for (k,) in self.db.execute("SELECT k FROM kv WHERE k LIKE 'remind:%' OR k LIKE 'expired:%'"):
            parts = k.split(":")
            # remind:<panel>:<email>:<exp>:<d>, expired:<panel>:<email>:<exp>
            try:
                exp = int(parts[-2] if k.startswith("remind:") else parts[-1])
            except (ValueError, IndexError):
                exp = 0
            if exp < older_than_ms:
                dead.append(k)
        for k in dead:
            self.db.execute("DELETE FROM kv WHERE k=?", (k,))
        return len(dead)

    def use_invite(self, code: str, tg_id: int) -> Optional[Tuple[str, str]]:
        if not code or len(code) > 64:
            return None
        now = self.now()
        h = _hash(code)
        r = self.db.execute("SELECT panel, email, expires_at, used_at FROM invites WHERE code_hash=?",
                            (h,)).fetchone()
        if not r or r[3] is not None or r[2] < now:
            return None
        self.db.execute("UPDATE invites SET used_at=?, used_by=? WHERE code_hash=?", (now, tg_id, h))
        return r[0], r[1]

    # --- неизвестные -----------------------------------------------------

    def record_unknown(self, tg_id: int, keep: int) -> None:
        now = self.now()
        self.db.execute("INSERT INTO unknown (tg_id, first_at, last_at) VALUES (?,?,?) "
                        "ON CONFLICT(tg_id) DO UPDATE SET last_at=excluded.last_at, hits=hits+1",
                        (tg_id, now, now))
        self.db.execute("DELETE FROM unknown WHERE tg_id NOT IN "
                        "(SELECT tg_id FROM unknown ORDER BY last_at DESC LIMIT ?)", (keep,))

    def unknown(self) -> List[Dict[str, Any]]:
        rows = self.db.execute(
            "SELECT u.tg_id, u.first_at, u.last_at, u.hits, us.username, us.first_name "
            "FROM unknown u LEFT JOIN users us ON us.tg_id=u.tg_id ORDER BY u.last_at DESC").fetchall()
        return [dict(zip(("tg_id", "first_at", "last_at", "hits", "username", "first_name"), r)) for r in rows]

    def remove_unknown(self, tg_id: int) -> None:
        self.db.execute("DELETE FROM unknown WHERE tg_id=?", (tg_id,))

    def unnotified_unknown(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM unknown WHERE notified=0").fetchone()[0]

    def mark_unknown_notified(self, ids: Optional[List[int]] = None) -> None:
        if ids is None:
            self.db.execute("UPDATE unknown SET notified=1")
        else:
            self.db.executemany("UPDATE unknown SET notified=1 WHERE tg_id=?", [(i,) for i in ids])

    def unnotified_unknown_ids(self) -> List[int]:
        return [r[0] for r in self.db.execute("SELECT tg_id FROM unknown WHERE notified=0 ORDER BY first_at")]

    # --- лимиты и блокировки --------------------------------------------

    def hit(self, key: str) -> None:
        self.db.execute("INSERT INTO hits (key, ts) VALUES (?,?)", (key, self.now()))

    def hits_since(self, key: str, seconds: int) -> int:
        return self.db.execute("SELECT COUNT(*) FROM hits WHERE key=? AND ts>?",
                               (key, self.now() - seconds)).fetchone()[0]

    def cleanup(self) -> None:
        now = self.now()
        self.db.execute("DELETE FROM hits WHERE ts<?", (now - 86400,))
        self.db.execute("DELETE FROM mutes WHERE until<?", (now,))
        self.db.execute("DELETE FROM invites WHERE expires_at<? OR used_at<?", (now - 86400 * 30, now - 86400 * 30))
        self.db.execute("DELETE FROM states WHERE updated_at<?", (now - 86400,))

    def mute(self, tg_id: int, seconds: int, reason: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO mutes (tg_id, until, reason) VALUES (?,?,?)",
                        (tg_id, self.now() + seconds, reason))

    def muted(self, tg_id: int) -> bool:
        r = self.db.execute("SELECT until FROM mutes WHERE tg_id=?", (tg_id,)).fetchone()
        return bool(r and r[0] > self.now())

    # --- состояния диалогов ----------------------------------------------

    def state(self, tg_id: int) -> Dict[str, Any]:
        r = self.db.execute("SELECT data FROM states WHERE tg_id=?", (tg_id,)).fetchone()
        return json.loads(r[0]) if r else {}

    def set_state(self, tg_id: int, data: Dict[str, Any]) -> None:
        self.db.execute("INSERT OR REPLACE INTO states (tg_id, data, updated_at) VALUES (?,?,?)",
                        (tg_id, json.dumps(data), self.now()))

    def clear_state(self, tg_id: int) -> None:
        self.db.execute("DELETE FROM states WHERE tg_id=?", (tg_id,))

    # --- поддержка -------------------------------------------------------

    def add_support(self, admin_chat: int, admin_msg: int, user_id: int) -> None:
        self.db.execute("INSERT OR REPLACE INTO support (admin_chat, admin_msg, user_id, created_at) "
                        "VALUES (?,?,?,?)", (admin_chat, admin_msg, user_id, self.now()))

    # --- виджеты ---------------------------------------------------------

    def add_widget(self, chat_id: int, message_id: int, kind: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO widgets (chat_id, message_id, kind, created_at) VALUES (?,?,?,?)",
                        (chat_id, message_id, kind, self.now()))
        self.db.execute("DELETE FROM widgets WHERE created_at<?", (self.now() - 86400 * 180,))

    def widget_kind(self, chat_id: int, message_id: int) -> str:
        """Вид виджета в этом сообщении ('' — не наш виджет или чужой чат)."""
        r = self.db.execute("SELECT kind FROM widgets WHERE chat_id=? AND message_id=?",
                            (chat_id, message_id)).fetchone()
        return r[0] if r else ""

    def drop_widget(self, chat_id: int, message_id: int) -> None:
        self.db.execute("DELETE FROM widgets WHERE chat_id=? AND message_id=?", (chat_id, message_id))

    # --- прочее ----------------------------------------------------------

    def get(self, k: str, default: str = "") -> str:
        r = self.db.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
        return r[0] if r else default

    def put(self, k: str, v: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO kv (k, v) VALUES (?,?)", (k, v))

    def keys(self, prefix: str) -> List[str]:
        return [r[0] for r in self.db.execute("SELECT k FROM kv WHERE substr(k, 1, ?)=?", (len(prefix), prefix))]

    def delete(self, k: str) -> None:
        self.db.execute("DELETE FROM kv WHERE k=?", (k,))

    def rename_email(self, panel: str, old: str, new: str) -> Dict[str, int]:
        """Клиента пересоздали под новым email — перенести всё, что бот хранит по email: привязки, приглашения,
        журнал IP и отметки (подписка, напоминания о сроке). Одной транзакцией. Отметка подписки переезжает
        со старым значением — бот увидит новую ссылку и пришлёт её людям."""
        moved: Dict[str, int] = {}
        self.db.execute("BEGIN IMMEDIATE")
        try:
            for t in ("bindings", "invites", "ip_log", "ip_peak"):
                moved[t] = self.db.execute(f"UPDATE OR REPLACE {t} SET email=? WHERE panel=? AND email=?",
                                           (new, panel, old)).rowcount
            n = 0
            for pre in ("sub", "remind", "expired"):
                head = f"{pre}:{panel}:{old}"
                for (k,) in list(self.db.execute("SELECT k FROM kv WHERE k=? OR substr(k, 1, ?)=?",
                                                 (head, len(head) + 1, head + ":"))):
                    self.db.execute("UPDATE OR REPLACE kv SET k=? WHERE k=?",
                                    (f"{pre}:{panel}:{new}" + k[len(head):], k))
                    n += 1
            moved["kv"] = n
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return moved

    # --- журнал IP клиентов (для поиска утёкших ссылок) -----------------

    def log_ips(self, panel: str, email: str, items, day: str, peak: int) -> None:
        for ip, ts in items:
            self.db.execute("INSERT INTO ip_log (panel, email, ip, first_ts, last_ts) VALUES (?,?,?,?,?) "
                            "ON CONFLICT(panel, email, ip) DO UPDATE SET last_ts=MAX(last_ts, excluded.last_ts)",
                            (panel, email, ip, ts, ts))
        if peak:
            self.db.execute("INSERT INTO ip_peak (panel, email, day, peak) VALUES (?,?,?,?) "
                            "ON CONFLICT(panel, email, day) DO UPDATE SET peak=MAX(peak, excluded.peak)",
                            (panel, email, day, peak))

    def ip_list(self, panel: str, email: str, since: int) -> List[Tuple[str, int, int]]:
        return [tuple(r) for r in self.db.execute(
            "SELECT ip, first_ts, last_ts FROM ip_log WHERE panel=? AND email=? AND last_ts>=? ORDER BY last_ts DESC",
            (panel, email, since))]

    def ip_stats(self, since: int, since_day: str) -> Dict[Tuple[str, str], Tuple[int, int, int]]:
        """(панель, email) → (разных IP, разных сетей, максимум одновременно) с момента since."""
        nets: Dict[Tuple[str, str], set] = {}
        ips: Dict[Tuple[str, str], int] = {}
        for panel, email, ip in self.db.execute("SELECT panel, email, ip FROM ip_log WHERE last_ts>=?", (since,)):
            k = (panel, email)
            ips[k] = ips.get(k, 0) + 1
            nets.setdefault(k, set()).add(ip_net(ip))
        peaks = {(p, e): n for p, e, n in self.db.execute(
            "SELECT panel, email, MAX(peak) FROM ip_peak WHERE day>=? GROUP BY panel, email", (since_day,))}
        return {k: (ips[k], len(nets[k]), peaks.get(k, 0)) for k in ips}

    def prune_ips(self, before: int, before_day: str) -> None:
        self.db.execute("DELETE FROM ip_log WHERE last_ts<?", (before,))
        self.db.execute("DELETE FROM ip_peak WHERE day<?", (before_day,))

    def clear_ips(self) -> None:
        self.db.execute("DELETE FROM ip_log")
        self.db.execute("DELETE FROM ip_peak")

    # --- личные ключи прокси ---------------------------------------------
    # Слот выдаётся один раз: отозванный (retired_at) повторно не выдаётся — его секрет знает прежний владелец.

    def proxy_slot_of(self, tg_id: int) -> Optional[int]:
        r = self.db.execute("SELECT slot FROM proxy_slots WHERE tg_id=? AND retired_at IS NULL", (tg_id,)).fetchone()
        return r[0] if r else None

    def proxy_slots_used(self) -> set:
        return {r[0] for r in self.db.execute("SELECT slot FROM proxy_slots")}

    def assign_proxy_slot(self, tg_id: int, slot: int) -> None:
        self.db.execute("INSERT INTO proxy_slots (slot, tg_id, assigned_at) VALUES (?,?,?)", (slot, tg_id, self.now()))

    def retire_proxy_slot(self, slot: int) -> None:
        self.db.execute("UPDATE proxy_slots SET retired_at=? WHERE slot=? AND retired_at IS NULL", (self.now(), slot))

    def release_proxy_slot(self, slot: int) -> None:
        """Вернуть слот в запас (выдать снова). Только для доверенных: прежний владелец знает секрет."""
        self.db.execute("DELETE FROM proxy_slots WHERE slot=?", (slot,))

    def proxy_slot_rows(self) -> List[Tuple[int, int, int, Optional[int]]]:
        return [tuple(r) for r in self.db.execute(
            "SELECT slot, tg_id, assigned_at, retired_at FROM proxy_slots ORDER BY slot")]

    def log_broadcast(self, admin_id: int, recipients: int, delivered: int, failed: int) -> None:
        self.db.execute("INSERT INTO broadcasts (created_at, admin_id, recipients, delivered, failed) "
                        "VALUES (?,?,?,?,?)", (self.now(), admin_id, recipients, delivered, failed))
