"""Загрузка конфигурации.

Несекретные настройки — в JSON-файле (по умолчанию /etc/vpnbot/config.json).
Секреты (токен бота, API-токены панелей) — отдельными файлами в каталоге
учётных данных systemd ($CREDENTIALS_DIRECTORY, см. LoadCredential=) или в
каталоге, указанном в config["credentials_dir"].
"""
import json
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set


class ConfigError(Exception):
    pass


@dataclass
class PanelConfig:
    key: str
    title: str
    url: str  # https://127.0.0.1:PORT/<webBasePath>/
    token: str
    tls_verify: bool = False
    show_to_users: bool = True
    strict_transport: bool = False
    tls_name: str = ""


@dataclass
class MonitorConfig:
    enabled: bool = False
    interval: int = 60
    balancer_panel: str = ""              # панель с балансировщиком каскада
    balancer_tag: str = ""                # тег балансировщика; пусто — первый найденный
    domains: List[str] = field(default_factory=list)       # проверка сайта и сертификата на :443
    ports_host: str = ""                  # хост для внешних проверок портов
    ports: List[int] = field(default_factory=list)
    relays: Dict[str, str] = field(default_factory=dict)   # имя → URL readyz
    mtproxy: Dict[str, str] = field(default_factory=dict)  # имя → host:port
    mtproxy_secret: str = ""              # значение секрета (из учётных данных)
    daily_at: str = "09:00"
    disk_warn_pct: int = 90
    cert_warn_days: int = 14
    fail_threshold: int = 2
    remind_hours: int = 6
    standby_quiet_min: int = 15           # канал ниже используемого: тревога, только если лежит дольше
    log_tz: str = "UTC"                   # часовой пояс журнала панели с балансировщиком
    netwatch_report: str = ""
    netwatch_peer_report: str = ""
    netwatch_alert_after: int = 0
    show_tz: str = "Europe/Moscow"        # в каком поясе показывать время обрывов


@dataclass
class AgentConfig:
    enabled: bool = False
    listen: str = "127.0.0.1:18099"
    token: str = ""


@dataclass
class HaConfig:
    """Два экземпляра бота (vpnbot.ha): основной (primary) и запасной (standby)."""
    enabled: bool = False
    node: str = ""                        # настраиваемое имя узла для сообщений
    role: str = "primary"                 # primary | standby
    listen: str = "127.0.0.1:18098"       # смотритель; снаружи — через nginx по секретному пути
    peer_base: str = ""                   # https://<домен соседа>/ (путь — общий секрет ha_slug)
    peer_node: str = ""                   # имя соседа для сообщений
    slug: str = ""                        # секрет: путь на nginx (одинаковый на обоих узлах)
    token: str = ""                       # секрет: ключ подписи запросов между узлами
    check_interval: int = 60
    fail_threshold: int = 5               # запасной поднимается после стольких неудачных проверок подряд
    sync_interval: int = 600              # как часто основной отправляет запасному копию базы
    snapshot_path: str = "/var/lib/vpnbot/peer-snapshot.db.gz"


@dataclass
class ProxyLink:
    title: str
    url: str  # готовая ссылка https://t.me/webproxy?server=…&secret=…


@dataclass
class ProxyHost:
    """Вход WEB-прокси без секрета: ссылка собирается под личный секрет человека."""
    title: str
    server: str
    slug: str


@dataclass
class Config:
    bot_token: str
    admin_ids: Set[int]
    panels: Dict[str, PanelConfig]
    db_path: str
    invite_ttl_days: int = 7
    help_text: str = ""
    poll_timeout: int = 25
    unknown_notify_minutes: int = 30
    flood_limit: int = 20  # апдейтов в минуту — для незнакомцев
    flood_limit_bound: int = 90  # для привязанных пользователей (листают экраны кнопками)
    flood_mute_bound_seconds: int = 120
    flood_mute_seconds: int = 3600
    bad_invite_limit: int = 5  # неверных кодов в час
    support_limit: int = 5  # сообщений админу за 10 минут
    support_max_len: int = 2000
    unknown_keep: int = 50
    panel_order: List[str] = field(default_factory=list)
    prefer_ipv4: bool = True
    monitor: MonitorConfig = field(default_factory=MonitorConfig)
    agent: AgentConfig = field(default_factory=AgentConfig)
    ui_rich: bool = True  # Rich Messages (Bot API 10.1+); у каждого есть кнопка «простой вид»
    widgets: str = "off"  # карточка-виджет на главном экране (Bot API 10.4): off / admin / all; в конфиге по умолчанию admin
    proxies: List["ProxyLink"] = field(default_factory=list)  # Telegram WEB-прокси: общие ссылки (старый режим)
    proxy_hosts: List["ProxyHost"] = field(default_factory=list)  # те же входы — для личных ссылок
    proxy_slots: Dict[int, str] = field(default_factory=dict)  # слот → секрет (tproxy-slots), только включённые
    expiry_remind_days: List[int] = field(default_factory=lambda: [3, 1])
    # Служебные клиенты (например, клиенты каскада): бот не даёт их удалить или выключить.
    protected_clients: Dict[str, List[str]] = field(default_factory=dict)
    quiet_hours: List[int] = field(default_factory=lambda: [0, 7])  # [с, до) — оповещения без звука
    quiet_utc_offset: int = 3  # часовой пояс тихих часов (UTC+3 — Москва), не зависит от времени сервера
    telegram_proxy: str = ""  # http://127.0.0.1:PORT — Telegram через локальный вход Xray
    ha: HaConfig = field(default_factory=HaConfig)
    netwatch_tokens: Dict[str, str] = field(default_factory=dict, repr=False)
    netwatch_port: int = 18097
    proxy_control: Dict[str, str] = field(default_factory=dict)

    @property
    def netwatch_directory(self):
        return os.path.join(os.path.dirname(self.db_path), "netwatch-nodes")

    def is_quiet(self, now: float) -> bool:
        if len(self.quiet_hours) != 2 or self.quiet_hours[0] == self.quiet_hours[1]:
            return False
        import time as _t
        h = _t.gmtime(now + self.quiet_utc_offset * 3600).tm_hour
        a, b = self.quiet_hours
        return a <= h < b if a < b else (h >= a or h < b)


def _read_secret(name: str, cred_dir: Optional[str]) -> str:
    candidates = []
    if os.environ.get("CREDENTIALS_DIRECTORY"):
        candidates.append(os.path.join(os.environ["CREDENTIALS_DIRECTORY"], name))
    if cred_dir:
        candidates.append(os.path.join(cred_dir, name))
    for path in candidates:
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                value = f.read().strip()
            if value:
                return value
    raise ConfigError(f"секрет '{name}' не найден (искали: {', '.join(candidates) or 'нет каталогов'})")


def load(path: str) -> Config:
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError) as e:
        raise ConfigError(f"не удалось прочитать {path}: {e}") from e

    cred_dir = raw.get("credentials_dir")
    admin_ids = {int(x) for x in raw.get("admin_ids", [])}
    if not admin_ids:
        raise ConfigError("admin_ids пуст: укажите свой числовой Telegram ID")

    panels: Dict[str, PanelConfig] = {}
    order: List[str] = []
    for key, p in raw.get("panels", {}).items():
        url = p["url"]
        if not url.endswith("/"):
            url += "/"
        panels[key] = PanelConfig(
            key=key,
            title=p.get("title", key.upper()),
            url=url,
            token=_read_secret(p.get("token_secret", f"panel_{key}_token"), cred_dir),
            tls_verify=bool(p.get("tls_verify", False)),
            show_to_users=bool(p.get("show_to_users", True)),
            strict_transport=bool(p.get("strict_transport", False)),
            tls_name=str(p.get("tls_name", "")),
        )
        order.append(key)
    if not panels and not raw.get("allow_empty_panels", False):
        raise ConfigError("не задано ни одной панели")
    netwatch_tokens = {}
    nodes = raw.get("netwatch_nodes") or {}
    if nodes:
        from .netwatch_wire import NODE, UPLOAD_TOKEN
        if not isinstance(nodes, dict):
            raise ConfigError("netwatch_nodes must be an object")
        for key, settings in nodes.items():
            if not NODE.fullmatch(key) or key not in panels or not isinstance(settings, dict):
                raise ConfigError("Netwatch node must match a registered panel")
            secret = settings.get("token_secret", f"netwatch_{key}")
            if not isinstance(secret, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", secret):
                raise ConfigError("invalid Netwatch credential name")
            token = _read_secret(secret, cred_dir)
            if not UPLOAD_TOKEN.fullmatch(token) or token in netwatch_tokens.values():
                raise ConfigError("each Netwatch node needs its own upload token")
            netwatch_tokens[key] = token
    netwatch_port = int(raw.get("netwatch_port", 18097))
    if not 0 < netwatch_port <= 65535:
        raise ConfigError("invalid Netwatch receiver port")

    help_text = raw.get("help_text", "")
    help_file = raw.get("help_text_file")
    if help_file and os.path.isfile(help_file):
        with open(help_file, encoding="utf-8") as f:
            help_text = f.read()

    m = raw.get("monitor") or {}
    mon = MonitorConfig(
        enabled=bool(m.get("enabled", False)),
        interval=max(30, int(m.get("interval", 60))),
        balancer_panel=str(m.get("balancer_panel", "")),
        balancer_tag=str(m.get("balancer_tag", "")),
        domains=[str(x) for x in m.get("domains", [])],
        ports_host=str(m.get("ports_host", "")),
        ports=[int(x) for x in m.get("ports", [])],
        relays={str(k): str(v) for k, v in (m.get("relays") or {}).items()},
        mtproxy={str(k): str(v) for k, v in (m.get("mtproxy") or {}).items()},
        daily_at=str(m.get("daily_at", "09:00")),
        disk_warn_pct=int(m.get("disk_warn_pct", 90)),
        cert_warn_days=int(m.get("cert_warn_days", 14)),
        fail_threshold=max(1, int(m.get("fail_threshold", 2))),
        remind_hours=int(m.get("remind_hours", 6)),
        standby_quiet_min=max(0, int(m.get("standby_quiet_min", 15))),
        log_tz=str(m.get("log_tz", "UTC")),
        show_tz=str(m.get("show_tz", "Europe/Moscow")),
        netwatch_report=str(m.get("netwatch_report", "")),
        netwatch_peer_report=str(m.get("netwatch_peer_report", "")),
        netwatch_alert_after=max(0, int(m.get("netwatch_alert_after", 0))),
    )
    if mon.enabled and mon.mtproxy:
        try:
            mon.mtproxy_secret = _read_secret(m.get("mtproxy_secret_name", "mtproxy_secret"), cred_dir)
        except ConfigError:
            mon.mtproxy_secret = ""  # без секрета рукопожатия MTProxy пропускаются

    a = raw.get("agent") or {}
    agent = AgentConfig(enabled=bool(a.get("enabled", False)), listen=str(a.get("listen", "127.0.0.1:18099")))
    if agent.enabled:
        agent.token = _read_secret(a.get("token_secret", "agent_token"), cred_dir)

    proxies: List[ProxyLink] = []
    proxy_hosts: List[ProxyHost] = []
    for px in raw.get("proxies", []):
        try:
            slug = _read_secret(px["slug_secret"], cred_dir)
        except (ConfigError, KeyError):
            continue  # без секретного пути ссылку не показываем
        title = px.get("title", px["server"])
        proxy_hosts.append(ProxyHost(title, px["server"], slug))
        try:
            secret = _read_secret(px.get("secret_name", "mtproxy_secret"), cred_dir)
            proxies.append(ProxyLink(title, webproxy_link(px["server"], slug, secret)))
        except ConfigError:
            pass
    h = raw.get("ha") or {}
    ha = HaConfig(
        enabled=bool(h.get("enabled", False)),
        node=str(h.get("node", "")),
        role=str(h.get("role", "primary")),
        listen=str(h.get("listen", "127.0.0.1:18098")),
        peer_base=str(h.get("peer_base", "")),
        peer_node=str(h.get("peer_node", "")),
        check_interval=max(10, int(h.get("check_interval", 60))),
        fail_threshold=max(1, int(h.get("fail_threshold", 5))),
        sync_interval=max(60, int(h.get("sync_interval", 600))),
        snapshot_path=str(h.get("snapshot_path", "/var/lib/vpnbot/peer-snapshot.db.gz")),
    )
    if ha.enabled:
        if ha.role not in ("primary", "standby"):
            raise ConfigError("ha.role: primary или standby")
        if not ha.peer_base.startswith("https://"):
            raise ConfigError("ha.peer_base: https://<домен соседа>/")
        ha.slug = _read_secret(h.get("slug_secret", "ha_slug"), cred_dir)
        ha.token = _read_secret(h.get("token_secret", "ha_token"), cred_dir)

    proxy_slots: Dict[int, str] = {}
    try:
        for k, v in json.loads(_read_secret("proxy_slots", cred_dir)).items():
            if re.fullmatch(r"[0-9a-f]{32}", str(v)):
                proxy_slots[int(k)] = str(v)
    except (ConfigError, ValueError, AttributeError):
        proxy_slots = {}  # личные ключи не настроены — общие ссылки, как раньше

    proxy_control = raw.get("proxy_control", {})
    if not isinstance(proxy_control, dict) or len(proxy_control) > 8 or any(
        not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}", name)
        or not isinstance(path, str)
        or (path != "ha-peer" and not re.fullmatch(
            r"/run/netwatch-proxy(?:-client)?/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,61}\.sock", path))
        for name, path in proxy_control.items()
    ):
        raise ConfigError("invalid proxy_control sockets")
    if "ha-peer" in proxy_control.values() and (
        not ha.enabled or "/run/netwatch-proxy/keys.sock" not in proxy_control.values()
        or list(proxy_control.values()).count("ha-peer") != 1
    ):
        raise ConfigError("proxy HA control requires one peer and the local control socket")
    return Config(
        bot_token=_read_secret(raw.get("bot_token_secret", "bot_token"), cred_dir),
        admin_ids=admin_ids,
        panels=panels,
        netwatch_tokens=netwatch_tokens,
        netwatch_port=netwatch_port,
        db_path=raw.get("db_path", "/var/lib/vpnbot/bot.db"),
        invite_ttl_days=int(raw.get("invite_ttl_days", 7)),
        help_text=help_text,
        poll_timeout=int(raw.get("poll_timeout", 25)),
        unknown_notify_minutes=int(raw.get("unknown_notify_minutes", 30)),
        panel_order=order,
        prefer_ipv4=bool(raw.get("prefer_ipv4", True)),
        monitor=mon,
        agent=agent,
        ui_rich=bool(raw.get("ui_rich", True)),
        widgets=str(raw.get("widgets", "admin")) if str(raw.get("widgets", "admin")) in ("off", "admin", "all") else "off",
        proxies=proxies,
        proxy_hosts=proxy_hosts,
        proxy_slots=proxy_slots,
        proxy_control=proxy_control,
        expiry_remind_days=[int(x) for x in raw.get("expiry_remind_days", [3, 1])],
        quiet_hours=[int(x) for x in raw.get("quiet_hours", [0, 7])],
        protected_clients={str(k): [str(e) for e in v] for k, v in (raw.get("protected_clients") or {}).items()},
        quiet_utc_offset=int(raw.get("quiet_utc_offset", 3)),
        telegram_proxy=str(raw.get("telegram_proxy", "")),
        ha=ha,
    )


def webproxy_link(server: str, slug: str, secret_hex: str) -> str:
    """Ссылка на Telegram WEB-прокси с base path: секрет в «маркированной» форме base64url(0x70 ‖ секрет)."""
    import base64
    import urllib.parse
    marked = base64.urlsafe_b64encode(bytes.fromhex("70" + secret_hex.strip())).decode().rstrip("=")
    return (f"https://t.me/webproxy?server={urllib.parse.quote(server + '/' + slug.strip(), safe='')}"
            f"&secret={marked}")
