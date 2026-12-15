"""Проверка вида: все экраны в Rich Messages админу (python3 -m vpnbot --rich-demo).

Данные — примеры (кроме статуса: он из базы бота). Кнопки ведут в меню и ничего не меняют.
"""
import sqlite3
import time

from . import rich as R
from . import screens, texts, views
from .monitor import render_status, status_kb
from .tg import Telegram, TelegramError
from .util import QrError, qr_png

DEMO_SUB = "https://example.com/sub/demo-subscription"
DEMO_LINKS = [
    "vless://00000000-0000-0000-0000-000000000000@example.com:444?type=xhttp&security=reality&sni=example.com"
    "&fp=firefox&pbk=DEMO&sid=ab&path=%2Fdemo#%F0%9F%87%AB%F0%9F%87%AE%20XHTTP%20(пример)",
    "vless://00000000-0000-0000-0000-000000000000@example.com:446?type=grpc&security=reality&serviceName=demo"
    "&sni=example.com&pbk=DEMO#gRPC%20(пример)",
    "vpn://" + "A" * 400,
]


class _P:
    def __init__(self, title, url):
        self.title, self.url = title, url


class ReadOnlyStore:
    """Только чтение базы бота: демо запускается от root и не должно ничего в ней создавать."""

    def __init__(self, path: str):
        self.db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)

    def get(self, k: str, default: str = "") -> str:
        try:
            r = self.db.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
        except sqlite3.Error:
            return default
        return r[0] if r else default


def _demo_views(cfg):
    now = time.time()
    try:
        qr = qr_png(DEMO_SUB)
    except QrError:
        qr = None
    client = {"id": 1, "email": "alice", "enable": True, "totalGB": 0, "expiryTime": 0, "inboundIds": [1, 2, 3],
              "traffic": {"up": 1024, "down": 2 * 1024 ** 3}, "comment": "пример"}
    m = [[views.btn("🏠 Меню", "a:m")]]
    try:
        store = ReadOnlyStore(cfg.db_path)
        status = views.View(screens.status(store, cfg.monitor.enabled), render_status(store, cfg), status_kb())
    except sqlite3.Error as e:
        status = views.simple(f"База бота недоступна: {e}")
    rows = [{"email": "alice", "online": True, "enabled": True, "bound": True, "used": "2.00 ГБ"},
            {"email": "bob", "online": False, "enabled": False, "bound": False, "used": "0 Б"}]
    return [
        ("Главная пользователя", views.user_home([("alice", client, int(now) - 600)], now, True,
                                                 "✅ Доступ открыт (пример)", cfg.proxies or [
                                                     _P("Прокси (основной)", "https://t.me/webproxy?server=example.com"),
                                                     _P("Прокси (запасной)", "https://t.me/webproxy?server=example.org")])),
        ("Продление", views.extend_menu("alice", int(now * 1000) + 5 * 86400000, now, "a:m:x")),
        ("Подписка с QR", views.user_sub("alice", DEMO_SUB, qr, back="a:m")),
        ("Отдельные ссылки", views.user_links("alice", DEMO_LINKS, "a:m:x")),
        ("Как подключиться", views.help_view(texts.DEFAULT_HELP, back="a:m")),
        ("Админ-меню", views.admin_menu([("edge-a", "Edge A"), ("edge-b", "Edge B")], 2, True,
                                        "каскад через «Edge hop XHTTP» · Edge A: онлайн 4 · проблем нет")),
        ("Список клиентов", views.client_list("Edge A", rows, 0, 2, 15, m)),
        ("Карточка клиента", views.client_card("Edge A", client, False, int(now) - 7200, "Тестовый пользователь", now, m)),
        ("Приглашение", views.invite("alice", "Edge A", "https://t.me/example_bot?start=DEMO", int(now) + 7 * 86400)),
        ("Подтверждение", views.confirm("Выключить клиента <b>alice</b> (пример)?", ("Да, выключить", "a:m"),
                                        ("Нет", "a:m"))),
        ("Тревога", views.alert([("Канал «Edge hop XHTTP»", "не отвечает")], [], [("Порт 444", "3 мин")],
                                ["🔀 Каскад: <b>Edge hop XHTTP</b> → <b>Vless gRPC Reality</b> (пример)"])),
        ("Сводка за сутки", views.daily(status.rich, status.classic, [
            {"title": "Edge A", "total": "41.20 ГБ", "active": 9, "top": [("alice", "12.00 ГБ"), ("bob", "3.10 ГБ")]}], 3)),
        ("Статус (настоящие данные)", status),
        ("Мастер нового клиента", views.new_client_step(
            "Edge A", {"email": "ivan_phone", "ib": [1, 2, 3], "days": 30}, {1: "Vless :443", 2: "Hysteria :443", 3: "XHTTP :444"},
            "Всё верно? После создания сразу появится приглашение для человека.",
            [[views.btn("✅ Создать", "a:m", "success")]])),
        ("Сервис", views.service_menu([("edge-a", "Edge A"), ("edge-b", "Edge B")])),
        ("Короткое сообщение", views.simple("📣 Доставлено: <b>14</b> из 15.\nНе доставлено:\n• Боб: заблокировал бота",
                                            m)),
    ]


def run(cfg, tg: Telegram) -> int:
    ok = True
    for aid in cfg.admin_ids:
        for title, v in _demo_views(cfg):
            try:
                tg.send_rich(aid, R.h(6, f"🧪 Образец: {R.e(title)}") + v.rich, v.kb, v.media or None)
                print(f"OK   {title} ({len(v.rich)} симв.)")
            except TelegramError as e:
                ok = False
                print(f"FAIL {title}: {e.code} {e.description}")
            time.sleep(0.4)
    print("все образцы отправлены" if ok else "есть ошибки — пришлите вывод")
    return 0 if ok else 1
