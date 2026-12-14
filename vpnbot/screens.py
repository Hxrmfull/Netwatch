"""Экраны бота в виде Rich Messages."""
import json
import time
from typing import Dict, List, Optional, Tuple

from . import rich as R
from .agentrx import agent_enabled, latest_reports, results_of
from .store import Store


def _dur(sec: float) -> str:
    sec = int(sec)
    if sec < 3600:
        return f"{max(1, sec // 60)} мин"
    if sec < 86400 * 2:
        return f"{sec // 3600} ч {sec % 3600 // 60} мин"
    return f"{sec // 86400} дн"


def _state_rows(store: Store) -> Dict[str, List[Tuple[str, int, str, str]]]:
    if not store.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mon_state'").fetchone():
        return {}
    out: Dict[str, List[Tuple[str, int, str, str]]] = {}
    for key, ok, title, detail in store.db.execute("SELECT key, ok, title, detail FROM mon_state ORDER BY key"):
        out.setdefault(key.split(":", 1)[0], []).append((key, ok, title, detail))
    return out


def status(store: Store, enabled: bool = True) -> str:
    raw = store.get("mon:last", "")
    if not raw:
        return R.h(3, "🖥 Состояние") + R.p("Мониторинг ещё не провёл ни одной проверки." if enabled
                                            else "Мониторинг выключен в конфиге.")
    snap = json.loads(raw)
    checks = snap.get("checks", {})
    rows = _state_rows(store)
    parts = [R.h(3, "🖥 Состояние")]

    srv_rows = []
    for k, s in snap.get("servers", {}).items():
        if s.get("error"):
            srv_rows.append([f"❌ <b>{R.e(s['title'])}</b>", R.e(s["error"]), "", "", "", ""])
            continue
        ok = (checks.get("xray:" + k) or {}).get("ok", True)
        srv_rows.append([f"{R.ok_mark(ok)} <b>{R.e(s['title'])}</b>", R.e(s.get("xray", "")), f"{s.get('cpu')}%",
                         f"{s.get('mem')}%", f"{s.get('disk')}%", "—" if s.get("online") is None else str(s["online"])])
    if srv_rows:
        parts.append(R.table(srv_rows, header=["Сервер", "Xray", "CPU", "RAM", "Диск", "Онлайн"]))

    cas = snap.get("cascade") or {}
    if cas.get("chans"):
        active = cas.get("active") or "—"
        parts.append(R.h(4, f"🔀 Каскад RU → FI: сейчас через «{R.e(active)}»"))
        crow = []
        for c in sorted(cas["chans"], key=lambda c: c.get("cost", 1)):
            name = R.e(c["tag"])
            if c["tag"] == active:
                name = f"<b>{name}</b> ◀"
            crow.append([f"{R.ok_mark(c['alive'])} {name}", f"{c['delay']} мс" if c["alive"] else "не отвечает"])
        parts.append(R.table(crow, header=["Канал", "Задержка"]))

    def group(prefixes: Tuple[str, ...], title: str) -> Optional[str]:
        items = [r for p in prefixes for r in rows.get(p, [])]
        if not items:
            return None
        bad = [r for r in items if not r[1]]
        head = f"{'❌' if bad else '✅'} {title}" + (f" — проблем: {len(bad)}" if bad else "")
        body = R.ul(f"{R.ok_mark(bool(ok))} {R.e(t)}" + (f" — {R.e(d)}" if d else "") for _, ok, t, d in items)
        return R.details(head, body, open_=bool(bad))

    for prefixes, title in ((("relay", "mtproxy"), "Telegram-прокси"), (("site", "cert"), "Сайты и сертификаты"),
                            (("port",), "Порты RU снаружи")):
        g = group(prefixes, title)
        if g:
            parts.append(g)

    if not agent_enabled(store):
        parts.append(R.p("💻 ПК: мониторинг выключен"))
    for name, rep in latest_reports(store).items():
        b = rep["body"]
        res = results_of(b)
        bad = [r for r in res if not r["ok"]]
        prof = [r for r in res if str(r["key"]).startswith("profile:")]
        head = (f"{'❌' if bad else '✅'} ПК «{R.e(name)}» · профили {sum(1 for r in prof if r['ok'])}/{len(prof)} · "
                f"отчёт {R.tg_time(rep['received'], 'r')}")
        if not b.get("internet", True):
            parts.append(R.p(f"💻 ПК «{R.e(name)}»: нет интернета у ПК, проверки пропущены"))
            continue
        body = R.ul(f"{R.ok_mark(bool(r['ok']))} {R.e(r.get('title', r['key']))}"
                    + (f" — {R.e(r.get('detail'))}" if r.get("detail") else "") for r in res[:40])
        parts.append(R.details(head, body, open_=bool(bad)))

    mu = int(store.get("mon:mute_until", "0") or 0)
    if mu > time.time():
        parts.append(R.p(f"🔕 Тишина до {R.tg_time(mu, 't')}"))
    parts.append(R.footer(f"Проверено {R.tg_time(snap.get('ts'), 'r')}"))
    return "".join(parts)


def user_card(client_email: str, enabled: bool, used: str, total: str, expiry: str, last_online: Optional[int],
              sub_url: str, with_qr: bool = True) -> str:
    parts = [R.h(3, "🛡 Ваш VPN"),
             R.kv_table([
                 ("Подключение", f"<b>{R.e(client_email)}</b> — " + ("✅ включено" if enabled else "⛔ выключено")),
                 ("Трафик", f"{R.e(used)} из {R.e(total)}"),
                 ("Срок", R.e(expiry)),
                 ("Последнее подключение", R.tg_time(last_online, "r", "никогда")),
             ]),
             R.h(4, "🔗 Подписка"),
             R.p("Добавьте ссылку в приложение как подписку. Нажмите на ссылку, чтобы скопировать, или кнопку ниже."),
             R.p(R.code(sub_url))]
    if len(sub_url) <= 256:
        parts.append(R.button_row([R.button("📋 Скопировать ссылку", "copy_text", "success", text=sub_url)]))
    if with_qr:
        parts.append(R.image("qr", "QR-код подписки — отсканируйте камерой из приложения"))
    parts.append(R.details("❓ Как подключиться", R.ol([
        "Установите приложение: Android — <b>Happ</b> или <b>v2rayNG</b>; iPhone — <b>Happ</b> или <b>Streisand</b>; "
        "Windows — <b>v2rayN</b>, <b>Happ</b> или <b>INCY</b>.",
        "В приложении: «+» → «Импорт из буфера» (или сканировать QR).",
        "Если что-то перестало работать — обновите подписку в приложении.",
    ])))
    return "".join(parts)


def client_card(title: str, email: str, comment: str, enabled: bool, online: bool, last_online: Optional[int],
                used: str, total: str, expiry: str, inbounds: int, telegram: str) -> str:
    state = "✅ включён" if enabled else "⛔ выключен"
    seen = "🟢 сейчас онлайн" if online else "был " + R.tg_time(last_online, "r", "никогда")
    rows = [("Панель", R.e(title)), ("Статус", f"{state}, {seen}"), ("Трафик", f"{R.e(used)} из {R.e(total)}"),
            ("Срок", R.e(expiry)), ("Подключений", str(inbounds)), ("Telegram", telegram)]
    if comment:
        rows.insert(1, ("Комментарий", R.e(comment)))
    return R.h(3, f"👤 {R.e(email)}") + R.kv_table(rows)
