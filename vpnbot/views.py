"""Экраны бота в двух видах: Rich Messages (новый) и классический HTML (простой вид).

Каждая функция возвращает View: rich — HTML для sendRichMessage, classic — HTML для
sendMessage, kb — inline-клавиатура (общая), classic_top — ряды только для классического
вида над kb (кнопки «Скопировать»: в rich они уже внутри сообщения, второй раз не нужны),
media — картинки для rich (QR), photos — те же картинки для классики (отдельными сообщениями).
"""
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import rich as R
from .util import client_name, client_usage, esc, fmt_ago, fmt_date, hide_names, link_title


@dataclass
class View:
    rich: str
    classic: str
    kb: Optional[list] = None
    media: Dict[str, bytes] = field(default_factory=dict)       # id → png (для rich)
    photos: List[Tuple[bytes, str]] = field(default_factory=list)  # (png, подпись) для классики
    classic_top: List[list] = field(default_factory=list)       # ряды только для классики

    def keyboard(self, rich: bool) -> Optional[list]:
        if rich:
            return self.kb
        return (self.classic_top + (self.kb or [])) or None


def btn(text: str, data: str, style: str = "") -> Dict[str, Any]:
    return R.kbtn(text, data, style)


def simple(text: str, kb: Optional[list] = None) -> View:
    """Короткий текст: в rich — абзацами (каждая строка — <p>), в классике — как есть."""
    paras = [ln for ln in text.split("\n") if ln.strip()]
    return View("".join(R.p(ln) for ln in paras) or R.p("—"), text, kb)


# =====================================================================
# Пользователь
# =====================================================================

def user_menu_kb(rich_on: bool, proxies: Sequence[Any] = (), is_admin: bool = False,
                 widget: Optional[bool] = None) -> list:
    """widget: None — виджеты этому пользователю недоступны; True — меню под карточкой-виджетом;
    False — виджет доступен, но выключен (кнопка «Карточка»)."""
    kb = [
        [btn("🔗 Подписка", "u:sub", "primary"), btn("📄 Отдельные ссылки", "u:lnk")],
    ]
    if proxies and (not rich_on or widget):
        # В новом виде кнопки прокси — внутри сообщения рядом с пояснением; здесь — для простого вида и виджета.
        kb.append([R.kbtn(f"✈️ {p.title}", url=p.url) for p in proxies][:2])
    kb.append([btn("❓ Как подключиться", "u:help")] + ([] if is_admin else [btn("💬 Написать админу", "u:sup")]))
    # Виджеты включаются в настройках; под карточкой переключатель вида не нужен.
    last = [] if widget else [btn("⚙️ Простой вид" if rich_on else "✨ Новый вид", "u:ui")]
    if is_admin:
        last.insert(0, btn("🧭 Админ-меню", "a:m", "primary"))
    if last:
        kb.append(last)
    return kb


def user_home(clients: Sequence[Tuple[str, Optional[Dict[str, Any]], Optional[int]]], now: float,
              rich_on: bool, welcome: str = "", proxies: Sequence[Any] = (), is_admin: bool = False,
              widget: Optional[bool] = None) -> View:
    """clients: [(email, client|None, last_online)]."""
    rp = [R.h(3, "🛡 Ваш VPN")]
    if welcome:
        rp.append(R.p(esc(welcome)))
    cl = [esc(welcome) + "\n" if welcome else "", "<b>Ваши подключения</b>"]
    for email, c, last in clients:
        if not c:
            who = f"<b>{R.e(email)}</b>" if email else "Подключение"
            rp.append(R.p(f"{who}: не найдено — напишите администратору."))
            cl.append(f"\n{who}: не найдено, напишите администратору.")
            continue
        u = client_usage(c, now)
        on = c.get("enable", True)
        state = "✅ включено" if on else "⛔ выключено"
        if len(clients) > 1:
            rp.append(R.h(4, R.e(email)))  # имя — заголовком, в таблице не повторяем
        rp.append(R.kv_table([
            ("Статус", state) if len(clients) > 1 else
            ("Подключение", f"<b>{R.e(email)}</b> — {state}" if email else state),
            ("Трафик", f"{R.e(u['used'])} из {R.e(u['total'])}"),
            ("Срок", R.e(u["expiry"])),
            ("Последнее подключение", R.tg_time(last, "r", "никогда")),
        ]))
        cl.append(f"\n<b>{esc(email) or 'Подключение'}</b> — {'включено' if on else '⛔ выключено'}\n"
                  f"Трафик: {u['used']} из {u['total']}\nСрок: {u['expiry']}\n"
                  f"Последнее подключение: {fmt_ago(last, now)}")
    if proxies:
        rp.append(R.h(4, "✈️ Telegram-прокси"))
        rp.append(R.p("Для Telegram без VPN: нажмите кнопку — Telegram сам предложит добавить прокси. "
                      "Добавьте оба: основной — напрямую, запасной — через Россию. Звонки через прокси не работают."))
        rp.append(R.button_row([R.button(f"✈️ {p.title}", "url", url=p.url)
                                for p in proxies[:4]]))
        cl.append("\n✈️ <b>Telegram-прокси</b> — кнопки ниже (добавьте оба; звонки через прокси не работают).")
    rp.append(R.footer("Подписка и ссылки — кнопками ниже."))
    return View("".join(rp), "\n".join(x for x in cl if x is not None).strip() + "\n\nВыберите действие:",
                user_menu_kb(rich_on, proxies, is_admin, widget))


def user_sub(email: str, url: str, qr: Optional[bytes], back: str = "u:menu", qr_id: str = "qr",
             tag: str = "", back_text: str = "⬅️ Меню", intro: bool = True, howto: bool = True) -> View:
    """email — подпись клиента (у кого несколько серверов — с сервером); tag — метка для кнопки
    «Скопировать» в простом виде, когда подписок на экране несколько. intro/howto — пояснение сверху и
    «Как добавить» снизу: на экране с несколькими подписками — по одному разу, а не у каждой."""
    rp = [R.h(3, f"🔗 Подписка {R.e(email)}" if email else "🔗 Ваша подписка")]
    if intro:
        rp.append(R.p("Добавьте ссылку в приложение как <b>подписку</b>. Нажмите на ссылку, чтобы скопировать, "
                      "или кнопку ниже."))
    rp.append(R.p(R.code(url)))
    if len(url) <= 256:
        rp.append(R.button_row([R.button("📋 Скопировать ссылку", "copy_text", "success", text=url)]))
    media = {}
    if qr:
        rp.append(R.image(qr_id, "QR-код — отсканируйте из приложения"))
        media[qr_id] = qr
    if howto:
        rp.append(R.details("❓ Как добавить", R.ol([
            "Скопируйте ссылку или отсканируйте QR.",
            "В приложении: «+» → «Импорт из буфера» / «Добавить подписку».",
            "Обновляйте подписку, если что-то перестало работать.",
        ])))
    classic = (f"🔗 Подписка <b>{esc(email)}</b>:" if email else "🔗 <b>Ваша подписка</b>:") + f"\n<code>{esc(url)}</code>" + (
        "\n\nНажмите на ссылку, чтобы скопировать, и добавьте её в приложение." if howto else "")
    top = [[R.kbtn("📋 Скопировать" + (f" · {tag}" if tag else ""), copy=url, style="success")]] \
        if len(url) <= 256 else []
    return View("".join(rp), classic, [[btn(back_text, back)]], media,
                [(qr, f"QR подписки {esc(email)}".strip())] if qr else [], top)


def merge(views_: Sequence[View], kb: list) -> View:
    """Несколько экранов (по клиентам) — в одно сообщение."""
    media: Dict[str, bytes] = {}
    photos: List[Tuple[bytes, str]] = []
    top: List[list] = []
    for v in views_:
        media.update(v.media)
        photos += v.photos
        top += v.classic_top
    return View("".join(v.rich for v in views_), "\n\n".join(v.classic for v in views_), kb, media, photos, top)


def qr_view(title: str, png: Optional[bytes], back: str) -> View:
    kb = [[btn("⬅️ Назад", back)]]
    if not png:
        return View(R.p("QR не получился: ссылка слишком длинная для QR-кода."),
                    "QR не получился: ссылка слишком длинная для QR-кода.", kb)
    return View(R.h(4, f"📷 {R.e(title)}") + R.image("qr", "Отсканируйте из приложения"),
                f"📷 {esc(title)}", kb, {"qr": png}, [(png, esc(title))])


def prompt(text: str, cancel: str) -> View:
    """Подсказка ввода на месте меню, с кнопкой отмены."""
    return simple(text, [[btn("❌ Отмена", cancel)]])


def user_links(email: str, links: List[str], qr_prefix: str, tag: str = "", intro: bool = True,
               hide: Sequence[str] = ()) -> View:
    """Все ссылки одного клиента. Кнопки QR: f"{qr_prefix}:{номер}"; tag — метка клиента на кнопках,
    когда клиентов на экране несколько (иначе «QR 1» встречался бы дважды)."""
    rp = [R.h(3, f"📄 Ссылки {R.e(email)}" if email else "📄 Ваши ссылки")]
    if intro:
        rp.append(R.p("Для приложений без подписок. Нажмите на ссылку, чтобы скопировать."))
    cl = [f"📄 <b>{esc(email) or 'Ваши ссылки'}</b>"]
    buttons = []
    for i, link in enumerate(links):
        inner = R.p(R.code(link))
        if len(link) <= 256:
            inner += R.button_row([R.button("📋 Скопировать", "copy_text", text=link)])
        if link.startswith("vpn://"):
            inner += R.p("Импортируется в приложение <b>AmneziaVPN</b>.")
        name = hide_names(link_title(link), hide) or link.split("://", 1)[0]
        rp.append(R.details(f"{i + 1}. {R.e(name)}", inner, open_=len(links) == 1))
        cl.append(f"\n\n{i + 1}. {esc(name)}\n<code>{esc(link)}</code>")
        buttons.append(btn(f"QR {i + 1}" + (f" · {tag}" if tag else ""), f"{qr_prefix}:{i}"))
    per = 4 if not tag else (3 if len(tag) <= 4 else 2)  # «QR 1 · alice Edge A» по три в ряд не влезает
    kb = [buttons[i:i + per] for i in range(0, len(buttons), per)]
    return View("".join(rp), "".join(cl), kb)


def proxy_links(links: Sequence[Any], first: bool) -> View:
    """Личные ссылки на Telegram-прокси: при первой выдаче и при смене ключа."""
    head = "✈️ Ваши личные ссылки на Telegram-прокси" if first else "✈️ Ссылки на Telegram-прокси изменились"
    why = ("Эти ссылки только ваши — не пересылайте их. Старые общие ссылки скоро перестанут работать."
           if first else "Старые ссылки больше не работают.")
    how = ("Нажмите кнопку — Telegram сам предложит добавить прокси. Добавьте оба: основной — напрямую, "
           "запасной — через Россию.")
    rich = (R.h(4, head) + R.p(f"{how} {why}") +
            R.button_row([R.button(f"✈️ {p.title}", "url", url=p.url)
                          for p in links[:4]]))
    classic = f"<b>{head}</b>\n{how} {why}"
    return View(rich, classic, [[btn("🏠 Меню", "u:menu")]],
                classic_top=[[R.kbtn(f"✈️ {p.title}", url=p.url) for p in links[:2]]])


def help_view(custom_classic: str, back: str = "u:menu") -> View:
    rp = R.h(3, "❓ Как подключиться") + R.details("📱 Android", R.ol([
        "Установите <b>Happ</b>, <b>v2rayNG</b> или <b>INCY</b>.",
        "Нажмите «🔗 Подписка» в боте и скопируйте ссылку.",
        "В приложении: «+» → «Импорт из буфера» → подключиться."]), open_=True) + R.details("🍏 iPhone / iPad", R.ol([
            "Установите <b>Happ</b>, <b>Streisand</b> или <b>INCY</b> из App Store.",
            "Скопируйте ссылку подписки или отсканируйте QR.",
            "Добавьте подписку и подключитесь."])) + R.details("💻 Windows / macOS", R.ol([
                "Windows — <b>v2rayN</b>, <b>Happ</b> или <b>INCY</b>; macOS — <b>Happ</b>, <b>v2rayN</b> или <b>INCY</b>.",
                "Добавьте подписку из буфера обмена, выберите сервер, включите."])) + R.details(
        "🧩 AmneziaWG (vpn://)", R.p("Ссылки <code>vpn://</code> из «📄 Отдельные ссылки» импортируются в приложение "
                                    "<b>AmneziaVPN</b>.")) + R.footer(
        "Hiddify, Karing и NekoBox подключаются не ко всем серверам — лучше перечисленные приложения. "
        "Если что-то перестало работать — обновите подписку в приложении: адреса и ключи могут меняться.")
    return View(rp, custom_classic, [[btn("⬅️ Меню", back)]])


# =====================================================================
# Администратор
# =====================================================================

def admin_menu(panels: Sequence[Tuple[str, str]], n_unknown: int, has_own: bool, summary: str) -> View:
    """panels: [(key, title)]; summary — короткая сводка мониторинга (готовый текст)."""
    kb = [[btn(f"👥 Клиенты {t}", f"a:cl:{k}:0", "primary") for k, t in panels[i:i + 2]]
          for i in range(0, len(panels), 2)]
    create = [btn("➕ Новый клиент", "a:new", "success")] if panels else []
    kb.append([*create, btn("🖥 Статус", "a:st")])
    kb.append([btn("📣 Рассылка", "a:bc"), btn("🛠 Сервис", "a:svc")])
    kb.append([btn("🔎 Поиск", "a:srch"), btn("👤 Пользователи бота", "a:bu:0")])
    kb.append([btn(f"❔ Неизвестные ({n_unknown})", "a:uk:0"), btn("⚙️ Настройки", "a:set")])
    kb.append([btn("🌐 Кто онлайн", "a:on")] + ([btn("📱 Мои подключения", "u:menu")] if has_own else []))
    rich = R.h(3, "🧭 Админ-меню") + (R.p(R.e(summary)) if summary else "")
    return View(rich, "<b>Админ-меню</b>" + (f"\n{esc(summary)}" if summary else ""), kb)


def online(panels: Sequence[Tuple[str, Any]], proxies: Sequence[Tuple[str, Optional[int]]], now: float,
           window: int) -> View:
    """panels: [(название, {email: [(ip, unix)]} | текст ошибки)]; proxies: [(вход, живых сессий | None)].
    Показываются адреса, замеченные за последние window секунд."""
    rp, cl = [R.h(3, "🌐 Кто онлайн")], ["<b>🌐 Кто онлайн</b>"]
    total_ips = set()
    for title, data in panels:
        if isinstance(data, str):
            rp.append(R.p(f"<b>{R.e(title)}</b>: {R.e(data)}"))
            cl.append(f"\n<b>{esc(title)}</b>: {esc(data)}")
            continue
        rows, lines = [], []
        for email, items in sorted(data.items(), key=lambda kv: -kv[1][0][1]):
            fresh = [(ip, ts) for ip, ts in items if not ts or now - ts <= window]
            if not fresh:
                continue
            total_ips.update(ip for ip, _ in fresh)
            for i, (ip, ts) in enumerate(fresh):
                rows.append([f"<b>{R.e(email)}</b>" if i == 0 else "", R.code(ip), R.tg_time(ts, "r", "—") if ts else "—"])
            lines.append(f"<b>{esc(email)}</b>: " + ", ".join(
                f"<code>{esc(ip)}</code> ({fmt_ago(ts, now) if ts else '—'})" for ip, ts in fresh))
        ips_here = len({r[1] for r in rows})
        rp.append(R.h(4, f"{R.e(title)}: клиентов {len(lines)}, адресов {ips_here}"))
        rp.append(R.table(rows, header=["Клиент", "IP", "Когда"]) if rows else R.p("Никого за это время."))
        cl.append(f"\n<b>{esc(title)}</b>: клиентов {len(lines)}, адресов {ips_here}")
        cl += lines or ["никого за это время"]
    if proxies:
        parts = [f"{R.e(n)} — {v if v is not None else 'нет данных'}" for n, v in proxies]
        rp.append(R.h(4, "✈️ Telegram-прокси"))
        rp.append(R.p("Сейчас сессий: " + ", ".join(parts) + ". Адреса прокси не записываются (так задумано)."))
        cl.append("\n✈️ <b>Прокси</b>, сессий сейчас: " + ", ".join(
            f"{esc(n)} — {v if v is not None else 'нет данных'}" for n, v in proxies))
    rp.append(R.footer(f"Адреса за последние {window // 60} мин, по данным панелей. Служебные клиенты каскада "
                       f"показывают адрес входного узла."))
    return View("".join(rp), "\n".join(cl)[:4000], [[btn("🔄 Обновить", "a:on", "primary"), btn("🏠 Меню", "a:m")]])


def exp_short(exp_ms: int, now: float) -> str:
    """Срок коротко: ∞ — бессрочно; ⏳ — меньше недели; ⛔ — истёк."""
    if not exp_ms:
        return "∞"
    sec = exp_ms / 1000
    d = time.localtime(sec)
    text = time.strftime("%d.%m" if d.tm_year == time.localtime(now).tm_year else "%d.%m.%y", d)
    if sec <= now:
        return "⛔ " + text
    return ("⏳ " if sec - now <= 7 * 86400 else "") + text


def ip_summary(stat: Optional[Tuple[int, int, int]]) -> str:
    """«5 адресов, 2 сети, одновременно до 2» — для карточки и сводки."""
    if not stat:
        return ""
    n, nets, peak = stat
    return f"{n} адр., {nets} сет." + (f", одновременно до {peak}" if peak else "")


def ip_flag(stat: Optional[Tuple[int, int, int]]) -> bool:
    """Повод посмотреть внимательнее: много сетей или устройств сразу. Не приговор — телефон + дом уже 2."""
    return bool(stat) and (stat[1] >= 5 or stat[2] >= 4)


def ip_history(name: str, rows: List[Tuple[str, int, int]], stat: Optional[Tuple[int, int, int]], days: int,
               back: str) -> View:
    """rows: [(ip, впервые, последний раз)], свежие сверху."""
    head = f"🌐 IP {name}"
    summary = ip_summary(stat) or "адресов нет"
    tr = [[R.code(ip), R.tg_time(first, "r"), R.tg_time(last, "r")] for ip, first, last in rows[:40]]
    rich = (R.h(3, R.e(head)) + R.p(f"За {days} дн: {R.e(summary)}" + (" ⚠️" if ip_flag(stat) else "")) +
            (R.table(tr, header=["IP", "Впервые", "Последний раз"]) if tr else "") +
            R.footer("Мобильный интернет часто меняет адрес — смотрите на число сетей и одновременных подключений. "
                     "Хранится 14 дней."))
    classic = (f"<b>{esc(head)}</b>\nЗа {days} дн: {esc(summary)}" + (" ⚠️" if ip_flag(stat) else "") + "\n" +
               "\n".join(f"<code>{esc(ip)}</code> — последний раз {fmt_date(last * 1000)}" for ip, _, last in rows[:40]))
    return View(rich, classic[:4000], [[btn("⬅️ К клиенту", back)]])


def client_list(title: str, rows: List[Dict[str, Any]], page: int, pages: int, total: int, kb: list,
                now: float = 0.0) -> View:
    """rows: [{email (имя для показа), online, enabled, bound, used, exp}]."""
    now = now or time.time()
    tr = []
    for r in rows:
        mark = "🟢" if r["online"] else ("⛔" if not r["enabled"] else "⚪")
        tr.append([f"{mark} {R.e(r['email'])}" + (" 🔗" if r["bound"] else ""), R.e(r["used"]),
                   R.e(exp_short(int(r.get("exp") or 0), now))])
    rich = (R.h(3, f"👥 Клиенты {R.e(title)}") +
            (R.table(tr, header=["Клиент", "Трафик", "До"]) if tr else R.p("Клиентов нет.")) +
            R.footer((f"Всего {total}" + (f" · страница {page + 1} из {pages}" if pages > 1 else "")) +
                     " · 🟢 онлайн · ⛔ выключен · 🔗 привязан к Telegram · ∞ бессрочно · ⏳ меньше недели"))
    dated = sorted((r for r in rows if r.get("exp")), key=lambda r: r["exp"])
    classic = (f"<b>Клиенты {esc(title)}</b>: {total}  (🟢 онлайн, ⛔ выкл, 🔗 привязан)" +
               ("\n\n<b>Сроки</b> (остальные бессрочные):\n" + "\n".join(
                   f"{esc(exp_short(r['exp'], now))} — {esc(r['email'])}" for r in dated) if dated else ""))
    return View(rich, classic[:4000], kb)


def client_card(title: str, c: Dict[str, Any], online: bool, last: Optional[int], telegram_html: str,
                now: float, kb: list, invites: int = 0, ip_line: str = "") -> View:
    u = client_usage(c, now)
    email = c["email"]
    name = client_name(c, email)
    en = c.get("enable", True)
    seen_r = "🟢 сейчас онлайн" if online else "был " + R.tg_time(last, "r", "никогда")
    rows = [("Панель", R.e(title)), ("Статус", f"{'✅ включён' if en else '⛔ выключен'}, {seen_r}"),
            ("Трафик", f"{R.e(u['used'])} из {R.e(u['total'])}"), ("Срок", R.e(u["expiry"])),
            ("Подключений", str(len(c.get("inboundIds") or []))), ("Telegram", telegram_html)]
    if invites:
        rows.append(("Активных приглашений", str(invites)))
    if ip_line:
        rows.append(("IP за 7 дней", R.e(ip_line)))
    if name != email:
        rows.insert(1, ("Email в панели", R.e(email)))
    if "\n" in str(c.get("comment") or "").strip():
        rows.insert(1, ("Комментарий", R.e(c["comment"])))  # многострочный — целиком
    rich = R.h(3, f"👤 {R.e(name)}") + R.kv_table(rows)
    lines = [f"<b>{esc(name)}</b> ({esc(title)})"]
    if name != email:
        lines.append(f"Email в панели: {esc(email)}")
    lines += [f"Статус: {'включён' if en else '⛔ выключен'}, {'🟢 онлайн' if online else 'был ' + fmt_ago(last, now)}",
              f"Трафик: {u['used']} из {u['total']}", f"Срок: {u['expiry']}",
              f"Подключений (inbound-ов): {len(c.get('inboundIds') or [])}", f"Telegram: {telegram_html}"]
    if invites:
        lines.append(f"Активных приглашений: {invites}")
    if ip_line:
        lines.append(f"IP за 7 дней: {esc(ip_line)}")
    return View(rich, "\n".join(lines), kb)


def invite(email: str, title: str, link: str, expires: int, active: int = 1) -> View:
    rich = (R.h(3, "🎟 Приглашение") +
            R.kv_table([("Клиент", f"<b>{R.e(email)}</b> ({R.e(title)})"),
                        ("Действует до", R.tg_time(expires, "dt")), ("Использований", "одно")]) +
            R.p("Перешлите ссылку человеку. Приглашение одноразовое: для каждого аккаунта Telegram нужно своё. "
                f"Активных приглашений этого клиента: {active}.") +
            R.p(R.e(link)) +
            R.button_row([R.button("📋 Скопировать ссылку", "copy_text", "success", text=link)]))
    classic = (f"🎟 Приглашение для <b>{esc(email)}</b> ({esc(title)})\n"
               f"Одноразовое (для каждого аккаунта — своё), действует до {fmt_date(expires * 1000)}. "
               f"Активных приглашений этого клиента: {active}.\n\nПерешлите человеку ссылку:\n{esc(link)}")
    return View(rich, classic, classic_top=[[R.kbtn("📋 Скопировать ссылку", copy=link, style="success")]])


EXTEND_PRESETS = [(7, "+7 дней"), (30, "+1 месяц"), (90, "+3 месяца"), (180, "+6 месяцев"), (365, "+1 год")]


def term_menu(email: str, base: str) -> View:
    """Бессрочный клиент → задать срок от сегодня. base — «a:ext:<p>:<cid>»."""
    presets = [(d, t) for d, t in TERM_PRESETS if d]
    kb = [[btn(t, f"{base}:{d}", "primary" if d == 30 else "") for d, t in presets[i:i + 2]]
          for i in range(0, len(presets), 2)]
    kb.append([btn("✏️ Своё число дней", f"{base}:c")])
    kb.append([btn("⬅️ Назад", base.replace("a:ext:", "a:c:", 1))])
    rich = (R.h(3, f"📅 Срок {R.e(email)}") + R.kv_table([("Сейчас", "∞ бессрочно")]) +
            R.p("Выберите срок — он отсчитывается от сегодняшнего дня."))
    return View(rich, f"📅 Срок <b>{esc(email)}</b>\nСейчас: бессрочно. Выберите срок — от сегодняшнего дня.", kb)


def extend_menu(email: str, expiry_ms: int, now: float, base: str) -> View:
    """base — «a:ext:<p>:<cid>»."""
    left = (expiry_ms / 1000 - now) / 86400
    state = (f"истёк {fmt_date(expiry_ms)}" if left < 0 else f"до {fmt_date(expiry_ms)} (осталось {int(left)} дн)")
    kb = [[btn(t, f"{base}:{d}", "primary" if d == 30 else "") for d, t in EXTEND_PRESETS[i:i + 3]]
          for i in range(0, len(EXTEND_PRESETS), 3)]
    kb.append([btn("✏️ Своё число дней", f"{base}:c")])
    kb.append([btn("♾ Сделать бессрочным", base.replace("a:ext:", "a:exu:", 1))])
    kb.append([btn("⬅️ Назад", base.replace("a:ext:", "a:c:", 1))])
    note = "Если срок уже истёк, продление считается от сегодняшнего дня."
    rich = (R.h(3, f"📅 Срок {R.e(email)}") + R.kv_table([("Сейчас", R.e(state))]) + R.p("Продлить: " + note))
    return View(rich, f"📅 Срок <b>{esc(email)}</b>\nСейчас: {state}\nПродлить: {note}", kb)


def service_menu(panels: Sequence[Tuple[str, str]]) -> View:
    backups = [btn(f"📦 Бэкап {t}", f"a:bk:{k}") for k, t in panels]
    kb = [backups[i:i + 2] for i in range(0, len(backups), 2)]
    kb += [[btn(f"♻️ Перезапустить Xray {t}", f"a:rx:{k}")] for k, t in panels]  # по две в ряд обрезаются
    kb.append([btn("🏠 Меню", "a:m")])
    rich = (R.h(3, "🛠 Сервис") + R.ul([
        "<b>Бэкап</b> — файл базы панели придёт сюда. В нём все ключи и UUID: сохраните его и удалите из чата "
        "(кнопка под файлом; через 30 минут бот удалит сам).",
        "<b>Перезапуск Xray</b> — на несколько секунд разрывает все подключения этого сервера."]))
    classic = ("<b>🛠 Сервис</b>\n• Бэкап — файл базы панели придёт сюда; в нём все ключи. Сохраните и удалите из чата "
               "(через 30 минут бот удалит сам).\n• Перезапуск Xray — на несколько секунд разрывает все подключения.")
    return View(rich, classic, kb)


TERM_PRESETS = [(0, "Бессрочно"), (30, "1 месяц"), (90, "3 месяца"), (180, "6 месяцев"), (365, "1 год")]


def new_client_summary(title: str, st: Dict[str, Any], inbound_names: Dict[int, str]) -> str:
    nm = st.get("name") or st.get("email")
    rows = [("Панель", R.e(title)), ("Имя", f"<b>{R.e(nm)}</b>" if nm else "—")]
    if st.get("ib") is not None:
        rows.append(("Подключения", R.e(", ".join(inbound_names.get(i, str(i)) for i in st["ib"])) or "—"))
    if st.get("days") is not None:
        rows.append(("Срок", "бессрочно" if not st["days"] else f"{st['days']} дн"))
    return R.kv_table(rows)


def new_client_step(title: str, st: Dict[str, Any], inbound_names: Dict[int, str], text: str, kb: list) -> View:
    rich = R.h(3, "➕ Новый клиент") + new_client_summary(title, st, inbound_names) + R.p(text)
    lines = [f"<b>➕ Новый клиент</b> ({esc(title)})"]
    if st.get("name") or st.get("email"):
        lines.append(f"Имя: <b>{esc(st.get('name') or st['email'])}</b>")
    if st.get("ib") is not None:
        lines.append("Подключения: " + esc(", ".join(inbound_names.get(i, str(i)) for i in st["ib"])))
    if st.get("days") is not None:
        lines.append("Срок: " + ("бессрочно" if not st["days"] else f"{st['days']} дн"))
    lines.append(text)
    return View(rich, "\n".join(lines), kb + [[btn("❌ Отмена", "a:m")]])


def confirm(question_html: str, yes: Tuple[str, str], no: Tuple[str, str], danger: bool = True) -> View:
    kb = [[btn(yes[0], yes[1], "danger" if danger else "success"), btn(no[0], no[1])]]
    return View(R.h(4, "Подтвердите") + R.p(question_html), question_html, kb)


# =====================================================================
# Мониторинг
# =====================================================================

def alert(problems: List[Tuple[str, str]], reminders: List[Tuple[str, str]], recovered: List[Tuple[str, str]],
          events: List[str]) -> View:
    """problems/reminders/recovered: [(заголовок, пояснение)] — уже текст без HTML; events — готовый HTML."""
    rp, cl = [], []

    def li(items):
        return R.ul(f"<b>{R.e(t)}</b>" + (f" — {R.e(d)}" if d else "") for t, d in items)

    if problems:
        rp.append(R.h(4, "🔴 Проблема") + li(problems))
        cl.append("🔴 <b>Проблема</b>\n" + "\n".join(f"• {esc(t)}" + (f": {esc(d)}" if d else "") for t, d in problems))
    if reminders:
        rp.append(R.h(4, "⏰ Всё ещё не работает") + li(reminders))
        cl.append("⏰ <b>Всё ещё не работает</b>\n" + "\n".join(f"• {esc(t)} — {esc(d)}" for t, d in reminders))
    if recovered:
        rp.append(R.h(4, "🟢 Восстановлено") + li(recovered))
        cl.append("🟢 <b>Восстановлено</b>\n" + "\n".join(f"• {esc(t)} (не работало {esc(d)})" for t, d in recovered))
    for ev in events:
        rp.append(R.p(ev))
        cl.append(ev)
    return View("".join(rp), "\n\n".join(cl), [[btn("🖥 Статус", "a:st", "primary")]])


def daily(status_rich: str, status_classic: str, traffic: List[Dict[str, Any]], events: int,
          expiring: Sequence[Tuple[str, str, int]] = (), ip_top: Sequence[Tuple[str, str, Tuple[int, int, int]]] = ()) -> View:
    """ip_top: [(сервер, имя клиента, (адресов, сетей, одновременно))] — больше всего разных сетей за неделю."""
    """traffic: [{title, error|None, first|False, total, active, top: [(email, bytes_h)]}]."""
    rp = [R.h(3, "📋 Сводка за сутки")]
    cl = ["📋 <b>Сводка за сутки</b>", status_classic]
    for t in traffic:
        if t.get("error"):
            rp.append(R.p(f"<b>{R.e(t['title'])}</b>: {R.e(t['error'])}"))
            cl.append(f"\n<b>{esc(t['title'])}</b>: {esc(t['error'])}")
            continue
        if t.get("first"):
            rp.append(R.p(f"<b>Трафик {R.e(t['title'])}</b>: точка отсчёта сохранена, данные будут в следующей сводке."))
            cl.append(f"\n<b>Трафик {esc(t['title'])}</b>: точка отсчёта сохранена, данные будут в следующей сводке.")
            continue
        rp.append(R.h(4, f"📶 Трафик {R.e(t['title'])}: {R.e(t['total'])} · активных клиентов {t['active']}"))
        if t["top"]:
            rp.append(R.table([[R.e(e), R.e(v)] for e, v in t["top"]], header=["Клиент", "За сутки"]))
        cl.append(f"\n<b>Трафик {esc(t['title'])}</b>: {t['total']}, активных клиентов {t['active']}")
        cl += [f"  • {esc(e)}: {v}" for e, v in t["top"]]
    if expiring:
        rp.append(R.h(4, "⏳ Истекают в ближайшие 7 дней"))
        rp.append(R.table([[R.e(e), R.e(t), R.tg_time(x, "D")] for t, e, x in expiring],
                          header=["Клиент", "Панель", "До"]))
        cl.append("\n⏳ <b>Истекают в ближайшие 7 дней</b>")
        cl += [f"  • {esc(e)} ({esc(t)}) — до {fmt_date(x)}" for t, e, x in expiring]
    if ip_top:
        rp.append(R.h(4, "🌐 Больше всего разных сетей за 7 дней"))
        rp.append(R.table([[R.e(e) + (" ⚠️" if ip_flag(st) else ""), R.e(t), str(st[0]), str(st[1]), str(st[2] or "—")]
                           for t, e, st in ip_top], header=["Клиент", "Сервер", "IP", "Сетей", "Сразу"]))
        cl.append("\n🌐 <b>Больше всего разных сетей за 7 дней</b>")
        cl += [f"  • {esc(e)} ({esc(t)}) — {esc(ip_summary(st))}" + (" ⚠️" if ip_flag(st) else "") for t, e, st in ip_top]
    rp.append(R.details("🖥 Состояние сейчас", status_rich))
    rp.append(R.footer(f"Сообщений мониторинга за сутки: {events}"))
    cl.append(f"\nСообщений мониторинга за сутки: {events}")
    return View("".join(rp), "\n".join(cl)[:4000], [[btn("🖥 Статус", "a:st", "primary")]])
