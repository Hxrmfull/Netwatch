"""Логика бота: обработка апдейтов Telegram.

Экраны строятся в views.py в двух видах (Rich Messages и классическом); отправку
и откат на классический вид делает deliver.Out.
"""
import hashlib
import html
import json
import logging
import os
import re
import secrets
import time
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from . import screens, texts, views, widgets
from .agentrx import agent_enabled, latest_reports
from .config import Config, ProxyLink, webproxy_link
from .deliver import Out
from .ha import Peer
from .monitor import render_status, status_data, status_kb
from .netwatch_history import read_report
from .netwatch_view import agent_evidence, chain_candidates, compare_directions, incident_line, report_text
from .panel import Panel, PanelError
from .proxy_keys import change as change_proxy_keys
from .store import Store
from .tg import Telegram, TelegramError
from .util import (QrError, _to_seconds, client_name, client_usage, display_name, esc, fmt_ago, fmt_date, link_title, qr_png,
                   rename_link)
from .views import View, btn

log = logging.getLogger("vpnbot")

EMAIL_RE = re.compile(r"^[A-Za-z0-9_.@-]{2,32}$")
BACKUP_TTL = 1800  # файл бэкапа удаляется из чата через 30 минут
EXIT_CONFLICT = 75  # код выхода «Telegram опрашивает другой экземпляр» (vpnbot.ha)
CONFLICT_EXIT_AFTER = 3
PAGE = 8          # списки людей (неизвестные, пользователи, рассылка)
CLIENT_PAGE = 60  # клиенты — все на одном экране (лимит Telegram — 100 кнопок)
CLIENT_COLS = 2       # кнопки клиентов — по две в ряд…
CLIENT_PAIR_MAX = 16  # …если оба имени не длиннее этого (иначе имя занимает ряд целиком)
SUB_CHECK_EVERY = 300  # как часто сверять ссылки подписок привязанных клиентов, с
SHARED_TG = 0  # «владелец» общего запасного ключа прокси в таблице слотов (ни за кем не закреплён)
IP_KEEP_DAYS = 14  # журнал IP клиентов хранится столько дней
UNKNOWN_NOTIFY_GAP = 60  # о новых незнакомцах — сразу, но не чаще раза в минуту (всплеск — одним сообщением)


def _btn(text: str, data: str, style: str = "") -> Dict[str, Any]:
    return btn(text, data, style)


class VpnBot:
    def __init__(self, cfg: Config, tg: Telegram, panels: Dict[str, Panel], store: Store, clock=time.time):
        self.cfg = cfg
        self.tg = tg
        self.panels = panels
        self.order = [k for k in cfg.panel_order if k in panels] or list(panels)
        self.store = store
        self.clock = clock
        self.out = Out(tg, store, cfg.ui_rich, cfg.is_quiet, clock)
        self.username = ""
        self._last_cleanup = 0.0
        self._wq_cache: Dict[Tuple[int, str], Tuple[float, str]] = {}  # (uid, вид) → (когда, chat_data)

    # =================================================================
    # Цикл
    # =================================================================

    def start(self) -> None:
        me = self.tg.get_me()
        self.username = me.get("username", "")
        log.info("bot @%s started, panels: %s, rich: %s", self.username, ", ".join(self.order), self.cfg.ui_rich)
        try:
            self.tg.call("deleteMyCommands")  # незнакомцы не видят меню команд
            for aid in self.cfg.admin_ids:
                self.tg.call("setMyCommands", {
                    "commands": [{"command": "menu", "description": "Меню"},
                                 {"command": "cancel", "description": "Отмена"}],
                    "scope": {"type": "chat", "chat_id": aid}})
        except TelegramError as e:
            log.warning("setMyCommands: %s", e)

    def run(self) -> None:
        self.start()
        offset = int(self.store.get("offset", "0") or 0)
        conflicts = 0
        while True:
            try:
                updates = self.tg.get_updates(offset, self.cfg.poll_timeout)
                conflicts = 0
            except TelegramError as e:
                log.warning("getUpdates: %s", e)
                if e.code == 409 and os.environ.get("VPNBOT_EXIT_ON_CONFLICT") == "1":
                    conflicts += 1  # Telegram опрашивает другой экземпляр — запасной уступает (vpnbot.ha)
                    if conflicts >= CONFLICT_EXIT_AFTER:
                        log.warning("getUpdates: 409 подряд %d раз — выхожу, бот работает в другом месте", conflicts)
                        os._exit(EXIT_CONFLICT)
                time.sleep(min(int(e.retry_after or 5), 60))
                continue
            for upd in updates:
                offset = int(upd["update_id"]) + 1
                started = time.monotonic()
                try:
                    self.handle(upd)
                except Exception:
                    log.exception("update %s failed", upd.get("update_id"))
                spent = time.monotonic() - started
                if spent > 3:
                    cq = upd.get("callback_query")
                    kind = ("callback " + str(cq.get("data", ""))[:12]) if cq else "message"
                    log.warning("slow update: %.1fs (%s)", spent, kind)
                self.store.put("offset", str(offset))
            try:
                self.tick()
            except Exception:
                log.exception("tick failed")

    def tick(self) -> None:
        now = self.clock()
        if now - self._last_cleanup > 3600:
            self.store.cleanup()
            self.store.prune_reminder_keys(int((now - 30 * 86400) * 1000))
            self._last_cleanup = now
        self._notify_unknown(now)
        self._purge_backups(now)
        self._netwatch_alerts(now)
        if now - float(self.store.get("subs_checked_at", "0") or 0) >= SUB_CHECK_EVERY:
            self.store.put("subs_checked_at", str(int(now)))
            self._check_sub_changes()
            self._check_proxy_links()
            self._log_ips(now)
        if now - float(self.store.get("remind_checked_at", "0") or 0) >= 3600:
            self.store.put("remind_checked_at", str(int(now)))
            try:
                self._remind_expiry(now)
            except PanelError as e:
                log.info("expiry reminders skipped: %s", e)

    def _purge_backups(self, now: float) -> None:
        raw = self.store.get("backups:pending", "")
        if not raw:
            return
        keep = []
        for chat, mid, until in json.loads(raw):
            if now >= until:
                try:
                    self.tg.delete(chat, mid)
                except TelegramError as e:
                    log.info("backup delete: %s", e.description[:60])
            else:
                keep.append([chat, mid, until])
        self.store.put("backups:pending", json.dumps(keep) if keep else "")

    def _remind_expiry(self, now: float) -> None:
        """Пользователям — за N дней до окончания срока (по разу на порог) и «доступ закончился».

        Ночью (тихие часы) сообщения приходят без звука."""
        for k in self.order:
            p = self.panels[k]
            for c in p.clients():
                exp = int(c.get("expiryTime") or 0)
                if exp <= 0:
                    continue
                left = exp / 1000 - now
                if left <= 0:
                    # Срок вышел (панель сама выключает клиента). Старые истечения (> 3 дней) не вспоминаем.
                    key = f"expired:{k}:{c['email']}:{exp}"
                    if -left <= 3 * 86400 and not self.store.get(key):
                        self.store.put(key, "1")
                        for t in self.store.bound_users_of(k, c["email"]):
                            name = self._lbl(t, k, c["email"])
                            self.out.notify(t, View(
                                views.R.h(4, "⛔ Доступ закончился") + views.R.p(
                                    f"Срок подключения{name} закончился "
                                    f"{views.R.tg_time(exp, 'D')}. Чтобы продлить, напишите администратору."),
                                f"⛔ Срок подключения{name} закончился {fmt_date(exp)}. "
                                f"Чтобы продлить, напишите администратору.",
                                [[_btn("💬 Написать админу", "u:sup", "primary")]]))
                    continue
                if not c.get("enable", True):
                    continue
                for d in sorted(self.cfg.expiry_remind_days):
                    if left > d * 86400:
                        continue
                    key = f"remind:{k}:{c['email']}:{exp}:{d}"
                    if self.store.get(key):
                        break
                    self.store.put(key, "1")
                    for t in self.store.bound_users_of(k, c["email"]):
                        name = self._lbl(t, k, c["email"])
                        self.out.notify(t, View(
                            views.R.h(4, "⏳ Скоро закончится доступ") + views.R.p(
                                f"Подключение{name} действует до "
                                f"{views.R.tg_time(exp, 'D')}. Чтобы продлить, напишите администратору."),
                            f"⏳ Подключение{name} действует до {fmt_date(exp)}. "
                            f"Чтобы продлить, напишите администратору.",
                            [[_btn("💬 Написать админу", "u:sup", "primary")]]))
                    break

    def _check_sub_changes(self) -> None:
        """Ссылка подписки привязанного клиента изменилась (новый subId, домен или порт подписки в панели) —
        людям приходит новая. Первая встреча клиента только запоминается (без сообщений); панель недоступна —
        проверка этой панели пропускается до следующего раза."""
        by_client: Dict[Tuple[str, str], List[int]] = {}
        for t, binds in self.store.bound_users().items():
            for pk, em in binds:
                by_client.setdefault((pk, em), []).append(t)
        send = self.store.get("notify_sub", "1") == "1"
        changed: List[Tuple[str, str, int]] = []  # (сервер, клиент, сколько людей получили)
        for k in self.order:
            p = self.panels[k]
            emails = [em for pk, em in by_client if pk == k]
            if not emails:
                continue
            try:
                p.clients(force=True)
                urls = {em: p.sub_url(str((p.client_by_email(em) or {}).get("subId") or "")) for em in emails}
            except PanelError as e:
                log.info("subscription check %s skipped: %s", k, e)
                continue
            for em, url in urls.items():
                if not url:
                    continue  # клиента нет или подписка выключена — не повод что-то присылать
                key, h = f"sub:{k}:{em}", hashlib.sha256(url.encode()).hexdigest()[:16]
                old = self.store.get(key, "")
                if old == h:
                    continue
                self.store.put(key, h)
                if not old:
                    continue
                sent = 0
                if send:
                    for t in by_client[(k, em)]:
                        if self.out.notify(t, self._sub_changed_view(t, p, em, url)) is not None:
                            sent += 1
                changed.append((p.title, self._cn(k, em), sent))
        for key in self.store.keys("sub:"):
            pk, _, em = key[4:].partition(":")
            if (pk, em) not in by_client:
                self.store.delete(key)  # отвязали — при новой привязке начнём заново, без «ссылка изменилась»
        if changed:
            lst = ", ".join(f"{em} ({title})" for title, em, _ in changed[:30]) + (" и др." if len(changed) > 30 else "")
            note = (f"Новые ссылки отправлены: {sum(n for _, _, n in changed)}." if send else
                    "Людям не отправлено — выключено в настройках.")
            for aid in self.cfg.admin_ids:
                self.out.notify(aid, views.simple(f"🔄 Изменилась ссылка подписки: {esc(lst)}.\n{note}",
                                                  [[_btn("🏠 Меню", "a:m")]]))

    # --- личные ключи прокси ----------------------------------------------

    def _slots_on(self) -> bool:
        return bool(self.cfg.proxy_slots and self.cfg.proxy_hosts)

    def _proxies_for(self, uid: int, assign: bool = True) -> List[ProxyLink]:
        """Ссылки на прокси для человека: личные (свой слот), а без tproxy-slots — общие, как раньше."""
        if not self._slots_on():
            return list(self.cfg.proxies)
        if self._proxy_off(uid):
            return []  # админ отозвал ключ без замены — ссылок на прокси нет, новый ключ сам не выдаётся
        slot = self.store.proxy_slot_of(uid)
        if slot is not None and slot not in self.cfg.proxy_slots:
            self.store.retire_proxy_slot(slot)  # слот отключили на серверах — выдаём другой
            slot = None
        if slot is None:
            if not assign:
                return []
            free = sorted(set(self.cfg.proxy_slots) - self.store.proxy_slots_used())
            if not free:
                self._slots_exhausted()
                return []
            slot = free[0]
            self.store.assign_proxy_slot(uid, slot)
        secret = self.cfg.proxy_slots[slot]
        return [ProxyLink(h.title, webproxy_link(h.server, h.slug, secret)) for h in self.cfg.proxy_hosts]

    def _slot_stats(self) -> Tuple[int, int, int]:
        """(использовано когда-либо, всего слотов, свободно). Всего — по номерам: слоты нумеруются с 1."""
        used = self.store.proxy_slots_used()
        total = max(list(self.cfg.proxy_slots) + list(used) + [0])
        return len(used), total, len(set(self.cfg.proxy_slots) - used)

    def _proxy_off(self, uid: int) -> bool:
        return self.store.get(f"px:off:{uid}", "") == "1"

    def _slots_exhausted(self) -> None:
        last = float(self.store.get("px:exhausted_at", "0") or 0)
        if self.clock() - last < 86400:
            return
        self.store.put("px:exhausted_at", str(int(self.clock())))
        for aid in self.cfg.admin_ids:
            self.out.notify(aid, views.simple(
                "✈️ Свободные ключи прокси кончились — новым людям ссылки не выдаются. Можно переслать общий "
                "ключ («✈️ Ключи прокси») или выпустить новый набор: <code>tproxy-slots</code> с новым "
                "мастер-ключом (всем перевыдадутся ссылки).",
                [[_btn("✈️ Ключи прокси", "a:px")]]))

    @staticmethod
    def _links_hash(links: List[ProxyLink]) -> str:
        return hashlib.sha256("|".join(p.url for p in links).encode()).hexdigest()[:16]

    def _remember_proxies(self, uid: int) -> None:
        """Человек только что увидел свои ссылки на экране — отдельное уведомление не нужно."""
        if self._slots_on():
            links = self._proxies_for(uid)
            if links:
                self.store.put(f"px:{uid}", self._links_hash(links))

    def _check_proxy_links(self) -> None:
        """Личные ссылки появились (первая выдача) или сменились (новый ключ) — прислать человеку.
        В режиме общих ссылок ничего не делаем."""
        if not self._slots_on():
            return
        self._shared_slot()  # общий запасной — раньше личных, чтобы он был всегда
        for t in sorted(self.store.bound_users()):
            self._notify_proxies(t)

    def _log_ips(self, now: float) -> None:
        """Журнал IP: что панели видят за последние минуты — копится 14 дней (выключатель в настройках)."""
        if self.store.get("iplog", "1") != "1":
            return
        day = time.strftime("%Y-%m-%d", time.localtime(now))
        for k in self.order:
            p = self.panels[k]
            try:
                data = p.client_ips()
            except PanelError as e:
                log.info("ip log %s skipped: %s", k, e)
                continue
            for email, items in data.items():
                if self._protected(k, email):
                    continue  # служебные клиенты каскада — адрес входного узла
                fresh = [(ip, ts) for ip, ts in items if ts]
                peak = len({ip for ip, ts in fresh if now - ts <= 300})  # подключены одновременно
                self.store.log_ips(k, email, fresh, day, peak)
        self.store.prune_ips(int(now - IP_KEEP_DAYS * 86400),
                             time.strftime("%Y-%m-%d", time.localtime(now - IP_KEEP_DAYS * 86400)))

    def _ip_stat(self, pkey: str, email: str):
        now = self.clock()
        return self.store.ip_stats(int(now - 7 * 86400),
                                   time.strftime("%Y-%m-%d", time.localtime(now - 7 * 86400))).get((pkey, email))

    def _shared_slot(self) -> Optional[int]:
        """Общий запасной ключ: ни за кем не закреплён, бот его сам не выдаёт — ссылки админ пересылает вручную
        (лишний ключ кому-то или когда личные кончились). Берётся старший свободный слот."""
        if not self._slots_on():
            return None
        slot = self.store.proxy_slot_of(SHARED_TG)
        if slot is not None and slot not in self.cfg.proxy_slots:
            self.store.retire_proxy_slot(slot)  # отключили на серверах — откладываем другой
            slot = None
        if slot is None:
            free = sorted(set(self.cfg.proxy_slots) - self.store.proxy_slots_used())
            if not free:
                return None
            slot = free[-1]
            self.store.assign_proxy_slot(SHARED_TG, slot)
        return slot

    def _shared_links(self) -> List[ProxyLink]:
        slot = self._shared_slot()
        return self._slot_links(slot) if slot is not None else []

    def _slot_links(self, slot: int) -> List[ProxyLink]:
        """Ссылки на прокси для ключа №slot (для админа: переслать человеку заново)."""
        secret = self.cfg.proxy_slots.get(slot)
        if not secret:
            return []
        return [ProxyLink(h.title, webproxy_link(h.server, h.slug, secret)) for h in self.cfg.proxy_hosts]

    def _notify_proxies(self, t: int) -> None:
        links = self._proxies_for(t)
        if not links:
            return
        key, h = f"px:{t}", self._links_hash(links)
        old = self.store.get(key, "")
        if old == h:
            return
        self.store.put(key, h)
        self.out.notify(t, views.proxy_links(links, first=not old))

    def _release_unbound(self, ids: List[int]) -> None:
        """Аккаунт остался без подключений — его ключ прокси отзывается (секрет у него остался)."""
        for t in ids:
            if self.store.bindings_of(t):
                continue
            self.store.delete(f"px:off:{t}")
            slot = self.store.proxy_slot_of(t)
            if slot is None:
                continue
            self.store.retire_proxy_slot(slot)
            status = (self._change_proxy_keys("off", [slot]) if self.cfg.proxy_control else
                      f"Отключите его на серверах Telegram-прокси.\n<code>tproxy-slots off {slot}</code>")
            for aid in self.cfg.admin_ids:
                self.out.notify(aid, views.simple(
                    f"✈️ У {display_name(self.store.user(t), t)} больше нет подключений — его ключ прокси №{slot} "
                    f"отозван в боте. {status}",
                    [[_btn("✈️ Ключи прокси", "a:px")]]))

    def _pending_off(self) -> List[int]:
        """Отозванные слоты без подтверждения отключения от всех хостов."""
        if self.cfg.proxy_control:
            nodes = set(self.cfg.proxy_control)
            return sorted(s for s, _, _, retired in self.store.proxy_slot_rows() if retired is not None
                          and set((self.store.get(f"px:ack:{s}") or "").split(",")) != nodes)
        return sorted(s for s, _, _, retired in self.store.proxy_slot_rows()
                      if retired is not None and s in self.cfg.proxy_slots)

    def _request_proxy_keys(self, action, slots):
        nodes = self.cfg.proxy_control
        h = self.cfg.ha
        peer = Peer(h.peer_base, h.slug, h.token) if "ha-peer" in nodes.values() else None
        return change_proxy_keys(nodes, action, slots, peer=peer)

    def _change_proxy_keys(self, action, slots):
        result = self._request_proxy_keys(action, slots)
        if not result:
            return "Выполните команду на хостах Telegram-прокси."
        confirmed = sorted(name for name, ok in result.items() if ok)
        if action == "off":
            for slot in slots:
                self.store.put(f"px:ack:{slot}", ",".join(confirmed))
        return ", ".join(f"{name} — {'применено' if ok else 'нет подтверждения'}" for name, ok in result.items())

    def _admin_proxy_keys(self, uid: int, mid: Optional[int], operation: str = "") -> None:
        kb = []
        if not self._slots_on():
            text = ("<b>✈️ Ключи прокси</b>\nЛичные ключи не настроены — у всех общие ссылки. "
                    "Включаются на хосте Telegram-прокси командой <code>tproxy-slots init</code>.")
        else:
            shared = self._shared_slot()
            rows = [(s, t) for s, t, _, retired in self.store.proxy_slot_rows()
                    if retired is None and t != SHARED_TG]
            used, total, free = self._slot_stats()
            text = (f"<b>✈️ Ключи прокси</b>\nИспользовано ключей: <b>{used} из {total}</b> — у людей сейчас "
                    f"{len(rows)}, общий {1 if shared else 0}, отозвано {used - len(rows) - (1 if shared else 0)}. "
                    f"Свободно: {free}.\nОтозванный ключ повторно не выдаётся.")
            if shared:
                text += (f"\n\n🔑 <b>Общий ключ №{shared}</b> — ни за кем не закреплён. Если кому-то нужен ещё один "
                         f"ключ или личные кончились — скопируйте ссылки кнопками ниже и перешлите сами. "
                         f"Утёк — «🔄 Заменить общий ключ».")
            else:
                text += "\n\n🔑 Общего ключа нет — свободных не осталось."
            if free <= 2:
                text += ("\n⚠️ Ключи почти кончились. " + (
                    "Можно расширить до 31 без замены выданных: второй MTProxy — <code>python3 -m vpnbot.tg_ports "
                    "--apply</code>, затем <code>tproxy-slots expand</code> на хостах Telegram-прокси (INSTALL.md)." if total <= 15
                    else "Ещё больше — только новым набором: новый мастер-ключ (<code>tproxy-slots init</code>/"
                         "<code>import</code>), бот перевыдаст ссылки всем."))
            pending = self._pending_off()
            if pending:
                nums = " ".join(map(str, pending))
                text += f"\n⚠️ Нет подтверждения отключения на всех хостах: №{', №'.join(map(str, pending))}."
                if not self.cfg.proxy_control:
                    text += f"\nВыполните на хостах Telegram-прокси:\n<code>tproxy-slots off {nums}</code>"
            kb = [[_btn(f"{self._who(t)} — №{s}"[:60], f"a:px:u:{t}")] for s, t in rows]
            if pending and self.cfg.proxy_control:
                kb.append([_btn("Повторить отключение ключей", "a:pxoff")])
            kb += [[_btn(f"🚫 {self._who(t)} — без прокси"[:60], f"a:px:u:{t}")]
                   for t in sorted(self.store.bound_users()) if self._proxy_off(t)]
            kb += [[_btn(f"♻️ Вернуть №{s} в запас (отозван)", f"a:pxf:{s}")]
                   for s, t, _, retired in self.store.proxy_slot_rows() if retired is not None]
            if shared:
                kb += [[views.R.kbtn(f"📋 {p.title} — общий", copy=p.url)] for p in self._shared_links()[:2]]
                kb.append([_btn("🔄 Заменить общий ключ", "a:pxs", "danger")])
        sessions = self._relay_sessions()
        if sessions:
            text += "\nСейчас подключено (сессий): " + ", ".join(
                f"{esc(n)} — {v if v is not None else 'нет данных'}" for n, v in sessions) + \
                ". По отдельным ключам relay не считает."
        if operation:
            text += "\n" + esc(operation)
        kb.append([_btn("⬅️ Настройки", "a:set")])
        self._show(uid, mid, views.simple(text, kb))

    def _sub_changed_view(self, t: int, p: Panel, email: str, url: str) -> View:
        v = views.user_sub(self._display_name(t, p.key, email), url, self._qr(url), intro=False)
        why = "Замените подписку в приложении: удалите старую и добавьте эту ссылку — старая может перестать работать."
        v.rich = views.R.h(4, "🔄 Ссылка на подписку изменилась") + views.R.p(why) + v.rich
        v.classic = f"🔄 <b>Ссылка на подписку изменилась.</b> {why}\n\n" + v.classic
        return v

    def _notify_unknown(self, now: float) -> None:
        if self.store.get("notify_unknown", "1") != "1":
            return
        ids = self.store.unnotified_unknown_ids()
        if not ids:
            return
        last = float(self.store.get("unknown_notified_at", "0") or 0)
        if now - last < UNKNOWN_NOTIFY_GAP:
            return
        self.store.mark_unknown_notified(ids)
        self.store.put("unknown_notified_at", str(int(now)))
        if len(ids) == 1:
            text = (f"👤 Боту написал незнакомый аккаунт: {display_name(self.store.user(ids[0]), ids[0])}. "
                    f"Ему ничего не ответили.")
        else:
            text = (f"👤 Боту написали незнакомые аккаунты: <b>{len(ids)}</b>. Им ничего не ответили.\n"
                    + "\n".join(f"• {display_name(self.store.user(t), t)}" for t in ids[:10]))
        kb = [[_btn(f"🔗 {self._who(t)}"[:60], f"a:uk:u:{t}", "primary")] for t in ids[:5]]
        kb.append([_btn("❔ Все незнакомцы", "a:uk:0")])
        for aid in self.cfg.admin_ids:
            self.out.notify(aid, views.simple(text, kb))

    # =================================================================
    # Маршрутизация
    # =================================================================

    def handle(self, upd: Dict[str, Any]) -> None:
        if "widget_query" in upd:
            self._widget_query(upd["widget_query"])
        elif "callback_query" in upd:
            cq = upd["callback_query"]
            frm = cq.get("from") or {}
            msg = cq.get("message") or {}
            chat = msg.get("chat") or {}
            if frm.get("is_bot") or chat.get("type", "private") != "private":
                return
            uid = int(frm["id"])
            if not self._gate(uid):
                return
            self.store.touch_user(uid, frm.get("username"), frm.get("first_name"))
            self._callback(uid, cq)
        elif "message" in upd:
            m = upd["message"]
            frm = m.get("from") or {}
            if frm.get("is_bot") or (m.get("chat") or {}).get("type") != "private":
                return
            uid = int(frm["id"])
            if not self._gate(uid):
                return
            self.store.touch_user(uid, frm.get("username"), frm.get("first_name"))
            self._message(uid, m)

    def _gate(self, uid: int) -> bool:
        """Флуд-контроль, блокировки. Админы не ограничиваются."""
        if uid in self.cfg.admin_ids:
            return True
        if self.store.is_blocked(uid) or self.store.muted(uid):
            return False
        key = f"fl:{uid}"
        self.store.hit(key)
        bound = bool(self.store.bindings_of(uid))
        if self.store.hits_since(key, 60) > (self.cfg.flood_limit_bound if bound else self.cfg.flood_limit):
            if bound:
                # Свои пользователи листают экраны кнопками: короткая пауза и одно понятное сообщение.
                self.store.mute(uid, self.cfg.flood_mute_bound_seconds, "flood")
                self._send(uid, "⏳ Слишком много нажатий подряд. Подождите пару минут — бот снова ответит.")
            else:
                self.store.mute(uid, self.cfg.flood_mute_seconds, "flood")
            log.info("flood mute %s (bound=%s)", uid, bound)
            return False
        return True

    def is_admin(self, uid: int) -> bool:
        return uid in self.cfg.admin_ids

    def _message(self, uid: int, m: Dict[str, Any]) -> None:
        text = (m.get("text") or "").strip()
        if self.is_admin(uid):
            return self._admin_message(uid, m, text)
        if self.store.bindings_of(uid):
            return self._user_message(uid, m, text)
        # Незнакомец: никаких ответов. Работает только верное приглашение.
        if text.startswith("/start "):
            code = text.split(" ", 1)[1].strip()
            if self._try_invite(uid, code):
                return
        self.store.record_unknown(uid, self.cfg.unknown_keep)

    def _callback(self, uid: int, cq: Dict[str, Any]) -> None:
        data = cq.get("data") or ""
        msg = cq.get("message") or {}
        mid = msg.get("message_id")
        proxy_change = (self.cfg.proxy_control and self.is_admin(uid) and data.startswith("a:")
                        and data.split(":", 2)[1] in {"pxd!", "pxr!", "pxs!", "pxf!", "pxoff"})
        if proxy_change:
            try:
                self.tg.answer(cq["id"], "Применяю настройки на прокси-серверах…")
            except TelegramError:
                pass
        try:
            if data.startswith("a:") and self.is_admin(uid):
                note = self._admin_callback(uid, data, mid)
            elif data.startswith("u:") and (self.store.bindings_of(uid) or self.is_admin(uid)):
                note = self._user_callback(uid, data, mid)
            else:
                note = None  # чужие/устаревшие кнопки — молча
        except PanelError as e:
            note = "!" + (f"⚠️ {e}" if self.is_admin(uid) else texts.SERVICE_DOWN)
        except TelegramError as e:
            log.warning("callback %s: telegram %s", data[:20], e)
            note = "!" + (f"⚠️ Telegram: {e.description}" if self.is_admin(uid) else texts.SERVICE_DOWN)
        except (ValueError, KeyError, IndexError):
            log.info("stale or malformed callback %s", data[:20])
            note = "!Кнопка устарела — откройте меню заново."
        except Exception:
            log.exception("callback %s failed", data[:20])
            note = "!Что-то пошло не так. Попробуйте ещё раз."
        alert = bool(note) and note.startswith("!")
        if proxy_change:
            if note:
                self._send(uid, esc(note[1:] if alert else note))
            return
        try:
            self.tg.answer(cq["id"], (note[1:] if alert else note)[:190] if note else None, alert)
        except TelegramError:
            pass

    # =================================================================
    # Отправка
    # =================================================================

    def _send(self, chat: int, text: str, kb: Optional[list] = None) -> Optional[Dict[str, Any]]:
        """Короткие служебные сообщения и подсказки — обычным текстом (виден в любой версии Telegram)."""
        try:
            return self.tg.send(chat, text, kb)
        except TelegramError as e:
            log.warning("send to %s: %s", chat, e)
            return None

    def _show(self, chat: int, mid: Optional[int], v: View) -> None:
        self.out.show(chat, mid, v)

    def _qr(self, text: str) -> Optional[bytes]:
        try:
            return qr_png(text)
        except QrError as e:
            log.info("qr: %s", e)
            return None

    def _send_qr(self, chat: int, text: str, caption: str) -> None:
        png = self._qr(text)
        if not png:
            self._send(chat, "QR не получился: ссылка слишком длинная для QR-кода.")
            return
        try:
            self.tg.send_photo(chat, png, caption)
        except TelegramError as e:
            log.warning("sendPhoto: %s", e)

    # =================================================================
    # Приглашения
    # =================================================================

    def _try_invite(self, uid: int, code: str) -> bool:
        key = f"inv:{uid}"
        if self.store.hits_since(key, 3600) >= self.cfg.bad_invite_limit:
            return False
        res = self.store.use_invite(code, uid)
        if not res:
            if self.store.invite_used_by(code) == uid or self.store.bindings_of(uid):
                # Человек снова открыл своё (уже использованное) приглашение или он уже привязан —
                # это не подбор кодов: просто не считаем попытку.
                return False
            self.store.hit(key)
            if self.store.hits_since(key, 3600) >= self.cfg.bad_invite_limit:
                self.store.mute(uid, 3600, "bad invites")
                for aid in self.cfg.admin_ids:
                    self.out.notify(aid, views.simple(
                        f"🚫 {display_name(self.store.user(uid), uid)}: {self.cfg.bad_invite_limit} неверных "
                        f"приглашений за час. Аккаунт заглушён на час.",
                        [[_btn("Заблокировать навсегда", f"a:blk:{uid}", "danger")]]))
            return False
        panel, email = res
        self.store.bind(uid, panel, email)
        self._on_bound(uid, panel, email, via="приглашению")
        return True

    def _on_bound(self, uid: int, panel: str, email: str, via: str, actor: Optional[int] = None) -> None:
        """actor — админ, который привязал вручную: он уже видит результат на экране, второе сообщение не нужно."""
        try:
            self.tg.call("setMyCommands", {"commands": [{"command": "menu", "description": "Меню"}],
                                           "scope": {"type": "chat", "chat_id": uid}})
        except TelegramError:
            pass
        name = self._display_name(uid, panel, email)
        welcome = (texts.WELCOME_BOUND if len(self.store.bindings_of(uid)) <= 1 else
                   "✅ Добавлено подключение" + (f" {name}" if name else "") + ".")
        try:
            v = self._user_home(uid, welcome=welcome)
        except PanelError:
            v = views.simple(esc(welcome), views.user_menu_kb(self.out.rich_on(uid), self._proxies_for(uid),
                                                              self.is_admin(uid)))
        self.out.send(uid, v)
        self._remember_proxies(uid)
        title = self.panels[panel].title if panel in self.panels else panel
        for aid in self.cfg.admin_ids:
            if aid not in (uid, actor):
                self.out.notify(aid, views.simple(f"✅ {display_name(self.store.user(uid), uid)} привязан к "
                                                f"<b>{esc(self._cn(panel, email))}</b> ({esc(title)}) по {via}."))

    # =================================================================
    # Пользователь
    # =================================================================

    def _user_clients(self, uid: int) -> List[Tuple[Panel, str, Optional[Dict[str, Any]]]]:
        out = []
        for panel_key, email in self.store.bindings_of(uid):
            p = self.panels.get(panel_key)
            if not p:
                continue
            out.append((p, email, p.client_by_email(email)))
        return out

    @staticmethod
    def _client_tags(clients: List[Tuple[Panel, str, Any]], show_email: bool = True) -> List[Tuple[str, str]]:
        """(подпись, метка для кнопок) каждого клиента пользователя. Клиенты на разных серверах часто
        называются одинаково — тогда к имени добавляется сервер; метка нужна, только если клиентов
        несколько (кнопки «QR 1», «Скопировать» иначе повторялись бы без пояснения).
        show_email=False (не админ): имён клиентов из панели не показываем — «№1 · Edge A» или пусто."""
        multi_panel = len({p.key for p, _, _ in clients}) > 1
        multi_email = len({e for _, e, _ in clients}) > 1
        out = []
        for i, (p, email, c) in enumerate(clients):
            email = client_name(c, email)  # админу — имя из комментария
            if not show_email:
                title = " · ".join(x for x in (f"№{i + 1}" if len(clients) > 1 else "",
                                                p.title if multi_panel else "") if x)
                out.append((title, title))
                continue
            title = f"{email} · {p.title}" if multi_panel else email
            tag = " ".join(x for x in (email[:12] if multi_email else "", p.title if multi_panel else "") if x)
            out.append((title, tag))
        return out

    def _tags_for(self, uid: int, clients: List[Tuple[Panel, str, Any]]) -> List[Tuple[str, str]]:
        return self._client_tags(clients, show_email=self.is_admin(uid))

    def _user_home(self, uid: int, welcome: str = "") -> View:
        items, last_by_panel = [], {}
        clients = self._user_clients(uid)
        for (p, email, c), (title, _) in zip(clients, self._tags_for(uid, clients)):
            if p.key not in last_by_panel:
                try:
                    last_by_panel[p.key] = p.last_online()
                except PanelError:
                    last_by_panel[p.key] = {}
            items.append((title, c, last_by_panel[p.key].get(email)))
        return views.user_home(items, self.clock(), self.out.rich_on(uid), welcome, self._proxies_for(uid),
                               self.is_admin(uid), self._widget_on(uid) if self._widget_allowed(uid) else None)

    # --- виджеты (Bot API 10.4) ----------------------------------------------

    WIDGET_FRESH = 20  # с: ответ виджету из кэша, чтобы фоновые запросы (раз в 5 с) не дёргали панели

    def _widget_allowed(self, uid: int) -> bool:
        return self.cfg.widgets == "all" or (self.cfg.widgets == "admin" and self.is_admin(uid))

    def _widget_on(self, uid: int) -> bool:
        return widgets.enabled(self.cfg, self.store, uid)

    def _widget_screen(self, uid: int, mid: Optional[int], kind: str, data: str, kb: Optional[list],
                       fallback: View, caption: str = "") -> None:
        """Экран виджетом, если они включены; не вышло (Telegram отказал) — обычный экран."""
        if self._widget_on(uid):
            try:
                self._wq_cache[(uid, kind)] = (self.clock(), data)
                widgets.show(self.tg, self.store, uid, mid, kind, data, kb, caption)
                return
            except TelegramError as e:
                log.warning("widget %s for %s failed (%s) — обычный экран", kind, uid, e.description[:80])
        self._show(uid, mid, fallback)

    def _widget_items(self, uid: int, fresh: bool = False):
        """[(подпись, клиент, последнее подключение, ссылка подписки)] для карточки."""
        clients = self._user_clients(uid) if not fresh else [
            (p, e, next((c for c in p.clients(force=True) if c.get("email") == e), None))
            for p, e in ((self.panels[k], e) for k, e in self.store.bindings_of(uid) if k in self.panels)]
        items, last_by_panel = [], {}
        for (p, email, c), (title, _) in zip(clients, self._tags_for(uid, clients)):
            if p.key not in last_by_panel:
                try:
                    last_by_panel[p.key] = p.last_online()
                except PanelError:
                    last_by_panel[p.key] = {}
            sub = p.sub_url(str(c.get("subId") or "")) if c else None
            items.append((title, c, last_by_panel[p.key].get(email), sub))
        return items

    def _home(self, uid: int, mid: Optional[int], welcome: str = "") -> None:
        """Главный экран: карточка-виджет, если виджеты включены, иначе обычный (rich/классика)."""
        if self._widget_on(uid):
            data = widgets.sub_data(self._widget_items(uid))
            kb = views.user_menu_kb(True, self._proxies_for(uid), self.is_admin(uid), True)
            try:
                self._wq_cache[(uid, "sub")] = (self.clock(), data)
                # всё главное — в самой карточке, подпись не дублирует (кроме приветствия)
                widgets.show(self.tg, self.store, uid, mid, "sub", data, kb, esc(welcome) if welcome else "")
                return
            except TelegramError as e:
                log.warning("widget home for %s failed (%s) — обычный экран", uid, e.description[:80])
        v = self._user_home(uid, welcome)
        if mid:
            self._show(uid, mid, v)
        else:
            self.out.send(uid, v)

    def _widget_data(self, uid: int, kind: str) -> Optional[str]:
        """Свежие данные виджета для ответа на запрос; None — отвечать нечем (чужой или неизвестный вид)."""
        name, _, key = kind.partition(":")
        if name == "sub" and self._widget_allowed(uid) and self.store.bindings_of(uid):
            return widgets.sub_data(self._widget_items(uid, fresh=True))
        if not self.is_admin(uid):
            return None
        if name == "st":
            return self._status_data()
        if name == "cl":
            pkey, _, cid = key.partition(":")
            return self._client_data(pkey, cid, fresh=True)
        return None

    def _widget_query(self, wq: Dict[str, Any]) -> None:
        """Запрос виджета (фоновый при появлении или по кнопке). Ответ — всегда и быстро (≤ 15 с у Telegram)."""
        qid = str(wq.get("id", ""))
        answer = ""
        try:
            frm = wq.get("from") or {}
            uid = int(frm.get("id", 0))
            chat = int((wq.get("chat") or {}).get("id", 0))
            mid = int(wq.get("message_id") or 0)
            kind = self.store.widget_kind(uid, mid) if chat == uid and not frm.get("is_bot") else ""
            allowed = uid in self.cfg.admin_ids or not (self.store.is_blocked(uid) or self.store.muted(uid))
            if kind and allowed:
                at, data = self._wq_cache.get((uid, kind), (0.0, ""))
                if self.clock() - at >= self.WIDGET_FRESH:
                    fresh = self._widget_data(uid, kind)
                    if fresh is not None:
                        data = fresh
                        self._wq_cache[(uid, kind)] = (self.clock(), data)
                        try:
                            self.tg.edit_widget_data(uid, mid, data)  # чтобы при следующем открытии было свежее
                        except TelegramError as e:
                            log.info("editMessageWidgetData %s: %s", uid, e.description[:80])
                answer = data
        except PanelError:
            answer = '{"err":1}'
        except Exception:
            log.exception("widget_query failed")
            answer = '{"err":1}'
        try:
            self.tg.answer_widget(qid, answer)
        except TelegramError as e:
            log.info("answerWidgetQuery: %s", e.description[:80])

    def _user_message(self, uid: int, m: Dict[str, Any], text: str) -> None:
        st = self.store.state(uid)
        if text.startswith("/"):
            # Любая команда выходит из режима ввода.
            self.store.clear_state(uid)
            if text.startswith("/start ") and self._try_invite(uid, text.split(" ", 1)[1].strip()):
                return  # приглашение ещё одного клиента для уже привязанного аккаунта
            self._home(uid, None, texts.CANCELLED if text == "/cancel" else "")
            return
        if st.get("mode") == "support":
            self.store.clear_state(uid)
            self._support_message(uid, m)
            return
        self._home(uid, None)

    def _user_callback(self, uid: int, data: str, mid: Optional[int]) -> Optional[str]:
        parts = data.split(":")
        cmd = parts[1]
        if cmd != "sup" and self.store.state(uid).get("mode") == "support":
            self.store.clear_state(uid)  # ушёл с экрана «Написать админу» — следующий текст не уходит админу
        if cmd in ("menu", "me"):
            self.store.clear_state(uid)
            self._home(uid, mid)
        elif cmd == "ui":
            now_rich = self.out.toggle(uid)
            self._home(uid, mid)
            return "Новый вид" if now_rich else "Простой вид"
        elif cmd == "sub":
            parts_v, subs = [], []
            clients = self._user_clients(uid)
            for i, ((p, email, c), (title, tag)) in enumerate(zip(clients, self._tags_for(uid, clients))):
                if not c:
                    continue
                url = p.sub_url(str(c.get("subId") or ""))
                if url:
                    subs.append((i, title, tag, url))
            for n, (i, title, tag, url) in enumerate(subs):
                # Пояснение — над первой подпиской, «Как добавить» — под последней (а не у каждой).
                parts_v.append(views.user_sub(title, url, self._qr(url), qr_id=f"qr{i}", tag=tag,
                                              intro=n == 0, howto=n == len(subs) - 1))
            back = [[_btn("⬅️ Меню", "u:menu")]]
            if not parts_v:
                self._show(uid, mid, views.simple("Подписка не найдена. Напишите администратору.", back))
            else:
                # «Скопировать» в новом виде — внутри сообщения; ряды внизу — только для простого вида.
                self._show(uid, mid, views.merge(parts_v, back))
        elif cmd == "lnk":
            parts_v, kb = [], []
            clients = self._user_clients(uid)
            hide = [] if self.is_admin(uid) else [e for _, e, _ in clients]
            for bi, ((p, email, c), (title, tag)) in enumerate(zip(clients, self._tags_for(uid, clients))):
                if not c:
                    continue
                links = [rename_link(x, hide) for x in p.user_links(c)] if hide else p.user_links(c)
                if not links:
                    parts_v.append(views.simple((f"<b>{esc(title)}</b>: с" if title else "С") +
                                                "сылок нет (подключение выключено или без протоколов)."))
                    continue
                v = views.user_links(title, links, f"u:q:{bi}", tag, intro=not parts_v, hide=hide)
                parts_v.append(v)
                kb += v.kb or []
            kb.append([_btn("⬅️ Меню", "u:menu")])
            if not parts_v:
                parts_v = [views.simple("Подключения не найдены.")]
            self._show_links(uid, mid, views.merge(parts_v, kb))
        elif cmd == "q" and len(parts) == 4:
            clients = self._user_clients(uid)
            bi, li = int(parts[2]), int(parts[3])
            if 0 <= bi < len(clients) and clients[bi][2]:
                p, email, c = clients[bi]
                tag = self._tags_for(uid, clients)[bi][1]
                links = p.user_links(c)
                if not self.is_admin(uid):
                    links = [rename_link(x, [e for _, e, _ in clients]) for x in links]
                if 0 <= li < len(links):
                    name = link_title(links[li])
                    self._show(uid, mid, views.qr_view(f"{li + 1}. {name}" + (f" · {tag}" if tag else ""),
                                                       self._qr(links[li]), "u:lnk"))
        elif cmd == "help":
            self._show(uid, mid, views.help_view(self.cfg.help_text or texts.DEFAULT_HELP))
        elif cmd == "sup":
            self.store.set_state(uid, {"mode": "support"})
            self._show(uid, mid, views.prompt(texts.SUPPORT_PROMPT.replace("\n/cancel — отмена.", ""), "u:menu"))
        return None

    def _show_links(self, chat: int, mid: Optional[int], v: View) -> None:
        if not self.out.rich_on(chat) and len(v.classic) > 3900:
            # Классический вид ограничен 4096 символами: длинный список — по частям новыми сообщениями.
            parts, chunk = [], ""
            for block in v.classic.split("\n\n"):
                if len(chunk) + len(block) + 2 > 3900:
                    parts.append(chunk)
                    chunk = ""
                chunk += ("\n\n" if chunk else "") + block
            parts.append(chunk)
            self._show(chat, mid, views.simple(parts[0]))
            for i, part in enumerate(parts[1:]):
                self._send(chat, part, v.keyboard(False) if i == len(parts) - 2 else None)
            return
        self._show(chat, mid, v)

    def _send_links_view(self, chat: int, email: str, links: List[str], qr_prefix: str) -> None:
        v = views.user_links(email, links, qr_prefix)
        if not self.out.rich_on(chat) and len(v.classic) > 3900:
            # Классический вид ограничен 4096 символами: длинные списки — по частям.
            chunk = f"📄 <b>{esc(email)}</b>"
            for i, link in enumerate(links):
                item = f"\n\n{i + 1}. {esc(link_title(link))}\n<code>{esc(link)}</code>"
                if len(chunk) + len(item) > 3900:
                    self._send(chat, chunk)
                    chunk = ""
                chunk += item
            self._send(chat, chunk, v.keyboard(False))
            return
        self.out.send(chat, v)

    def _support_message(self, uid: int, m: Dict[str, Any]) -> None:
        key = f"sup:{uid}"
        if self.store.hits_since(key, 600) >= self.cfg.support_limit:
            self._send(uid, texts.SUPPORT_LIMIT)
            return
        body = m.get("text") or m.get("caption") or ""
        if len(body) > self.cfg.support_max_len:
            self._send(uid, texts.SUPPORT_TOO_LONG)
            return
        self.store.hit(key)
        who = display_name(self.store.user(uid), uid)
        clients = esc(self._binds_label(uid))
        quiet = self.out.silent_now()
        for aid in self.cfg.admin_ids:
            try:
                self.tg.send(aid, f"💬 Сообщение от {who} ({clients}):",
                             [[_btn("↩️ Ответить", f"a:rep:{uid}", "primary")]], silent=quiet)
                self.tg.copy(aid, uid, m["message_id"], silent=quiet)
            except TelegramError as e:
                log.warning("copy support: %s", e)
        self._home(uid, None, texts.SUPPORT_SENT)

    # =================================================================
    # Администратор
    # =================================================================

    def _menu_summary(self) -> str:
        raw = self.store.get("mon:last", "")
        if not raw:
            return ""
        snap = json.loads(raw)
        parts = []
        active = (snap.get("cascade") or {}).get("active")
        if active:
            parts.append(f"каскад через «{active}»")
        for s in (snap.get("servers") or {}).values():
            if s.get("online") is not None:
                parts.append(f"{s['title']}: онлайн {s['online']}")
        try:
            bad = self.store.db.execute("SELECT COUNT(*) FROM mon_state WHERE ok=0 AND alerted=1").fetchone()[0]
            parts.append(f"проблем: {bad}" if bad else "проблем нет")
        except Exception:
            pass
        return " · ".join(parts)

    def _admin_menu(self, uid: int) -> View:
        return views.admin_menu([(k, self.panels[k].title) for k in self.order], len(self.store.unknown()),
                                bool(self.store.bindings_of(uid)), self._menu_summary())

    def _admin_message(self, uid: int, m: Dict[str, Any], text: str) -> None:
        st = self.store.state(uid)
        mode = st.get("mode")
        if text.startswith("/"):
            # Любая команда выходит из режима ввода (рассылка, ответ, поиск).
            self.store.clear_state(uid)
            if text.startswith("/start "):
                # Приглашение, открытое админом, привязывает его самого (один из своих клиентов).
                res = self.store.use_invite(text.split(" ", 1)[1].strip(), uid)
                if res:
                    self.store.bind(uid, res[0], res[1])
                    self._send(uid, f"✅ Вы привязаны к <b>{esc(res[1])}</b>. Ваши подключения — "
                                    f"кнопка «📱 Мои подключения» в меню.")
                    return
            v = self._admin_menu(uid)
            if mode and text == "/cancel":
                v = View(views.R.p(texts.CANCELLED) + v.rich, texts.CANCELLED + "\n\n" + v.classic, v.kb)
            self.out.send(uid, v)
            return
        if mode == "bc_compose":
            to = [int(x) for x in st.get("to", [])]
            self.store.set_state(uid, {"mode": "bc_confirm", "to": to, "src": m["message_id"]})
            self._send(uid, f"Отправить это сообщение получателям: <b>{len(to)}</b>?",
                       [[_btn("✅ Отправить", "a:bc:go", "success"), _btn("❌ Отмена", "a:bc:x")]])
            return
        if mode == "reply":
            target = int(st["uid"])
            self.store.clear_state(uid)
            try:
                quiet = self.out.silent_now()
                self.tg.send(target, "💬 <b>Ответ администратора:</b>", silent=quiet)
                self.tg.copy(target, uid, m["message_id"], silent=quiet)
                self._send(uid, "Ответ отправлен.")
            except TelegramError as e:
                self._send(uid, f"Не доставлено: {esc(e.description)}")
            return
        if mode == "new" and st.get("step") in ("name", "days"):
            self._new_client_input(uid, st, text)
            return
        if mode == "ext_days":
            self.store.clear_state(uid)
            if not text.isdigit() or not 1 <= int(text) <= 3650:
                self._send(uid, "Нужно число дней от 1 до 3650. Попробуйте ещё раз из карточки клиента.")
                return
            self._admin_extend_confirm(uid, None, st["p"], st["cid"], int(text))
            return
        if mode == "search" and text:
            self.store.clear_state(uid)
            self._admin_search(uid, text)
            return
        self.out.send(uid, self._admin_menu(uid))

    def _panel_client(self, pkey: str, cid: str) -> Tuple[Panel, Dict[str, Any]]:
        p = self.panels[pkey]
        c = p.client_by_id(int(cid))
        if not c:
            p.invalidate()
            c = p.client_by_id(int(cid))
        if not c:
            raise PanelError(f"{p.title}: клиент не найден")
        return p, c

    # Режим ввода → кнопки, которые его продолжают. Любая другая кнопка выходит из режима.
    INPUT_MODES = {"new": {"new"}, "search": {"srch"}, "ext_days": {"ext"}, "reply": {"rep"},
                   "bc_compose": {"bc", "msg"}, "bc_confirm": {"bc"}, "bc_pick": {"bc"}}

    def _admin_callback(self, uid: int, data: str, mid: Optional[int]) -> Optional[str]:
        a = data.split(":")
        cmd = a[1]
        mode = self.store.state(uid).get("mode")
        if mode in self.INPUT_MODES and cmd not in self.INPUT_MODES[mode]:
            self.store.clear_state(uid)
        if cmd == "m":
            self.store.clear_state(uid)
            self._show(uid, mid, self._admin_menu(uid))
        elif cmd == "cl":  # a:cl:<p>:<page>[:e — по сроку]
            self._admin_client_list(uid, mid, a[2], int(a[3]), a[4] if len(a) > 4 else "")
        elif cmd == "c":
            self._admin_card(uid, mid, a[2], a[3])
        elif cmd == "inv":
            p, c = self._panel_client(a[2], a[3])
            code, exp = self.store.create_invite(p.key, c["email"], self.cfg.invite_ttl_days * 86400)
            v = views.invite(client_name(c), p.title, f"https://t.me/{self.username}?start={code}", exp,
                             self.store.active_invites(p.key, c["email"]))
            v.kb = (v.kb or []) + [[_btn("⬅️ К клиенту", f"a:c:{a[2]}:{a[3]}")]]
            self._show(uid, mid, v)
        elif cmd == "ext":  # a:ext:<p>:<cid>[:<дней>|:c]
            p, c = self._panel_client(a[2], a[3])
            exp = int(c.get("expiryTime") or 0)
            base = f"a:ext:{a[2]}:{a[3]}"
            if len(a) == 4:
                self._show(uid, mid, views.extend_menu(client_name(c), exp, self.clock(), base) if exp > 0 else
                           views.term_menu(client_name(c), base))
            elif a[4] == "c":
                self.store.set_state(uid, {"mode": "ext_days", "p": a[2], "cid": a[3]})
                verb = "продлить" if exp > 0 else "установить срок"
                self._show(uid, mid, views.prompt(f"На сколько дней {verb} <b>{esc(client_name(c))}</b>? Пришлите число.",
                                                  f"a:c:{a[2]}:{a[3]}"))
            else:
                self._admin_extend_confirm(uid, mid, a[2], a[3], int(a[4]))
        elif cmd in ("exs!", "exu", "exu!"):  # срок бессрочному (a:exs!:<p>:<cid>:<дней>) / сделать бессрочным
            p, c = self._panel_client(a[2], a[3])
            exp = int(c.get("expiryTime") or 0)
            if cmd == "exu":
                users = self.store.bound_users_of(p.key, c["email"])
                note = f" Привязанным аккаунтам ({len(users)}) придёт уведомление." if users else ""
                self._show(uid, mid, views.confirm(
                    f"Сделать <b>{esc(client_name(c))}</b> бессрочным (сейчас до {fmt_date(exp)})?{note}",
                    ("Да, бессрочно", f"a:exu!:{a[2]}:{a[3]}"), ("Нет", f"a:c:{a[2]}:{a[3]}"), danger=False))
                return None
            if (cmd == "exs!") == (exp > 0):  # повторное нажатие: срок уже есть / уже бессрочный
                self._admin_card(uid, mid, a[2], a[3])
                return "!Срок уже изменился — проверьте карточку."
            new_exp = int((self.clock() + int(a[4]) * 86400) * 1000) if cmd == "exs!" else 0
            before = p.set_expiry(c["email"], new_exp)
            problem = self._check_after_update(p, c["email"], before, new_exp)
            for t in self.store.bound_users_of(p.key, c["email"]):
                name = self._lbl(t, p.key, c["email"])
                if new_exp:
                    self.out.notify(t, View(
                        views.R.h(4, "📅 Срок подключения") + views.R.p(
                            f"Подключение{name} действует до {views.R.tg_time(new_exp, 'D')}."),
                        f"📅 Подключение{name} действует до {fmt_date(new_exp)}."))
                else:
                    self.out.notify(t, View(views.R.h(4, "♾ Подключение без срока") + views.R.p(
                        f"Подключение{name} теперь бессрочное."), f"♾ Подключение{name} теперь бессрочное."))
            self._admin_card(uid, mid, a[2], a[3])
            if problem:
                return "!" + problem
            return f"Срок: до {fmt_date(new_exp)}" if new_exp else "Теперь бессрочный"
        elif cmd == "ext!":  # a:ext!:<p>:<cid>:<прибавить>:<срок, с которого считали (с)>
            p, c = self._panel_client(a[2], a[3])
            if len(a) < 6 or int(c.get("expiryTime") or 0) // 1000 != int(a[5]):
                # Повторное нажатие или срок уже поменяли — не продлеваем второй раз.
                self._admin_card(uid, mid, a[2], a[3])
                return "!Срок уже изменился — проверьте карточку и продлите заново, если нужно."
            ok, why = p.add_days(c["email"], int(a[4]))
            if not ok:
                return f"Не продлено: {why}"[:190]
            p2, c2 = self._panel_client(a[2], a[3])
            new_exp = int(c2.get("expiryTime") or 0)
            for t in self.store.bound_users_of(p.key, c["email"]):
                name = self._lbl(t, p.key, c["email"])
                self.out.notify(t, View(
                    views.R.h(4, "📅 Доступ продлён") + views.R.p(
                        f"Подключение{name} действует до {views.R.tg_time(new_exp, 'D')}."),
                    f"📅 Доступ продлён: подключение{name} действует до {fmt_date(new_exp)}."))
            self._admin_card(uid, mid, a[2], a[3])
            return f"Продлено до {fmt_date(new_exp)}"
        elif cmd == "new":
            return self._new_client(uid, mid, a)
        elif cmd == "svc":
            self._show(uid, mid, views.service_menu([(k, self.panels[k].title) for k in self.order]))
        elif cmd in ("bk", "bk!"):
            p = self.panels[a[2]]
            if cmd == "bk":
                self._show(uid, mid, views.confirm(
                    f"Прислать бэкап базы панели <b>{esc(p.title)}</b>? В файле все ключи и UUID клиентов, он попадёт "
                    f"в облако Telegram. Через 30 минут бот удалит его из чата.",
                    ("Да, прислать", f"a:bk!:{a[2]}"), ("Нет", "a:svc"), danger=False))
                return None
            data = p.get_db()
            name = f"x-ui-{p.key}-{time.strftime('%Y-%m-%d-%H%M', time.localtime(self.clock()))}.db"
            try:
                msg_ = self.tg.send_document(uid, name, data,
                                             f"📦 Бэкап панели {esc(p.title)} · {len(data) // 1024} КБ",
                                             [[_btn("🗑 Удалить из чата", "a:bkdel", "danger")]])
            except TelegramError as e:
                log.warning("backup send: %s", e)
                return f"!Не удалось отправить файл: {e.description[:120]}"
            pend = json.loads(self.store.get("backups:pending", "") or "[]")
            pend.append([uid, msg_["message_id"], int(self.clock()) + BACKUP_TTL])
            self.store.put("backups:pending", json.dumps(pend))
            self._show(uid, mid, views.service_menu([(k, self.panels[k].title) for k in self.order]))
            return "Файл отправлен"
        elif cmd == "bkdel":
            try:
                self.tg.delete(uid, mid)
            except TelegramError:
                pass
            return "Удалено"
        elif cmd in ("rx", "rx!"):
            p = self.panels[a[2]]
            if cmd == "rx":
                self._show(uid, mid, views.confirm(
                    f"Перезапустить Xray на <b>{esc(p.title)}</b>? Все подключения этого сервера оборвутся на "
                    f"несколько секунд.", ("Да, перезапустить", f"a:rx!:{a[2]}"), ("Нет", "a:svc")))
                return None
            p.restart_xray()
            self._show(uid, mid, views.service_menu([(k, self.panels[k].title) for k in self.order]))
            return f"Xray на {p.title} перезапущен"
        elif cmd in ("del", "del!"):  # a:del:<p>:<cid> → a:del!:<p>:<cid>:<n|s>
            p, c = self._panel_client(a[2], a[3])
            if self._protected(p.key, c["email"]):
                return "!Служебный клиент: удаление сломает каскад. Удалите в панели, если точно нужно."
            bound = self.store.bound_users_of(p.key, c["email"])
            if cmd == "del":
                q = (f"Удалить клиента <b>{esc(client_name(c))}</b> ({esc(p.title)}) со всех подключений? Подписка и "
                     f"ссылки перестанут работать, <b>отменить нельзя</b>.\nЕсли человек может вернуться — лучше «⏸ Выключить»."
                     + ("" if bound else "\nК клиенту не привязан ни один Telegram — уведомлять некого, поэтому только "
                                          "«удалить молча»."))
                kb = []
                if bound:
                    kb.append([_btn(f"🗑 Удалить и уведомить ({len(bound)})", f"a:del!:{a[2]}:{a[3]}:n", "danger")])
                kb.append([_btn("🗑 Удалить молча", f"a:del!:{a[2]}:{a[3]}:s", "danger")])
                kb.append([_btn("📦 Сначала бэкап", f"a:bk:{a[2]}"), _btn("Нет", f"a:c:{a[2]}:{a[3]}")])
                self._show(uid, mid, View(views.R.h(4, "⚠️ Удаление клиента") + views.R.p(q.replace("\n", " ")), q, kb))
                return None
            email = c["email"]
            names = {t: self._lbl(t, p.key, email) for t in bound}  # до отвязки: потом номера и сервера не видно
            p.delete_client(email)  # при ошибке PanelError → всплывающее окно, привязки не трогаем
            self.store.revoke_invites(p.key, email)
            self.store.unbind(p.key, email)
            self._release_unbound(bound)
            if a[4] == "n":
                for t in bound:
                    self.out.notify(t, View(
                        views.R.h(4, "⛔ Подключение удалено") + views.R.p(
                            f"Администратор удалил подключение{names[t]}. Если это ошибка — напишите ему."),
                        f"⛔ Администратор удалил подключение{names[t]}. Если это ошибка — напишите ему."))
            self._admin_client_list(uid, mid, p.key, 0)
            return f"Клиент {client_name(c)} удалён"
        elif cmd == "ir":
            p, c = self._panel_client(a[2], a[3])
            n = self.store.revoke_invites(p.key, c["email"])
            self._admin_card(uid, mid, a[2], a[3])
            return f"Отозвано приглашений: {n}"
        elif cmd == "sub":
            p, c = self._panel_client(a[2], a[3])
            url = p.sub_url(str(c.get("subId") or ""))
            if not url:
                return "Подписка выключена или не настроена"
            self._show(uid, mid, views.user_sub(client_name(c), url, self._qr(url), back=f"a:c:{a[2]}:{a[3]}",
                                                back_text="⬅️ К клиенту"))
        elif cmd == "lnk":
            p, c = self._panel_client(a[2], a[3])
            links = p.user_links(c)
            if not links:
                return "Ссылок нет"
            v = views.user_links(client_name(c), links, f"a:q:{p.key}:{c['id']}")
            v.kb = (v.kb or []) + [[_btn("⬅️ К клиенту", f"a:c:{a[2]}:{a[3]}")]]
            self._show_links(uid, mid, v)
        elif cmd == "q":
            p, c = self._panel_client(a[2], a[3])
            links = p.user_links(c)
            li = int(a[4])
            if 0 <= li < len(links):
                self._show(uid, mid, views.qr_view(f"{li + 1}. {link_title(links[li])}", self._qr(links[li]),
                                                   f"a:lnk:{a[2]}:{a[3]}"))
        elif cmd in ("ub", "ub!"):  # a:ub:<p>:<cid>[:<tg>]
            p, c = self._panel_client(a[2], a[3])
            bound = self.store.bound_users_of(p.key, c["email"])
            target = int(a[4]) if len(a) > 4 else (bound[0] if len(bound) == 1 else None)
            if cmd == "ub" and target is None:
                if not bound:
                    return "Клиент не привязан к Telegram"
                kb = [[_btn(f"🔓 {self._who(t)}"[:60], f"a:ub:{a[2]}:{a[3]}:{t}")] for t in bound]
                kb.append([_btn("⬅️ Назад", f"a:c:{a[2]}:{a[3]}")])
                self._show(uid, mid, views.simple(f"Какой аккаунт отвязать от <b>{esc(client_name(c))}</b>?", kb))
            elif cmd == "ub":
                self._show(uid, mid, views.confirm(
                    f"Отвязать {display_name(self.store.user(target), target)} от <b>{esc(client_name(c))}</b>?",
                    ("Да, отвязать", f"a:ub!:{a[2]}:{a[3]}:{target}"), ("Нет", f"a:c:{a[2]}:{a[3]}")))
            else:
                self.store.unbind(p.key, c["email"], target)
                self._release_unbound([target])
                self._admin_card(uid, mid, a[2], a[3])
                return "Отвязано"
        elif cmd in ("en", "en!"):
            p, c = self._panel_client(a[2], a[3])
            want = a[4] == "1"
            if not want and self._protected(p.key, c["email"]):
                return "!Служебный клиент: выключение сломает каскад. Делайте это в панели, если точно нужно."
            if cmd == "en":
                verb = "Включить" if want else "Выключить"
                self._show(uid, mid, views.confirm(
                    f"{verb} клиента <b>{esc(client_name(c))}</b> на всех подключениях {esc(p.title)}?",
                    (f"Да, {verb.lower()}", f"a:en!:{a[2]}:{a[3]}:{a[4]}"), ("Нет", f"a:c:{a[2]}:{a[3]}"),
                    danger=not want))
            else:
                p.set_enabled(c["email"], want)
                self._admin_card(uid, mid, a[2], a[3])
                return "Готово"
        elif cmd in ("rt", "rt!"):
            p, c = self._panel_client(a[2], a[3])
            if cmd == "rt":
                self._show(uid, mid, views.confirm(f"Сбросить счётчик трафика <b>{esc(client_name(c))}</b>?",
                                                   ("Да, сбросить", f"a:rt!:{a[2]}:{a[3]}"),
                                                   ("Нет", f"a:c:{a[2]}:{a[3]}")))
            else:
                p.reset_traffic(c["email"])
                self._admin_card(uid, mid, a[2], a[3])
                return "Сброшено"
        elif cmd == "msg":
            p, c = self._panel_client(a[2], a[3])
            targets = self.store.bound_users_of(p.key, c["email"])
            if not targets:
                return "Клиент не привязан к Telegram"
            self.store.set_state(uid, {"mode": "bc_compose", "to": targets})
            names = ", ".join(display_name(self.store.user(t), t) for t in targets)
            self._show(uid, mid, views.prompt(f"Напишите сообщение для {names} (текст, фото, что угодно).",
                                              f"a:c:{a[2]}:{a[3]}"))
        elif cmd == "bc":
            return self._admin_broadcast(uid, mid, a)
        elif cmd == "st":
            return self._admin_status(uid, mid, ":".join(a[2:]))
        elif cmd == "rep":
            target = int(a[2])
            self.store.set_state(uid, {"mode": "reply", "uid": target})
            self._send(uid, f"Напишите ответ для {display_name(self.store.user(target), target)}.",
                       [[_btn("❌ Отмена", "a:m")]])
        elif cmd == "srch":
            self.store.set_state(uid, {"mode": "search"})
            self._show(uid, mid, views.prompt("🔎 Введите часть имени (email) или комментария клиента.", "a:m"))
        elif cmd == "bu":
            if len(a) >= 4 and a[2] == "u":
                self._admin_bound_user(uid, mid, int(a[3]))
            else:
                self._admin_bound_users(uid, mid, int(a[2]))
        elif cmd == "uk":
            if len(a) >= 4 and a[2] == "u":
                self._admin_unknown_card(uid, mid, int(a[3]))
            else:
                self._admin_unknown_list(uid, mid, int(a[2]))
        elif cmd == "bd":  # a:bd:<uid>:<panel>:<page>
            self._admin_bind_pick(uid, mid, int(a[2]), a[3], int(a[4]))
        elif cmd == "bd!":  # a:bd!:<uid>:<panel>:<cid>
            target = int(a[2])
            p, c = self._panel_client(a[3], a[4])
            self.store.bind(target, p.key, c["email"])
            self._show(uid, mid, views.simple(
                f"✅ {display_name(self.store.user(target), target)} привязан к <b>{esc(client_name(c))}</b> "
                f"({esc(p.title)}). Ему отправлено меню.", [[_btn("⬅️ Меню", "a:m")]]))
            self._on_bound(target, p.key, c["email"], via="решению администратора", actor=uid)
        elif cmd == "ukx":
            self.store.remove_unknown(int(a[2]))
            self._admin_unknown_list(uid, mid, 0)
            return "Убран из списка"
        elif cmd in ("blk", "blk!"):
            target = int(a[2])
            if cmd == "blk":
                self._show(uid, mid, views.confirm(
                    f"Заблокировать {display_name(self.store.user(target), target)}? Бот будет полностью "
                    f"его игнорировать.", ("Да, заблокировать", f"a:blk!:{target}"), ("Нет", "a:m")))
            else:
                self.store.set_blocked(target, True)
                self._show(uid, mid, views.simple("🚫 Заблокирован.", [[_btn("⬅️ Меню", "a:m")]]))
        elif cmd == "set":
            if len(a) > 2 and a[2] in ("nu", "ns", "ip"):
                key = {"nu": "notify_unknown", "ns": "notify_sub", "ip": "iplog"}[a[2]]
                self.store.put(key, "0" if self.store.get(key, "1") == "1" else "1")
                if key == "iplog" and self.store.get(key) == "0":
                    self.store.clear_ips()  # выключили — журнал стираем
            note = None
            if len(a) > 2 and a[2] == "ui":
                note = "Новый вид" if self.out.toggle(uid) else "Простой вид"
                mid = None  # смена вида — новым сообщением
            if len(a) > 2 and a[2] == "wg" and self._widget_allowed(uid):
                on = not self._widget_on(uid)
                self.store.put(f"ui:widget:{uid}", "1" if on else "0")
                note = "Виджеты включены" if on else "Виджеты выключены"
            self._admin_settings(uid, mid)
            return note
        elif cmd == "bl":
            ids = self.store.blocked_users()
            page = int(a[2])
            kb = [[_btn(f"Разблокировать {self._who(i)}"[:60], f"a:ubl:{i}")] for i in ids[page * PAGE:(page + 1) * PAGE]]
            kb += self._nav("a:bl", page, len(ids))
            kb.append([_btn("⬅️ Настройки", "a:set")])
            self._show(uid, mid, views.simple(f"<b>🚫 Заблокированные</b>: {len(ids)}", kb))
        elif cmd == "on":
            self._admin_online(uid, mid)
        elif cmd == "ip":  # a:ip:<p>:<cid> — журнал IP клиента
            p, c = self._panel_client(a[2], a[3])
            since = int(self.clock() - IP_KEEP_DAYS * 86400)
            self._show(uid, mid, views.ip_history(client_name(c), self.store.ip_list(p.key, c["email"], since),
                                                  self._ip_stat(p.key, c["email"]), 7, f"a:c:{a[2]}:{a[3]}"))
        elif cmd == "px":  # a:px | a:px:u:<tg>
            if len(a) >= 4 and a[2] == "u":
                t = int(a[3])
                slot = self.store.proxy_slot_of(t)
                who = display_name(self.store.user(t), t)
                if slot is None:
                    why = ("ключ отозван, ссылки на прокси в его профиле не показываются" if self._proxy_off(t)
                           else "ключа нет (свободные кончились?)")
                    self._show(uid, mid, views.simple(f"{who}\nПрокси: {why}.", [
                        [_btn("✅ Выдать ключ", f"a:pxe:{t}", "success")], [_btn("⬅️ Назад", "a:px")]]))
                    return None
                links = self._slot_links(slot)
                self._show(uid, mid, views.simple(
                    f"{who}\nКлюч прокси №{slot}. Его ссылки — кнопками «📋» ниже (переслать человеку заново). "
                    f"Если ссылка ушла посторонним — выдайте новый ключ: человеку придут новые ссылки. Если прокси "
                    f"человеку больше не нужен — отзовите ключ без замены.",
                    [[views.R.kbtn(f"📋 {p.title}", copy=p.url)] for p in links[:2]] +
                    [[_btn("🔄 Выдать новый ключ", f"a:pxr:{t}", "danger")],
                     [_btn("🗑 Отозвать ключ", f"a:pxd:{t}", "danger")],
                     [_btn("↩️ Вернуть ключ в запас", f"a:pxb:{t}")],
                     [_btn("⬅️ Назад", "a:px")]]))
            else:
                self._admin_proxy_keys(uid, mid)
        elif cmd == "pxoff":
            pending = self._pending_off()
            status = self._change_proxy_keys("off", pending) if pending else "Все отключения подтверждены"
            self._admin_proxy_keys(uid, mid, status)
            return None
        elif cmd in ("pxr", "pxr!"):  # новый ключ прокси: a:pxr:<tg> → a:pxr!:<tg>
            t = int(a[2])
            slot = self.store.proxy_slot_of(t)
            if slot is None:
                return "Ключа у этого аккаунта нет"
            if cmd == "pxr":
                self._show(uid, mid, views.confirm(
                    f"Выдать {display_name(self.store.user(t), t)} новый ключ прокси вместо №{slot}?",
                    ("Да, выдать", f"a:pxr!:{t}"), ("Нет", f"a:px:u:{t}")))
                return None
            self.store.retire_proxy_slot(slot)
            status = self._change_proxy_keys("off", [slot])
            if not self._proxies_for(t):
                self._admin_proxy_keys(uid, mid, f"Отключение №{slot}: {status}")
                return "!Свободных ключей нет"
            self._notify_proxies(t)
            self._admin_proxy_keys(uid, mid, f"Отключение №{slot}: {status}")
            return "Новый ключ выдан"
        elif cmd in ("pxd", "pxd!"):  # отозвать ключ без замены: a:pxd:<tg> → a:pxd!:<tg>
            t = int(a[2])
            slot = self.store.proxy_slot_of(t)
            if slot is None:
                return "Ключа у этого аккаунта нет"
            if cmd == "pxd":
                self._show(uid, mid, views.confirm(
                    f"Отозвать у {display_name(self.store.user(t), t)} ключ прокси №{slot}? Новый не выдаётся, "
                    f"ссылки на прокси пропадут из его профиля. Сообщение человеку не отправляется.",
                    ("Да, отозвать", f"a:pxd!:{t}"), ("Нет", f"a:px:u:{t}")))
                return None
            self.store.retire_proxy_slot(slot)
            self.store.put(f"px:off:{t}", "1")
            self.store.delete(f"px:{t}")  # если вернуть доступ — придут «ваши личные ссылки»
            status = self._change_proxy_keys("off", [slot])
            self._admin_proxy_keys(uid, mid, f"Отключение №{slot}: {status}")
            return None
        elif cmd in ("pxs", "pxs!"):  # заменить общий ключ: a:pxs → a:pxs!
            old = self._shared_slot()
            if old is None:
                return "Общего ключа нет — свободных не осталось"
            if cmd == "pxs":
                self._show(uid, mid, views.confirm(
                    f"Заменить общий ключ №{old}? После отключения ключа на серверах старые ссылки перестанут работать "
                    f"— у всех, кому вы их пересылали.", ("Да, заменить", "a:pxs!"), ("Нет", "a:px")))
                return None
            self.store.retire_proxy_slot(old)
            status = self._change_proxy_keys("off", [old])
            new = self._shared_slot()
            self._admin_proxy_keys(uid, mid, f"Отключение №{old}: {status}")
            if new is None:
                return "!Свободных ключей нет"
            return f"Новый общий ключ №{new}"
        elif cmd in ("pxb", "pxb!"):  # снять ключ с аккаунта и вернуть в запас: a:pxb:<tg> → a:pxb!:<tg>
            t = int(a[2])
            slot = self.store.proxy_slot_of(t)
            if slot is None:
                return "Ключа у этого аккаунта нет"
            if cmd == "pxb":
                self._show(uid, mid, views.confirm(
                    f"Снять с {display_name(self.store.user(t), t)} ключ №{slot} и вернуть его в запас? Он достанется "
                    f"следующему человеку. Ссылка у прежнего владельца продолжит работать — так можно только со своим "
                    f"или доверенным аккаунтом; если ключ мог утечь — «🗑 Отозвать».",
                    ("Да, в запас", f"a:pxb!:{t}"), ("Нет", f"a:px:u:{t}"), danger=False))
                return None
            self.store.release_proxy_slot(slot)
            self.store.put(f"px:off:{t}", "1")  # самому аккаунту новый ключ не выдаём — до «✅ Выдать ключ»
            self.store.delete(f"px:{t}")
            self._admin_proxy_keys(uid, mid)
            return f"Ключ №{slot} снова свободен"
        elif cmd in ("pxf", "pxf!"):  # отозванный ключ — обратно в запас: a:pxf:<slot> → a:pxf!:<slot>
            slot = int(a[2])
            row = next((r for r in self.store.proxy_slot_rows() if r[0] == slot and r[3] is not None), None)
            if row is None:
                return "Такого отозванного ключа нет"
            if cmd == "pxf":
                was = self._who(row[1]) if row[1] != SHARED_TG else "общий ключ"
                self._show(uid, mid, views.confirm(
                    f"Вернуть отозванный ключ №{slot} (был: {esc(was)}) в запас? Его выдадут следующему человеку, а "
                    f"прежний владелец снова сможет им пользоваться. Только если ключ не утекал.",
                    ("Да, в запас", f"a:pxf!:{slot}"), ("Нет", "a:px"), danger=False))
                return None
            if self.cfg.proxy_control and slot in self.cfg.proxy_slots:
                result = self._request_proxy_keys("on", [slot])
                if not all(result.values()):
                    self._change_proxy_keys("off", [slot])
                    return "!Нет подтверждения от всех хостов. Ключ остаётся отозванным."
            self.store.release_proxy_slot(slot)
            self.store.delete(f"px:ack:{slot}")
            self._admin_proxy_keys(uid, mid)
            if slot not in self.cfg.proxy_slots:
                return f"!Ключ №{slot} в запасе, но на серверах он выключен. Включите на хостах Telegram-прокси: tproxy-slots on {slot}"
            return f"Ключ №{slot} снова свободен"
        elif cmd == "pxe":  # выдать ключ: снова или впервые (a:pxe:<tg>)
            t = int(a[2])
            self.store.delete(f"px:off:{t}")
            if not self._proxies_for(t):
                self._admin_proxy_keys(uid, mid)
                return "!Свободных ключей нет"
            self._notify_proxies(t)
            self._admin_proxy_keys(uid, mid)
            return f"Ключ №{self.store.proxy_slot_of(t)} выдан, ссылки отправлены"
        elif cmd == "ubl":
            self.store.set_blocked(int(a[2]), False)
            self._show(uid, mid, views.simple("Разблокирован.", [[_btn("⬅️ Настройки", "a:set")]]))
        return None

    ONLINE_WINDOW = 1800  # «кто онлайн»: адреса за последние 30 минут

    def _relay_sessions(self) -> List[Tuple[str, Optional[int]]]:
        """Живые сессии Telegram-прокси по /metrics relay (адреса relay не хранит)."""
        out = []
        for name, url in self.cfg.monitor.relays.items():
            murl = url.rsplit("/", 1)[0] + "/metrics"
            try:
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(murl, timeout=5) as r:
                    text = r.read(200000).decode("utf-8", "replace")
                m = re.search(r"^tproxy_sessions_live\s+(\d+)", text, re.M)
                out.append((name, int(m.group(1)) if m else None))
            except (OSError, ValueError):
                out.append((name, None))
        return out

    def _admin_online(self, uid: int, mid: Optional[int]) -> None:
        panels = []
        for k in self.order:
            p = self.panels[k]
            try:
                named: Dict[str, List[Tuple[str, int]]] = {}
                for em, items in p.client_ips().items():
                    named.setdefault(self._cn(k, em), []).extend(items)
                panels.append((p.title, {n: sorted(v, key=lambda t: -t[1]) for n, v in named.items()}))
            except PanelError as e:
                panels.append((p.title, str(e)))
        self._show(uid, mid, views.online(panels, self._relay_sessions(), self.clock(), self.ONLINE_WINDOW))

    def _admin_settings(self, uid: int, mid: Optional[int]) -> None:
        nu = self.store.get("notify_unknown", "1") == "1"
        ns = self.store.get("notify_sub", "1") == "1"
        blocked = len(self.store.blocked_users())
        rich_on = self.out.rich_on(uid)
        text = (f"<b>⚙️ Настройки</b>\nНезнакомцам бот ничего не отвечает. О каждом новом незнакомце — уведомление "
                f"сразу (несколько за минуту — одним сообщением).\nЕсли у клиента меняется ссылка подписки (subId, домен, порт), "
                f"бот за {SUB_CHECK_EVERY // 60} мин замечает это и присылает привязанным людям новую.")
        self._show(uid, mid, views.simple(text, [
            [_btn(f"Уведомлять о незнакомцах: {'вкл' if nu else 'выкл'}", "a:set:nu")],
            [_btn(f"Новая подписка — людям: {'вкл' if ns else 'выкл'}", "a:set:ns")],
            [_btn(f"Журнал IP ({IP_KEEP_DAYS} дн): {'вкл' if self.store.get('iplog', '1') == '1' else 'выкл — стёрт'}",
                  "a:set:ip")],
            [_btn(f"Вид бота: {'новый' if rich_on else 'простой'} — переключить", "a:set:ui")],
        ] + ([[_btn(f"🧩 Виджеты: {'вкл' if self._widget_on(uid) else 'выкл'}", "a:set:wg")]]
             if self._widget_allowed(uid) else []) + [
            [_btn(f"🚫 Заблокированные ({blocked})", "a:bl:0")],
            [_btn("✈️ Ключи прокси" + (" ({}/{})".format(*self._slot_stats()[:2]) if self._slots_on() else ""),
                  "a:px")],
            [_btn("⬅️ Меню", "a:m")]]))

    # --- мастер нового клиента -------------------------------------------

    def _inbound_names(self, p: Panel) -> Dict[int, str]:
        names = {}
        for ib in p.inbounds():
            remark = str(ib.get("remark") or "")
            names[int(ib["id"])] = f"{remark or ib.get('protocol')} :{ib.get('port')}"
        return names

    def _inbound_presets(self, p: Panel) -> List[List[int]]:
        """Наборы подключений, которые уже есть у клиентов, — от самого частого."""
        counts: Dict[Tuple[int, ...], int] = {}
        for c in p.clients():
            key = tuple(sorted(int(i) for i in (c.get("inboundIds") or [])))
            if key:
                counts[key] = counts.get(key, 0) + 1
        return [list(k) for k, _ in sorted(counts.items(), key=lambda kv: -kv[1])][:3]

    def _new_client(self, uid: int, mid: Optional[int], a: List[str]) -> Optional[str]:
        sub = a[2] if len(a) > 2 else ""
        st = self.store.state(uid)
        if sub == "":
            if not self.order:
                return "Сначала подключите панель 3x-ui"
            if len(self.order) == 1:
                return self._new_client(uid, mid, ["a", "new", "p", self.order[0]])
            picks = [_btn(f"Панель {self.panels[k].title}", f"a:new:p:{k}", "primary" if i == 0 else "")
                     for i, k in enumerate(self.order)]
            kb = [picks[i:i + 2] for i in range(0, len(picks), 2)]
            self._show(uid, mid, views.new_client_step("—", {}, {}, "На какой панели создать клиента?", kb))
            return None
        if sub == "p":
            st = {"mode": "new", "p": a[3], "step": "name"}
            self.store.set_state(uid, st)
            p = self.panels[a[3]]
            self._show(uid, mid, views.new_client_step(
                p.title, st, {}, "Пришлите <b>имя</b> клиента — как вам удобно, например «Миша телефон» (до 40 "
                                 "символов, одной строкой). Оно сохранится в комментарии клиента, а email в панели будет "
                                 "случайным.", []))
            return None
        if st.get("mode") != "new":
            return "Мастер устарел — начните заново"
        p = self.panels[st["p"]]
        names = self._inbound_names(p)
        if sub == "s":  # выбран готовый набор
            presets = self._inbound_presets(p)
            st["ib"] = presets[int(a[3])] if int(a[3]) < len(presets) else []
            return self._new_client_term(uid, mid, st, p, names)
        if sub in ("m", "t"):  # ручной выбор
            sel = set(st.get("ib") or []) if st.get("step") == "pick" else set()
            if sub == "t":
                sel.symmetric_difference_update({int(a[3])})
            st.update({"ib": sorted(sel), "step": "pick"})
            self.store.set_state(uid, st)
            usable = [i for i, ib in ((int(x["id"]), x) for x in p.inbounds())
                      if ib.get("enable", True) and str(ib.get("protocol")) not in ("tunnel", "dokodemo-door",
                                                                                     "socks", "http", "mixed")]
            kb = self._grid([_btn(f"{'✅' if i in sel else '⬜'} {names.get(i, i)}"[:40], f"a:new:t:{i}") for i in usable],
                            cols=1)
            kb.append([_btn(f"Готово ({len(sel)})", "a:new:sd", "success")])
            self._show(uid, mid, views.new_client_step(p.title, st, names, "Отметьте подключения:", kb))
            return None
        if sub == "sd":
            if not st.get("ib"):
                return "Выберите хотя бы одно подключение"
            return self._new_client_term(uid, mid, st, p, names)
        if sub == "d":
            if a[3] == "c":
                st["step"] = "days"
                self.store.set_state(uid, st)
                self._show(uid, mid, views.new_client_step(p.title, st, names, "Пришлите срок в днях (1–3650).", []))
                return None
            st["days"] = int(a[3])
            return self._new_client_confirm(uid, mid, st, p, names)
        if sub == "ok":
            if not st.get("email") or not st.get("ib") or st.get("days") is None:
                return "Не все шаги пройдены"
            expiry = 0 if not st["days"] else int((self.clock() + st["days"] * 86400) * 1000)
            # flow=vision панель сама применит только к TCP TLS/REALITY (и не тронет inbound с отключённым flow).
            p.add_client(st["email"], st["ib"], expiry, vision=True, comment=st.get("name", ""))
            self.store.clear_state(uid)
            c = p.client_by_email(st["email"])
            if not c:
                return "Панель не вернула нового клиента — проверьте в панели"
            code, exp = self.store.create_invite(p.key, c["email"], self.cfg.invite_ttl_days * 86400)
            v = views.invite(client_name(c), p.title, f"https://t.me/{self.username}?start={code}", exp,
                             self.store.active_invites(p.key, c["email"]))
            v.rich = views.R.h(3, f"✅ Клиент {views.R.e(client_name(c))} создан") + v.rich
            v.classic = f"✅ Клиент <b>{esc(client_name(c))}</b> создан.\n\n" + v.classic
            v.kb = (v.kb or []) + [[_btn("👤 Карточка клиента", f"a:c:{p.key}:{c['id']}", "primary"),
                                     _btn("🏠 Меню", "a:m")]]
            self._show(uid, mid, v)
            return "Клиент создан"
        return None

    def _new_client_term(self, uid, mid, st, p, names) -> None:
        st["step"] = "term"
        self.store.set_state(uid, st)
        kb = self._grid([_btn(t, f"a:new:d:{d}", "primary" if d == 30 else "") for d, t in views.TERM_PRESETS], cols=3)
        kb.append([_btn("✏️ Своё число дней", "a:new:d:c")])
        self._show(uid, mid, views.new_client_step(p.title, st, names, "Срок действия:", kb))
        return None

    def _new_client_confirm(self, uid, mid, st, p, names) -> None:
        st["step"] = "confirm"
        self.store.set_state(uid, st)
        self._show(uid, mid, views.new_client_step(
            p.title, st, names, "Всё верно? После создания сразу появится приглашение для человека.",
            [[_btn("✅ Создать", "a:new:ok", "success")]]))
        return None

    def _new_client_input(self, uid: int, st: Dict[str, Any], text: str) -> None:
        p = self.panels[st["p"]]
        if st["step"] == "name":
            name = " ".join(text.split())
            if not 1 <= len(name) <= 40:
                self._send(uid, "Имя: от 1 до 40 символов, одной строкой. Пришлите другое.", [[_btn("❌ Отмена", "a:m")]])
                return
            clients = p.clients(force=True)
            if any(client_name(c).casefold() == name.casefold() for c in clients):
                self._send(uid, f"Клиент <b>{esc(name)}</b> уже есть. Пришлите другое имя.", [[_btn("❌ Отмена", "a:m")]])
                return
            taken = {str(c.get("email")) for c in clients}
            email = secrets.token_hex(5)
            while email in taken:
                email = secrets.token_hex(5)
            st.update({"name": name, "email": email, "step": "set"})
            self.store.set_state(uid, st)
            names = self._inbound_names(p)
            presets = self._inbound_presets(p)
            kb = [[_btn(("⭐ " if i == 0 else "") + f"Как у других: {len(s)} подкл." +
                        (" + AWG" if any("amnezia" in names.get(x, "").lower() for x in s) else ""),
                        f"a:new:s:{i}", "primary" if i == 0 else "")] for i, s in enumerate(presets)]
            kb.append([_btn("☑️ Выбрать вручную", "a:new:m")])
            self.out.send(uid, views.new_client_step(p.title, st, names, "Какие подключения выдать?", kb))
            return
        if st["step"] == "days":
            if not text.isdigit() or not 1 <= int(text) <= 3650:
                self._send(uid, "Нужно число дней от 1 до 3650.", [[_btn("❌ Отмена", "a:m")]])
                return
            st["days"] = int(text)
            self.store.set_state(uid, st)
            names = self._inbound_names(p)
            st["step"] = "confirm"
            self.store.set_state(uid, st)
            self.out.send(uid, views.new_client_step(
                p.title, st, names, "Всё верно? После создания сразу появится приглашение для человека.",
                [[_btn("✅ Создать", "a:new:ok", "success")]]))

    def _admin_extend_confirm(self, uid: int, mid: Optional[int], pkey: str, cid: str, days: int) -> None:
        p, c = self._panel_client(pkey, cid)
        exp = int(c.get("expiryTime") or 0)
        now_ms = int(self.clock() * 1000)
        if exp <= 0:  # бессрочный: срок от сегодня
            users = self.store.bound_users_of(pkey, c["email"])
            note = f" Привязанным аккаунтам ({len(users)}) придёт уведомление." if users else ""
            self._show(uid, mid, views.confirm(
                f"Установить <b>{esc(client_name(c))}</b> срок {days} дн: до <b>{fmt_date(now_ms + days * 86400000)}</b>?"
                f"{note}", ("Да, установить", f"a:exs!:{pkey}:{cid}:{days}"), ("Нет", f"a:c:{pkey}:{cid}"),
                danger=False))
            return
        # Панель прибавляет дни к текущему сроку; если он истёк — добавляем просрочку, чтобы считать от сегодня.
        overdue = max(0, -(-(now_ms - exp) // 86400000)) if exp < now_ms else 0
        add = days + overdue
        new_exp = exp + add * 86400000
        users = self.store.bound_users_of(pkey, c["email"])
        note = f" Привязанным аккаунтам ({len(users)}) придёт уведомление." if users else ""
        self._show(uid, mid, views.confirm(
            f"Продлить <b>{esc(client_name(c))}</b> на {days} дн: до <b>{fmt_date(new_exp)}</b>?{note}",
            ("Да, продлить", f"a:ext!:{pkey}:{cid}:{add}:{exp // 1000}"), ("Нет", f"a:c:{pkey}:{cid}"),
            danger=False))

    def _check_after_update(self, p: Panel, email: str, before: Dict[str, Any], want_exp: int) -> str:
        """clients/update заменяет запись целиком — сверяем, что поменялся только срок."""
        after = p.client_by_email(email) or {}
        diff = [k for k in ("subId", "flow", "comment", "tgId", "limitIp", "totalGB")
                if k in before and str(before.get(k) or "") != str(after.get(k) or "")]
        if sorted(before.get("inboundIds") or after.get("inboundIds") or []) != sorted(after.get("inboundIds") or []):
            diff.append("inboundIds")
        if int(after.get("expiryTime") or 0) != want_exp:
            diff.append("expiryTime")
        if diff:
            log.warning("set_expiry %s: changed %s", email, diff)
            return f"⚠️ Проверьте клиента в панели: после изменения срока поменялось {', '.join(diff)}"
        return ""

    def _protected(self, pkey: str, email: str) -> bool:
        return email in self.cfg.protected_clients.get(pkey, [])

    def _name_for(self, tg_id: int, pkey: str, email: str) -> str:
        """Имя клиента в сообщении человеку: с сервером, если у его аккаунта клиенты на разных серверах."""
        name = self._cn(pkey, email)
        if pkey in self.panels and len({p for p, _ in self.store.bindings_of(tg_id)}) > 1:
            return f"{name} · {self.panels[pkey].title}"
        return name

    def _cn(self, pkey: str, email: str, c: Optional[Dict[str, Any]] = None) -> str:
        """Имя клиента для админа: комментарий из панели, без него — email."""
        if c is None and pkey in self.panels:
            try:
                c = self.panels[pkey].client_by_email(email)
            except PanelError:
                c = None
        return client_name(c, email)

    def _display_name(self, tg_id: int, pkey: str, email: str) -> str:
        """Как назвать клиента в сообщении этому человеку: админу — имя из панели (с сервером, если серверов
        несколько), остальным — без имени: «№2 · Edge A» (номер — порядок привязки, как на главном экране) или пусто."""
        if self.is_admin(tg_id):
            return self._name_for(tg_id, pkey, email)
        clients = [(self.panels[p], e, None) for p, e in self.store.bindings_of(tg_id) if p in self.panels]
        for (p, e, _), (title, _) in zip(clients, self._client_tags(clients, show_email=False)):
            if p.key == pkey and e == email:
                return title
        return ""

    def _lbl(self, tg_id: int, pkey: str, email: str) -> str:
        """Вставка после слова «подключение»: « <b>alice</b>» (админу), « №2 · Edge A» или ничего."""
        name = self._display_name(tg_id, pkey, email)
        if not name:
            return ""
        return f" <b>{esc(name)}</b>" if self.is_admin(tg_id) else f" {esc(name)}"

    def _binds_label(self, tg_id: int) -> str:
        """Клиенты аккаунта коротко и без повторов: «alice (Edge A, Edge B); bob (Edge A)»."""
        return self._binds_text([(p, e, None) for p, e in self.store.bindings_of(tg_id) if p in self.panels])

    def _who(self, tg_id: int) -> str:
        u = self.store.user(tg_id) or {}
        name = u.get("first_name") or ""
        if u.get("username"):
            name = (name + " @" + u["username"]).strip()
        return name or str(tg_id)

    def _nav(self, prefix: str, page: int, total: int) -> list:
        row = []
        if page > 0:
            row.append(_btn("◀️", f"{prefix}:{page - 1}"))
        if (page + 1) * PAGE < total:
            row.append(_btn("▶️", f"{prefix}:{page + 1}"))
        return [row] if row else []

    def _client_label(self, p: Panel, c: Dict[str, Any], online: set) -> str:
        mark = "🟢" if c.get("email") in online else ("⛔" if not c.get("enable", True) else "⚪")
        bound = "🔗" if self.store.bound_users_of(p.key, c["email"]) else ""
        return f"{mark}{bound} {client_name(c)}"[:24]

    @staticmethod
    def _grid(buttons: List[Dict[str, Any]], cols: int = CLIENT_COLS, max_len: int = CLIENT_PAIR_MAX) -> list:
        """Компактная сетка: короткие подписи — по cols в ряд, длинная — отдельным рядом. Порядок сохраняется."""
        rows: List[List[Dict[str, Any]]] = []
        for b in buttons:
            short = len(b["text"]) <= max_len
            if rows and short and len(rows[-1]) < cols and all(len(x["text"]) <= max_len for x in rows[-1]):
                rows[-1].append(b)
            else:
                rows.append([b])
        return rows

    def _nav_n(self, prefix: str, page: int, total: int, per: int) -> list:
        row = []
        if page > 0:
            row.append(_btn("◀️", f"{prefix}:{page - 1}"))
        if (page + 1) * per < total:
            row.append(_btn("▶️", f"{prefix}:{page + 1}"))
        return [row] if row else []

    def _admin_client_list(self, uid: int, mid: Optional[int], pkey: str, page: int, sort: str = "") -> None:
        p = self.panels[pkey]
        clients = p.clients(force=page == 0)
        if sort == "e":  # ближайшие сроки сверху, бессрочные — в конце
            clients = sorted(clients, key=lambda c: (not c.get("expiryTime"), int(c.get("expiryTime") or 0)))
        try:
            online = set(p.onlines())
        except PanelError:
            online = set()
        chunk = clients[page * CLIENT_PAGE:(page + 1) * CLIENT_PAGE]
        kb = self._grid([_btn(self._client_label(p, c, online), f"a:c:{pkey}:{c['id']}") for c in chunk])
        kb += self._nav_n(f"a:cl:{pkey}", page, len(clients), CLIENT_PAGE)
        kb.append([_btn("🔤 По имени", f"a:cl:{pkey}:0") if sort == "e" else _btn("📅 По сроку", f"a:cl:{pkey}:0:e")])
        kb.append([_btn("➕ Новый клиент", f"a:new:p:{pkey}", "success"), _btn("🏠 Меню", "a:m")])
        rows = [{"email": client_name(c), "online": c["email"] in online, "enabled": c.get("enable", True),
                 "bound": bool(self.store.bound_users_of(pkey, c["email"])),
                 "used": client_usage(c, self.clock())["used"], "exp": int(c.get("expiryTime") or 0)} for c in chunk]
        pages = (len(clients) + CLIENT_PAGE - 1) // CLIENT_PAGE
        self._show(uid, mid, views.client_list(p.title, rows, page, pages, len(clients), kb, self.clock()))

    def _admin_card(self, uid: int, mid: Optional[int], pkey: str, cid: str) -> None:
        p, c = self._panel_client(pkey, cid)
        email = c["email"]
        try:
            online = email in set(p.onlines())
            last = p.last_online().get(email)
        except PanelError:
            online, last = False, None
        bound = self.store.bound_users_of(pkey, email)
        invites = self.store.active_invites(pkey, email)
        kb = [[_btn("🎟 Приглашение", f"a:inv:{pkey}:{cid}", "primary"), _btn("🔗 Подписка", f"a:sub:{pkey}:{cid}")],
              [_btn("📄 Ссылки", f"a:lnk:{pkey}:{cid}")]]
        if bound:
            kb[1].append(_btn("✉️ Написать" + (f" ({len(bound)})" if len(bound) > 1 else ""), f"a:msg:{pkey}:{cid}"))
        en = c.get("enable", True)
        protected = self._protected(pkey, email)
        row = [_btn("♻️ Сбросить трафик", f"a:rt:{pkey}:{cid}", "danger")]
        if not protected or not en:
            row.insert(0, _btn("⏸ Выключить" if en else "▶️ Включить", f"a:en:{pkey}:{cid}:{0 if en else 1}",
                               "danger" if en else "success"))
        kb.append(row)
        kb.insert(1, [_btn("📅 Срок", f"a:ext:{pkey}:{cid}", "success")])
        extra = []
        if bound:
            extra.append(_btn("🔓 Отвязать Telegram", f"a:ub:{pkey}:{cid}"))
        if invites:
            extra.append(_btn(f"🚫 Отозвать приглашения ({invites})", f"a:ir:{pkey}:{cid}"))
        if extra:
            kb.append(extra)
        if self._slots_on():  # ключ прокси — у аккаунта Telegram, а не у клиента
            kb += [[_btn(f"✈️ Прокси: {self._who(t)}"[:40], f"a:px:u:{t}")] for t in bound[:3]]
        if not protected:
            kb.append([_btn("🗑 Удалить клиента", f"a:del:{pkey}:{cid}", "danger")])
        kb.append([_btn("⬅️ К списку", f"a:cl:{pkey}:0"), _btn("🏠 Меню", "a:m")])
        tg_html = ", ".join(display_name(self.store.user(t), t) for t in bound) if bound else "не привязан"
        if protected:
            tg_html += " · 🛡 служебный (каскад): удаление и выключение из бота запрещены"
        ip_line = ""
        if self.store.get("iplog", "1") == "1" and not protected:
            st = self._ip_stat(pkey, email)
            ip_line = (views.ip_summary(st) + (" ⚠️" if views.ip_flag(st) else "")) if st else "пока нет данных"
            kb.insert(-1, [_btn("🌐 IP-адреса", f"a:ip:{pkey}:{cid}")])
        self._widget_screen(uid, mid, f"cl:{pkey}:{cid}",
                            self._client_data(pkey, cid, c=c, online=online, last=last, tg_text=tg_html,
                                              invites=invites, ip_line=ip_line),
                            kb, views.client_card(p.title, c, online, last, tg_html, self.clock(), kb, invites, ip_line))

    def _client_data(self, pkey: str, cid: str, fresh: bool = False, c: Optional[Dict[str, Any]] = None,
                     online: Optional[bool] = None, last: Optional[int] = None, tg_text: str = "",
                     invites: int = 0, ip_line: str = "") -> str:
        """chat_data карточки клиента (админ): статус, трафик, срок, онлайн, Telegram, пики подключений за 14 дней."""
        p = self.panels[pkey]
        if fresh or c is None:
            if fresh:
                p.invalidate()
            p, c = self._panel_client(pkey, cid)
            email = c["email"]
            try:
                online = email in set(p.onlines())
                last = p.last_online().get(email)
            except PanelError:
                online, last = False, None
            bound = self.store.bound_users_of(pkey, email)
            tg_text = ", ".join(display_name(self.store.user(t), t) for t in bound) if bound else "не привязан"
            invites = self.store.active_invites(pkey, email)
            st = self._ip_stat(pkey, email) if self.store.get("iplog", "1") == "1" else None
            ip_line = (views.ip_summary(st) + (" ⚠️" if views.ip_flag(st) else "")) if st else ""
        email = c["email"]
        t = c.get("traffic") or {}
        now = self.clock()
        days = [time.strftime("%Y-%m-%d", time.localtime(now - i * 86400)) for i in range(13, -1, -1)]
        peaks = dict(self.store.db.execute("SELECT day, peak FROM ip_peak WHERE panel=? AND email=? AND day>=?",
                                           (pkey, email, days[0])).fetchall())
        obj = {"n": client_name(c, email)[:40], "s": p.title, "on": 1 if c.get("enable", True) else 0,
               "u": int(t.get("up") or 0) + int(t.get("down") or 0),
               "l": int(c.get("totalGB") or t.get("total") or 0),
               "e": int(c.get("expiryTime") or t.get("expiryTime") or 0),
               "o": _to_seconds(last), "lv": 1 if online else 0,
               "tg": html.unescape(re.sub(r"<[^>]+>", "", tg_text))[:160], "inv": invites,
               "ipt": html.unescape(re.sub(r"<[^>]+>", "", ip_line))[:80],
               "ip": [int(peaks.get(d, 0)) for d in days]}
        if self._protected(pkey, email):
            obj["pr"] = 1
        return widgets.pack(obj)

    def _admin_search(self, uid: int, q: str) -> None:
        q = q.lower()
        kb = []
        for k in self.order:
            p = self.panels[k]
            try:
                clients = p.clients(force=True)
            except PanelError as e:
                self._send(uid, f"⚠️ {esc(e)}")
                continue
            for c in clients:
                if q in str(c.get("email", "")).lower() or q in str(c.get("comment", "")).lower():
                    kb.append([_btn(f"{p.title}: {client_name(c)}"[:60], f"a:c:{k}:{c['id']}")])
        kb = kb[:20]
        found = len(kb)
        kb.append([_btn("🏠 Меню", "a:m")])
        self.out.send(uid, views.simple(f"🔎 Найдено: {found}" if found else "🔎 Ничего не найдено.", kb))

    def _bound_entries(self) -> List[Tuple[int, str, List[Tuple[str, str, Any]]]]:
        """Аккаунты Telegram с привязками: [(tg_id, имя, [(панель, email, id клиента)])], по имени."""
        out = []
        for tg_id, binds in self.store.bound_users().items():
            cl = []
            for pkey, email in binds:
                p = self.panels.get(pkey)
                c = p.client_by_email(email) if p else None
                if c:
                    cl.append((pkey, email, c["id"]))
            if cl:
                cl.sort(key=lambda x: (x[1].lower(), self.order.index(x[0]) if x[0] in self.order else 99))
                name = self.store.user(tg_id) or {}
                out.append((tg_id, name.get("first_name") or name.get("username") or str(tg_id), cl))
        out.sort(key=lambda x: (x[1].casefold(), x[0]))
        return out

    def _binds_text(self, cl: List[Tuple[str, str, Any]]) -> str:
        """Группирует клиентов с одинаковым набором серверов."""
        servers: Dict[str, List[str]] = {}
        for pkey, email, _ in cl:
            servers.setdefault(self._cn(pkey, email), []).append(self.panels[pkey].title)
        groups: Dict[Tuple[str, ...], List[str]] = {}
        for email, titles in servers.items():
            groups.setdefault(tuple(titles), []).append(email)
        return "; ".join(f"{', '.join(emails)} ({', '.join(t)})" for t, emails in groups.items())

    def _admin_bound_users(self, uid: int, mid: Optional[int], page: int) -> None:
        entries = self._bound_entries()
        items = [_btn(f"{who} → {self._binds_text(cl)}"[:60],
                      f"a:c:{cl[0][0]}:{cl[0][2]}" if len(cl) == 1 else f"a:bu:u:{tg_id}")
                 for tg_id, who, cl in entries]
        kb = [[b] for b in items[page * PAGE:(page + 1) * PAGE]]
        kb += self._nav("a:bu", page, len(items))
        kb.append([_btn("🏠 Меню", "a:m")])
        n_binds = sum(len(cl) for _, _, cl in entries)
        self._show(uid, mid, views.simple(f"<b>👤 Пользователи бота</b>: {len(entries)} (привязок: {n_binds})", kb))

    def _admin_bound_user(self, uid: int, mid: Optional[int], target: int) -> None:
        """Аккаунт Telegram с несколькими клиентами: кнопки на карточки клиентов."""
        cl = next((x[2] for x in self._bound_entries() if x[0] == target), None)
        if not cl:
            self._admin_bound_users(uid, mid, 0)
            return
        kb = self._grid([_btn(f"{self._cn(pkey, email)} ({self.panels[pkey].title})"[:40], f"a:c:{pkey}:{cid}")
                         for pkey, email, cid in cl])
        if self._slots_on():
            kb.append([_btn("✈️ Прокси этого аккаунта", f"a:px:u:{target}")])
        kb.append([_btn("⬅️ К списку", "a:bu:0"), _btn("🏠 Меню", "a:m")])
        self._show(uid, mid, views.simple(f"👤 {display_name(self.store.user(target), target)}\n"
                                          f"Подключений: {len(cl)} — выберите клиента.", kb))

    def _admin_unknown_list(self, uid: int, mid: Optional[int], page: int) -> None:
        rows = self.store.unknown()
        kb = []
        for r in rows[page * PAGE:(page + 1) * PAGE]:
            who = r.get("first_name") or (("@" + r["username"]) if r.get("username") else str(r["tg_id"]))
            kb.append([_btn(f"{who} · {r['hits']} сообщ. · {fmt_ago(r['last_at'], self.clock())}"[:60],
                            f"a:uk:u:{r['tg_id']}")])
        kb += self._nav("a:uk", page, len(rows))
        kb.append([_btn("🏠 Меню", "a:m")])
        self._show(uid, mid, views.simple(f"<b>❔ Неизвестные</b>: {len(rows)}\nПисали боту без приглашения. "
                                          f"Им ничего не ответили.", kb))

    def _admin_unknown_card(self, uid: int, mid: Optional[int], target: int) -> None:
        r = next((x for x in self.store.unknown() if x["tg_id"] == target), None)
        info = (f"Первый раз: {fmt_ago(r['first_at'], self.clock())}, последний: "
                f"{fmt_ago(r['last_at'], self.clock())}, сообщений: {r['hits']}") if r else ""
        kb = [[_btn(f"🔗 Привязать к клиенту {self.panels[k].title}", f"a:bd:{target}:{k}:0", "primary")]
              for k in self.order]
        kb.append([_btn("🗑 Убрать", f"a:ukx:{target}"), _btn("🚫 Заблокировать", f"a:blk:{target}", "danger")])
        kb.append([_btn("⬅️ Назад", "a:uk:0")])
        self._show(uid, mid, views.simple(f"{display_name(self.store.user(target), target)}\n{info}", kb))

    def _admin_bind_pick(self, uid: int, mid: Optional[int], target: int, pkey: str, page: int) -> None:
        p = self.panels[pkey]
        clients = [c for c in p.clients(force=page == 0) if not self._protected(pkey, c["email"])]
        kb = self._grid([_btn(f"{'🔗 ' if self.store.bound_users_of(pkey, c['email']) else ''}{client_name(c)}"[:24],
                              f"a:bd!:{target}:{pkey}:{c['id']}")
                         for c in clients[page * CLIENT_PAGE:(page + 1) * CLIENT_PAGE]])
        kb += self._nav_n(f"a:bd:{target}:{pkey}", page, len(clients), CLIENT_PAGE)
        kb.append([_btn("⬅️ Назад", f"a:uk:u:{target}")])
        self._show(uid, mid, views.simple(
            f"К какому клиенту {esc(p.title)} привязать {display_name(self.store.user(target), target)}?\n"
            f"🔗 — к клиенту уже привязаны другие аккаунты (этот добавится к ним).", kb))

    # --- мониторинг ------------------------------------------------------

    def _status_kb(self) -> list:
        keyboard = status_kb(agent_enabled(self.store))
        if self.cfg.monitor.netwatch_report:
            keyboard.insert(-1, [_btn("Netwatch", "a:st:nw")])
        if self.cfg.netwatch_tokens:
            keyboard.insert(-1, [_btn("Отчёты подключённых серверов", "a:st:nodes")])
        return keyboard

    def _netwatch_alerts(self, now):
        cfg = self.cfg.monitor
        if not cfg.netwatch_report or not cfg.netwatch_alert_after:
            return
        if float(self.store.get("mon:mute_until", "0")) > now:
            return
        for path in (cfg.netwatch_report, cfg.netwatch_peer_report):
            report = read_report(path) if path else None
            if report and 0 <= now - report["ts"] <= 180:
                threshold = max(120, cfg.netwatch_alert_after)
                self._notify_netwatch_incidents(report, now, threshold)
                self._notify_proxy_incident(report, now, threshold)
        for key in self.store.keys("netwatch:alert:"):
            value = self.store.get(key)
            if value and int(value.rsplit(":", 1)[-1]) < now - 14 * 86400:
                self.store.delete(key)

    def _notify_netwatch_incidents(self, report, now, threshold):
        for row in report.get("incidents", []):
            if row.get("resolution") == "endpoint_removed":
                continue
            if row["check"] not in {"tcp", "tls"} or row["duration_s"] < threshold:
                continue
            for uid in sorted(self.cfg.admin_ids):
                key = f"netwatch:alert:{row['id']}:{uid}"
                old = self.store.get(key)
                state = "ended" if row.get("ended") else "open"
                if old.split(":", 1)[0] == state or (state == "ended" and not old):
                    continue
                text = f"Netwatch · {report['source']}\n{incident_line(row)}"
                if self.out.notify(uid, views.simple(text)):
                    self.store.put(key, f"{state}:{int(now)}")

    def _notify_proxy_incident(self, report, now, threshold):
        sample = report.get("telegram_proxy")
        if not isinstance(sample, dict):
            return
        stamp = sample.get("ts")
        if not isinstance(stamp, (int, float)) or not 0 <= now - stamp <= 300:
            return
        opened = sample.get("incident_since")
        recovered = sample.get("ok") is True
        if not recovered and (not isinstance(opened, (int, float)) or now - opened < threshold):
            return
        source = esc(str(report["source"]))
        stage = esc(str(sample.get("stage", "?"))[:32])
        error = esc(str(sample.get("error", "?"))[:32])
        for uid in sorted(self.cfg.admin_ids):
            key = f"netwatch:alert:telegram-proxy:{report['source']}:{uid}"
            marked = self.store.get(key).startswith("open:")
            if marked == (not recovered):
                continue
            text = (f"Netwatch · {source}\nTelegram WEB-прокси восстановился." if recovered else
                    f"Netwatch · {source}\nTelegram WEB-прокси · сбой на этапе {stage} ({error}).")
            if self.out.notify(uid, views.simple(text)):
                self.store.put(key, f"{'ended' if recovered else 'open'}:{int(now)}")

    def _status_view(self) -> View:
        return View(screens.status(self.store, self.cfg.monitor.enabled), render_status(self.store, self.cfg),
                    self._status_kb())

    def _admin_status(self, uid: int, mid: Optional[int], sub: str) -> Optional[str]:
        mode, _, key = sub.partition(":")
        if mode in {"nodes", "node-report", "node-export"}:
            if not self.is_admin(uid):
                return None
            if mode == "nodes":
                nodes = list(self.cfg.netwatch_tokens)
                page = max(0, int(key)) if key.isascii() and key.isdecimal() and len(key) < 6 else 0
                page = min(page, max(0, (len(nodes) - 1) // PAGE))
                buttons = [[_btn(self.panels[node].title, f"a:st:node-report:{node}")]
                           for node in nodes[page * PAGE:(page + 1) * PAGE]]
                nav = []
                if page:
                    nav.append(_btn("‹", f"a:st:nodes:{page - 1}"))
                if (page + 1) * PAGE < len(nodes):
                    nav.append(_btn("›", f"a:st:nodes:{page + 1}"))
                if nav:
                    buttons.append(nav)
                buttons.append([_btn("⬅️ Состояние", "a:st")])
                self._show(uid, mid, views.simple("Отчёты подключённых серверов", buttons))
                return None
            if key not in self.cfg.netwatch_tokens:
                return "Сервер не подключён"
            from .netwatch_receiver import node_report
            report = read_report(node_report(self.cfg.netwatch_directory, key))
            if mode == "node-export":
                if not report:
                    return "Отчёт ещё не получен"
                import gzip
                data = gzip.compress(json.dumps(report, ensure_ascii=False).encode("utf-8"))
                self.tg.send_document(uid, f"{key}-netwatch.json.gz", data)
                return None
            keyboard = [[_btn("Выгрузить отчёт", f"a:st:node-export:{key}")],
                        [_btn("⬅️ Серверы", "a:st:nodes")]]
            self._show(uid, mid, views.simple(esc(report_text(report, self.clock())), keyboard))
            return None
        if sub in {"nw", "nwpeer", "nwexport"}:
            if not self.is_admin(uid) or not self.cfg.monitor.netwatch_report:
                return None
            local = read_report(self.cfg.monitor.netwatch_report)
            peer = read_report(self.cfg.monitor.netwatch_peer_report) if self.cfg.monitor.netwatch_peer_report else None
            chains = chain_candidates(local, peer) + chain_candidates(peer, local)
            agents = agent_evidence(latest_reports(self.store), self.clock()) if agent_enabled(self.store) else []
            if sub == "nwexport":
                if not local and not peer:
                    return "Отчёт Netwatch недоступен"
                import gzip
                data = gzip.compress(json.dumps({"local": local, "peer": peer, "chain_candidates": chains, "external_checks": agents}, ensure_ascii=False).encode("utf-8"))
                self.tg.send_document(uid, "netwatch-report.json.gz", data)
                return None
            keyboard = [[_btn("Выгрузить отчёт", "a:st:nwexport")], [_btn("⬅️ Состояние", "a:st")]]
            if self.cfg.monitor.netwatch_peer_report:
                keyboard.insert(0, [_btn("Этот узел", "a:st:nw"), _btn("Другой узел", "a:st:nwpeer")])
            report = peer if sub == "nwpeer" else local
            text = report_text(report, self.clock())
            evidence = compare_directions(local, peer, self.clock())
            if evidence:
                text += "\n" + "\n".join(evidence)
            if chains:
                text += f"\nСовпадения маршрутов по конфигурации · {len(chains)}"
            if agents:
                checks = sum(row["checks"] for row in agents)
                errors = sum(row["failures"] for row in agents)
                text += f"\nVPN-проверки с клиентских точек · {checks - errors}/{checks} успешно"
            self._show(uid, mid, views.simple(text, keyboard))
            return None
        note = None
        if sub == "run":
            if not self.cfg.monitor.enabled:
                return "Мониторинг выключен в конфиге"
            wait = views.simple("⏳ Проверяю… (до минуты)")
            if not mid:
                sent = self.out.send(uid, wait)
                mid = (sent or {}).get("message_id")
            else:
                self._show(uid, mid, wait)
            if mid:
                self.store.put("mon:run_now", json.dumps({"chat": uid, "mid": mid}))
            return None
        if sub == "pc":
            on = self.store.get("agent:enabled", "1") == "1"
            self.store.put("agent:enabled", "0" if on else "1")
            note = "Мониторинг с ПК выключен" if on else "Мониторинг с ПК включён"
        if sub in ("m1", "m8", "m0"):
            hours = {"m1": 1, "m8": 8, "m0": 0}[sub]
            self.store.put("mon:mute_until", str(int(self.clock() + hours * 3600) if hours else 0))
            note = f"Тишина на {hours} ч" if hours else "Тревоги включены"
        self._widget_screen(uid, mid, "st", self._status_data(), self._status_kb(),
                            self._status_view())
        return note

    def _status_data(self) -> str:
        return status_data(self.store, self.cfg, self.clock())

    # --- рассылка --------------------------------------------------------

    def _admin_broadcast(self, uid: int, mid: Optional[int], a: List[str]) -> Optional[str]:
        sub = a[2] if len(a) > 2 else ""
        users = sorted(self.store.bound_users())
        if sub == "":
            self.store.clear_state(uid)
            self._show(uid, mid, views.simple("<b>📣 Рассылка</b>\nКому отправить?", [
                [_btn(f"👥 Всем привязанным ({len(users)})", "a:bc:all", "primary")],
                [_btn("☑️ Выбрать получателей", "a:bc:pk:0")],
                [_btn("🏠 Меню", "a:m")]]))
        elif sub == "all":
            if not users:
                return "Нет привязанных пользователей"
            self.store.set_state(uid, {"mode": "bc_compose", "to": users})
            self._show(uid, mid, views.prompt(f"Получателей: <b>{len(users)}</b>. Отправьте сообщение для рассылки "
                                              f"(текст, фото, видео — что угодно).", "a:bc:x"))
        elif sub in ("pk", "t"):
            st = self.store.state(uid)
            sel = set(int(x) for x in st.get("sel", [])) if st.get("mode") == "bc_pick" else set()
            if sub == "t":
                sel.symmetric_difference_update({int(a[3])})
                page = int(a[4])
            else:
                page = int(a[3])
            self.store.set_state(uid, {"mode": "bc_pick", "sel": sorted(sel)})
            kb = []
            for tg_id in users[page * PAGE:(page + 1) * PAGE]:
                name = self.store.user(tg_id) or {}
                who = name.get("first_name") or name.get("username") or str(tg_id)
                emails = self._binds_label(tg_id)
                kb.append([_btn(f"{'✅' if tg_id in sel else '⬜'} {who} → {emails}"[:60], f"a:bc:t:{tg_id}:{page}")])
            kb += self._nav("a:bc:pk", page, len(users))
            kb.append([_btn(f"Готово ({len(sel)})", "a:bc:ok", "success"), _btn("❌ Отмена", "a:bc:x")])
            self._show(uid, mid, views.simple("<b>☑️ Отметьте получателей</b>", kb))
        elif sub == "ok":
            st = self.store.state(uid)
            sel = [int(x) for x in st.get("sel", [])]
            if not sel:
                return "Никто не выбран"
            self.store.set_state(uid, {"mode": "bc_compose", "to": sel})
            self._show(uid, mid, views.prompt(f"Получателей: <b>{len(sel)}</b>. Отправьте сообщение для рассылки.",
                                              "a:bc:x"))
        elif sub == "x":
            self.store.clear_state(uid)
            self._show(uid, mid, views.simple("Рассылка отменена.", [[_btn("🏠 Меню", "a:m")]]))
        elif sub == "go":
            st = self.store.state(uid)
            if st.get("mode") != "bc_confirm":
                return "Нечего отправлять"
            self.store.clear_state(uid)
            to = [int(x) for x in st.get("to", [])]
            src = int(st["src"])
            self._show(uid, mid, views.simple(f"Отправляю… ({len(to)})"))
            ok, failed = self._deliver(uid, src, to)
            self.store.log_broadcast(uid, len(to), ok, len(failed))
            report = f"📣 Доставлено: <b>{ok}</b> из {len(to)}."
            if failed:
                report += "\nНе доставлено:\n" + "\n".join(
                    f"• {display_name(self.store.user(t), t)}: {esc(why)}" for t, why in failed[:20])
            self._show(uid, mid, views.simple(report, [[_btn("🏠 Меню", "a:m")]]))
        return None

    def _deliver(self, admin: int, src: int, to: List[int]) -> Tuple[int, List[Tuple[int, str]]]:
        ok, failed = 0, []
        quiet = self.out.silent_now()
        for t in to:
            for attempt in range(2):
                try:
                    self.tg.copy(t, admin, src, silent=quiet)
                    ok += 1
                    break
                except TelegramError as e:
                    if e.code == 429 and attempt == 0:
                        time.sleep(min(int(e.retry_after or 1), 30))
                        continue
                    why = "заблокировал бота" if e.code == 403 else e.description[:80]
                    failed.append((t, why))
                    break
            time.sleep(0.05)
        return ok, failed
