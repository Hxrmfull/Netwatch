"""Отправка экранов: Rich Messages с откатом на классический вид.

Вид выбирается для каждого пользователя: по умолчанию rich (если включён в конфиге),
кнопка «простой вид» сохраняет ui:classic:<id> = 1. Если Telegram отклонил rich-сообщение
(ошибка разметки, старый API), отправляется классический вариант того же экрана.
"""
import logging
import time
from typing import Any, Callable, Dict, Optional

from .store import Store
from .tg import Telegram, TelegramError
from .views import View

log = logging.getLogger("vpnbot.deliver")


class Out:
    def __init__(self, tg: Telegram, store: Store, rich_default: bool = True,
                 quiet: Optional[Callable[[float], bool]] = None, clock: Callable[[], float] = time.time):
        self.tg = tg
        self.store = store
        self.rich_default = rich_default
        self.quiet = quiet or (lambda now: False)
        self.clock = clock

    def silent_now(self) -> bool:
        """Ночью (тихие часы) оповещения приходят без звука."""
        return bool(self.quiet(self.clock()))

    def notify(self, uid: int, v: View) -> Optional[Dict[str, Any]]:
        """Оповещение по инициативе бота (не ответ на нажатие): ночью — беззвучно."""
        return self.send(uid, v, silent=self.silent_now())

    def rich_on(self, uid: int) -> bool:
        return self.rich_default and self.store.get(f"ui:classic:{uid}", "") != "1"

    def toggle(self, uid: int) -> bool:
        """Переключить вид; вернуть True, если теперь включён rich."""
        if self.rich_on(uid):
            self.store.put(f"ui:classic:{uid}", "1")
            return False
        self.store.put(f"ui:classic:{uid}", "")
        return self.rich_default

    def send(self, uid: int, v: View, silent: bool = False) -> Optional[Dict[str, Any]]:
        if self.rich_on(uid):
            try:
                return self.tg.send_rich(uid, v.rich, v.keyboard(True), v.media or None, silent=silent)
            except TelegramError as e:
                if e.code == 403:
                    log.info("send to %s: blocked by user", uid)
                    return None
                log.warning("rich send to %s failed (%s) — classic fallback", uid, e)
        return self._send_classic(uid, v, silent)

    def _send_classic(self, uid: int, v: View, silent: bool = False) -> Optional[Dict[str, Any]]:
        try:
            msg = self.tg.send(uid, v.classic, v.keyboard(False), silent=silent)
        except TelegramError as e:
            log.warning("send to %s: %s", uid, e)
            return None
        for png, caption in v.photos:
            try:
                self.tg.send_photo(uid, png, caption, silent=silent)
            except TelegramError as e:
                log.warning("sendPhoto to %s: %s", uid, e)
        return msg

    def show(self, uid: int, mid: Optional[int], v: View) -> None:
        """Заменить экран на месте (кнопки не плодят новых сообщений).

        Rich: картинки (QR) встраиваются в правку. Классика: текст правится на месте, а картинки
        приходят отдельными фото (текстовое сообщение не может стать фото). Если правка не удалась —
        экран отправляется новым сообщением. Виджет текстом не становится: он удаляется, экран приходит новым."""
        kind = self.store.widget_kind(uid, mid) if mid else ""
        if kind:
            if kind != "dy":  # сводку (оповещение) оставляем, экран приходит новым сообщением
                self.store.drop_widget(uid, mid)
                try:
                    self.tg.delete(uid, mid)
                except TelegramError:
                    pass
            mid = None
        if mid:
            try:
                if self.rich_on(uid):
                    self.tg.edit_rich(uid, mid, v.rich, v.keyboard(True), v.media or None)
                else:
                    self.tg.edit(uid, mid, v.classic, v.keyboard(False))
                    for png, caption in v.photos:
                        try:
                            self.tg.send_photo(uid, png, caption)
                        except TelegramError as e:
                            log.warning("sendPhoto to %s: %s", uid, e)
                return
            except TelegramError as e:
                if "not modified" in e.description:
                    return
                log.info("edit failed (%s) — sending new message", e.description[:80])
        self.send(uid, v)
