"""Клиент API панели 3x-ui 3.9 (Bearer-токен, /panel/api/*).

Бот клиентов НЕ переписывает: `clients/update` в 3.9 заменяет все поля, кроме
учётных данных, и частичный запрос выключил бы клиента. Используются только
чтение и точечные методы: bulkEnable/bulkDisable, resetTraffic.
"""
import base64
import binascii
import http.client
import json
import logging
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from .config import PanelConfig

log = logging.getLogger("vpnbot.panel")


class PanelError(Exception):
    pass


class RejectRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class LoopbackHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext, server_name: str):
        super().__init__(context=context)
        self.server_name = server_name
        self.context = context

    def connection(self, authority: str, **kwargs: Any) -> http.client.HTTPSConnection:
        address = urllib.parse.urlsplit("//" + authority)
        port = address.port or 443
        connection = http.client.HTTPSConnection(self.server_name, port, **kwargs)

        def connect_socket(_address, timeout, source_address):
            return socket.create_connection((address.hostname, port), timeout, source_address)

        connection._create_connection = connect_socket
        return connection

    def https_open(self, request: urllib.request.Request):
        port = urllib.parse.urlsplit("//" + request.host).port
        host_header = f"{self.server_name}:{port}" if port and port != 443 else self.server_name
        request.add_unredirected_header("Host", host_header)
        return self.do_open(self.connection, request, context=self.context)


class Panel:
    CLIENTS_TTL = 30
    SETTINGS_TTL = 600

    def __init__(self, cfg: PanelConfig, diagnostic: bool = False, diagnostic_tls_name: str = ""):
        self.key = cfg.key
        self.title = cfg.title
        self.show_to_users = cfg.show_to_users
        self._api = cfg.url + "panel/api/"
        self._token = cfg.token
        ctx = ssl.create_default_context()
        if not cfg.tls_verify:
            # Панель слушает только 127.0.0.1 (FI) или доступна через SSH-туннель (RU);
            # сертификат выписан на домен, поэтому имя не совпадёт.
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self._diagnostic = diagnostic
        tls_name = diagnostic_tls_name if diagnostic else cfg.tls_name
        https_handler = (LoopbackHTTPSHandler(ctx, tls_name)
                         if cfg.tls_verify and tls_name
                         else urllib.request.HTTPSHandler(context=ctx))
        handlers = [urllib.request.ProxyHandler({}), https_handler]
        if diagnostic or cfg.strict_transport:
            handlers.append(RejectRedirects())
        self._opener = urllib.request.build_opener(*handlers)
        self._public = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self._clients: Optional[List[Dict[str, Any]]] = None
        self._clients_at = 0.0
        self._settings: Optional[Dict[str, Any]] = None
        self._settings_at = 0.0

    # --- транспорт -------------------------------------------------------

    def _req(self, method: str, path: str, body: Any = None, timeout: float = 15) -> Any:
        if self._diagnostic and (body is not None or (method, path) not in {
            ("GET", "inbounds/list"), ("GET", "server/getConfigJson"), ("GET", "server/status"),
            ("GET", "server/xrayObservatory"), ("POST", "clients/onlines"),
        }):
            raise PanelError("diagnostic endpoint denied")
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
        elif method == "POST":
            data = b""
        req = urllib.request.Request(self._api + path, data=data, method=method, headers={
            "Authorization": "Bearer " + self._token,
            "Content-Type": "application/json",
            "Accept": "application/json",
        })
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                limit = 2 * 1024 * 1024
                raw = resp.read(limit + 1) if self._diagnostic else resp.read()
                if self._diagnostic and len(raw) > limit:
                    raise PanelError("diagnostic response too large")
        except urllib.error.HTTPError as e:
            raise PanelError(f"{self.title}: HTTP {e.code}") from None
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError) as e:
            reason = getattr(e, "reason", e)
            raise PanelError(f"{self.title}: нет связи ({type(reason).__name__})") from None
        try:
            j = json.loads(raw.decode("utf-8"))
        except ValueError:
            raise PanelError(f"{self.title}: неожиданный ответ") from None
        if not isinstance(j, dict):
            raise PanelError("неожиданный формат ответа панели")
        if self._diagnostic and not j.get("success"):
            raise PanelError("diagnostic request failed")
        if not j.get("success", False):
            raise PanelError(f"{self.title}: {str(j.get('msg') or 'ошибка')[:200]}")
        return j.get("obj")

    # --- клиенты ---------------------------------------------------------

    def clients(self, force: bool = False) -> List[Dict[str, Any]]:
        now = time.time()
        if force or self._clients is None or now - self._clients_at > self.CLIENTS_TTL:
            obj = self._req("GET", "clients/list") or []
            self._clients = sorted(obj, key=lambda c: str(c.get("email", "")).lower())
            self._clients_at = now
        return self._clients

    def invalidate(self) -> None:
        self._clients = None

    def client_by_id(self, cid: int) -> Optional[Dict[str, Any]]:
        for c in self.clients():
            if int(c.get("id", -1)) == cid:
                return c
        return None

    def client_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        for c in self.clients():
            if c.get("email") == email:
                return c
        return None

    def sub_links(self, sub_id: str) -> List[str]:
        obj = self._req("GET", "clients/subLinks/" + urllib.parse.quote(sub_id, safe=""))
        return [x for x in (obj or []) if isinstance(x, str)]

    def onlines(self) -> List[str]:
        return list(self._req("POST", "clients/onlines") or [])

    def last_online(self) -> Dict[str, int]:
        return dict(self._req("POST", "clients/lastOnline") or {})

    def client_ips(self) -> Dict[str, List[Tuple[str, int]]]:
        """Недавние IP клиентов, как их видит панель (таблица ограничения по IP): email → [(ip, unix)].
        Свежие сверху. Панель хранит их сама; бот только читает."""
        out: Dict[str, List[Tuple[str, int]]] = {}
        for row in self._req("GET", "server/clientIps") or []:
            ips = row.get("ips") or []
            if isinstance(ips, str):
                try:
                    ips = json.loads(ips)
                except ValueError:
                    ips = []
            items = []
            for x in ips:
                if isinstance(x, dict) and x.get("ip"):
                    ts = int(x.get("timestamp") or 0)
                    items.append((str(x["ip"]), ts // 1000 if ts > 10 ** 12 else ts))
                elif isinstance(x, str):
                    items.append((x, 0))
            if items and row.get("clientEmail"):
                out[str(row["clientEmail"])] = sorted(items, key=lambda t: -t[1])
        return out

    def set_enabled(self, email: str, enabled: bool) -> None:
        self._req("POST", "clients/bulkEnable" if enabled else "clients/bulkDisable", {"emails": [email]})
        self.invalidate()

    def add_days(self, email: str, days: int) -> Tuple[bool, str]:
        """Сдвинуть срок на days дней (bulkAdjust). Бессрочных клиентов панель пропускает."""
        obj = self._req("POST", "clients/bulkAdjust", {"emails": [email], "addDays": int(days)}) or {}
        self.invalidate()
        skipped = obj.get("skipped") or []
        if skipped:
            return False, str(skipped[0].get("reason", "пропущен"))
        return int(obj.get("adjusted", 0)) > 0, ""

    def inbounds(self) -> List[Dict[str, Any]]:
        """Краткий список inbound-ов (id, remark, port, protocol, enable)."""
        return list(self._req("GET", "inbounds/options") or [])

    def add_client(self, email: str, inbound_ids: List[int], expiry_ms: int = 0, vision: bool = False,
                   comment: str = "") -> None:
        """Создать клиента (clients/add). UUID, пароли, ключи AWG и subId панель генерирует сама.
        flow=vision панель применит только к TCP TLS/REALITY-подключениям."""
        client: Dict[str, Any] = {"email": email, "enable": True, "expiryTime": int(expiry_ms), "totalGB": 0,
                                  "limitIp": 0, "limitHwid": 0, "tgId": 0, "comment": comment}
        if vision:
            client["flow"] = "xtls-rprx-vision"
        self._req("POST", "clients/add", {"client": client, "inboundIds": [int(i) for i in inbound_ids]})
        self.invalidate()

    @staticmethod
    def _record_to_client(rec: Dict[str, Any]) -> Dict[str, Any]:
        """clients/get отдаёт запись таблицы (ClientRecord), а clients/update ждёт клиента (Client) — форматы
        расходятся (проверено 12.10 на 3.9: «cannot unmarshal number into Go struct field .id of type string»):
        id в записи — номер строки, а в клиенте — UUID (он в записи в поле uuid); allowedIPs — строка/список;
        createdAt/updatedAt — created_at/updated_at. Остальные поля одинаковые."""
        skip = ("inboundIds", "externalConfigIds", "traffic", "id", "uuid", "allowedIPs", "createdAt", "updatedAt")
        body = {k: v for k, v in rec.items() if k not in skip}
        if rec.get("uuid"):
            body["id"] = str(rec["uuid"])
        elif isinstance(rec.get("id"), str):
            body["id"] = rec["id"]  # уже формат клиента
        ips = rec.get("allowedIPs")
        if isinstance(ips, str):
            body["allowedIPs"] = [x.strip() for x in ips.split(",") if x.strip()]
        elif isinstance(ips, list):
            body["allowedIPs"] = ips
        for a, b in (("createdAt", "created_at"), ("updatedAt", "updated_at")):
            if a in rec and b not in body:
                body[b] = rec[a]
        return body

    def client_record(self, email: str) -> Tuple[Dict[str, Any], List[int]]:
        """Полная запись клиента (clients/get) и его inbound-ы. Ответ бывает в обёртке {client, inboundIds}
        и плоским — понимаем оба."""
        obj = self._req("GET", "clients/get/" + urllib.parse.quote(email, safe=""))
        wrapped = isinstance(obj, dict) and isinstance(obj.get("client"), dict)
        rec = obj["client"] if wrapped else obj
        if not isinstance(rec, dict) or rec.get("email") != email:
            raise PanelError(f"{self.title}: неожиданный ответ clients/get")
        ids = (obj if wrapped else rec).get("inboundIds") or []
        return rec, [int(i) for i in ids]

    def add_client_record(self, client: Dict[str, Any], inbound_ids: List[int]) -> None:
        """clients/add с готовыми полями клиента. Чего нет (UUID, пароли, subId, ключи AWG) — панель создаст."""
        self._req("POST", "clients/add", {"client": client, "inboundIds": [int(i) for i in inbound_ids]})
        self.invalidate()

    def set_expiry(self, email: str, expiry_ms: int) -> Dict[str, Any]:
        """Задать срок (0 — бессрочно). clients/update ЗАМЕНЯЕТ запись целиком, поэтому шлём полную запись
        из clients/get, поменяв только expiryTime; выключенного из-за истечения срока — включаем.
        Возвращает запись «до» — для сверки после."""
        q = urllib.parse.quote(email, safe="")
        try:
            rec, _ = self.client_record(email)
        except PanelError as e:
            raise PanelError(f"{e} — срок не меняю") from None
        body = self._record_to_client(rec)
        old = int(body.get("expiryTime") or 0)
        if not body.get("enable", True) and 0 < old <= int(time.time() * 1000):
            body["enable"] = True  # выключен панелью из-за истечения срока — новый срок его возвращает
        body["expiryTime"] = int(expiry_ms)
        self._req("POST", "clients/update/" + q, body)
        self.invalidate()
        return rec

    def get_db(self) -> bytes:
        """Бэкап базы панели (server/getDb) — двоичный файл, не JSON."""
        req = urllib.request.Request(self._api + "server/getDb", method="GET",
                                     headers={"Authorization": "Bearer " + self._token})
        try:
            with self._opener.open(req, timeout=60) as resp:
                data = resp.read()
        except urllib.error.HTTPError as e:
            raise PanelError(f"{self.title}: HTTP {e.code}") from None
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError) as e:
            raise PanelError(f"{self.title}: нет связи ({type(getattr(e, 'reason', e)).__name__})") from None
        if len(data) < 100 or data[:1] == b"{":
            raise PanelError(f"{self.title}: панель не отдала файл базы")
        return data

    def delete_client(self, email: str) -> None:
        """Удалить клиента со всех подключений (clients/del). При частичной ошибке запись остаётся —
        повторный вызов доделает остальное."""
        try:
            self._req("POST", "clients/del/" + urllib.parse.quote(email, safe=""))
        finally:
            self.invalidate()

    def restart_xray(self) -> None:
        self._req("POST", "server/restartXrayService")

    def reset_traffic(self, email: str) -> None:
        self._req("POST", "clients/resetTraffic/" + urllib.parse.quote(email, safe=""))
        self.invalidate()

    # --- подписка --------------------------------------------------------

    def settings(self) -> Dict[str, Any]:
        now = time.time()
        if self._settings is None or now - self._settings_at > self.SETTINGS_TTL:
            self._settings = dict(self._req("POST", "setting/all") or {})
            self._settings_at = now
        return self._settings

    def sub_url(self, sub_id: str) -> Optional[str]:
        if not sub_id:
            return None
        s = self.settings()
        if not s.get("subEnable", True):
            return None
        uri = str(s.get("subURI") or "").strip()
        if not uri:
            return None
        if not uri.endswith("/"):
            uri += "/"
        return uri + urllib.parse.quote(sub_id, safe="")

    def sub_lines(self, sub_id: str) -> List[str]:
        """Содержимое подписки так, как его видит клиентское приложение.

        Нужно для ссылок, которых нет в API (AmneziaWG `vpn://`)."""
        url = self.sub_url(sub_id)
        if not url:
            return []
        req = urllib.request.Request(url, headers={"User-Agent": "v2rayN/7.0", "Accept": "*/*"})
        try:
            with self._public.open(req, timeout=15) as resp:
                raw = resp.read()
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError):
            raise PanelError(f"{self.title}: сервер подписки недоступен") from None
        text = raw.decode("utf-8", "replace").strip()
        if "://" not in text:
            try:
                text = base64.b64decode(text + "=" * (-len(text) % 4)).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                return []
        return [ln.strip() for ln in text.splitlines() if "://" in ln]

    def user_links(self, client: Dict[str, Any]) -> List[str]:
        """Все ссылки клиента: из API + то, чего API не отдаёт (AWG)."""
        sub_id = str(client.get("subId") or "")
        links = self.sub_links(sub_id) if sub_id else []
        try:
            extra = [ln for ln in self.sub_lines(sub_id) if ln.startswith("vpn://") and ln not in links]
        except PanelError:
            extra = []
        return links + extra

    # --- сервер ----------------------------------------------------------

    def status(self) -> Dict[str, Any]:
        return dict(self._req("GET", "server/status") or {})

    def observatory(self) -> List[Dict[str, Any]]:
        """[{tag, alive, delay, ...}] — нужен блок metrics в шаблоне Xray."""
        return list(self._req("GET", "server/xrayObservatory") or [])

    def config_json(self) -> Dict[str, Any]:
        obj = self._req("GET", "server/getConfigJson")
        if isinstance(obj, str):
            try:
                obj = json.loads(obj)
            except ValueError:
                obj = {}
        return obj if isinstance(obj, dict) else {}

    def logs(self, count: int = 200, level: str = "info") -> List[str]:
        """Последние строки журнала панели (в нём нет паролей: только имя, IP, причина)."""
        req = urllib.request.Request(
            self._api + f"server/logs/{int(count)}",
            data=urllib.parse.urlencode({"level": level, "syslog": "false"}).encode("ascii"),
            method="POST",
            headers={"Authorization": "Bearer " + self._token,
                     "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"})
        try:
            with self._opener.open(req, timeout=15) as resp:
                j = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError, ValueError):
            raise PanelError(f"{self.title}: журнал недоступен") from None
        if not j.get("success", False):
            raise PanelError(f"{self.title}: журнал недоступен")
        return [str(x) for x in (j.get("obj") or [])]
