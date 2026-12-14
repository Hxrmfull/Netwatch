"""Read-only, credential-free projection of panel responses for Netwatch."""
import hashlib
import hmac
import ipaddress
import json
import re
from urllib.parse import urlsplit

from .config import PanelConfig
from .panel import Panel, PanelError


def object_value(value):
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return {}
    return value if isinstance(value, dict) else {}


def objects(value):
    return [item for item in value[:256] if isinstance(item, dict)] if isinstance(value, list) else []


def token(value):
    return value if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,24}", value) else ""


def integer(value):
    return value if type(value) is int and 0 <= value < 2**63 else None


def host(value):
    if isinstance(value, str):
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            if re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", value) and "." in value:
                return value.lower().rstrip(".")
    return ""


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


class PanelInventory:
    def __init__(self, url, credential, key, tls_name=""):
        parsed = urlsplit(url)
        try:
            local = parsed.hostname == "localhost" or ipaddress.ip_address(parsed.hostname).is_loopback
        except ValueError:
            local = False
        if not local or parsed.scheme not in {"https", "http"} or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("Netwatch panel URL must use a loopback host")
        if tls_name and (parsed.scheme != "https"
                         or not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?", tls_name)):
            raise ValueError("invalid Netwatch TLS hostname")
        self.key = key
        self.panel = Panel(PanelConfig("local", "Netwatch", url.rstrip("/") + "/", credential, tls_verify=True),
                           diagnostic=True, diagnostic_tls_name=tls_name)

    def label(self, value):
        if not isinstance(value, str) or not value:
            return ""
        return hmac.digest(self.key, value.encode("utf-8"), "sha256").hex()[:24]

    def stream(self, record):
        settings = object_value(record.get("streamSettings"))
        security = token(settings.get("security"))
        result = {"network": token(settings.get("network")), "security": security}
        if security in {"tls", "reality"}:
            values = object_value(settings.get(security + "Settings"))
            result["server_name"] = host(values.get("serverName"))
            for key in ("minVersion", "maxVersion", "fingerprint"):
                result[key] = token(values.get(key))
            result["allow_insecure"] = values.get("allowInsecure") is True
        return result

    def inbound(self, row):
        listen = row.get("listen")
        family = None
        if isinstance(listen, str) and listen:
            try:
                family = ipaddress.ip_address(listen).version
            except ValueError:
                pass
        return {"id": integer(row.get("id")), "tag": self.label(row.get("tag")),
                "profile": self.label(row.get("remark")), "enabled": row.get("enable") is not False,
                "protocol": token(row.get("protocol")), "port": integer(row.get("port")),
                "family": family, **self.stream(row)}

    def outbound(self, row):
        settings = object_value(row.get("settings"))
        servers = [settings] + objects(settings.get("vnext")) + objects(settings.get("servers"))
        return {"tag": self.label(row.get("tag")), "protocol": token(row.get("protocol")),
                "destinations": [{"host": host(server.get("address")), "port": integer(server.get("port"))}
                                 for server in servers if host(server.get("address"))],
                **self.stream(row)}

    def rule(self, row):
        tags = row.get("inboundTag")
        selectors = {key: row.get(key) for key in
                     ("domain", "ip", "port", "network", "protocol", "source", "sourcePort", "user", "attrs")}
        return {"inbounds": [self.label(tag) for tag in tags if isinstance(tag, str)][:256]
                if isinstance(tags, list) else [],
                "outbound": self.label(row.get("outboundTag")),
                "balancer": self.label(row.get("balancerTag")),
                "selectors": self.label(canonical(selectors))}

    def traffic(self, row, online):
        clients = row.get("clientStats")
        members = None
        if isinstance(clients, list):
            members = {client["email"] for client in clients
                       if isinstance(client, dict) and isinstance(client.get("email"), str)}
        return {"id": integer(row.get("id")), "up": integer(row.get("up")), "down": integer(row.get("down")),
                "attached_clients": len(members) if members is not None else None,
                "online_clients": len(members & online) if members is not None and online is not None else None}

    def collect(self):
        results = {}
        unavailable = []
        for field, route, expected in (
            ("profiles", "inbounds/list", list), ("xray_config", "server/getConfigJson", dict),
            ("status", "server/status", dict), ("observatory", "server/xrayObservatory", list),
        ):
            try:
                reply = self.panel._req("GET", route, timeout=3)
                if field == "xray_config" and isinstance(reply, str):
                    reply = json.loads(reply)
                if not isinstance(reply, expected):
                    raise ValueError("invalid response")
                if field == "xray_config" and (
                    not isinstance(reply.get("outbounds"), list) or not isinstance(reply.get("routing"), dict)
                ):
                    raise ValueError("invalid Xray config")
                results[field] = reply
            except (PanelError, ValueError, RecursionError):
                unavailable.append(field)
        stats = {"unavailable": unavailable}
        if "profiles" in results:
            online = None
            try:
                reply = self.panel._req("POST", "clients/onlines", timeout=3)
                if reply is not None and (not isinstance(reply, list) or not all(isinstance(item, str) for item in reply)):
                    raise ValueError("invalid online list")
                online = set(reply or [])
            except (PanelError, ValueError, RecursionError):
                unavailable.append("online_clients")
            stats["traffic"] = [self.traffic(row, online) for row in objects(results["profiles"])]
        if "observatory" in results:
            stats["observatory"] = [{"tag": self.label(row.get("tag")), "alive": row.get("alive") is True,
                                     "delay": integer(row.get("delay"))} for row in objects(results["observatory"])]
        status = results.get("status", {})
        xray = object_value(status.get("xray"))
        stats["xray"] = {"state": token(xray.get("state")), "version": version(xray.get("version"))}
        stats["panel_version"] = version(status.get("panelVersion"))
        if "profiles" not in results or "xray_config" not in results:
            return None, stats
        config = results["xray_config"]
        routing = config["routing"]
        inventory = {
            "profiles": sorted(map(self.inbound, objects(results["profiles"])), key=canonical),
            "outbounds": list(map(self.outbound, objects(config.get("outbounds")))),
            "domain_strategy": token(routing.get("domainStrategy")),
            "routes": list(map(self.rule, objects(routing.get("rules")))),
            "balancers": [{"tag": self.label(row.get("tag")),
                           "selectors": [self.label(value) for value in row.get("selector", [])[:256]]
                           if isinstance(row.get("selector"), list) else [],
                           "fallback": self.label(row.get("fallbackTag"))}
                          for row in objects(routing.get("balancers"))],
        }
        version_id = hashlib.sha256(canonical(inventory).encode("utf-8")).hexdigest()
        return (version_id, inventory), stats


def version(value):
    return value if isinstance(value, str) and re.fullmatch(r"v?\d+(?:\.\d+){1,3}", value) else ""
