"""Functional WEB proxy monitoring using an authorized profile."""

import base64
import hmac
import re
import socket
import ssl
import struct
import time
import urllib.error
import urllib.request

from . import mtproto


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def frame(kind, stream=0, payload=b""):
    return bytes([kind]) + stream.to_bytes(3, "big") + struct.pack(">I", len(payload)) + payload


def frames(batch):
    while batch:
        if len(batch) < 8:
            raise ValueError("truncated relay frame")
        kind = batch[0]
        stream = int.from_bytes(batch[1:4], "big")
        size = int.from_bytes(batch[4:8], "big")
        if size > len(batch) - 8:
            raise ValueError("truncated relay payload")
        yield kind, stream, batch[8:8 + size]
        batch = batch[8 + size:]


def validate(credentials):
    host = credentials["host"]
    path = credentials["path"]
    secret = credentials["secret"]
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]", host):
        raise ValueError("invalid proxy hostname")
    if len(path) > 128 or (path and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*(/[A-Za-z0-9][A-Za-z0-9_-]*)*", path)):
        raise ValueError("invalid relay base path")
    if not re.fullmatch(r"[a-fA-F0-9]{32}", secret):
        raise ValueError("expected a 16-byte WEB proxy profile secret")


def probe(credentials, *, timeout=4):
    started = time.monotonic()
    stage = "configuration"
    session = None
    try:
        validate(credentials)
        if not mtproto.AVAILABLE:
            return {"ok": False, "stage": stage, "error": "dependency_missing", "latency_ms": 0}
        host, path, secret = (credentials[key] for key in ("host", "path", "secret"))
        origin = "https://" + host
        prefix = origin + ("/" + path if path else "") + "/"
        context = f"tdesktop-web-proxy-bridge-v2\n{host}\n{path}" if path else f"tdesktop-web-proxy-bridge-v1\n{host}"
        cap = base64.urlsafe_b64encode(hmac.digest(bytes.fromhex(secret), context.encode(), "sha256")).decode().rstrip("=")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

        def request(route, *, method="POST", token=None, data=None, headers=None, limit=65536):
            fields = {"Origin": origin}
            if token:
                fields["Authorization"] = "Bearer " + token
            if data is not None:
                fields["Content-Type"] = "application/octet-stream"
            req = urllib.request.Request(prefix + route, data=data, headers={**fields, **(headers or {})}, method=method)
            with opener.open(req, timeout=timeout) as response:
                payload = response.read(limit + 1)
                if len(payload) > limit:
                    raise ValueError("oversized response")
                return response.status, response.headers, payload

        stage = "bridge"
        _, _, page = request("?bridge=" + cap, method="GET", limit=262144)
        bootstrap = re.search(rb'\bbootstrap="([A-Za-z0-9_-]{43})"', page)
        if bootstrap is None:
            raise ValueError("missing bootstrap")
        stage = "session"
        status, headers, welcome = request("api/v1/session", token=bootstrap[1].decode(),
                                           data=frame(0x10, payload=b"\x01"))
        session = headers.get("X-Session-Token")
        mode = headers.get("X-Carrier-Mode", "https")
        if status != 200 or welcome != frame(0x11) or not session or mode not in {"https", "https-lanes"}:
            raise ValueError("invalid or unsupported session")
        lane = {"X-Lane-ID": "1"} if mode == "https-lanes" else {}
        stage = "relay_stream"
        packet, decoder = mtproto.probe_packet(secret, 2)
        status, _, _ = request("api/v1/up", token=session, data=frame(1, 1) + frame(2, 1, packet),
                               headers={"X-Up-Seq": "1", **lane})
        if status != 204:
            raise ValueError("stream upload rejected")
        cursor = "0"
        stage = "telegram"
        plain = b""
        for _ in range(3):
            status, headers, data = request("api/v1/down", token=session,
                                            headers={"X-Down-Cursor": cursor, **lane})
            cursor = headers.get("X-Down-Cursor", cursor)
            for kind, stream, payload in frames(data):
                if kind == 2 and stream == 1:
                    plain += decoder.update(payload)
            if mtproto.is_pq_reply(plain):
                return {"ok": True, "stage": "telegram", "error": "", "latency_ms": round((time.monotonic() - started) * 1000)}
            if status != 200:
                break
        raise ValueError("Telegram did not reply")
    except urllib.error.HTTPError as error:
        label = f"http_{error.code}"
        error.close()
    except urllib.error.URLError as error:
        reason = error.reason
        label = ("dns" if isinstance(reason, socket.gaierror) else "tls" if isinstance(reason, ssl.SSLError)
                 else "timeout" if isinstance(reason, TimeoutError) else "connection")
    except TimeoutError:
        label = "timeout"
    except (ValueError, KeyError, TypeError, OSError):
        label = "invalid_response"
    finally:
        if session:
            try:
                request("api/v1/session", method="DELETE", token=session)
            except (OSError, ValueError):
                pass
    return {"ok": False, "stage": stage, "error": label, "latency_ms": round((time.monotonic() - started) * 1000)}
