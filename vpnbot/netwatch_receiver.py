"""Receive reports from registered Netwatch nodes on the local reverse proxy."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import hmac
import json
import logging
import math
from pathlib import Path
import threading
import time

from .netwatch_history import REPORT_LIMIT, SCHEMA, publish, read_report
from .netwatch_view import report_text
from .netwatch_wire import NODE, UPLOAD_TOKEN


log = logging.getLogger(__name__)


def node_report(directory, key):
    return Path(directory) / (key + ".json")


class ReportReceiver:
    def __init__(self, address, tokens, directory, clock=time.time):
        self.address = address
        self.tokens = tokens
        self.directory = Path(directory)
        self.clock = clock

    def authorized(self, key, authorization):
        token = self.tokens.get(key)
        supplied = (authorization or "").removeprefix("Bearer ")
        return (bool(token) and (authorization or "").startswith("Bearer ")
                and bool(UPLOAD_TOKEN.fullmatch(supplied)) and hmac.compare_digest(token, supplied))

    def accept(self, key, raw):
        if key not in self.tokens or not NODE.fullmatch(key):
            return 404
        if len(raw) > REPORT_LIMIT:
            return 413
        now = self.clock()
        try:
            value = json.loads(raw)
            if not isinstance(value, dict) or type(value.get("schema")) is not int or value["schema"] != SCHEMA:
                return 400
            stamp = value.get("ts")
            if (value.get("source") != key or type(stamp) not in (int, float)
                    or not math.isfinite(stamp) or not now - 900 <= stamp <= now + 60):
                return 400
            # Reject shapes the admin report renderer cannot interpret.
            report_text(value, now)
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError, OSError):
            return 400
        path = node_report(self.directory, key)
        previous = read_report(path)
        if previous and stamp <= previous["ts"]:
            return 204
        publish(path, value)
        return 204

    def start(self):
        receiver = self
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)

        class Handler(BaseHTTPRequestHandler):
            def setup(self):
                self.request.settimeout(4)
                super().setup()

            def do_POST(self):
                key = self.path.removeprefix("/netwatch-reports/")
                status = 404
                if key != self.path and receiver.authorized(key, self.headers.get("Authorization", "")):
                    try:
                        length = int(self.headers.get("Content-Length", "0"))
                        if self.headers.get("Transfer-Encoding") or length <= 0:
                            status = 400
                        elif length > REPORT_LIMIT:
                            status = 413
                        else:
                            raw = self.rfile.read(length)
                            status = receiver.accept(key, raw) if len(raw) == length else 400
                    except (ValueError, TimeoutError):
                        status = 400
                    except OSError:
                        log.warning("cannot receive Netwatch report")
                        status = 503
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, fmt, *args):
                return

        server = HTTPServer(self.address, Handler)
        threading.Thread(target=server.serve_forever, name="netwatch-receiver", daemon=True).start()
        return server


def start_receiver(cfg):
    if not cfg.netwatch_tokens:
        return None
    return ReportReceiver(("127.0.0.1", cfg.netwatch_port), cfg.netwatch_tokens,
                          cfg.netwatch_directory).start()
