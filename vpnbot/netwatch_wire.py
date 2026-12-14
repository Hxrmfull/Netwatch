"""Transport shared by the Netwatch uploader and the VPNBot receiver."""

import ipaddress
import re
import urllib.error
import urllib.request
from urllib.parse import urlsplit


NODE = re.compile(r"[a-z][a-z0-9-]{0,15}\Z")
UPLOAD_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")


def is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def private_url(value, *, loopback_only=False):
    """Validate a URL used to send a secret to a configured service."""
    parsed = urlsplit(value)
    if (not parsed.hostname or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment or any(c in value for c in '\\"')
            or any(not 33 <= ord(c) <= 126 for c in value)):
        raise ValueError("invalid service URL")
    port = parsed.port
    if port == 0:
        raise ValueError("invalid service port")
    local = is_loopback(parsed.hostname)
    if loopback_only and not local:
        raise ValueError("endpoint must be on loopback")
    if parsed.scheme != "https" and not (parsed.scheme == "http" and local):
        raise ValueError("use HTTPS, or HTTP on loopback")
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def send_report(urls, token, body):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    results = []
    for url in urls:
        request = urllib.request.Request(url, data=body, method="POST", headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
        })
        try:
            with opener.open(request, timeout=6) as response:
                results.append(response.status)
        except urllib.error.HTTPError as error:
            error.close()
            results.append(error.code)
        except (OSError, ValueError):
            results.append(0)
    return results
