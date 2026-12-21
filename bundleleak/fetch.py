"""Polite HTTP: GET only, the same files a browser downloads, inside a scope and a request budget.

Redirects are followed only while they stay in scope, bodies are size-capped (also after decompression),
every answer has a time limit, and the User-Agent says what is asking.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import threading
import time
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass, field
from email.message import Message
from urllib.parse import urlsplit

from . import __version__
from .surface import host_kind

USER_AGENT = f"bundle-leak/{__version__} (+https://github.com/njuj/bundle-leak; passive bundle audit)"
_TWO_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go"}


def site_of(host: str) -> str:
    """app.example.co.uk -> example.co.uk (good enough without the Public Suffix List). IPs stay as they are."""
    host = host.lower().rstrip(".")
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in _TWO_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _numeric_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """2130706433, 127.1, 0177.0.0.1, 0x7f.1: the shorthand forms the system resolver accepts for an IPv4."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    try:
        nums = [int(p, 16) if p[:2].lower() == "0x" else int(p, 8) if p[:1] == "0" and len(p) > 1 else int(p)
                for p in parts]
        *head, last = nums
        if any(not 0 <= n <= 255 for n in head) or not 0 <= last < 256 ** (5 - len(nums)):
            return None
        return ipaddress.IPv4Address(sum(n << 8 * (3 - i) for i, n in enumerate(head)) + last)
    except ValueError:
        return None


def _internal(host: str) -> bool:
    """Loopback, private, link-local, shared, unspecified (in any spelling), or a name only a local network has."""
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = _numeric_ipv4(host)
    return not ip.is_global if ip else host_kind(host) == "internal"


class Scope:
    def __init__(self, start_url: str, mode: str = "site"):
        self.mode = mode
        self.host = (urlsplit(start_url).hostname or "").lower()
        self.site = site_of(self.host)
        # a public site may not send the scan to loopback, private or link-local addresses (cloud metadata)
        self.internal_ok = _internal(self.host)

    def allows(self, url: str) -> bool:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            return False
        host = (parts.hostname or "").lower()
        if self.mode == "any":
            return bool(host) and (self.internal_ok or not _internal(host))
        if self.mode == "host":
            return host == self.host
        return host == self.site or host.endswith("." + self.site) or host == self.host


@dataclass
class Response:
    url: str                          # after redirects
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    truncated: bool = False
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and 200 <= self.status < 300

    def text(self) -> str:
        msg = Message()
        msg["content-type"] = self.headers.get("content-type", "")
        charset = msg.get_content_charset() or "utf-8"
        try:
            return self.body.decode(charset, "replace")
        except LookupError:
            return self.body.decode("utf-8", "replace")


class _OutOfScope(Exception):
    pass


class _Redirects(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def __init__(self, scope: Scope):
        self.scope = scope

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not self.scope.allows(newurl):
            raise _OutOfScope(newurl)
        fp.close()                      # urllib would read the body whole, at whatever size and speed it comes
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_cutoff = threading.local()             # this thread's request: its deadline, its timers, whether one fired


def _shut(state: dict, sock):
    state["fired"] = True
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


class _Cutoff:
    """A connection whose socket is shut down at the request's deadline. The socket timeout only bounds each
    read, so status line, headers or a redirect sent a byte at a time would otherwise never end."""

    def connect(self):
        super().connect()
        state = _cutoff.state
        timer = threading.Timer(max(0.0, state["at"] - time.monotonic()), _shut, (state, self.sock))
        timer.daemon = True
        timer.start()
        state["timers"].append(timer)


class _HTTP(_Cutoff, http.client.HTTPConnection):
    pass


class _HTTPS(_Cutoff, http.client.HTTPSConnection):
    pass


class _HTTPHandler(urllib.request.HTTPHandler):
    def do_open(self, http_class, req, **kwargs):
        return super().do_open(_HTTP, req, **kwargs)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def do_open(self, http_class, req, **kwargs):
        return super().do_open(_HTTPS, req, **kwargs)


class Fetcher:
    def __init__(self, scope: Scope, max_requests: int = 400, max_bytes: int = 25 * 1024 * 1024,
                 timeout: float = 15.0, headers: dict[str, str] | None = None, user_agent: str = USER_AGENT,
                 max_time: float | None = None):
        self.scope, self.max_requests, self.max_bytes, self.timeout = scope, max_requests, max_bytes, timeout
        self.deadline = None if max_time is None else time.monotonic() + max_time
        self.time_hit = False
        self.cut: list[str] = []                    # answers read only in part: the scan is incomplete
        self.headers = {"User-Agent": user_agent, "Accept-Encoding": "gzip, deflate", **(headers or {})}
        self.requests = 0
        self.budget_hit = False
        self._lock = threading.Lock()
        self._opener = urllib.request.build_opener(_Redirects(scope), _HTTPHandler, _HTTPSHandler)

    def get(self, url: str) -> Response | None:
        """None when out of scope or out of budget; otherwise a Response (maybe an error one)."""
        if not self.scope.allows(url):
            return None
        with self._lock:
            if self.deadline is not None and time.monotonic() >= self.deadline:
                self.time_hit = True
                return None
            if self.requests >= self.max_requests:
                self.budget_hit = True
                return None
            self.requests += 1
        limit = 4 * self.timeout
        deadline = time.monotonic() + limit
        if self.deadline is not None and self.deadline < deadline:
            deadline, limit = self.deadline, None

        def late() -> Response:
            if limit is None:
                self.time_hit = True
            else:
                self.cut.append(f"{url}: no complete answer within {limit:g} s")
            return Response(url, 0, error="no complete answer " +
                            (f"within {limit:g} s" if limit else "before the scan's time limit"))

        state = _cutoff.state = {"at": deadline, "timers": [], "fired": False}

        def over() -> bool:
            return state["fired"] or time.monotonic() >= deadline

        req = urllib.request.Request(url, headers=self.headers, method="GET")
        try:
            with self._opener.open(req, timeout=self.timeout) as r:
                parts, size = [], 0
                while size <= self.max_bytes and not over():
                    part = r.read1(min(65536, self.max_bytes + 1 - size))
                    if not part:
                        break
                    parts.append(part)
                    size += len(part)
                if over():
                    return late()
                raw = b"".join(parts)
                headers = {k.lower(): v for k, v in r.headers.items()}
                status, final = r.status, r.geturl()
        except _OutOfScope as e:
            return Response(url, 0, error=f"redirects out of scope to {e}")
        except urllib.error.HTTPError as e:
            return Response(url, e.code, error=f"HTTP {e.code}")
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as e:
            if over():
                return late()
            reason = getattr(e, "reason", e)
            return Response(url, 0, error=str(reason)[:200] or type(e).__name__)
        finally:
            for timer in state["timers"]:
                timer.cancel()
        truncated = len(raw) > self.max_bytes
        body = raw[:self.max_bytes]
        encoding = headers.get("content-encoding", "").lower()
        if encoding in ("gzip", "x-gzip", "deflate"):
            # "deflate" should be zlib-wrapped, but plenty of servers send raw deflate: try both
            for wbits in ((16 + zlib.MAX_WBITS,) if "gzip" in encoding else (zlib.MAX_WBITS, -zlib.MAX_WBITS)):
                try:
                    d = zlib.decompressobj(wbits)
                    inflated = d.decompress(body, self.max_bytes)   # capped: a decompression bomb stops here
                    truncated = truncated or bool(d.unconsumed_tail)
                    body = inflated
                    break
                except zlib.error as e:
                    error = f"bad {encoding} body: {e}"
            else:
                return Response(final, status, headers, error=error)
        if truncated:
            self.cut.append(f"{final}: only the first {self.max_bytes / 1048576:g} MB read")
        return Response(final, status, headers, body, truncated)
