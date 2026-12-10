import http.client
import json
import os
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import tokens
from .policy import Denied, Grant

HOP_BY_HOP = frozenset(
    {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"}
)
DROP_FROM_CLIENT = HOP_BY_HOP | {
    "authorization", "host", "cookie", "accept-encoding", "content-length", "range", "if-range",
    "x-http-method-override", "x-http-method", "x-method-override",
}  # fmt: skip
DROP_FROM_UPSTREAM = HOP_BY_HOP | {"content-length", "server", "date"}
REDACTED = b"[REDACTED]"
WHOAMI = "/.keybroker/whoami"


def scrub(data: bytes, secrets: list[bytes]) -> bytes:
    for s in secrets:  # longest first, so a key that contains another is not half-redacted
        data = data.replace(s, REDACTED)
    return data


class Redactor:
    """Streaming scrub. Holds back only a tail that could be the start of a key split across chunks."""

    def __init__(self, secrets: list[bytes]):
        self.secrets = secrets
        self.tail = b""

    def feed(self, chunk: bytes) -> bytes:
        buf = scrub(self.tail + chunk, self.secrets)
        hold = next(
            (k for k in range(min(len(buf), max(map(len, self.secrets)) - 1), 0, -1)
             if any(s.startswith(buf[-k:]) for s in self.secrets)),
            0,
        )  # fmt: skip
        self.tail = buf[len(buf) - hold :]
        return buf[: len(buf) - hold]

    def flush(self) -> bytes:
        out, self.tail = scrub(self.tail, self.secrets), b""
        return out


class Broker(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        grants: dict[str, Grant],
        key: bytes,
        host: str = "127.0.0.1",
        port: int = 8787,
        audit=None,
        upstream_timeout: float = 300,
        max_body: int = 50 * 1024 * 1024,
        max_connections: int = 64,
        revoked: str | None = None,
    ):
        super().__init__((host, port), Handler)
        self.grants = grants
        self.key = key
        self.secrets = sorted((g.secret.encode() for g in grants.values()), key=len, reverse=True)
        self.upstream_timeout = upstream_timeout
        self.max_body = max_body
        bound = self.server_address[1]
        # Host header allowlist: blocks DNS-rebinding pages from reaching the broker through a browser.
        self.allowed_hosts = {f"127.0.0.1:{bound}", f"localhost:{bound}", f"{host}:{bound}"}
        self._audit = audit or sys.stderr
        self._used: dict[str, list] = {}
        self.revoked_file = revoked
        self._revoked: tuple = (None, set())
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(max_connections)

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def remaining(self, claims: dict) -> int | None:
        cap = claims.get("max")
        with self._lock:
            return None if cap is None else cap - self._used.get(claims["jti"], [0])[0]

    def spend(self, claims: dict) -> None:
        cap = claims.get("max")
        if cap is None:
            return
        with self._lock:
            entry = self._used.setdefault(claims["jti"], [0, claims["exp"]])
            if entry[0] >= cap:
                raise Denied(429, "request budget used up")
            entry[0] += 1
            if len(self._used) > 10_000:
                now = time.time()
                self._used = {j: e for j, e in self._used.items() if e[1] >= now}

    def is_revoked(self, jti: str) -> bool:
        if not self.revoked_file:
            return False
        with self._lock:
            try:
                st = os.stat(self.revoked_file)
            except FileNotFoundError:
                return False
            stamp = (st.st_ino, st.st_mtime_ns, st.st_size)  # append-only, so size alone catches every change
            if stamp != self._revoked[0]:
                with open(self.revoked_file) as f:
                    self._revoked = stamp, {line.split()[0] for line in f if line.strip()}
            return jti in self._revoked[1]

    def log(self, record: dict) -> None:
        line = scrub(json.dumps(record).encode(), self.secrets).decode()
        with self._lock:
            self._audit.write(line + "\n")
            self._audit.flush()


class Handler(BaseHTTPRequestHandler):
    server: Broker
    server_version = "keybroker"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 60

    def do_GET(self):
        self.close_connection = True
        self.started_reply = False
        if self.headers.get("Host", "") not in self.server.allowed_hosts:
            return self._reply(421, {"error": "unexpected Host header"})
        if self.path == "/healthz":
            return self._reply(200, {"ok": True})
        started = time.monotonic()
        record = {"ts": round(time.time(), 3), "method": self.command, "path": self.path}
        try:
            self._proxy(record)
        except Denied as d:
            record.update(status=d.status, denied=d.reason)
            self._reply(d.status, {"error": d.reason})
        except Exception as e:  # never lose the audit record; the message may hold secrets, so log only the type
            record.update(status=502, error=type(e).__name__)
            if not self.started_reply:
                self._reply(502, {"error": "internal error"})
        finally:
            record["ms"] = round((time.monotonic() - started) * 1000)
            self.server.log(record)

    do_POST = do_PUT = do_PATCH = do_DELETE = do_GET

    def log_message(self, format, *args):
        pass  # the broker writes its own audit log

    def _reply(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.started_reply = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if 400 <= status < 500:
            self.send_header("x-should-retry", "false")  # SDKs (Anthropic, OpenAI) honour it; a denial won't change on retry
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _proxy(self, record: dict) -> None:
        name, _, rest = self.path[1:].partition("/")
        grant = self.server.grants.get(name)
        if grant is None:
            raise Denied(404, "unknown grant")
        record["grant"] = name

        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            raise Denied(401, "missing broker token")
        claims = tokens.verify(self.server.key, auth[len("Bearer ") :])
        record["jti"] = claims["jti"]
        if self.server.is_revoked(claims["jti"]):
            raise Denied(401, "token revoked")
        if claims["grant"] != name:
            raise Denied(403, "token not valid for this grant")
        if "iat" not in claims or claims["exp"] - claims["iat"] > grant.max_ttl:
            raise Denied(401, "token lifetime exceeds the grant's max_ttl")

        if "/" + rest == WHOAMI and self.command == "GET":
            record["status"] = 200
            return self._reply(200, {"grant": name, "exp": claims["exp"], "remaining": self.server.remaining(claims)})

        path = grant.check(self.command, "/" + rest)
        if self.headers.get("Transfer-Encoding"):
            raise Denied(411, "chunked request bodies are not supported")
        raw_length = self.headers.get("Content-Length") or "0"
        if not (raw_length.isascii() and raw_length.isdigit()):
            raise Denied(400, "bad Content-Length")
        length = int(raw_length)
        if length > self.server.max_body:
            raise Denied(413, "request body too large")
        self.server.spend(claims)
        body = self.rfile.read(length) if length else None
        if length and len(body) != length:
            raise Denied(400, "request body shorter than Content-Length")

        drop = DROP_FROM_CLIENT | {grant.header.lower()}
        headers = {k: v for k, v in self.headers.items() if k.lower() not in drop}
        headers[grant.header] = grant.auth_value
        headers["Accept-Encoding"] = "identity"
        self._forward(grant, path, headers, body, record)

    def _forward(self, grant: Grant, path: str, headers: dict, body: bytes | None, record: dict) -> None:
        # http.client never follows redirects, so the key only ever goes to grant.upstream.
        up = urllib.parse.urlsplit(grant.upstream)
        conn_cls = http.client.HTTPSConnection if up.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(up.hostname, up.port, timeout=self.server.upstream_timeout)
        try:
            try:
                conn.request(self.command, up.path + path, body=body, headers=headers)
                resp = conn.getresponse()
            except (OSError, http.client.HTTPException, ValueError):
                raise Denied(502, "upstream unavailable") from None
            if resp.getheader("Content-Encoding", "identity").lower() != "identity":
                raise Denied(502, "upstream sent a compressed response; refusing because redaction cannot see it")
            self._relay(resp, record)
        finally:
            conn.close()

    def _relay(self, resp: http.client.HTTPResponse, record: dict) -> None:
        secrets = self.server.secrets
        self.started_reply = True
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            if k.lower() not in DROP_FROM_UPSTREAM:
                self.send_header(k, scrub(v.encode("latin-1"), secrets).decode("latin-1"))
        has_body = resp.status >= 200 and resp.status not in (204, 304)
        if has_body:
            self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Connection", "close")
        self.end_headers()
        record["status"] = resp.status
        if not has_body:
            return

        redactor, sent = Redactor(secrets), 0
        try:
            while chunk := resp.read1(65536):
                sent += len(chunk)
                if sent > self.server.max_body:
                    record["error"] = "response too large, cut off"
                    return  # no terminating chunk: the client sees an incomplete response, not a short 200
                self._chunk(redactor.feed(chunk))
            if resp.length:  # read1 returns b"" when the upstream hangs up early, so check what is still owed
                record["error"] = "upstream closed early"
                return
            self._chunk(redactor.flush())
            self.wfile.write(b"0\r\n\r\n")
        except (OSError, http.client.HTTPException):
            record["error"] = "stream interrupted"
        finally:
            record["bytes"] = sent

    def _chunk(self, data: bytes) -> None:
        if data:
            self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
            self.wfile.flush()
