import http.client
import json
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
DROP_FROM_CLIENT = HOP_BY_HOP | {"authorization", "host", "cookie", "accept-encoding", "content-length"}
DROP_FROM_UPSTREAM = HOP_BY_HOP | {"content-length", "server", "date"}
REDACTED = b"[REDACTED]"


def scrub(data: bytes, secrets: list[bytes]) -> bytes:
    for s in secrets:
        data = data.replace(s, REDACTED)
    return data


class Redactor:
    """Streaming scrub: holds back len(longest secret) - 1 bytes so a key split across chunks is still caught."""

    def __init__(self, secrets: list[bytes]):
        self.secrets = secrets
        self.keep = max(map(len, secrets)) - 1
        self.tail = b""

    def feed(self, chunk: bytes) -> bytes:
        buf = scrub(self.tail + chunk, self.secrets)
        self.tail = buf[-self.keep :]
        return buf[: -self.keep]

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
    ):
        super().__init__((host, port), Handler)
        self.grants = grants
        self.key = key
        self.secrets = [g.secret.encode() for g in grants.values()]
        self.upstream_timeout = upstream_timeout
        self.max_body = max_body
        self._audit = audit or sys.stderr
        self._used: dict[str, list] = {}
        self._lock = threading.Lock()

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"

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

    def log(self, record: dict) -> None:
        line = scrub(json.dumps(record).encode(), self.secrets).decode()
        with self._lock:
            self._audit.write(line + "\n")
            self._audit.flush()


class Handler(BaseHTTPRequestHandler):
    server: Broker
    server_version = "keybroker"
    sys_version = ""
    timeout = 60

    def do_GET(self):
        if self.path == "/healthz":
            return self._reply(200, {"ok": True})
        started = time.monotonic()
        record = {"ts": round(time.time(), 3), "method": self.command, "path": self.path}
        try:
            self._proxy(record)
        except Denied as d:
            record.update(status=d.status, denied=d.reason)
            self._reply(d.status, {"error": d.reason})
        record["ms"] = round((time.monotonic() - started) * 1000)
        self.server.log(record)

    do_POST = do_PUT = do_PATCH = do_DELETE = do_GET

    def log_message(self, format, *args):
        pass  # the broker writes its own audit log

    def _reply(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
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
        if claims["grant"] != name:
            raise Denied(403, "token not valid for this grant")

        path = grant.check(self.command, "/" + rest)
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            raise Denied(411, "chunked request bodies are not supported")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise Denied(400, "bad Content-Length")
        if length > self.server.max_body:
            raise Denied(413, "request body too large")
        self.server.spend(claims)
        body = self.rfile.read(length) if length else None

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
                raise Denied(502, "upstream unavailable")
            self._relay(resp, record)
        finally:
            conn.close()

    def _relay(self, resp: http.client.HTTPResponse, record: dict) -> None:
        secrets = self.server.secrets
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            if k.lower() not in DROP_FROM_UPSTREAM:
                self.send_header(k, scrub(v.encode("latin-1"), secrets).decode("latin-1"))
        self.send_header("Connection", "close")
        self.end_headers()
        record["status"] = resp.status

        redactor, sent = Redactor(secrets), 0
        try:
            while chunk := resp.read1(65536):
                sent += len(chunk)
                if sent > self.server.max_body:
                    record["truncated"] = True
                    break
                self.wfile.write(redactor.feed(chunk))
                self.wfile.flush()
            self.wfile.write(redactor.flush())
        except (OSError, http.client.HTTPException):
            record["error"] = "stream interrupted"
        record["bytes"] = sent
