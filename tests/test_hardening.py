"""Findings from the security review, and the v0.2 features (max_ttl, whoami, Host check, launcher)."""

import gzip
import http.client
import io
import json
import re
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from demo import SECRET, start_fake, url
from keybroker import tokens
from keybroker.policy import Grant, clean_path
from keybroker.proxy import Broker, Redactor, scrub

KEY = b"k" * 32


def start(broker):
    threading.Thread(target=broker.serve_forever, args=(0.05,), daemon=True).start()
    return broker


@pytest.fixture
def env():
    api = start_fake()
    grants = {"notes": Grant("notes", url(api), SECRET, methods=("GET", "POST"), paths=("/notes/*",), max_ttl=600)}
    broker = start(Broker(grants, KEY, port=0, audit=io.StringIO()))
    yield SimpleNamespace(api=api, broker=broker, port=broker.server_address[1])
    for server in (broker, api):
        server.shutdown()
        server.server_close()


def raw(port, request: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(request)
        s.shutdown(socket.SHUT_WR)
        out = b""
        while data := s.recv(65536):
            out += data
    return out


def bearer(ttl=60, grant="notes", **kw):
    return f"Authorization: Bearer {tokens.issue(KEY, grant, ttl, **kw)}\r\n".encode()


def request(port, path, *, method="GET", token=None, headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, body=body, headers={"Authorization": f"Bearer {token or tokens.issue(KEY, 'notes', 60)}", **(headers or {})})
    resp = conn.getresponse()
    return resp.status, resp.read()


# --- request framing ---------------------------------------------------------


@pytest.mark.parametrize("length", [b"-1", b"1_0", b" +5", b"abc"])
def test_odd_content_length_is_refused(env, length):
    out = raw(env.port, b"POST /notes/notes/x HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n%sContent-Length: %s\r\n\r\nhello" % (env.port, bearer(), length))
    assert out.startswith(b"HTTP/1.1 400")
    assert env.api.hits == []


def test_short_body_is_not_forwarded(env):
    out = raw(env.port, b"POST /notes/notes/x HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n%sContent-Length: 10\r\n\r\nab" % (env.port, bearer()))
    assert out.startswith(b"HTTP/1.1 400")
    assert env.api.hits == []


# --- path and method policy ----------------------------------------------------


@pytest.mark.parametrize("path", ["/notes/..;/admin", "/notes/.%2e;/admin", "/notes/%C0%AE%C0%AE/admin", "/notes/...", "/notes/a;b"])
def test_more_path_tricks(env, path):
    status, _ = request(env.port, "/notes" + path)
    assert status == 400
    assert env.api.hits == []


def test_forwarded_path_is_the_checked_path():
    assert clean_path("/notes/a%20b/c%2Bd?q=1%202")[1] == "/notes/a%20b/c+d?q=1%202"


@pytest.mark.parametrize("query", ["_method=DELETE", "X-HTTP-Method-Override=DELETE"])
def test_method_override_query_is_refused(env, query):
    assert request(env.port, f"/notes/notes/1?{query}", method="POST", body=b"{}")[0] == 400


def test_method_override_and_range_headers_are_dropped(env):
    request(env.port, "/notes/notes/1", method="POST", body=b"{}", headers={"X-HTTP-Method-Override": "DELETE", "Range": "bytes=0-3"})
    sent = {k.lower() for k in env.api.hits[-1]["headers"]}
    assert not sent & {"x-http-method-override", "range"}


# --- tokens and grants -----------------------------------------------------------


def test_token_longer_than_max_ttl_is_refused_even_if_signed(env):
    assert request(env.port, "/notes/notes/1", token=tokens.issue(KEY, "notes", 601))[0] == 401
    assert request(env.port, "/notes/notes/1", token=tokens.issue(KEY, "notes", 600))[0] == 200


def test_token_issued_in_the_future_cannot_stretch_max_ttl(env):
    year_ahead = tokens.issue(KEY, "notes", 600, now=time.time() + 365 * 24 * 3600)
    assert request(env.port, "/notes/notes/1", token=year_ahead)[0] == 401


def test_token_without_iat_is_refused(env):
    body = tokens._b64(json.dumps({"jti": "x", "grant": "notes", "exp": int(time.time()) + 60}).encode())
    assert request(env.port, "/notes/notes/1", token=f"kb1.{body}.{tokens._sign(KEY, body)}")[0] == 401


def test_bad_issue_values():
    with pytest.raises(ValueError):
        tokens.issue(KEY, "notes", 60, max_requests=0)
    with pytest.raises(ValueError):
        tokens.issue(KEY, "notes", 0)


@pytest.mark.parametrize("template", ["Bearer {0}", "Bearer {other}", "Bearer", "{secret"])
def test_bad_templates_fail_at_load(template):
    with pytest.raises(ValueError):
        Grant("g", "https://api.example.com", "long-enough-1", template=template)


def test_whoami_needs_a_token_and_shows_only_its_own_grant(env):
    conn = http.client.HTTPConnection("127.0.0.1", env.port, timeout=10)
    conn.request("GET", "/notes/.keybroker/whoami")
    assert conn.getresponse().status == 401
    token = tokens.issue(KEY, "notes", 60, max_requests=5)
    request(env.port, "/notes/notes/1", token=token)
    status, body = request(env.port, "/notes/.keybroker/whoami", token=token)
    assert status == 200
    assert json.loads(body) | {"exp": 0} == {"grant": "notes", "exp": 0, "remaining": 4}
    assert len(env.api.hits) == 1


# --- server ------------------------------------------------------------------------


@pytest.mark.parametrize("host", [b"evil.example", b"evil.example:8787", b"127.0.0.1"])
def test_unexpected_host_header_is_refused(env, host):
    out = raw(env.port, b"GET /healthz HTTP/1.1\r\nHost: %s\r\n\r\n" % host)
    assert out.startswith(b"HTTP/1.1 421")


def test_connection_limit(env):
    broker = start(Broker(env.broker.grants, KEY, port=0, audit=io.StringIO(), max_connections=1))
    port = broker.server_address[1]
    try:
        hog = socket.create_connection(("127.0.0.1", port))
        time.sleep(0.2)
        with pytest.raises((ConnectionError, http.client.HTTPException, OSError)):
            request(port, "/notes/notes/1")
        hog.close()
        time.sleep(0.2)
        assert request(port, "/notes/notes/1")[0] == 200
    finally:
        broker.shutdown()
        broker.server_close()


def test_internal_error_still_writes_an_audit_record(env):
    audit = io.StringIO()
    grant = Grant("notes", url(env.api), SECRET, paths=("/notes/*",))
    broker = start(Broker({"notes": grant}, KEY, port=0, audit=audit))
    broker.grants["notes"] = SimpleNamespace(**{**grant.__dict__, "check": None})  # force a TypeError mid-request
    try:
        status, body = request(broker.server_address[1], "/notes/notes/1")
        assert status == 502
        time.sleep(0.1)
        record = json.loads(audit.getvalue().splitlines()[-1])
        assert record["error"] == "TypeError"
        assert SECRET not in audit.getvalue() and SECRET.encode() not in body
    finally:
        broker.shutdown()
        broker.server_close()


# --- responses -----------------------------------------------------------------------


class Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    mode = "gzip"

    def do_GET(self):
        if self.server.mode == "gzip":
            body = gzip.compress(SECRET.encode())
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:  # promise 1000 bytes, send 10, then hang up
            self.send_response(200)
            self.send_header("Content-Length", "1000")
            self.end_headers()
            self.wfile.write(b"x" * 10)
            self.wfile.flush()
            self.close_connection = True

    def log_message(self, format, *args):
        pass


@pytest.mark.parametrize("mode", ["gzip", "cut"])
def test_bad_upstream_responses(mode):
    up = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    up.mode = mode
    start(up)
    broker = start(Broker({"u": Grant("u", url(up), SECRET)}, KEY, port=0, audit=io.StringIO()))
    try:
        conn = http.client.HTTPConnection("127.0.0.1", broker.server_address[1], timeout=10)
        conn.request("GET", "/u/x", headers={"Authorization": f"Bearer {tokens.issue(KEY, 'u', 60)}"})
        resp = conn.getresponse()
        if mode == "gzip":
            assert resp.status == 502
            assert SECRET.encode() not in resp.read()
        else:
            with pytest.raises(http.client.IncompleteRead):
                resp.read()  # the client can tell the stream broke
    finally:
        for server in (broker, up):
            server.shutdown()
            server.server_close()


def test_longest_secret_is_redacted_first():
    assert scrub(b"key=abcdefgh12345", sorted([b"abcdefgh", b"abcdefgh12345"], key=len, reverse=True)) == b"key=[REDACTED]"


def test_redactor_holds_back_nothing_when_no_key_could_be_starting():
    r = Redactor([SECRET.encode()])
    assert r.feed(b"data: hello\n\n") == b"data: hello\n\n"
    assert r.feed(b"partial sk-li") == b"partial "
    assert r.feed(b"ve-demo-7c1f9e2a4b8d done") + r.flush() == b"[REDACTED] done"


# --- CLI -------------------------------------------------------------------------------


def run_cli(*args, env_extra=None):
    import os

    env = {**os.environ, "KEYBROKER_SIGNING_KEY": "s" * 40, **(env_extra or {})}
    return subprocess.run([sys.executable, "-m", "keybroker", *args], capture_output=True, text=True, env=env)


def grants_file(tmp_path):
    cfg = tmp_path / "grants.toml"
    cfg.write_text(
        '[grants.anthropic]\nupstream = "https://api.anthropic.com"\nsecret_env = "NOT_NEEDED_FOR_ISSUE"\nmax_ttl = 3600\n'
        'env = { ANTHROPIC_BASE_URL = "{url}", ANTHROPIC_AUTH_TOKEN = "{token}" }\n'
    )
    return str(cfg)


def test_issue_env_enforces_max_ttl_and_prints_agent_env(tmp_path):
    cfg = grants_file(tmp_path)
    assert run_cli("issue", "anthropic", "--ttl", "2h", "--config", cfg).returncode != 0
    out = run_cli("issue", "anthropic", "--ttl", "30m", "--config", cfg, "--env").stdout.splitlines()
    assert out[0] == "ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic"
    token = out[1].split("=", 1)[1]
    claims = tokens.verify(b"s" * 40, token)
    assert (claims["grant"], claims["exp"] - claims["iat"]) == ("anthropic", 1800)


def test_run_starts_the_agent_with_only_a_token(tmp_path):
    cfg = grants_file(tmp_path)
    agent = "import os; print(os.environ['ANTHROPIC_BASE_URL']); print(os.environ['ANTHROPIC_AUTH_TOKEN'][:4])"
    result = run_cli(
        "run", "--same-user", "--grant", "anthropic", "--ttl", "10m", "--config", cfg,
        "--keybroker", "keybroker", "--", sys.executable, "-c", agent,
    )  # fmt: skip
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["http://127.0.0.1:8787/anthropic", "kb1."]
    assert "grant=anthropic ttl=600s" in result.stderr


def test_run_does_not_start_the_agent_when_the_token_request_fails(tmp_path):
    marker = tmp_path / "started"
    result = run_cli(
        "run", "--same-user", "--grant", "nope", "--config", grants_file(tmp_path),
        "--keybroker", "keybroker", "--", sys.executable, "-c", f"open({str(marker)!r}, 'w')",
    )  # fmt: skip
    assert result.returncode != 0
    assert not marker.exists()


def test_denials_tell_sdks_not_to_retry(env):
    conn = http.client.HTTPConnection("127.0.0.1", env.port, timeout=10)
    conn.request("GET", "/notes/notes/1", headers={"Authorization": f"Bearer {tokens.issue(KEY, 'notes', 1, now=time.time() - 100)}"})
    resp = conn.getresponse()
    assert (resp.status, resp.getheader("x-should-retry")) == (401, "false")


def test_revoke_appends_the_jti_from_an_id_or_a_whole_token(tmp_path):
    f = tmp_path / "revoked"
    assert run_cli("revoke", "not-a-jti", "--file", str(f)).returncode != 0
    assert not f.exists()
    token = tokens.issue(b"s" * 40, "anthropic", ttl=60)
    jti = tokens.verify(b"s" * 40, token)["jti"]
    assert run_cli("revoke", token, "--file", str(f)).returncode == 0
    assert run_cli("revoke", "0123456789abcdef", "--file", str(f)).returncode == 0
    assert [line.split()[0] for line in f.read_text().splitlines()] == [jti, "0123456789abcdef"]


def test_serve_reads_the_file_revoke_writes_by_default():
    default = re.compile(r"\(default (\S+)\)")
    serve, revoke = (" ".join(run_cli(cmd, "--help").stdout.split()) for cmd in ("serve", "revoke"))
    assert default.findall(serve)[-1] == default.findall(revoke)[-1]
