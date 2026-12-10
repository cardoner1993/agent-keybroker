import http.client
import io
import json
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from demo import SECRET, start_fake, url
from keybroker import tokens
from keybroker.policy import Grant, load_grants
from keybroker.proxy import Broker, Redactor

KEY = b"k" * 32
OTHER_SECRET = "other-secret-value-123"


@pytest.fixture
def env():
    evil = start_fake()
    api = start_fake(redirect_to=url(evil) + "/collect")
    audit = io.StringIO()
    grants = {
        "notes": Grant("notes", url(api), SECRET, methods=("GET", "POST"), paths=("/notes/*",)),
        "other": Grant("other", url(api), OTHER_SECRET, header="x-api-key", template="{secret}"),
    }
    broker = Broker(grants, KEY, port=0, audit=audit)
    threading.Thread(target=broker.serve_forever, args=(0.05,), daemon=True).start()
    yield SimpleNamespace(api=api, evil=evil, broker=broker, audit=audit)
    for server in (broker, api, evil):
        server.shutdown()
        server.server_close()


def call(env, path, token=None, method="GET", grant="notes", headers=None, body=None):
    if token is None:
        token = tokens.issue(KEY, grant, ttl=60)
    conn = http.client.HTTPConnection("127.0.0.1", env.broker.server_address[1], timeout=10)
    conn.request(method, f"/{grant}{path}", body=body, headers={"Authorization": f"Bearer {token}", **(headers or {})})
    resp = conn.getresponse()
    out = resp.status, dict(resp.getheaders()), resp.read().decode()
    conn.close()
    return out


def test_allowed_call_gets_real_key_and_agent_sees_it_redacted(env):
    status, _, body = call(env, "/notes/1")
    assert status == 200
    assert env.api.hits[-1]["headers"]["Authorization"] == f"Bearer {SECRET}"
    assert SECRET not in body
    assert "[REDACTED]" in body


def test_broker_token_and_client_key_headers_never_reach_upstream(env):
    token = tokens.issue(KEY, "other", ttl=60)
    call(env, "/anything", token=token, grant="other", headers={"X-Api-Key": "agent-supplied", "Cookie": "s=1"})
    sent = env.api.hits[-1]["headers"]
    assert sent["x-api-key"] == OTHER_SECRET
    assert token not in json.dumps(sent)
    assert "agent-supplied" not in json.dumps(sent)
    assert "Cookie" not in sent


def test_post_body_is_forwarded(env):
    status, _, body = call(env, "/notes/new", method="POST", body=b'{"text": "hi"}', headers={"Content-Type": "application/json"})
    assert status == 200
    assert env.api.hits[-1]["body"] == '{"text": "hi"}'


@pytest.mark.parametrize(
    "token, reason",
    [
        (tokens.issue(KEY, "notes", ttl=60)[:-2] + "xx", "bad signature"),
        (tokens.issue(KEY, "notes", ttl=1, now=time.time() - 100), "token expired"),
        (tokens.issue(b"x" * 32, "notes", ttl=60), "bad signature"),
        ("not-a-token", "malformed token"),
        ("kb1.!!!.???", "bad signature"),
    ],
)
def test_bad_tokens_are_rejected(env, token, reason):
    status, _, body = call(env, "/notes/1", token=token)
    assert (status, json.loads(body)["error"]) == (401, reason)
    assert env.api.hits == []


def test_token_for_another_grant_is_rejected(env):
    status, _, _ = call(env, "/notes/1", token=tokens.issue(KEY, "other", ttl=60))
    assert status == 403


@pytest.mark.parametrize("method, path", [("DELETE", "/notes/1"), ("GET", "/admin/keys"), ("GET", "/notes")])
def test_method_and_path_allowlist(env, method, path):
    status, _, _ = call(env, path, method=method)
    assert status == 403
    assert env.api.hits == []


@pytest.mark.parametrize(
    "path",
    [
        "/notes/../admin",
        "/notes/%2e%2e/admin",
        "/notes/%252e%252e/admin",
        "/notes/..%5cadmin",
        "/notes//evil.example/x",
        "/notes/x@evil.example",
        "/notes/http:%2f%2fevil.example",
        "/notes/a%0d%0aHost:%20evil",
    ],
)
def test_path_tricks_are_rejected_before_forwarding(env, path):
    status, _, _ = call(env, path)
    assert status == 400
    assert env.api.hits == []


def test_redirects_are_returned_not_followed(env):
    status, headers, _ = call(env, "/notes/redirect")
    assert status == 302
    assert headers["Location"].startswith(url(env.evil))
    assert env.evil.hits == []


def test_request_budget(env):
    token = tokens.issue(KEY, "notes", ttl=60, max_requests=2)
    assert [call(env, "/notes/1", token=token)[0] for _ in range(3)] == [200, 200, 429]


def test_audit_log_never_contains_the_key(env):
    call(env, "/notes/1")
    call(env, "/admin", method="DELETE")
    deadline = time.time() + 2  # the record is written after the response is sent
    while len(env.audit.getvalue().splitlines()) < 2 and time.time() < deadline:
        time.sleep(0.01)
    records = [json.loads(line) for line in env.audit.getvalue().splitlines()]
    assert [r["status"] for r in records] == [200, 403]
    assert all("jti" in r for r in records)
    assert SECRET not in env.audit.getvalue()


def test_upstream_down_gives_502_without_leaking(env):
    broker = Broker({"dead": Grant("dead", "http://127.0.0.1:9", SECRET)}, KEY, port=0, audit=io.StringIO())
    threading.Thread(target=broker.serve_forever, args=(0.05,), daemon=True).start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", broker.server_address[1], timeout=10)
        conn.request("GET", "/dead/x", headers={"Authorization": f"Bearer {tokens.issue(KEY, 'dead', ttl=60)}"})
        resp = conn.getresponse()
        assert resp.status == 502
        assert SECRET not in resp.read().decode()
    finally:
        broker.shutdown()
        broker.server_close()


def test_unknown_grant_and_healthz(env):
    assert call(env, "/x", grant="nope")[0] == 404
    conn = http.client.HTTPConnection("127.0.0.1", env.broker.server_address[1], timeout=10)
    conn.request("GET", "/healthz")
    assert conn.getresponse().status == 200


def test_redactor_catches_a_key_split_across_chunks():
    secret = SECRET.encode()
    r = Redactor([secret])
    stream = b"data: " + secret + b" end\n" + b"x" * 50
    out = b"".join(r.feed(stream[i : i + 3]) for i in range(0, len(stream), 3)) + r.flush()
    assert out == b"data: [REDACTED] end\n" + b"x" * 50


def test_load_grants(tmp_path, monkeypatch):
    cfg = tmp_path / "grants.toml"
    cfg.write_text(
        """
[grants.gh]
upstream = "https://api.github.com/"
secret_env = "GH_KEY"
paths = ["/repos/*"]

[grants.llm]
upstream = "https://api.example.com"
secret_cmd = CMD
header = "x-api-key"
template = "{secret}"
methods = ["post"]

[grants.files]
upstream = "https://api.example.com"
secret_file = "$KB_TEST_DIR/key.txt"
""".replace("CMD", json.dumps([sys.executable, "-c", "print('from-a-command-123')"]))
    )
    (tmp_path / "key.txt").write_text("from-a-file-12345\n")
    monkeypatch.setenv("KB_TEST_DIR", str(tmp_path))
    grants = load_grants(str(cfg), env={"GH_KEY": "ghp_testtoken123"})
    assert grants["files"].secret == "from-a-file-12345"
    assert grants["gh"].upstream == "https://api.github.com"
    assert grants["gh"].auth_value == "Bearer ghp_testtoken123"
    assert grants["llm"].secret == "from-a-command-123"
    assert grants["llm"].methods == ("POST",)
    assert "ghp_testtoken123" not in repr(grants["gh"])


@pytest.mark.parametrize(
    "upstream, secret",
    [("http://api.example.com", "long-enough-1"), ("ftp://x", "long-enough-1"), ("https://api.example.com", "short")],
)
def test_unsafe_grants_are_refused(upstream, secret):
    with pytest.raises(ValueError):
        Grant("g", upstream, secret)


def test_streaming_is_delivered_incrementally_and_redacted():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    gate = threading.Event()

    class SSE(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i, part in enumerate((b"data: first\n\n" + b" " * 64, b"data: " + SECRET.encode()[:6], SECRET.encode()[6:] + b"\n\n")):
                if i and not gate.wait(5):
                    return  # client never saw the first event: the broker buffered the stream
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")

        def log_message(self, format, *args):
            pass

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), SSE)
    threading.Thread(target=upstream.serve_forever, args=(0.05,), daemon=True).start()
    broker = Broker({"llm": Grant("llm", url(upstream), SECRET, methods=("POST",))}, KEY, port=0, audit=io.StringIO())
    threading.Thread(target=broker.serve_forever, args=(0.05,), daemon=True).start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", broker.server_address[1], timeout=10)
        conn.request("POST", "/llm/v1/messages", body=b"{}", headers={"Authorization": f"Bearer {tokens.issue(KEY, 'llm', ttl=60)}"})
        resp = conn.getresponse()
        assert resp.status == 200
        assert resp.read1(64).startswith(b"data: first")
        gate.set()
        rest = resp.read()
        assert SECRET.encode() not in rest
        assert b"[REDACTED]" in rest
    finally:
        for server in (broker, upstream):
            server.shutdown()
            server.server_close()


def test_revoked_token_is_refused_without_a_restart_and_after_one(env, tmp_path):
    revoked = tmp_path / "revoked"
    env.broker.revoked_file = str(revoked)
    victim, bystander = tokens.issue(KEY, "notes", ttl=60), tokens.issue(KEY, "notes", ttl=60)
    assert call(env, "/notes/1", victim)[0] == 200
    revoked.write_text(f"junk\n{tokens.verify(KEY, victim)['jti']} 1796297680\n")
    status, _, body = call(env, "/notes/1", victim)
    assert (status, json.loads(body)) == (401, {"error": "token revoked"})
    assert call(env, "/.keybroker/whoami", victim)[0] == 401
    assert call(env, "/notes/1", bystander)[0] == 200
    assert '"denied": "token revoked"' in env.audit.getvalue()
    restarted = Broker(env.broker.grants, KEY, port=0, revoked=str(revoked))
    try:
        assert restarted.is_revoked(tokens.verify(KEY, victim)["jti"])
    finally:
        restarted.server_close()


def test_missing_revocation_file_revokes_nothing(env, tmp_path):
    env.broker.revoked_file = str(tmp_path / "absent")
    assert call(env, "/notes/1")[0] == 200
