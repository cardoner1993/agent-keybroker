"""Broker tokens: kb1.<payload>.<hmac>. Scoped to one grant, short-lived, optional request budget."""

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import time

from .policy import Denied

PREFIX = "kb1"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(key: bytes, body: str) -> str:
    return _b64(hmac.new(key, body.encode(), hashlib.sha256).digest())


def issue(key: bytes, grant: str, ttl: int, max_requests: int | None = None, now: float | None = None) -> str:
    if ttl < 1:
        raise ValueError("ttl must be at least 1 second")
    if max_requests is not None and max_requests < 1:
        raise ValueError("max_requests must be at least 1")
    iat = int(now or time.time())
    claims = {"jti": secrets.token_hex(8), "grant": grant, "iat": iat, "exp": iat + ttl}
    if max_requests is not None:
        claims["max"] = max_requests
    body = _b64(json.dumps(claims, separators=(",", ":")).encode())
    return f"{PREFIX}.{body}.{_sign(key, body)}"


def verify(key: bytes, token: str, now: float | None = None) -> dict:
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != PREFIX:
        raise Denied(401, "malformed token")
    _, body, sig = parts
    if not hmac.compare_digest(sig.encode(), _sign(key, body).encode()):
        raise Denied(401, "bad signature")
    try:
        claims = json.loads(_unb64(body))
    except (ValueError, binascii.Error):
        raise Denied(401, "malformed token") from None
    now = now or time.time()
    if claims["exp"] < now:
        raise Denied(401, "token expired")
    if claims.get("iat", 0) > now + 60:
        raise Denied(401, "token issued in the future")
    return claims
