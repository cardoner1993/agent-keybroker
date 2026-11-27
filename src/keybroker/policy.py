import fnmatch
import os
import subprocess
import tomllib
import urllib.parse
from dataclasses import dataclass, field

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class Denied(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


@dataclass(frozen=True)
class Grant:
    """One upstream API, the key for it, and what an agent may do with it."""

    name: str
    upstream: str
    secret: str = field(repr=False)
    header: str = "Authorization"
    template: str = "Bearer {secret}"
    methods: tuple[str, ...] = ("GET",)
    paths: tuple[str, ...] = ("/*",)

    def __post_init__(self):
        up = urllib.parse.urlsplit(self.upstream)
        if up.scheme not in ("http", "https") or not up.hostname:
            raise ValueError(f"grant {self.name}: upstream must be an http(s) URL")
        if up.scheme == "http" and up.hostname not in LOOPBACK:
            raise ValueError(f"grant {self.name}: plain http is only allowed for localhost")
        if len(self.secret) < 8:
            raise ValueError(f"grant {self.name}: secret is shorter than 8 characters")

    @property
    def auth_value(self) -> str:
        return self.template.format(secret=self.secret)

    def check(self, method: str, raw_path: str) -> str:
        """Return the path to forward upstream, or raise Denied."""
        if method not in self.methods:
            raise Denied(403, "method not allowed")
        decoded, forward = clean_path(raw_path)
        if not any(fnmatch.fnmatchcase(decoded, p) for p in self.paths):
            raise Denied(403, "path not allowed")
        return forward


def clean_path(raw: str) -> tuple[str, str]:
    """Decode once, refuse anything that could change the target, return (decoded, raw)."""
    path, sep, query = raw.partition("?")
    decoded = urllib.parse.unquote(path)
    if urllib.parse.unquote(decoded) != decoded:
        raise Denied(400, "double-encoded path")
    if (
        not decoded.startswith("/")
        or "//" in decoded
        or any(c in decoded for c in "\\@:")
        or any(ord(c) < 0x20 or c == "\x7f" for c in decoded)
    ):
        raise Denied(400, "suspicious path")
    if any(seg in (".", "..") for seg in decoded.split("/")):
        raise Denied(400, "path traversal")
    return decoded, path + sep + query


def load_grants(path: str, env=os.environ) -> dict[str, Grant]:
    with open(path, "rb") as f:
        raw = tomllib.load(f).get("grants", {})
    if not raw:
        raise ValueError(f"{path}: no [grants.<name>] tables")
    return {
        name: Grant(
            name=name,
            upstream=cfg["upstream"].rstrip("/"),
            secret=_resolve_secret(name, cfg, env),
            header=cfg.get("header", "Authorization"),
            template=cfg.get("template", "Bearer {secret}"),
            methods=tuple(m.upper() for m in cfg.get("methods", ["GET"])),
            paths=tuple(cfg.get("paths", ["/*"])),
        )
        for name, cfg in raw.items()
    }


def _resolve_secret(name: str, cfg: dict, env) -> str:
    if "secret_env" in cfg:
        return env.get(cfg["secret_env"], "")
    if "secret_file" in cfg:
        with open(os.path.expandvars(cfg["secret_file"])) as f:
            return f.read().strip()
    if "secret_cmd" in cfg:
        return subprocess.run(cfg["secret_cmd"], capture_output=True, text=True, check=True).stdout.strip()
    raise ValueError(f"grant {name}: set secret_env, secret_file or secret_cmd")
