import fnmatch
import os
import subprocess
import tomllib
import urllib.parse
from dataclasses import dataclass, field

LOOPBACK = {"127.0.0.1", "localhost", "::1"}
# Path characters forwarded verbatim; everything else is re-encoded so upstream sees exactly what was checked.
SAFE_PATH = "/-._~!$&'()*+,="
METHOD_OVERRIDE_PARAMS = {"_method", "x-http-method-override", "x-method-override"}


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
    max_ttl: int = 8 * 3600
    env: tuple[tuple[str, str], ...] = ()

    def __post_init__(self):
        up = urllib.parse.urlsplit(self.upstream)
        if up.scheme not in ("http", "https") or not up.hostname:
            raise ValueError(f"grant {self.name}: upstream must be an http(s) URL")
        if up.scheme == "http" and up.hostname not in LOOPBACK:
            raise ValueError(f"grant {self.name}: plain http is only allowed for localhost")
        if len(self.secret) < 8:
            raise ValueError(f"grant {self.name}: secret is shorter than 8 characters")
        check_template(self.name, self.template)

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


def check_template(name: str, template: str) -> None:
    if "{secret}" not in template:
        raise ValueError(f"grant {name}: template must contain {{secret}}")
    try:
        template.format(secret="x")
    except (KeyError, IndexError, ValueError):
        raise ValueError(f"grant {name}: template may only use {{secret}}") from None


def clean_path(raw: str) -> tuple[str, str]:
    """Decode once, refuse anything that could change the target, return (decoded, path to forward)."""
    path, sep, query = raw.partition("?")
    decoded = urllib.parse.unquote(path)
    if urllib.parse.unquote(decoded) != decoded:
        raise Denied(400, "double-encoded path")
    if (
        not decoded.startswith("/")
        or "//" in decoded
        or any(c in decoded for c in "\\@:;")
        or any(not (0x20 <= ord(c) < 0x7F) for c in decoded)
    ):
        raise Denied(400, "suspicious path")
    if any(seg.startswith("..") or seg == "." for seg in decoded.split("/")):
        raise Denied(400, "path traversal")
    if any(k.lower() in METHOD_OVERRIDE_PARAMS for k, _ in urllib.parse.parse_qsl(query, keep_blank_values=True)):
        raise Denied(400, "method override parameter")
    return decoded, urllib.parse.quote(decoded, safe=SAFE_PATH) + sep + query


def read_grant_table(path: str) -> dict:
    """The raw [grants.*] tables, without resolving any secret."""
    with open(path, "rb") as f:
        raw = tomllib.load(f).get("grants", {})
    if not raw:
        raise ValueError(f"{path}: no [grants.<name>] tables")
    return raw


def load_grants(path: str, env=os.environ) -> dict[str, Grant]:
    return {
        name: Grant(
            name=name,
            upstream=cfg["upstream"].rstrip("/"),
            secret=_resolve_secret(name, cfg, env),
            header=cfg.get("header", "Authorization"),
            template=cfg.get("template", "Bearer {secret}"),
            methods=tuple(m.upper() for m in cfg.get("methods", ["GET"])),
            paths=tuple(cfg.get("paths", ["/*"])),
            max_ttl=int(cfg.get("max_ttl", 8 * 3600)),
            env=tuple(cfg.get("env", {}).items()),
        )
        for name, cfg in read_grant_table(path).items()
    }


def _resolve_secret(name: str, cfg: dict, env) -> str:
    if "secret_env" in cfg:
        if cfg["secret_env"] not in env:
            raise ValueError(f"grant {name}: env var {cfg['secret_env']} is not set")
        return env[cfg["secret_env"]].strip()
    if "secret_file" in cfg:
        with open(os.path.expandvars(cfg["secret_file"])) as f:
            return f.read().strip()
    if "secret_cmd" in cfg:
        return subprocess.run(cfg["secret_cmd"], capture_output=True, text=True, check=True).stdout.strip()
    raise ValueError(f"grant {name}: set secret_env, secret_file or secret_cmd")
