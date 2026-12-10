import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time

from . import tokens
from .policy import load_grants, read_grant_table
from .proxy import Broker

DEFAULTS = {  # where the deploy recipes put things
    "darwin": ("_keybroker", "/opt/keybroker/bin/keybroker", "/opt/keybroker/etc/grants.toml", "/opt/keybroker/etc/signing-key", "/opt/keybroker/var/revoked"),
    "linux": ("root", "/opt/keybroker/bin/keybroker", "/etc/keybroker/grants.toml", "/etc/keybroker/signing-key", "/var/lib/keybroker/revoked"),
}


def parse_ttl(text: str) -> int:
    m = re.fullmatch(r"(\d+)([smhd]?)", text.strip())
    if not m:
        raise argparse.ArgumentTypeError(f"bad duration {text!r}, use e.g. 900, 30m, 8h")
    return int(m[1]) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m[2]]


def _signing_key() -> bytes:
    key = os.environ.get("KEYBROKER_SIGNING_KEY", "")
    if not key and os.environ.get("KEYBROKER_SIGNING_KEY_FILE"):
        with open(os.environ["KEYBROKER_SIGNING_KEY_FILE"]) as f:
            key = f.read().strip()
    if len(key) < 32:
        sys.exit("keybroker: set KEYBROKER_SIGNING_KEY or KEYBROKER_SIGNING_KEY_FILE (32+ chars, try: keybroker keygen)")
    return key.encode()


def cmd_issue(args) -> None:
    cfg = {}
    if args.config:
        table = read_grant_table(args.config)
        if args.grant not in table:
            sys.exit(f"keybroker: no grant {args.grant!r} in {args.config}")
        cfg = table[args.grant]
        max_ttl = int(cfg.get("max_ttl", 8 * 3600))
        if args.ttl > max_ttl:
            sys.exit(f"keybroker: ttl {args.ttl}s is above max_ttl {max_ttl}s for grant {args.grant}")
    token = tokens.issue(_signing_key(), args.grant, args.ttl, args.max_requests)
    if not args.env:
        print(token)
        return
    url = f"{args.url.rstrip('/')}/{args.grant}"
    env = cfg.get("env") or {"BROKER_URL": "{url}", "BROKER_TOKEN": "{token}"}
    for k, v in env.items():
        print(f"{k}={v.format(url=url, token=token)}")


def cmd_run(args) -> None:
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        sys.exit("keybroker run: give the agent command after --")
    issue = [args.keybroker, "issue", args.grant, "--ttl", str(args.ttl), "--env", "--url", args.url]
    if args.config:
        issue += ["--config", args.config]
    if args.same_user:
        argv = issue
    else:
        if not shutil.which("sudo"):
            sys.exit("keybroker run: needs sudo (on Windows, issue tokens from an elevated shell)")
        # -k: ignore and don't refresh the sudo ticket, so the agent can't reuse this approval.
        argv = ["sudo", "-k", "-u", args.user, "env", f"KEYBROKER_SIGNING_KEY_FILE={args.key_file}", *issue]
    print(
        f"keybroker: asking for grant={args.grant} ttl={args.ttl}s to run: {' '.join(command)}\n"
        "keybroker: approve only if you started this.",
        file=sys.stderr,
    )
    result = subprocess.run(argv, stdout=subprocess.PIPE, text=True)
    if result.returncode != 0:
        sys.exit(f"keybroker run: token request failed (exit {result.returncode}), not starting {command[0]}")
    env = dict(os.environ)
    env.update(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if os.name == "nt":  # Windows has no real exec: run the agent as a child and pass its exit code on
        sys.exit(subprocess.call(command, env=env))
    os.execvpe(command[0], command, env)


def cmd_revoke(args) -> None:
    jti = args.token
    if jti.startswith(tokens.PREFIX + "."):
        try:
            jti = json.loads(tokens._unb64(jti.split(".")[1]))["jti"]
        except (ValueError, KeyError, IndexError):
            sys.exit("keybroker revoke: can't read that token")
    if not re.fullmatch(r"[0-9a-f]{16}", jti):
        sys.exit("keybroker revoke: give a token id (16 hex chars, the jti in the audit log) or a whole kb1 token")
    with open(args.file, "a") as f:
        f.write(f"{jti} {int(time.time())}\n")
    print(f"revoked {jti} (added to {args.file})")


def main(argv=None) -> None:
    user, binary, config, key_file, revoked = DEFAULTS.get(sys.platform, DEFAULTS["linux"])
    p = argparse.ArgumentParser(prog="keybroker", description="Keep API keys out of your agents.")
    sub = p.add_subparsers(dest="cmd", required=True)

    serve = sub.add_parser("serve", help="run the proxy")
    serve.add_argument("--config", required=True, help="grants TOML file")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8787)
    serve.add_argument("--audit", help="append JSONL audit records here (default: stderr)")
    serve.add_argument("--revoked", default=revoked, help=f"revoked token ids, re-read when it changes (default {revoked})")

    issue = sub.add_parser("issue", help="print a scoped broker token")
    issue.add_argument("grant")
    issue.add_argument("--ttl", type=parse_ttl, default=3600, help="900, 30m, 8h (default 1h)")
    issue.add_argument("--max-requests", type=int)
    issue.add_argument("--config", help="grants TOML; enforces max_ttl and provides the env template")
    issue.add_argument("--env", action="store_true", help="print KEY=value lines for the agent instead of the token")
    issue.add_argument("--url", default="http://127.0.0.1:8787", help="broker URL used in --env output")

    run = sub.add_parser("run", help="get a token (approved through sudo) and start an agent with it")
    run.add_argument("--grant", required=True)
    run.add_argument("--ttl", type=parse_ttl, default=8 * 3600, help="default 8h")
    run.add_argument("--url", default="http://127.0.0.1:8787")
    run.add_argument("--user", default=user, help=f"broker service user (default {user})")
    run.add_argument("--keybroker", default=binary, help=f"keybroker binary the service user runs (default {binary})")
    run.add_argument("--config", default=config, help=f"(default {config})")
    run.add_argument("--key-file", default=key_file, help=f"signing key file (default {key_file})")
    run.add_argument("--same-user", action="store_true", help="no sudo: for trying it out, gives no isolation")
    run.add_argument("command", nargs=argparse.REMAINDER)

    revoke = sub.add_parser("revoke", help="cancel one token, by its jti or the whole token")
    revoke.add_argument("token")
    revoke.add_argument("--file", default=revoked, help=f"revocation file the broker reads (default {revoked})")

    sub.add_parser("keygen", help="print a new signing key")

    args = p.parse_args(argv)
    if args.cmd == "keygen":
        print(secrets.token_urlsafe(48))
    elif args.cmd == "issue":
        cmd_issue(args)
    elif args.cmd == "run":
        cmd_run(args)
    elif args.cmd == "revoke":
        cmd_revoke(args)
    else:
        if args.host not in ("127.0.0.1", "localhost"):
            print(f"keybroker: listening on {args.host}; anyone who can reach it can try tokens", file=sys.stderr)
        audit = open(args.audit, "a") if args.audit else None
        broker = Broker(load_grants(args.config), _signing_key(), host=args.host, port=args.port, audit=audit, revoked=args.revoked)
        print(f"keybroker: {len(broker.grants)} grant(s) on {broker.url}", file=sys.stderr)
        try:
            broker.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            broker.server_close()
