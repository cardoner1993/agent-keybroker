import argparse
import os
import secrets
import sys

from . import tokens
from .policy import load_grants
from .proxy import Broker


def _signing_key() -> bytes:
    key = os.environ.get("KEYBROKER_SIGNING_KEY", "")
    if not key and os.environ.get("KEYBROKER_SIGNING_KEY_FILE"):
        with open(os.environ["KEYBROKER_SIGNING_KEY_FILE"]) as f:
            key = f.read().strip()
    if len(key) < 32:
        sys.exit("keybroker: set KEYBROKER_SIGNING_KEY or KEYBROKER_SIGNING_KEY_FILE (32+ chars, try: keybroker keygen)")
    return key.encode()


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="keybroker", description="Keep API keys out of your agents.")
    sub = p.add_subparsers(dest="cmd", required=True)

    serve = sub.add_parser("serve", help="run the proxy")
    serve.add_argument("--config", required=True, help="grants TOML file")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8787)
    serve.add_argument("--audit", help="append JSONL audit records here (default: stderr)")

    issue = sub.add_parser("issue", help="print a scoped broker token")
    issue.add_argument("grant")
    issue.add_argument("--ttl", type=int, default=3600, help="seconds (default 3600)")
    issue.add_argument("--max-requests", type=int)

    sub.add_parser("keygen", help="print a new signing key")

    args = p.parse_args(argv)
    if args.cmd == "keygen":
        print(secrets.token_urlsafe(48))
        return
    key = _signing_key()
    if args.cmd == "issue":
        print(tokens.issue(key, args.grant, args.ttl, args.max_requests))
        return

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(f"keybroker: listening on {args.host}; anyone who can reach it can try tokens", file=sys.stderr)
    audit = open(args.audit, "a") if args.audit else None
    broker = Broker(load_grants(args.config), key, host=args.host, port=args.port, audit=audit)
    print(f"keybroker: {len(broker.grants)} grant(s) on {broker.url}", file=sys.stderr)
    try:
        broker.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        broker.server_close()
