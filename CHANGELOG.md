# Changelog

## 0.2.4 (10/12/2026)
- `keybroker revoke <jti>` cancels one token. It appends to a revocation file (`serve --revoked`) that only the service user or root can write; the broker re-reads it when it changes, so the token gets `401 token revoked` from its next request, without a restart, and stays revoked after one.
- Deploy recipes pass `--revoked`: `/opt/keybroker/var/revoked` (macOS), `/var/lib/keybroker/revoked` with `StateDirectory=` (Linux), `C:\ProgramData\keybroker\revoked` (Windows).

## 0.2.3 (04/12/2026)
Security fixes from an audit:
- macOS: the service ran on a Homebrew or python.org Python, whose standard library admin users (so an agent running as you) can change. `install.sh` now installs its own Python 3.13 into `/opt/keybroker/python` (pinned SHA-256), checks that nothing the service runs is writable by a non-root user, and rebuilds an existing install.
- Install from a root-owned clone at a release tag. `install.sh` refuses to run from a checkout a non-root user can write, and installs keybroker from that clone instead of GitHub HEAD. The Linux and Windows recipes pin the tag too.
- Tokens with `iat` in the future are refused. Before, a hand-signed token could set `iat` ahead to stretch its lifetime past `max_ttl`.
- README: approving a Touch ID prompt you didn't start gives away the key; any local process can fill the 64 connection slots.
- macOS launchd plist sets `SSL_CERT_FILE=/etc/ssl/cert.pem`. With the python.org Python every upstream call failed with 502.
- CI: ruff lint job, coverage uploaded to Codecov, CodeQL and OpenSSF Scorecard workflows, Dependabot for Actions and uv.
- `SECURITY.md` with private vulnerability reporting.

## 0.2.2 (27/11/2026)
- `deploy/macos/install.sh`: one-command macOS service install (hidden user via `dscl` with a free uid/gid, Touch ID for sudo, launchd). Replaces the `sysadminctl` recipe, which did not create the user.
- macOS isolation tested end to end with Claude Code: Touch ID approval, agent works, agent cannot read the key, use sudo or mint tokens.

## 0.2.1 (27/11/2026)
- Denials (4xx) send `x-should-retry: false`, so SDK clients such as Claude Code stop instead of retrying an expired token for minutes.
- Tested end to end with Claude Code through the broker.

## 0.2.0 (27/11/2026)
- `keybroker run`: asks for a token through `sudo -k` (Touch ID on macOS) and starts the agent with only a URL and a token.
- Per-grant `max_ttl`, enforced when a token is verified (tokens now carry `iat`).
- `issue --config --env` prints the agent's env from the grant's `env` table.
- `GET /<grant>/.keybroker/whoami` (token required). No unauthenticated discovery endpoint.
- `Host` header check against DNS rebinding, 64-connection cap.
- Security review fixes: strict `Content-Length`, `..;`/overlong/`;` paths refused and the checked path re-encoded, method-override headers and params, `Range` dropped, gzip responses refused, longest-first redaction, broken streams visible to the client, audit record on every error.
- `secret_file` and `KEYBROKER_SIGNING_KEY_FILE`. Service recipes for macOS, Linux, Windows. CI on all three.
- `AGENTS.keybroker.md`: instructions to paste into an agent (advisory).

## 0.1.0 (27/11/2026)
- Proxy with HMAC broker tokens, method and path allowlists, request budget, streaming redaction, audit log. Injected-agent demo.
