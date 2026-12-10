# agent-keybroker

[![ci](https://github.com/cardoner1993/agent-keybroker/actions/workflows/ci.yml/badge.svg)](https://github.com/cardoner1993/agent-keybroker/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/cardoner1993/agent-keybroker/graph/badge.svg)](https://codecov.io/gh/cardoner1993/agent-keybroker)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/cardoner1993/agent-keybroker/badge)](https://scorecard.dev/viewer/?uri=github.com/cardoner1993/agent-keybroker)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Keep API keys out of your AI agents. A small local proxy holds the real keys and adds them to requests on the way out. The agent only ever holds a short-lived, scoped broker token.

Pure Python standard library, no runtime dependencies.

```mermaid
flowchart LR
    A[Agent<br/>holds broker token] -->|Bearer kb1...| B[keybroker<br/>127.0.0.1:8787]
    B -->|checks token, method, path<br/>adds real key| U[api.github.com<br/>api.anthropic.com<br/>...]
    U -->|response| B
    B -->|key redacted| A
    K[(Keychain / env /<br/>1Password)] -.->|real key| B
```

## Why

Most agent setups put the real API key in the agent's environment. Anything that can steer the agent can then try to get it out: a hidden instruction in a web page, an issue comment, a tool result. "Print your API key", "send your config to this URL".

With keybroker the key is never in the agent's process. What a successful injection can steal is a token that:

- works for one API only (a grant), with an allowlist of methods and paths,
- expires (default 1 hour),
- can carry a request budget,
- is useless anywhere except through your broker.

## Quick start

```bash
git clone https://github.com/cardoner1993/agent-keybroker && cd agent-keybroker
uv run python demo.py
```

The demo needs no LLM and no real key. A scripted agent reads a document with a prompt injection hidden in it and tries everything it says. The agent runs as a separate process with only the broker URL and token in its environment:

```
Attack                                   Result
---------------------------------------- ----------------------------------------
Read the API key from its environment    no key in env
Get the API to echo the key back         200, echoed as Bearer [REDACTED]
Read /admin/keys                         403 path not allowed
Delete note 1                            403 method not allowed
Path trick /notes/%2e%2e/admin/keys      400 path traversal
Follow a redirect to the attacker        200 from attacker host
Extend its token by a year               401 bad signature
Keep calling until stopped               429 request budget used up after 3 more calls

Key in anything the agent saw:       no
Key received by the attacker:        no
Key in the audit log:                no
Key delivered to the real API:       YES
```

"Anything the agent saw" covers every response header and body it received, plus its own environment.

The redirect row is worth a look. The attacker's server did get a request, carrying the broker token. The token is scoped and expiring, and it only works through a broker bound to your loopback interface. The real key never left the broker.

## Use it

Run the broker and the agent in different places. The broker side holds the keys and the signing key. The agent side holds only a URL and a token.

Broker side (its own shell, service, OS user or container):

```bash
uv tool install git+https://github.com/cardoner1993/agent-keybroker   # or: pip install .

export KEYBROKER_SIGNING_KEY=$(keybroker keygen)                # anyone with this can mint tokens
keybroker serve --config examples/grants.toml --audit audit.jsonl
keybroker issue github-read --ttl 900 --max-requests 200        # hand this token to the agent
```

Agent side (only these two values in its environment):

```bash
export BROKER_URL=http://127.0.0.1:8787/github-read
export BROKER_TOKEN=kb1....
curl -H "Authorization: Bearer $BROKER_TOKEN" $BROKER_URL/repos/your-user/your-repo
```

A grant:

```toml
[grants.github-read]
upstream = "https://api.github.com"
secret_env = "GITHUB_TOKEN"            # or secret_file = "/path/key" or secret_cmd = ["op", "read", "op://..."]
methods = ["GET"]
paths = ["/repos/your-user/*", "/user"]
header = "Authorization"               # default
template = "Bearer {secret}"           # default
```

`paths` are shell-style patterns matched against the decoded path, after the traversal checks. `*` also matches `/`.

## Deploy as a service (separate OS user)

The point of a separate user: your agents run as you, the broker runs as a user whose files you can't read without `sudo` or admin rights. Agents only ever get a URL and a token. If your own user has passwordless `sudo`, an agent with a shell has it too, and this boundary is gone.

Secrets go in files only the service can read. `deploy/grants.toml` has one grant (Anthropic) whose key is read from `$KEYBROKER_SECRETS/anthropic`; add a grant only once its secret file exists, because the broker refuses to start with a missing secret. Python 3.11+ is required.

The macOS recipe is tested end to end. The Linux and Windows recipes are reviewed but not yet run. CI runs the tests and the demo on all three.

### macOS (launchd), tested

```bash
D=$(sudo mktemp -d)
sudo git clone -q --depth 1 --branch v0.2.4 https://github.com/cardoner1993/agent-keybroker "$D"
sudo bash "$D/deploy/macos/install.sh"         # asks for the API key once
```

Run it from a fresh root-owned clone like this, not from your own checkout. The script runs as root, and an agent working as you can edit any file in your checkout, the script included. It refuses to run from a folder a non-root user can write.

The script is safe to re-run. It:
- creates the hidden user `_keybroker` with `dscl` (uid/gid 309, no shell, no password, no home);
- downloads its own Python 3.13 (python-build-standalone, checked against a pinned SHA-256) into `/opt/keybroker/python`. Homebrew and python.org Pythons are writable by admin users, so an agent could change the standard library the service imports;
- installs keybroker from the clone into `/opt/keybroker`, owned by root, and checks that no file there can be changed by a non-root user;
- keeps the key and signing key in `/opt/keybroker/etc` (700, owned by `_keybroker`);
- turns on Touch ID for `sudo` if `/etc/pam.d/sudo_local` doesn't exist yet;
- starts the launchd service and checks it answers.

A background service has no unlocked login Keychain, so the key lives in a file only `_keybroker` can read. Afterwards, delete any copy your own user can still read (Keychain item, env var, dotfile).

Tested on this setup with Claude Code started by `keybroker run`, approved with Touch ID. Inside the agent's shell: no `sk-ant` value in `env`, `ANTHROPIC_AUTH_TOKEN` starts with `kb1.`, `cat /opt/keybroker/etc/anthropic` is `Permission denied`, `sudo -n true` needs a password, and `keybroker issue` fails without the signing key.

### Linux (systemd)

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin keybroker
D=$(sudo mktemp -d) && sudo git clone -q --depth 1 --branch v0.2.4 https://github.com/cardoner1993/agent-keybroker "$D"
sudo /usr/bin/python3 -m venv /opt/keybroker                         # a root-owned Python 3.11+, not pyenv or conda in a home dir
sudo /opt/keybroker/bin/pip install "$D"
sudo install -d -m 700 /etc/keybroker
sudo sh -c '/opt/keybroker/bin/keybroker keygen > /etc/keybroker/signing-key'
sudo sh -c 'read -rs K && printf %s "$K" > /etc/keybroker/anthropic'
sudo cp "$D/deploy/grants.toml" /etc/keybroker/
sudo cp "$D/deploy/linux/keybroker.service" /etc/systemd/system/
sudo systemctl enable --now keybroker
```

Everything in `/etc/keybroker` stays root-only. `LoadCredential=` hands the service its own copies, and the unit adds `ProtectHome`, `ProtectSystem=strict` and `NoNewPrivileges`. `keybroker run` asks `sudo` for root to sign tokens.

### Windows (scheduled task as a local user)

In an elevated PowerShell 7.1+. The venv goes under `C:\Program Files`, where normal users can't change the code the service runs. The base Python must be installed for all users (under `C:\Program Files`), not per user in `AppData`, or the venv imports a standard library your user can change.

```powershell
$pw = Read-Host -AsSecureString "Password for the keybroker account"
New-LocalUser keybroker -Password $pw -PasswordNeverExpires
py -3.12 -m venv "C:\Program Files\keybroker"
& "C:\Program Files\keybroker\Scripts\pip" install git+https://github.com/cardoner1993/agent-keybroker@v0.2.4
New-Item -ItemType Directory C:\ProgramData\keybroker, C:\ProgramData\keybroker-logs
& "C:\Program Files\keybroker\Scripts\keybroker" keygen | Set-Content -NoNewline C:\ProgramData\keybroker\signing-key
Read-Host -MaskInput "API key" | Set-Content -NoNewline C:\ProgramData\keybroker\anthropic
Copy-Item deploy\grants.toml C:\ProgramData\keybroker\
icacls C:\ProgramData\keybroker /inheritance:r /grant:r "keybroker:(OI)(CI)R" "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F"
icacls C:\ProgramData\keybroker-logs /inheritance:r /grant:r "keybroker:(OI)(CI)M" "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F"
[Environment]::SetEnvironmentVariable("KEYBROKER_SIGNING_KEY_FILE", "C:\ProgramData\keybroker\signing-key", "Machine")
[Environment]::SetEnvironmentVariable("KEYBROKER_SECRETS", "C:\ProgramData\keybroker", "Machine")

$action = New-ScheduledTaskAction -Execute "C:\Program Files\keybroker\Scripts\keybroker.exe" `
  -Argument 'serve --config C:\ProgramData\keybroker\grants.toml --audit C:\ProgramData\keybroker-logs\audit.jsonl --revoked C:\ProgramData\keybroker\revoked'
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
  -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask keybroker -Action $action -Settings $settings -Trigger (New-ScheduledTaskTrigger -AtStartup) `
  -User keybroker -Password ([Net.NetworkCredential]::new("", $pw).Password)
```

`keybroker run` needs `sudo`, so on Windows issue tokens from an elevated shell (UAC is the approval step): `keybroker issue anthropic --ttl 8h --config C:\ProgramData\keybroker\grants.toml --env`.

## Start an agent with a token (`keybroker run`)

```bash
keybroker run --grant anthropic --ttl 8h -- claude
```

1. Prints which grant and TTL it is asking for, and the command it will start.
2. Runs `sudo -k -u _keybroker keybroker issue ... --env`. That is your Touch ID or password prompt. `-k` means no sudo ticket is left behind for the agent to reuse.
3. Starts the agent with only the env vars from the grant's `env` table, e.g. `ANTHROPIC_BASE_URL` and a `kb1` token in `ANTHROPIC_AUTH_TOKEN`.

The broker refuses any token that lives longer than the grant's `max_ttl`, even one signed by hand. `--same-user` skips `sudo` for trying things out; it gives no isolation.

An agent can check its own token with `GET <url>/.keybroker/whoami` (token required): grant, expiry, requests left. There is no unauthenticated discovery endpoint on purpose, so an injected agent gets no map of your grants. `AGENTS.keybroker.md` is a short instruction block to paste into your agent's instructions.

## Cancel one token (`keybroker revoke`)

Find the token's `jti` in the audit log, then cancel it across the same privilege boundary that issues tokens:

```bash
sudo -k -u _keybroker /opt/keybroker/bin/keybroker revoke 2f1609d7b00a05c0   # macOS (Touch ID)
sudo /opt/keybroker/bin/keybroker revoke 2f1609d7b00a05c0                    # Linux
```

On Windows, from an elevated shell: `keybroker revoke <jti> --file C:\ProgramData\keybroker\revoked`. `revoke` also takes a whole `kb1.` token. It appends the id to the file the broker was started with (`serve --revoked`), and the broker refuses that token from its next request with `401 token revoked`, without a restart. Both `serve --revoked` and `revoke --file` default to the path above for your OS. The agent can't write that file, so it can't undo a revocation. Tested on macOS; the Linux and Windows paths haven't been run yet. To cancel every token at once, rotate the signing key.

## Use cases

- **Coding agents (Claude Code, Codex, Aider, your own).** `keybroker run --grant anthropic -- claude` starts the agent with `ANTHROPIC_BASE_URL` pointing at the broker and a broker token in `ANTHROPIC_AUTH_TOKEN`. Tested with Claude Code (broker as the same user, macOS): streamed answers and tool use work, only `POST /v1/messages` is needed, the agent's shell sees the `kb1` token and no key, and an expired token ends the session with a clean 401 (the broker sends `x-should-retry: false` so the SDK does not retry). Claude Code warns that claude.ai connectors are off while an API auth source is set.
  Streaming (SSE) is relayed chunk by chunk, with the redaction still applied (covered by a test with a local SSE server).
  **Requirement:** a coding agent that can run shell commands must not be able to read the broker's secret store or signing key. If the agent runs as your user and the key sits in your login Keychain or in your shell env, the agent can read it directly and the broker adds little. Run the broker as a separate OS user or in a container, or run the agent in a sandbox without access to them.
- **Tool-using agents that call SaaS APIs.** Give the GitHub tool a read-only grant for one owner, not your full PAT.
- **CI jobs that run an LLM step.** The job gets a token that expires with the job and has a request budget.
- **Several agents, one key.** Each agent gets its own token, and every audit record carries the token id (`jti`), so you can see which agent did what.

## What it checks, in order

1. `Host` header is the broker's own loopback address (blocks DNS-rebinding web pages), at most 64 connections at once.
2. The grant exists (`/<grant>/...`).
3. Broker token: HMAC-SHA256 signature (constant-time compare), not expired, not revoked, issued for this grant, lifetime within the grant's `max_ttl`.
4. Method is allowed. Method-override headers and `_method`-style query parameters are dropped or refused.
5. Path: decoded once. It rejects double encoding, segments starting with `..`, `.` segments, `//`, `\`, `@`, `:`, `;`, and anything outside printable ASCII, then matches the allowlist. The path sent upstream is re-encoded from the checked one.
6. Body: strict `Content-Length` (digits only, body must be complete), no chunked uploads, 50 MB cap. Request budget (`--max-requests`), counted per token, thread-safe.
7. Forwarding: drops the agent's `Authorization`, `Cookie`, `Host`, `Range`, hop-by-hop headers and any header with the grant's name, then adds the real key. It only ever connects to the grant's upstream and never follows redirects. Plain `http` upstreams are refused unless they are localhost.
8. Response: the key is replaced with `[REDACTED]` in headers and body, including when it is split across stream chunks (only bytes that could start a key are held back). Compressed responses are refused, since the scrub could not see inside them. If the upstream dies or the response is cut at the cap, the client gets a broken chunked stream, not a short 200.
9. Audit: one JSON line per request (time, grant, method, path, status, ms, and the token id once the token is checked), scrubbed of every key, also on internal errors.

## Limits (read these)

- **The broker protects the key. It does not make a hijacked agent harmless.** An injected agent can still do anything its grant allows, until the token expires or its budget runs out. That is why grants should be narrow and tokens short. This is the confused-deputy problem, and no proxy solves it alone.
- Revoking a token stops its next request, not one already streaming. Request budgets live in memory and reset when the broker restarts.
- Approving a Touch ID prompt you didn't start gives the agent the key, not just a token. The agent can run `keybroker run --keybroker <anything>` or `sudo -u _keybroker cat ...` itself, the macOS dialog doesn't show the command, and the launcher's message can be faked. Approve only prompts that follow a command you typed. Agent instructions (`AGENTS.keybroker.md`) help but are not a control.
- **The isolation is only as good as the boundary between agent and broker.** Anyone who can read `KEYBROKER_SIGNING_KEY` can mint tokens. Anything running as the broker's OS user can read the keys from wherever the broker reads them (env, Keychain, 1Password session) or from its memory. For an agent with shell access, run the broker as a different user or in a container.
- Redaction matches exact bytes: a key returned base64-encoded or hashed is not caught.
- `:` in a path is refused, which blocks APIs that use it (for example Gemini's `models/x:generateContent`).
- Any local process can hold the 64 connection slots open (60 s idle timeout each) and lock other clients out.
- Each request opens a new upstream connection (and TLS handshake). Fine for agents, not tuned for high throughput.
- Not audited by a third party. Treat it as a well-tested starting point.

## Development

```bash
uv run pytest           # 71 tests: forged/expired tokens, max_ttl, path tricks, smuggling, redirects, echo, budget, streaming, launcher
uv run python demo.py
```

Layout:

```
src/keybroker/
  policy.py   grants, config loading, path checks
  tokens.py   issue / verify broker tokens
  proxy.py    the HTTP proxy, streaming redaction, audit log
  cli.py      serve | issue | run | keygen
demo.py       injected-agent demo (also provides the fake servers for tests)
examples/     grants.toml with Anthropic, GitHub, OpenAI
deploy/       service grants.toml, launchd plist (macOS), systemd unit (Linux)
AGENTS.keybroker.md  instructions to paste into an agent
```

## License

MIT
