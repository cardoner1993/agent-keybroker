# agent-keybroker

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

The point of a separate user: your agents run as you, the broker runs as a user whose files you can't read without `sudo`/admin. Agents only ever get a URL and a token. If your own user has passwordless `sudo`, an agent with a shell has it too, and this boundary is gone.

Secrets go in files only the service can read (`secret_file`, which expands `$VARS`). These recipes are reviewed but not yet run end to end on every OS. CI runs the tests and the demo on Linux, macOS and Windows.

### macOS (launchd)

```bash
sudo sysadminctl -addUser _keybroker -roleAccount -UID 399        # hidden service user, no login
sudo python3 -m venv /opt/keybroker
sudo /opt/keybroker/bin/pip install git+https://github.com/cardoner1993/agent-keybroker
sudo mkdir -p /opt/keybroker/etc /opt/keybroker/var
sudo sh -c '/opt/keybroker/bin/keybroker keygen > /opt/keybroker/etc/signing-key'
sudo sh -c 'read -rs K && printf %s "$K" > /opt/keybroker/etc/anthropic'   # paste the key, Enter
sudo cp examples/grants.toml /opt/keybroker/etc/   # then set: secret_file = "/opt/keybroker/etc/anthropic"
sudo chown -R _keybroker /opt/keybroker/etc /opt/keybroker/var && sudo chmod 700 /opt/keybroker/etc
sudo cp deploy/macos/io.github.cardoner1993.keybroker.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/io.github.cardoner1993.keybroker.plist

# issue a token for an agent (needs sudo, the agent can't do this)
sudo -u _keybroker env KEYBROKER_SIGNING_KEY_FILE=/opt/keybroker/etc/signing-key \
  /opt/keybroker/bin/keybroker issue anthropic --ttl 28800
```

A background service has no unlocked login Keychain, so use `secret_file` here rather than the Keychain `secret_cmd`.

### Linux (systemd)

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin keybroker
sudo python3 -m venv /opt/keybroker
sudo /opt/keybroker/bin/pip install git+https://github.com/cardoner1993/agent-keybroker
sudo install -d -m 700 /etc/keybroker
sudo sh -c '/opt/keybroker/bin/keybroker keygen > /etc/keybroker/signing-key'
sudo sh -c 'read -rs K && printf %s "$K" > /etc/keybroker/anthropic'
sudo cp examples/grants.toml /etc/keybroker/        # then set: secret_file = "$CREDENTIALS_DIRECTORY/anthropic"
sudo cp deploy/linux/keybroker.service /etc/systemd/system/
sudo systemctl enable --now keybroker

sudo env KEYBROKER_SIGNING_KEY_FILE=/etc/keybroker/signing-key /opt/keybroker/bin/keybroker issue anthropic --ttl 28800
```

The files stay root-only. `LoadCredential=` gives the service its own copy, and the unit adds `ProtectHome`, `ProtectSystem=strict` and `NoNewPrivileges`.

### Windows (scheduled task as a local user)

In an elevated PowerShell (7.1+ for `-MaskInput`):

```powershell
$pw = Read-Host -AsSecureString "Password for the keybroker account"
New-LocalUser keybroker -Password $pw -PasswordNeverExpires
py -m venv C:\keybroker
C:\keybroker\Scripts\pip install git+https://github.com/cardoner1993/agent-keybroker
New-Item -ItemType Directory C:\ProgramData\keybroker, C:\ProgramData\keybroker-logs
C:\keybroker\Scripts\keybroker keygen | Set-Content -NoNewline C:\ProgramData\keybroker\signing-key
Read-Host -MaskInput "API key" | Set-Content -NoNewline C:\ProgramData\keybroker\anthropic
Copy-Item examples\grants.toml C:\ProgramData\keybroker\   # then set: secret_file = 'C:\ProgramData\keybroker\anthropic'
icacls C:\ProgramData\keybroker /inheritance:r /grant:r "keybroker:(OI)(CI)R" "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F"
icacls C:\ProgramData\keybroker-logs /grant "keybroker:(OI)(CI)M"
[Environment]::SetEnvironmentVariable("KEYBROKER_SIGNING_KEY_FILE", "C:\ProgramData\keybroker\signing-key", "Machine")

$action = New-ScheduledTaskAction -Execute C:\keybroker\Scripts\keybroker.exe `
  -Argument 'serve --config C:\ProgramData\keybroker\grants.toml --audit C:\ProgramData\keybroker-logs\audit.jsonl'
Register-ScheduledTask keybroker -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) `
  -User keybroker -Password ([Net.NetworkCredential]::new("", $pw).Password)
```

Issue tokens from an elevated shell: `C:\keybroker\Scripts\keybroker issue anthropic --ttl 28800`. Only administrators and the `keybroker` account can read `C:\ProgramData\keybroker`.

## Use cases

- **Coding agents (Claude Code, Codex, Aider, your own).** Point the SDK base URL at the broker and give the agent a broker token instead of the key. Example for an Anthropic-compatible client (not yet tested end to end with a real client):
  ```bash
  export ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic
  export ANTHROPIC_AUTH_TOKEN=kb1....   # issued on the broker side, e.g. --ttl 28800
  ```
  Streaming (SSE) is relayed chunk by chunk, with the redaction still applied (covered by a test with a local SSE server).
  **Requirement:** a coding agent that can run shell commands must not be able to read the broker's secret store or signing key. If the agent runs as your user and the key sits in your login Keychain or in your shell env, the agent can read it directly and the broker adds little. Run the broker as a separate OS user or in a container, or run the agent in a sandbox without access to them.
- **Tool-using agents that call SaaS APIs.** Give the GitHub tool a read-only grant for one owner, not your full PAT.
- **CI jobs that run an LLM step.** The job gets a token that expires with the job and has a request budget.
- **Several agents, one key.** Each agent gets its own token, and every audit record carries the token id (`jti`), so you can see which agent did what.

## What it checks, in order

1. The grant exists (`/<grant>/...`).
2. Broker token: HMAC-SHA256 signature (constant-time compare), not expired, issued for this grant.
3. Method is allowed.
4. Path: decoded once. It rejects double encoding, `..` and `.` segments, `//`, `\`, `@`, `:` and control characters, then matches the allowlist.
5. Request budget (`--max-requests`), counted per token, thread-safe.
6. Forwarding: drops the agent's `Authorization`, `Cookie`, `Host`, hop-by-hop headers and any header with the grant's name, then adds the real key. It only ever connects to the grant's upstream and never follows redirects. Plain `http` upstreams are refused unless they are localhost.
7. Response: the key is replaced with `[REDACTED]` in headers and body, including when it is split across stream chunks. It asks the upstream for an uncompressed response so the scrub can see the bytes.
8. Audit: one JSON line per request (time, grant, token id, method, path, status, ms), scrubbed of every key.

## Limits (read these)

- **The broker protects the key. It does not make a hijacked agent harmless.** An injected agent can still do anything its grant allows, until the token expires or its budget runs out. That is why grants should be narrow and tokens short. This is the confused-deputy problem, and no proxy solves it alone.
- Redaction catches the key's exact bytes. It does not catch an upstream that returns the key base64-encoded, hashed, or compressed despite the `identity` request.
- Tokens can't be revoked one by one yet. Rotate `KEYBROKER_SIGNING_KEY` to revoke all of them. Request budgets live in memory and reset when the broker restarts.
- **The isolation is only as good as the boundary between agent and broker.** Anyone who can read `KEYBROKER_SIGNING_KEY` can mint tokens. Anything running as the broker's OS user can read the keys from wherever the broker reads them (env, Keychain, 1Password session) or from its memory. For an agent with shell access, run the broker as a different user or in a container.
- Chunked request bodies are refused (411). Responses are capped at 50 MB.
- `:` in a path is refused, which blocks APIs that use it (for example Gemini's `models/x:generateContent`).
- Each request opens a new upstream connection (and TLS handshake). Fine for agents, not tuned for high throughput.
- Not audited by a third party. Treat it as a well-tested starting point.

## Development

```bash
uv run pytest           # 31 tests: forged/expired tokens, path tricks, redirects, echo, budget, streaming
uv run python demo.py
```

Layout:

```
src/keybroker/
  policy.py   grants, config loading, path checks
  tokens.py   issue / verify broker tokens
  proxy.py    the HTTP proxy, streaming redaction, audit log
  cli.py      serve | issue | keygen
demo.py       injected-agent demo (also provides the fake servers for tests)
examples/     grants.toml with Anthropic, GitHub, OpenAI
deploy/       launchd plist (macOS), systemd unit (Linux)
```

## License

MIT
