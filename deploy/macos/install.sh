#!/bin/bash
# Install keybroker as a launchd service running as the hidden user _keybroker.
# Run from the repo root: sudo bash deploy/macos/install.sh
# Safe to re-run: every step is skipped when already done.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
cd "$(dirname "$0")/../.."

USER_NAME=_keybroker
ID=309  # must be free for both users and groups (399 is com.apple.access_ssh)
ROOT=/opt/keybroker
PLIST=/Library/LaunchDaemons/io.github.cardoner1993.keybroker.plist

PY=$(ls /opt/homebrew/bin/python3.1[1-9] /usr/local/bin/python3.1[1-9] 2>/dev/null | tail -1 || true)
[[ -n "$PY" ]] || { echo "need Python 3.11+ (brew install python@3.13)"; exit 1; }

if [[ -z "$(dscl . -read /Groups/$USER_NAME PrimaryGroupID 2>/dev/null)" ]]; then
  dscl . -create /Groups/$USER_NAME PrimaryGroupID $ID
fi
if ! id "$USER_NAME" >/dev/null 2>&1; then
  echo "creating hidden user $USER_NAME (uid $ID, no login)"
  dscl . -create /Users/$USER_NAME UniqueID $ID
  dscl . -create /Users/$USER_NAME PrimaryGroupID $ID
  dscl . -create /Users/$USER_NAME UserShell /usr/bin/false
  dscl . -create /Users/$USER_NAME NFSHomeDirectory /var/empty
  dscl . -create /Users/$USER_NAME Password '*'
fi

if [[ ! -x $ROOT/bin/keybroker ]]; then
  "$PY" -m venv $ROOT
  $ROOT/bin/pip install -q git+https://github.com/cardoner1993/agent-keybroker
fi

mkdir -p $ROOT/etc $ROOT/var
chown -R $USER_NAME:$USER_NAME $ROOT/etc $ROOT/var
chmod 700 $ROOT/etc

if [[ ! -s $ROOT/etc/signing-key ]]; then
  (umask 077 && $ROOT/bin/keybroker keygen > $ROOT/etc/signing-key)
fi
if [[ ! -s $ROOT/etc/anthropic ]]; then
  read -rsp "Paste the Anthropic API key, then Enter: " KEY; echo
  (umask 077 && printf %s "$KEY" > $ROOT/etc/anthropic)
  unset KEY
fi
[[ -f $ROOT/etc/grants.toml ]] || cp deploy/grants.toml $ROOT/etc/grants.toml
chown $USER_NAME:$USER_NAME $ROOT/etc/*
chmod 600 $ROOT/etc/*

if [[ ! -f /etc/pam.d/sudo_local ]]; then
  echo "turning on Touch ID for sudo"
  sed 's/^#auth/auth/' /etc/pam.d/sudo_local.template > /etc/pam.d/sudo_local
fi

cp deploy/macos/io.github.cardoner1993.keybroker.plist $PLIST
launchctl bootout system $PLIST 2>/dev/null || true
launchctl bootstrap system $PLIST

for _ in $(seq 1 20); do
  curl -sf -H "Host: 127.0.0.1:8787" http://127.0.0.1:8787/healthz >/dev/null && break
  sleep 0.5
done
curl -sf -H "Host: 127.0.0.1:8787" http://127.0.0.1:8787/healthz >/dev/null \
  && echo "keybroker is running on http://127.0.0.1:8787 as $USER_NAME" \
  || { echo "broker did not start, see $ROOT/var/stderr.log"; exit 1; }

echo
echo "Now remove copies an agent running as you could read:"
echo "  security delete-generic-password -s keybroker-anthropic"
echo "  rm -rf ~/.config/keybroker"
