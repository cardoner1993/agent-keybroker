#!/bin/bash
# Install keybroker as a launchd service running as the hidden user _keybroker.
# Run it from a root-owned clone, never from a checkout an agent can write (see README):
#   D=$(sudo mktemp -d) && sudo git clone -q --depth 1 --branch v0.2.4 https://github.com/cardoner1993/agent-keybroker "$D" && sudo bash "$D/deploy/macos/install.sh"
# Safe to re-run: it reinstalls the code from the clone and restarts the service, the keys are kept.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
cd "$(dirname "$0")/../.."

writable_by_others() { find "$@" \( ! -user root -o -perm -g+w -o -perm -o+w \) ! -type l -print -quit; }
if [[ -n "$(writable_by_others .)" ]]; then
  echo "this checkout can be changed by a non-root user, so an agent could have edited what runs as root."
  echo "install from a root-owned clone instead (see README)"
  exit 1
fi

USER_NAME=_keybroker
ID=309  # must be free for both users and groups (399 is com.apple.access_ssh)
ROOT=/opt/keybroker
PLIST=/Library/LaunchDaemons/io.github.cardoner1993.keybroker.plist

# The service gets its own Python: Homebrew and python.org installs are writable by admin users.
PBS=20261201
case $(uname -m) in
  arm64) PY_ARCH=aarch64 PY_SHA=2b0c3a141c5af9ea19383ecfc42fd52158e9ef74cfdaf5a18050534436bf27b1 ;;
  x86_64) PY_ARCH=x86_64 PY_SHA=2ed9f2af4634f6bf424ef4b0f931a8df5fca11c5f2bf102f1663b7c10dc5b423 ;;
  *) echo "unsupported CPU $(uname -m)"; exit 1 ;;
esac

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

mkdir -p $ROOT
chown root:wheel $ROOT
if [[ ! -x $ROOT/python/bin/python3 ]]; then
  echo "installing Python 3.13 into $ROOT/python"
  TMP=$(mktemp -d)
  curl -fsSL -o "$TMP/py.tgz" "https://github.com/astral-sh/python-build-standalone/releases/download/$PBS/cpython-3.13.18%2B$PBS-$PY_ARCH-apple-darwin-install_only.tar.gz"
  echo "$PY_SHA  $TMP/py.tgz" | shasum -a 256 -c - >/dev/null
  tar -xzf "$TMP/py.tgz" -C $ROOT
  rm -rf "$TMP"
fi
chown -R root:wheel $ROOT/python
chmod -R go-w $ROOT/python
if ! grep -qx "home = $ROOT/python/bin" $ROOT/pyvenv.cfg 2>/dev/null; then
  rm -rf $ROOT/bin $ROOT/lib $ROOT/include $ROOT/pyvenv.cfg
  $ROOT/python/bin/python3 -m venv $ROOT
fi
$ROOT/bin/pip install -q --force-reinstall .
if [[ -n "$(writable_by_others $ROOT/python $ROOT/bin $ROOT/lib)" ]]; then
  echo "the service's code can be changed by a non-root user: $(writable_by_others $ROOT/python $ROOT/bin $ROOT/lib)"
  exit 1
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
