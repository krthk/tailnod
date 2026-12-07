#!/bin/bash
# Install or upgrade the tailnod hub on this machine.
#   sudo ./install-hub.sh [--state-dir DIR]
# The bot token is never passed on the command line: set it afterwards with
#   sudo tailnod-hub set-token          (reads stdin / prompts without echo)
#   sudo tailnod-hub set-approver <telegram-user-id>
set -euo pipefail

STATE_DIR=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --state-dir) STATE_DIR="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
if [[ -z "$STATE_DIR" ]]; then
  # Upgrades keep the configured state directory.
  STATE_DIR="$(/usr/bin/python3 -I -c 'import json; print(json.load(open("/etc/tailnod-hub/config.json"))["state_dir"])' 2>/dev/null || echo /var/lib/tailnod-hub)"
fi
[[ "$STATE_DIR" == /* && "$STATE_DIR" =~ ^[A-Za-z0-9/_.-]+$ ]] || { echo "--state-dir must be a plain absolute path" >&2; exit 2; }
[[ "$(id -u)" == 0 ]] || { echo "run as root" >&2; exit 1; }
command -v tailscale >/dev/null || { echo "tailscale is required" >&2; exit 1; }
[[ -x /usr/bin/python3 ]] || { echo "/usr/bin/python3 is required" >&2; exit 1; }
/usr/bin/python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || { echo "python3 >= 3.9 required" >&2; exit 1; }
command -v runuser >/dev/null || { echo "runuser (util-linux) is required" >&2; exit 1; }

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB=/usr/local/lib/tailnod-hub

if ! id -u tailnod >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --home-dir /nonexistent \
    --shell "$(command -v nologin || echo /usr/sbin/nologin)" tailnod
fi

# State directory: never created on top of an unmounted filesystem.
if [[ ! -d "$STATE_DIR" ]]; then
  parent="$(dirname "$STATE_DIR")"
  [[ "$STATE_DIR" == /var/lib/tailnod-hub ]] || { echo "$STATE_DIR does not exist; create it (e.g. as a dataset) first" >&2; exit 1; }
  install -d -o root -g root -m 0755 "$parent"
  install -d -o tailnod -g tailnod -m 0700 "$STATE_DIR"
fi
# Recursive: after an OS-disk rebuild the tailnod user may come back with different ids.
chown -R tailnod:tailnod "$STATE_DIR"
chmod 0700 "$STATE_DIR"

# Code: root-owned, world-readable, nothing writable by the service.
rm -rf "$LIB.new"
install -d -o root -g root -m 0755 "$LIB.new" "$LIB.new/tailnod" "$LIB.new/client" "$LIB.new/bin"
install -o root -g root -m 0644 "$SRC"/tailnod/*.py "$LIB.new/tailnod/"
install -o root -g root -m 0644 "$SRC/client/run" "$SRC/client/install.sh.in" "$LIB.new/client/"
install -o root -g root -m 0755 "$SRC/bin/tailnod-hub" "$LIB.new/bin/"
rm -rf "$LIB.old"
[[ -d "$LIB" ]] && mv "$LIB" "$LIB.old"
mv "$LIB.new" "$LIB"
rm -rf "$LIB.old"
ln -sfn "$LIB/bin/tailnod-hub" /usr/local/sbin/tailnod-hub

install -d -o root -g tailnod -m 0750 /etc/tailnod-hub
if [[ -f /etc/tailnod-hub/config.json ]]; then
  /usr/bin/python3 -I - "$STATE_DIR" <<'PY'
import json, sys
p = "/etc/tailnod-hub/config.json"
cfg = json.load(open(p))
cfg["state_dir"] = sys.argv[1]
open(p, "w").write(json.dumps(cfg, indent=2) + "\n")
PY
fi

sed "s|@STATE_DIR@|$STATE_DIR|g" "$SRC/systemd/tailnod-hub.service.in" > /etc/systemd/system/tailnod-hub.service
chmod 0644 /etc/systemd/system/tailnod-hub.service
systemctl daemon-reload

if [[ -f /etc/tailnod-hub/bot.token && -f /etc/tailnod-hub/config.json ]]; then
  systemctl enable --now tailnod-hub.service
  systemctl restart tailnod-hub.service
  echo "tailnod hub installed and (re)started."
else
  cat <<MSG
tailnod hub installed. Next:
  sudo tailnod-hub set-token                     # paste the BotFather token (input hidden)
  sudo tailnod-hub set-approver <your-telegram-user-id>
  # send /start to the bot from that Telegram account, then:
  sudo tailnod-hub test
  sudo systemctl enable --now tailnod-hub
MSG
fi
