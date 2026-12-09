#!/usr/bin/env bash
# Install/upgrade logai on the droplet. Idempotent; safe to re-run.
#   sudo bash /opt/logai/logai/deploy/install.sh [--swap]
set -euo pipefail

APP=/opt/logai
ETC=/etc/logai
VAR=/var/lib/logai
SRC="$APP/logai"
WITH_SWAP=0
[[ "${1:-}" == "--swap" ]] && WITH_SWAP=1

[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
[[ -d "$SRC" ]] || { echo "expected code at $SRC"; exit 1; }
log() { printf '\n==> %s\n' "$*"; }

if [[ $WITH_SWAP == 1 ]] && ! swapon --show | grep -q .; then
  log "Creating 2G swap file"
  avail_kb=$(df --output=avail / | tail -1)
  if (( avail_kb < 4 * 1024 * 1024 )); then
    echo "less than 4 GB free on /, skipping swap"; else
    fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
    grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    echo 'vm.swappiness=10' > /etc/sysctl.d/99-swappiness.conf && sysctl -q -p /etc/sysctl.d/99-swappiness.conf
  fi
fi

log "Packages"
need=()
python3 -c 'import ensurepip' 2>/dev/null || need+=("python3-venv")
command -v openssl >/dev/null || need+=("openssl")
if (( ${#need[@]} )); then apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${need[@]}"; fi

log "User and directories"
id monitor &>/dev/null || useradd --system --no-create-home --home-dir "$VAR" --shell /usr/sbin/nologin monitor
usermod -aG adm,systemd-journal monitor
install -d -o monitor -g monitor -m 750 "$VAR" "$VAR/reports"
# Approved actions: the bot (monitor) queues them here, logai-act.service (root) runs them.
install -d -o monitor -g monitor -m 700 "$VAR/act" "$VAR/act/queue" "$VAR/act/done"
install -d -o root -g monitor -m 750 "$ETC"
[[ -f "$ETC/config.toml" ]] || install -o root -g monitor -m 640 "$SRC/config.example.toml" "$ETC/config.toml"
chown root:monitor "$ETC/config.toml"; chmod 640 "$ETC/config.toml"
if [[ ! -f "$ETC/.env" ]]; then
  install -o monitor -g monitor -m 600 "$SRC/.env.example" "$ETC/.env"
  echo "!! Fill in $ETC/.env before the first report"
fi
chown monitor:monitor "$ETC/.env"; chmod 600 "$ETC/.env"

log "Log access"
# App logs are owned by www-data (uwsgi/Celery write them). Give group adm read access so the
# monitor can read them without joining www-data, which would also let it read every app .env.
# Logrotate uses copytruncate, so the inode and this group survive rotation.
APP_LOGS=$(python3 - "$SRC/config.example.toml" "$ETC/config.toml" <<'PY' 2>/dev/null || true
import sys, tomllib
apps = {}
for p in sys.argv[1:]:          # example first, deployed config overrides
    try:
        with open(p, "rb") as f:
            apps.update(tomllib.load(f).get("apps", {}))
    except OSError:
        pass
print("\n".join(a["path"] for a in apps.values()))
PY
)
for f in $APP_LOGS; do
  [[ -e "$f" ]] || { echo "missing app log: $f"; continue; }
  # Only today's and yesterday's file: the daily report reads 24 hours. Older rotations stay
  # private to the app (old logs may hold data written before an app stopped logging it).
  for g in "$f" "$f".1; do [[ -e "$g" ]] && chgrp adm "$g" && chmod g+r "$g"; done
done
# Paths and globs that logrotate rules cover (the text before each "{").
ROTATED=$(sed -n 's/{.*//p' /etc/logrotate.conf /etc/logrotate.d/* 2>/dev/null | tr -s ' \t' '\n' | grep '^/' || true)
for f in $APP_LOGS; do
  covered=0
  for p in $ROTATED; do [[ "$f" == $p ]] && { covered=1; break; }; done
  (( covered )) || echo "!! no logrotate rule covers $f: it will grow forever"
done
for f in /var/log/nginx/access.log /var/log/nginx/error.log /var/log/auth.log /var/log/fail2ban.log $APP_LOGS; do
  [[ -e "$f" ]] || { echo "missing: $f"; continue; }
  sudo -u monitor test -r "$f" && echo "readable: $f" || echo "NOT readable by monitor: $f ($(stat -c '%U:%G %a' "$f"))"
done

log "Python venv"
[[ -x "$APP/venv/bin/python" ]] || python3 -m venv "$APP/venv"
"$APP/venv/bin/pip" install -q --upgrade pip
"$APP/venv/bin/pip" install -q -r "$SRC/requirements.txt"
chown -R root:root "$APP" && chmod -R go-w "$APP" && chmod -R o+rX "$APP"

log "systemd units"
for u in logai-sample.service logai-sample.timer logai-report.service logai-report.timer logai-dashboard.service logai-mcp.service \
         logai-bot.service logai-act.service logai-act.path; do
  install -m 644 "$SRC/deploy/$u" "/etc/systemd/system/$u"
done
systemctl daemon-reload
systemctl enable --now logai-sample.timer logai-report.timer logai-dashboard.service
systemctl restart logai-dashboard.service
if grep -qE '^LOGAI_MCP_TOKEN=.{24,}' "$ETC/.env"; then
  systemctl enable -q logai-mcp.service && systemctl restart logai-mcp.service && echo "MCP server on 127.0.0.1:8790/mcp"
else
  systemctl disable -q --now logai-mcp.service 2>/dev/null || true
  echo "MCP server off: add LOGAI_MCP_TOKEN to $ETC/.env and re-run this to turn it on"
fi

ACTIONS=$(python3 - "$ETC/config.toml" <<'PY' 2>/dev/null || echo off
import sys, tomllib
a = tomllib.load(open(sys.argv[1], "rb")).get("actions", {})
print("on" if a.get("enabled") and a.get("approvers") else "off")
PY
)
if [[ "$ACTIONS" == on ]] && grep -qE '^TELEGRAM_BOT_TOKEN=.+' "$ETC/.env" && grep -qE '^TELEGRAM_CHAT_ID=.+' "$ETC/.env"; then
  command -v nft >/dev/null || { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables; }
  systemctl enable -q --now logai-act.path && systemctl enable -q logai-bot.service && systemctl restart logai-bot.service
  echo "Actions on: proposals go to Telegram; approvers decide"
else
  systemctl disable -q --now logai-bot.service logai-act.path 2>/dev/null || true
  echo "Actions off: set [actions] enabled = true and approvers in $ETC/config.toml, plus TELEGRAM_* in $ETC/.env"
fi

log "First sample"
systemctl start logai-sample.service && echo "sample ok" || journalctl -u logai-sample -n 30 --no-pager

systemctl list-timers --no-pager | grep -E 'NEXT|logai' || true
echo
echo "Smoke test (sends a real email):  sudo systemctl start logai-report.service && journalctl -u logai-report -n 20 --no-pager"
PORT=$(python3 -c 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb")).get("dashboard",{}).get("port",8787))' "$ETC/config.toml" 2>/dev/null || echo 8787)
echo "Dashboard (from your laptop):     ssh -L $PORT:127.0.0.1:$PORT <this server>   then open http://localhost:$PORT"
