#!/usr/bin/env bash
# Run from your laptop: copy logAi to the server and run install.sh there.
#   logai/deploy/deploy.sh user@server [--swap] [--push-env] [--config path/to/config.toml]
#
#   --swap         create a 2G swapfile if the box has no swap
#   --push-env     copy logai/.env (local, gitignored) to /etc/logai/.env
#   --config FILE  install FILE as /etc/logai/config.toml (keep your real config outside the repo)
# The user needs sudo on the server; you'll be asked for its password.
set -euo pipefail
HOST="${1:?usage: deploy.sh user@server [--swap] [--push-env] [--config FILE]}"; shift
HERE="$(cd "$(dirname "$0")/.." && pwd)"
INSTALL_ARGS=() PUSH_ENV=0 CONFIG=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --swap) INSTALL_ARGS+=(--swap) ;;
    --push-env) PUSH_ENV=1 ;;
    --config) CONFIG="${2:?--config needs a file}"; shift ;;
    *) echo "unknown flag $1"; exit 1 ;;
  esac
  shift
done
[[ -z "$CONFIG" || -f "$CONFIG" ]] || { echo "no such config: $CONFIG"; exit 1; }
[[ $PUSH_ENV == 0 || -f "$HERE/.env" ]] || { echo "no $HERE/.env to push"; exit 1; }

# Files with secrets go through a private temp dir on the server, never world-readable.
STAGE=$(ssh "$HOST" 'mktemp -d /tmp/logai.XXXXXX')
rsync -az --delete --exclude '.env' --exclude '__pycache__' --exclude 'tests' --exclude 'out' \
  "$HERE/" "$HOST:$STAGE/logai/"
[[ -n "$CONFIG" ]] && scp -q "$CONFIG" "$HOST:$STAGE/config.toml"
[[ $PUSH_ENV == 1 ]] && scp -q "$HERE/.env" "$HOST:$STAGE/env"

ssh -t "$HOST" "set -e; S=$STAGE
  sudo mkdir -p /opt/logai /etc/logai
  sudo rsync -a --delete \$S/logai/ /opt/logai/logai/
  if [ -f \$S/config.toml ]; then sudo install -m 640 \$S/config.toml /etc/logai/config.toml; echo 'installed /etc/logai/config.toml'; fi
  if [ -f \$S/env ]; then sudo install -m 600 \$S/env /etc/logai/.env; echo 'installed /etc/logai/.env'; fi
  rm -rf \$S
  sudo bash /opt/logai/logai/deploy/install.sh ${INSTALL_ARGS[*]:-}"
