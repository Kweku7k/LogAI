#!/usr/bin/env bash
# Install or upgrade logAi on a server from your laptop. The server pulls the code from git;
# nothing is copied except, if you ask, your config and .env (streamed over ssh).
#   logai/deploy/deploy.sh user@server [--swap] [--push-env] [--config path/to/config.toml] [--ref main]
#
#   --swap         create a 2G swapfile if the box has no swap
#   --push-env     install logai/.env (local, gitignored) as /etc/logai/.env
#   --config FILE  install FILE as /etc/logai/config.toml (keep your real config outside the repo)
#   --ref REF      branch or tag to deploy (default: main)
# The user needs sudo on the server. Same as running on the server:
#   sudo git clone https://github.com/Kweku7k/LogAI.git /opt/logai   (or: sudo git -C /opt/logai pull)
#   sudo bash /opt/logai/logai/deploy/install.sh
set -euo pipefail
HOST="${1:?usage: deploy.sh user@server [--swap] [--push-env] [--config FILE] [--ref REF]}"; shift
HERE="$(cd "$(dirname "$0")/.." && pwd)"
REPO="${LOGAI_REPO:-https://github.com/Kweku7k/LogAI.git}"
INSTALL_ARGS=() PUSH_ENV=0 CONFIG="" REF=main
while [[ $# -gt 0 ]]; do
  case "$1" in
    --swap) INSTALL_ARGS+=(--swap) ;;
    --push-env) PUSH_ENV=1 ;;
    --config) CONFIG="${2:?--config needs a file}"; shift ;;
    --ref) REF="${2:?--ref needs a branch or tag}"; shift ;;
    *) echo "unknown flag $1"; exit 1 ;;
  esac
  shift
done
[[ -z "$CONFIG" || -f "$CONFIG" ]] || { echo "no such config: $CONFIG"; exit 1; }
[[ $PUSH_ENV == 0 || -f "$HERE/.env" ]] || { echo "no $HERE/.env to push"; exit 1; }

ssh -t "$HOST" "set -e
  if [ -d /opt/logai/.git ]; then sudo git -C /opt/logai fetch -q origin && sudo git -C /opt/logai checkout -q '$REF' && sudo git -C /opt/logai pull -q --ff-only origin '$REF'
  else sudo git clone -q --branch '$REF' '$REPO' /opt/logai; fi
  sudo git -C /opt/logai log -1 --format='code: %h %s'
  sudo mkdir -p /etc/logai"
# Secrets are streamed straight into place with mode 600; they never sit in a temp file.
[[ -n "$CONFIG" ]] && ssh "$HOST" "sudo install -m 640 /dev/stdin /etc/logai/config.toml && echo 'installed /etc/logai/config.toml'" < "$CONFIG"
[[ $PUSH_ENV == 1 ]] && ssh "$HOST" "sudo install -m 600 /dev/stdin /etc/logai/.env && echo 'installed /etc/logai/.env'" < "$HERE/.env"
ssh -t "$HOST" "sudo bash /opt/logai/logai/deploy/install.sh ${INSTALL_ARGS[*]:-}"
