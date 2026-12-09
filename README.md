# logAi

**Server monitoring that reads your logs for you.** logAi watches one Linux server: it samples
it every 5 minutes, emails you (or messages you on Telegram) the moment something breaks, and every morning sends a report
whose first paragraph an AI wrote from your metrics and logs. A local dashboard shows what's
being watched, what's wrong, and exactly what the AI and email have cost.

No agent fleet, no SaaS, no database server: a Python package, two systemd timers and SQLite.

![The logAi dashboard, with demo data](docs/dashboard.png)

```
[ALERT] [PROD] my-server: nginx.service is failed (failed)
[RESOLVED] [PROD] my-server: nginx.service is failed (failed)
[WARN] [PROD] my-server daily report 2026-12-06
```

## What it does

- **Every 5 minutes**: records CPU, load, RAM, swap, disk, systemd service state and the nginx
  5xx count. Emails an `[ALERT]` the moment a critical condition starts (a service down or
  restarted, disk ≥ 90%, RAM nearly gone, a 5xx spike), repeats at most hourly while it lasts,
  and sends `[RESOLVED]` when it clears.
- **Attack watch**: every 5 minutes, reads new nginx access log lines for vulnerability scanners
  (`/.env`, `/wp-login.php`, `/phpmyadmin`…), injection attempts, attack tools (sqlmap, nikto,
  nuclei…), 404 crawlers and floods, and flags the IPs behind them.
- **Every morning**: reads the last 24 hours of samples and logs (uwsgi and Celery app logs,
  journald units, nginx, SSH/sudo, fail2ban, TLS expiry), sets the status from fixed thresholds
  (`[OK]` / `[WARN]` / `[CRIT]`), asks an AI model for a short summary of the **redacted**
  report, and emails it with `report.md` and `report.json` attached.
- **Dashboard**: a read-only page on `localhost` showing services, charts for the last 24
  hours, active alerts and their history, recent SSH logins and sudo use, the last report,
  certificates, and spend: AI cost this month against your budget, tokens used, and emails
  sent against your Resend quota.
- **Login alerts**: an email when someone logs in over SSH from an IP not seen in the last 30
  days (or on every login, or never: `[alerts] ssh_login`).
- **MCP server**: ask Claude or any MCP client "any alarms on my server?" and it checks
  status, alerts, logins, the last report, metrics and spend. Read-only.

The AI never decides anything. Status and alerts come from thresholds you can read in the
config; the model only writes the summary paragraph, and logAi works fine without it.

## Try the dashboard in 10 seconds

```sh
git clone https://github.com/Kweku7k/LogAI.git logai && cd logai
python3 -m venv .venv && .venv/bin/pip install -r logai/requirements.txt
.venv/bin/python -m logai.demo          # demo data, then open http://localhost:8787
```

## Install on a server

Requirements: a Linux server with systemd and Python 3.11+, a [Resend](https://resend.com)
account with a verified sending domain, and optionally an [OpenRouter](https://openrouter.ai)
key for the AI summary. Tested on Ubuntu 24.04.

1. **Secrets.** Copy `logai/.env.example` to `logai/.env` and fill it in: a sending-only
   Resend key, `MAIL_FROM` on your verified domain, `MAIL_TO`, and optionally
   `OPENROUTER_API_KEY`. `logai/.env` is gitignored.
2. **Config.** Copy `logai/config.example.toml` somewhere outside the repo (say
   `~/logai-myserver.toml`) and list your services, app logs, journald units and domains.
3. **Deploy** from your laptop (asks for your sudo password on the server):

   ```sh
   logai/deploy/deploy.sh you@your-server --swap --push-env --config ~/logai-myserver.toml
   ```

   The server clones this repo into `/opt/logai` (or pulls, if it's already there); only your
   config and `.env` travel from your laptop, streamed over ssh. Prefer doing it by hand on
   the server? Put the config in `/etc/logai/config.toml` and the secrets in `/etc/logai/.env`, then:

   ```sh
   sudo git clone https://github.com/Kweku7k/LogAI.git /opt/logai
   sudo bash /opt/logai/logai/deploy/install.sh --swap
   ```

   To upgrade later: `sudo git -C /opt/logai pull && sudo bash /opt/logai/logai/deploy/install.sh`.

   The installer creates an unprivileged `monitor` user, gives it
   read access to the logs it needs, builds a venv, and enables `logai-sample.timer`,
   `logai-report.timer` and `logai-dashboard.service`. `--swap` adds a 2 GB swapfile if the
   server has none. Re-running it upgrades in place.
4. **Check it**: `sudo systemctl start logai-report.service` sends a report right away.

## Telegram

Alerts, recoveries and a short version of the daily report can also go to a Telegram chat,
alongside email or instead of it.

1. Create a bot with [@BotFather](https://t.me/BotFather) and copy its token.
2. Message the bot, or add it to your team's group and post something there.
3. Put `TELEGRAM_BOT_TOKEN` in the `.env`, then find the chat id and check it works:

   ```sh
   cd /opt/logai && sudo -u monitor venv/bin/python -m logai.telegram --chat-id
   # put the id in TELEGRAM_CHAT_ID, then:
   sudo -u monitor venv/bin/python -m logai.telegram --test
   ```

Every alert goes to every configured channel and counts as sent if any of them delivered it, so
a Resend outage doesn't silence Telegram. Messages are redacted like the emails. `[telegram]` in
the config turns the daily report message off (`daily_report = false`) or masks IPs.

## Attack watch

Every public server is probed all day. logAi sorts each request in the nginx access log into one
kind and counts them per IP every 5 minutes:

| Kind | What it means | Flagged at (per 5 min) |
|---|---|---|
| `tool` | the User-Agent is an attack tool (sqlmap, nikto, nuclei, zgrab…) | 2 |
| `inject` | SQL injection, script or path traversal in the address | 3 |
| `probe` | a refused request for a file your app doesn't have (`/.env`, `/wp-login.php`, `/.git/config`…) | 4 |
| `notfound` | a burst of 404s: crawling for hidden pages | 40 |
| `throttled` | a burst of 429s: a flood your rate limits are holding | 30 |

Flagged IPs show on the dashboard, in `list_attacks` over MCP, and in the daily report's
"Attacks" section with the worst offenders. `tool` and `inject` also send an alert (change it with
`[attacks] alert_kinds`); scanners and crawlers don't, or you'd be alerted all day.

The daily report also warns when a sensitive file (`/.env`, `/.git/config`, `*.sql` dumps…)
was answered with a 2xx. If your app returns its home page for every unknown path, those
responses are ignored (same size as `/`). Your own addresses (private ranges, `[attacks]
trusted_ips`) are never counted. Neither are Cloudflare edge IPs: without `real_ip_header`
nginx can't see who the visitor really is.

## Actions you approve in Telegram

With `[actions] enabled = true`, logAi doesn't only tell you what's wrong: it proposes the fix in
your Telegram chat with **Approve** / **Reject** buttons, and runs it only after an approver taps
Approve. There are three actions, and nothing else can run:

| Action | Proposed when | What runs |
|---|---|---|
| Block IP | an IP is flagged by the attack watch (`block_kinds`) | drop its traffic for `block_hours` (nftables set with a timeout; works for Docker-published ports too) |
| Unblock IP | (by hand) | remove it from the set |
| Restart service | a unit in `[services] names` is down | `systemctl restart <unit>` |

How it stays safe:

- Only Telegram user ids in `approvers` can decide, and only in your `TELEGRAM_CHAT_ID`. Proposals
  expire after `expire_minutes`.
- `logai-bot.service` (user `monitor`, no privileges) records the decision and queues the action.
  `logai-act.service` (root, started by `logai-act.path` when something is queued) checks it again
  against the root-owned config before running it. It refuses private addresses,
  `trusted_ips` / `never_block`, and any IP that logged in over SSH in the last 30 days (from
  `who` and `last`, so you can't lock yourself out), and only restarts listed units.
- The AI never writes a command. Actions are a fixed list with validated arguments, and the
  result is posted back to the chat and shown on the dashboard.

Turn it on with `enabled = true` and your Telegram user id (from @userinfobot) in `approvers`,
then re-run the installer. Use a bot of its own for logAi: the bot long-polls Telegram, which
doesn't work for a bot that has a webhook set elsewhere.

## Python apps: errors with the line they came from

`logai/handler.py` is a logging handler for your own Python apps (Flask, Django, FastAPI,
Celery…). It writes warnings and errors as JSON lines, and for an exception it records the type,
the full traceback and the innermost frame in *your* code, like `shop/checkout.py:142 in add_item`.
It only uses the standard library, so you can copy the one file into your app:

```python
import logging
from logai_handler import install   # the file copied in as logai_handler.py

install("/var/log/shop/logai.jsonl")   # root logger, WARNING and up, plus uncaught exceptions
```

Then point logAi at it:

```toml
[apps.shop]
path = "/var/log/shop/logai.jsonl"
format = "json"
```

The first time an error with a new type and location appears you get an alert ("New error in
shop: KeyError: 'cart_id' (at shop/checkout.py:142 in add_item)" with the end of the traceback).
Repeats are counted but don't alert again. The dashboard lists them under "App errors", MCP has
`list_app_errors`, and the daily report groups them with their tracebacks for the AI summary.
Give the `monitor` user read access to the file (for example group `adm`, mode 640).

## Apps on Render

Not everything runs on a server you can SSH into. For apps on [Render](https://render.com), logAi
reads the logs through Render's API on the same 5-minute timer, from the same server (or any
machine) logAi runs on:

```toml
[render.services]
api = "srv-abc123"          # the service id from the Render dashboard
```

Put `RENDER_API_KEY` (Render → Account Settings → API Keys) in the `.env` and check it with
`python -m logai.platforms.render --check`. Per service, logAi records requests, 4xx and 5xx from
Render's request logs and the app's error lines. It alerts on a 5xx spike
(`status_5xx_per_sample`), on the first time each distinct error appears, and when the API keeps
failing. The daily report gets a "Hosted services" section.

On Render, call `install(None)` from `logai/handler.py` (JSON lines on stdout) so errors arrive
with their exception type and `file:line`. Plain log lines at level error are counted by message.

## The dashboard

It listens on `127.0.0.1:8787` only and has no login, so reach it through SSH:

```sh
ssh -L 8787:127.0.0.1:8787 you@your-server
# then open http://localhost:8787
```

It refuses to start on any other address, rejects requests whose `Host` isn't localhost (so a
web page can't reach it by DNS rebinding), only answers `GET`, opens the database read-only,
and serves reports under a strict Content-Security-Policy. `/api/summary` returns the same data
as JSON.

Set `ai_budget_usd`, `email_monthly_quota` and `email_daily_quota` under `[dashboard]` to see
spend as progress bars.

## MCP: check alarms from an AI assistant

`python -m logai.mcp_server` exposes eight read-only tools: `get_status`, `list_alerts`,
`recent_logins`, `list_attacks`, `list_app_errors`, `get_latest_report`, `get_metrics` and `get_spend`. What they return is
redacted like the email, with IPs masked (`[mcp] mask_ips`).

**Over SSH (nothing to open up).** Any client that can run a command, as a user with sudo
(use a key without a passphrase prompt, or an ssh-agent):

```json
{"mcpServers": {"logai": {"command": "ssh", "args": ["you@your-server",
  "cd /opt/logai && sudo -u monitor venv/bin/python -m logai.mcp_server --stdio --config /etc/logai/config.toml --env /etc/logai/.env"]}}}
```

**Over HTTP.** Add a token to `/etc/logai/.env` and re-run the installer; it starts
`logai-mcp.service` on `127.0.0.1:8790/mcp`:

```sh
echo "LOGAI_MCP_TOKEN=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')" | sudo tee -a /etc/logai/.env >/dev/null
sudo bash /opt/logai/logai/deploy/install.sh
```

Every request needs `Authorization: Bearer <token>`. It only listens on localhost: use an SSH
tunnel (`ssh -L 8790:127.0.0.1:8790 you@your-server`, then `http://localhost:8790/mcp`), or put
it behind your HTTPS reverse proxy and list the public hostname under `[mcp] allowed_hosts`.
Never serve it over plain HTTP on the internet.

## What it costs

- **Email**: Resend's free plan covers 3,000 emails a month (100 a day). A quiet server
  sends one report a day plus the occasional alert.
- **AI**: one call a day. With the default `anthropic/claude-haiku-4.5` on OpenRouter, a full
  report (capped at 30,000 characters in, 1,200 tokens out) costs about one to two US cents.
  Every call's actual cost, as reported by OpenRouter, is recorded and shown on the dashboard.
- **Server**: the units are capped (`MemoryMax`, `CPUQuota`, `Nice`, idle IO,
  `OOMScoreAdjust=500`), so under memory pressure logAi is killed before your apps are.

## Privacy and security

- **Redaction before anything leaves the box.** DSNs, `password=` and other `key=value`
  secrets, bearer tokens, JWTs, common API key formats (Stripe, OpenAI, Resend, Slack, GitHub,
  AWS), emails and international phone numbers are masked in both the email and the AI input.
  Add your own patterns (local phone formats, customer IDs) under `[redaction] extra_patterns`.
  IPs are masked to `a.b.c.x` for the AI and kept in your own inbox (configurable).
- **Prompt injection.** Log lines are written by whoever sends you requests. The report is
  passed to the model strictly as data, the model can't change the status, and its output is
  redacted and HTML-escaped again.
- **No data retention.** OpenRouter is asked to route only to providers that don't retain or
  train on prompts (`deny_data_collection`).
- **Least privilege.** logAi runs as `monitor`, a system user without a shell. It reads logs
  through group `adm` and `systemd-journal`, never through your app's group (which can usually
  read your app's secrets). Only today's and yesterday's app logs are opened to it. Its own
  secrets live in `/etc/logai/.env`, mode 600.

## Configuration

Everything that isn't a secret lives in `/etc/logai/config.toml`; anything you leave out
falls back to [logai/config.example.toml](logai/config.example.toml), which documents every
option:

| Section | What |
|---|---|
| `[services] names` | systemd units to watch; any not `active` triggers an alert |
| `[apps.<name>]` | app log files, `format = "uwsgi"` or `"celery"` |
| `[journal] units` | units that log to journald instead of a file |
| `[ssl] domains` | certificates to check (public and, optionally, the origin on 127.0.0.1) |
| `[thresholds]` | when to warn and when to alert |
| `[attacks]` | attack watch on/off, which kinds alert, thresholds, trusted IPs |
| `[telegram]` | daily report message on/off, IP masking (secrets in the `.env`) |
| `[actions]` | approval-gated actions: on/off, approvers, what to propose, block length |
| `[render]` | Render services to read logs from, 5xx alert threshold |
| `[ai]` | model, limits, `enabled = false` to turn the summary off |
| `[redaction]` | IP masking and extra patterns |
| `[dashboard]` | port, budget and quotas |
| `[mcp]` | MCP port, IP masking, allowed hostnames behind a proxy |

`HEALTHCHECK_URL` in the `.env` is an optional dead-man's switch (for example a
[healthchecks.io](https://healthchecks.io) check with a one-day period) so you hear about it if
the daily report stops arriving.

## Useful commands

```sh
systemctl list-timers | grep logai
journalctl -u logai-sample -n 20
journalctl -u logai-dashboard -n 20
journalctl -u logai-mcp -n 20
ls /var/lib/logai/reports/
```

## Development

```sh
python3 -m venv .venv && .venv/bin/pip install -r logai/requirements.txt pytest
.venv/bin/python -m pytest logai/tests
# a full report from the test fixtures, nothing sent:
.venv/bin/python -m logai.main --dry-run --no-ai --fixtures logai/tests/fixtures \
  --config logai/tests/fixtures/config.toml --env /nonexistent --at 2026-11-23T07:00:00Z --out out
open out/email.html
```

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Collectors live in
`logai/collectors/`; each returns plain data and must never crash the report (failures are
reported as findings). Please only use synthetic logs in tests and examples, and report
security issues privately as described in [SECURITY.md](SECURITY.md).

## Roadmap

- **Ask about an incident**: retrieve the log lines around an error (RAG over past logs) so the
  AI explains what failed with the full context, and answer follow-up questions.
- **More channels**: Slack alongside email and Telegram.
- **More collectors**: PostgreSQL, Docker, gunicorn; Railway and Fly.io next to Render, and Vercel
  through log drains.

## Community

Join the engineer chat on Telegram: https://t.me/elonvibecoders

## License

[MIT](LICENSE)
