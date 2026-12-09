# logAi hosted

The multi-user web version of logAi, for apps that don't run on a server of your own. Each user signs up,
adds their apps, and brings their own AI key and Telegram bot. The single-server install described in the
main README doesn't need any of this.

## What it reads

| Source | How | Plans |
|---|---|---|
| Vercel | Streams the runtime logs of the latest production deployment through Vercel's API (token from Account Settings → Tokens) | All plans, including Hobby. Hobby keeps logs for one hour, so the stream stays open and reconnects every 10 minutes to follow new deployments. |
| Railway | Pulls deployment logs and HTTP logs through Railway's GraphQL API every 5 minutes (account, team or project token) | All plans |
| Render | Pulls app and request logs through Render's API every 5 minutes (API key) | All plans |
| Any app | The app posts errors to a private ingest URL: Python logging handler, a Next.js `instrumentation.ts` hook, Node's `uncaughtException`, curl, or a Vercel log drain (Pro) | Anything that can make an HTTPS request |

Errors are grouped by exception type and the innermost frame of the user's own code, found in Python
tracebacks and JavaScript stacks (frames in `site-packages` and `node_modules` are skipped). The first error
of each group and any 5-minute window with too many 5xx responses send a Telegram message through the user's
own bot. With an AI key saved (OpenRouter, Anthropic or OpenAI), the alert includes a short explanation, and
any error can be explained from the page.

## Security

- Passwords are hashed with scrypt. Sessions are random tokens stored as SHA-256 hashes, in `HttpOnly`,
  `SameSite=Lax`, `Secure` cookies. Every form carries a CSRF token, and POSTs from another origin are refused.
- AI keys, platform tokens, Telegram bot tokens and ingest tokens are encrypted with a key derived from
  `LOGAI_SECRET_KEY`. Ingest URLs are matched by hash.
- Log text is passed through logAi's redaction (tokens, passwords, keys) before it is stored or sent to an AI.
- The server only calls fixed hosts (the platform APIs, the AI providers and api.telegram.org), so users can't
  make it fetch arbitrary URLs.
- Failed logins are limited to 10 per IP and per email every 15 minutes, sign-ups to 5 per IP per hour, and
  ingest to 300 requests per source per minute (512 KB per request).
- The pages run no JavaScript and are served with a strict Content-Security-Policy.

## Run it

```sh
docker build -f logai/hosted/Dockerfile -t logai-hosted .
docker run -p 8000:8000 -v logai-data:/data \
  -e LOGAI_SECRET_KEY="$(openssl rand -hex 32)" -e LOGAI_BASE_URL=https://logai.example.com logai-hosted
```

| Variable | Meaning |
|---|---|
| `LOGAI_SECRET_KEY` | Required, 32+ characters. Encrypts stored secrets; keep it, or users must re-enter their keys. |
| `LOGAI_BASE_URL` | The public URL, used in the ingest URLs shown to users. |
| `LOGAI_DB` | SQLite file (default `/data/logai-hosted.db`); put `/data` on a volume. |
| `LOGAI_SIGNUP` | `open` (default) or `closed`. |
| `LOGAI_AI_DAILY_CAP` | AI explanations per user per day (default 40). |

Put it behind HTTPS (the session cookie is `Secure`). It is one process: the web app and the background
worker that reads the platforms. Run a single instance.
