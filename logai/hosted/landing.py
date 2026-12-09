"""The public landing page: the belt of raw log streams crossing logAi's scanner.

Right of the line, each card is what a platform shows you: thousands of log lines. At the line it
dissolves; left of it is what logAi sends instead: one alert with the file and line, and why.
All names, IPs (documentation ranges) and numbers are made up.
"""
from __future__ import annotations

from html import escape as esc

LOGO = ('<svg viewBox="0 0 20 20" aria-hidden="true"><rect x="2" y="3.6" width="11" height="2.6" rx="1.3" '
        'fill="currentColor" opacity=".32"/><rect x="2" y="8.7" width="16" height="2.6" rx="1.3" fill="#FF5A1F"/>'
        '<rect x="2" y="13.8" width="7.5" height="2.6" rx="1.3" fill="currentColor" opacity=".32"/></svg>')


def _log(rows: list[tuple]) -> str:
    """rows: (time, level, text, kind) with kind '' | 'hl' | 'st'."""
    out = []
    for time_, lv, text, kind in rows:
        if kind == "st":
            out.append(f'<p class="st">{esc(text)}</p>')
        else:
            out.append(f'<p class="{kind}"><time>{time_}</time><span class="lv">{esc(lv)}</span>{esc(text)}</p>')
    return f'<div class="k-log">{"".join(out)}</div>'


def _bars(values: list[int], hot_from: int) -> str:
    top = max(values) or 1
    return '<div class="k-chart">' + "".join(
        f'<i{" class=hot" if i >= hot_from else ""} style="height:{v / top * 100:.0f}%"></i>' for i, v in enumerate(values)) + "</div>"


CARDS = [
    {   # Vercel, Next.js
        "cls": "c1", "lines": 12480, "alerts": 1,
        "src": ("acme-web", "vercel · production"), "tabs": ("All", "Errors", "Warnings"),
        "stat": [("12,480", "lines in the last hour"), ("41", "errors")],
        "quote": None, "chart": None,
        "log": [("14:02:09", "INFO", "GET /api/products 200 in 38ms", ""),
                ("14:02:10", "INFO", "GET /_next/static/chunks/app.js 200", ""),
                ("14:02:11", "INFO", "POST /api/cart 200 in 112ms", ""),
                ("14:02:11", "ERROR", "TypeError: Cannot read properties of undefined (reading 'id')", "hl"),
                ("", "", "at getUser (app/api/user/route.ts:17:23)", "st"),
                ("", "", "at async GET (app/api/user/route.ts:9:16)", "st"),
                ("14:02:12", "INFO", "GET /api/products 200 in 41ms", ""),
                ("14:02:12", "WARN", "Image optimization cache miss: /hero.webp", ""),
                ("14:02:13", "ERROR", "TypeError: Cannot read properties of undefined (reading 'id')", "hl"),
                ("14:02:13", "INFO", "GET / 200 in 64ms", "")],
        "out": ["<b>● New error in acme-web</b> (Vercel)", "",
                "TypeError: Cannot read properties of", "  undefined (reading 'id')",
                "<i>at app/api/user/route.ts:17 in getUser</i>", "",
                "41× in 5 min, first at 14:02 UTC", "on GET /api/user", "",
                "Why: session.user is undefined once the", "auth cookie expires, and getUser reads",
                "session.user.id without checking.", "",
                "Fix:", "  if (!session?.user) return unauthorized()"],
        "meta": ["# read: 12,480 lines", "# sent: 1 alert", "# via Telegram, 14:07 UTC"],
    },
    {   # Railway, Python worker
        "cls": "c2", "lines": 8214, "alerts": 1,
        "src": ("billing-worker", "railway · deploy logs"), "tabs": ("Deploy", "Build", "HTTP"),
        "stat": [("8,214", "lines since 09:00"), ("12", "failed jobs")],
        "quote": None, "chart": None,
        "log": [("09:14:01", "INFO", "worker ready, 4 threads", ""),
                ("09:14:02", "INFO", "job monthly-invoices started (318 customers)", ""),
                ("09:14:05", "INFO", "invoice inv_0192 created", ""),
                ("09:14:06", "ERROR", "Traceback (most recent call last):", "hl"),
                ("", "", 'File "billing/invoices.py", line 88, in build_invoice', "st"),
                ("", "", "KeyError: 'customer_id'", "st"),
                ("09:14:06", "INFO", "retrying in 30s (attempt 2 of 5)", ""),
                ("09:14:07", "INFO", "invoice inv_0193 created", ""),
                ("09:14:09", "INFO", "invoice inv_0194 created", "")],
        "out": ["<b>● New error in billing-worker</b> (Railway)", "",
                "KeyError: 'customer_id'", "<i>at billing/invoices.py:88 in build_invoice</i>", "",
                "12× since 09:14 UTC", "job: monthly-invoices", "",
                "Why: test-mode Stripe events arrive", "without customer_id. Read it with",
                "event.get(\"customer_id\") and skip", "events that don't have one."],
        "meta": ["# read: 8,214 lines", "# sent: 1 alert", "# via Telegram, 09:15 UTC"],
    },
    {   # Render, request logs with a 502 burst
        "cls": "c3", "lines": 21739, "alerts": 1,
        "src": ("orders-api", "render · web service"), "tabs": ("Logs", "Requests", "Metrics"),
        "stat": [("21,739", "requests today"), ("31", "502s")],
        "quote": None, "chart": ([12, 14, 13, 15, 17, 16, 18, 17, 19, 18, 20, 19, 21, 9, 26, 31, 28], 13),
        "log": [("14:44:58", "200", "GET /api/orders 34ms", ""),
                ("14:45:01", "200", "GET /api/orders/1182 29ms", ""),
                ("14:45:02", "502", "GET /api/orders 30001ms upstream timed out", "hl"),
                ("14:45:02", "502", "GET /api/orders 30002ms upstream timed out", "hl"),
                ("14:45:03", "ERROR", "could not connect to db.internal:5432 (pool exhausted)", "hl"),
                ("14:45:03", "200", "GET /healthz 2ms", ""),
                ("14:45:04", "502", "POST /api/orders 30001ms upstream timed out", "hl"),
                ("14:45:05", "200", "GET /api/products 41ms", "")],
        "out": ["<b>● 5xx spike on orders-api</b> (Render)", "",
                "31 × 502 in 5 min on GET /api/orders", "started 14:45 UTC, 2 min after the",
                "deploy of commit 7f3a1c2", "",
                "Most common error:", "  could not connect to db.internal:5432",
                "  (pool exhausted)", "",
                "Why: the new code opens a database pool", "per request. Create one pool at startup."],
        "meta": ["# read: 21,739 lines", "# sent: 1 alert", "# via Telegram, 14:47 UTC"],
    },
    {   # nginx on your own server: an attack tool
        "cls": "c4", "lines": 64902, "alerts": 1,
        "src": ("shop.example.com", "nginx · access.log"), "tabs": ("Access", "Errors", "Auth"),
        "stat": [("64,902", "requests today"), ("3", "attackers")],
        "quote": None, "chart": None,
        "log": [("10:31:02", "200", "198.51.100.10 GET /products", ""),
                ("10:31:04", "404", "192.0.2.140 GET /.env", "hl"),
                ("10:31:04", "404", "192.0.2.140 GET /wp-login.php", "hl"),
                ("10:31:05", "200", "198.51.100.12 GET /cart", ""),
                ("10:31:07", "400", "203.0.113.66 GET /search?q=1' OR '1'='1  sqlmap/1.8", "hl"),
                ("10:31:07", "400", "203.0.113.66 GET /search?q=1;SELECT pg_sleep(5)  sqlmap/1.8", "hl"),
                ("10:31:08", "200", "198.51.100.10 GET /checkout", ""),
                ("10:31:09", "404", "192.0.2.140 GET /backup.zip", "hl")],
        "out": ["<b>● Attack tool on your server</b>", "",
                "sqlmap from 203.0.113.66", "41 requests in 4 min, 6 SQL injection tries",
                "GET /search?q=1' OR '1'='1 → 400", "",
                "Also: 192.0.2.140 scanning for /.env,", "/wp-login.php and backups (all 404)", "",
                "<i>Proposed: block 203.0.113.66 for 24 h</i>", "[ Approve ]   [ Ignore ]"],
        "meta": ["# read: 64,902 lines", "# sent: 1 alert", "# via Telegram, 10:32 UTC"],
    },
    {   # SSH logins
        "cls": "c5", "lines": 3118, "alerts": 1,
        "src": ("prod-1", "auth.log · sshd"), "tabs": ("Logins", "sudo", "fail2ban"),
        "stat": [("3,118", "lines tonight")],
        "quote": ("Who logged in", "while you slept?"), "chart": None,
        "log": [("02:11:40", "FAIL", "Failed password for root from 192.0.2.77 port 51022", ""),
                ("02:11:42", "FAIL", "Failed password for root from 192.0.2.77 port 51031", ""),
                ("02:11:45", "FAIL", "Invalid user admin from 203.0.113.4 port 40110", ""),
                ("02:11:46", "BAN", "fail2ban: Ban 192.0.2.77", ""),
                ("03:47:12", "OK", "Accepted publickey for deploy from 198.51.100.23 port 60212", "hl"),
                ("03:47:13", "INFO", "session opened for user deploy", ""),
                ("03:48:02", "SUDO", "deploy : COMMAND=/usr/bin/systemctl restart web", "")],
        "out": ["<b>● SSH login from a new IP</b>", "",
                "deploy from 198.51.100.23 (publickey)", "at 03:47 UTC; not seen in the last 30 days",
                "then: sudo systemctl restart web", "",
                "Not alerted: 212 failed passwords", "from 2 IPs, both banned by fail2ban."],
        "meta": ["# read: 3,118 lines", "# sent: 1 alert", "# via Telegram, 03:47 UTC"],
    },
    {   # A Django shop on your own server
        "cls": "c6", "lines": 9406, "alerts": 1,
        "src": ("shop", "uwsgi · app.log"), "tabs": ("App", "Celery", "Slow"),
        "stat": [("9,406", "lines in the last hour"), ("27", "errors")],
        "quote": None, "chart": None,
        "log": [("15:20:31", "INFO", "GET /products/18 200 (41 ms)", ""),
                ("15:20:33", "INFO", "POST /cart/add 302 (88 ms)", ""),
                ("15:20:35", "ERROR", "Internal Server Error: /checkout", "hl"),
                ("", "", 'File "shop/checkout.py", line 142, in add_item', "st"),
                ("", "", "KeyError: 'cart_id'", "st"),
                ("15:20:36", "INFO", "GET /products 200 (35 ms)", ""),
                ("15:20:38", "WARN", "slow query 1.2s: SELECT * FROM orders", ""),
                ("15:20:40", "ERROR", "Internal Server Error: /checkout", "hl")],
        "out": ["<b>● New error in shop</b> (your server)", "",
                "KeyError: 'cart_id'", "<i>at shop/checkout.py:142 in add_item</i>", "",
                "27× in the last hour, all on /checkout", "",
                "Why: the session expires before people", "check out, so session[\"cart_id\"] raises.",
                "Use session.get(\"cart_id\") and send", "them back to the cart when it's missing."],
        "meta": ["# read: 9,406 lines", "# sent: 1 alert", "# via Telegram, 15:21 UTC"],
    },
]


def _card(c: dict) -> str:
    name, sub = c["src"]
    tabs = c["tabs"]
    stat = "".join(f"<div><strong>{v}</strong><em>{esc(lbl)}</em></div>" for v, lbl in c["stat"])
    extra = ""
    if c["chart"]:
        extra = _bars(*c["chart"])
    elif c["quote"]:
        extra = f'<div class="k-quote">{esc(c["quote"][0])} <em>{esc(c["quote"][1])}</em></div>'
    return (f'<div class="card {c["cls"]}" data-lines="{c["lines"]}" data-alerts="{c["alerts"]}" aria-hidden="true">'
            f'<div class="k-head"><div class="k-src"><i></i>{esc(name)}<span>{esc(sub)}</span></div>'
            f'<div class="k-tabs"><b>{esc(tabs[0])}</b><span>{esc(tabs[1])}</span><span>{esc(tabs[2])}</span></div></div>'
            f'<div class="k-stat">{stat}</div>{extra}{_log(c["log"])}</div>')


def _code(c: dict) -> str:
    # The alert lines carry a little markup of our own (<b>, <i>); everything else is escaped.
    def line(s: str) -> str:
        return esc(s).replace("&lt;b&gt;", "<b>").replace("&lt;/b&gt;", "</b>").replace("&lt;i&gt;", "<i>").replace("&lt;/i&gt;", "</i>")
    out = "\n".join(line(s) for s in c["out"])
    meta = "\n".join(esc(s) for s in c["meta"])
    return f'<div class="code" aria-hidden="true"><pre class="out">{out}</pre><pre class="meta">{meta}</pre></div>'


def nav(signup_open: bool, repo: str) -> str:
    right = ('<a class="plain-link" href="/login">Log in</a>'
             + (f'<a class="pill-btn" href="{esc(repo)}">Self-host it</a><a class="pill-btn hot" href="/signup">Create an account</a>'
                if signup_open else f'<a class="pill-btn hot" href="{esc(repo)}">Self-host it</a>'))
    return (f'<header class="nav"><a class="logo" href="/">{LOGO}logAi</a>'
            '<nav class="links" aria-label="Main"><a href="#how">How it works</a><a href="#sources">Sources</a>'
            f'<a href="{esc(repo)}">Open source</a></nav><div class="nav-right">{right}</div></header>')


def render(signup_open: bool, repo: str) -> str:
    cards = "".join(_card(c) for c in CARDS)
    codes = "".join(_code(c) for c in CARDS)
    cta = ('<a class="pill-btn hot big" href="/signup">Start watching your logs</a>' if signup_open
           else '<a class="pill-btn hot big" href="/login">Log in</a>')
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>logAi: errors from your apps, with the line they came from</title>
<meta name="description" content="logAi reads your logs on Vercel, Railway, Render or your own server, and tells you the one line that matters: the error, the file and line it came from, and why.">
<link rel="preload" href="/static/fonts/newsreader.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="/static/fonts/inter-var.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="/static/theme.css"><link rel="stylesheet" href="/static/landing.css"></head><body>
<div class="stage">
{nav(signup_open, repo)}
<section class="hero">
<div><p class="eyebrow">AI log monitoring</p><h1>Millions of log lines.<br><em>One line that matters.</em></h1></div>
<div><p>logAi reads your logs on Vercel, Railway, Render or your own server, and tells you the one thing you need: the error, the file and line it came from, and why. Free plans work, and you bring your own AI key.</p>
<div class="cta">{cta}<a class="pill-btn big" href="#how">See how it works</a></div></div>
</section>
<div class="belt" role="img" aria-label="Log streams from six apps pass a scanner and come out as one alert each, with the file and line of the error.">
<div class="codes">{codes}</div><div class="cards">{cards}</div><canvas class="fx"></canvas></div>
<div class="scan" aria-hidden="true"><b></b><i></i></div>
<div class="badge" aria-hidden="true"><small>Noise removed</small><div class="pill2"><span class="num">−0 lines</span><span class="pct">1 alert</span></div></div>
</div>

<main class="more">
<section id="how"><p class="eyebrow">How it works</p><h1>Connect an app. <em>Get told when it breaks.</em></h1>
<div class="steps"><ol>
<li><span class="n">1</span><h3>Connect</h3><p>Paste a Vercel, Railway or Render token, or add five lines to your app. Your own server? Install logAi on it and it reads nginx, systemd and SSH logs too.</p></li>
<li><span class="n">2</span><h3>logAi reads</h3><p>Every few minutes it reads what's new, groups errors by the file and line they came from, and watches for 5xx spikes, attack tools and logins from new places.</p></li>
<li><span class="n">3</span><h3>You get one message</h3><p>The first time something new breaks, Telegram gets the error, where it happened and, with your AI key, why and how to fix it. Not 12,000 lines.</p></li>
</ol></div></section>
<section id="sources" class="sources">
<div class="sheet"><h2>Free plans <em>included</em></h2><ul>
<li><b>Vercel</b><span>runtime logs API, Hobby plan works</span></li>
<li><b>Railway</b><span>deployment and HTTP logs, any plan</span></li>
<li><b>Render</b><span>app and request logs, any plan</span></li>
<li><b>Anything else</b><span>post errors to a private URL</span></li></ul></div>
<div class="sheet warm"><h2>Yours, <em>not ours</em></h2><ul>
<li><b>Your AI key</b><span>OpenRouter, Anthropic or OpenAI</span></li>
<li><b>Your Telegram bot</b><span>alerts come from your own bot</span></li>
<li><b>Encrypted</b><span>keys sealed at rest, logs scrubbed</span></li>
<li><b>Open source</b><span>run it on your own server</span></li></ul></div>
</section>
<section class="closing"><h2>Stop reading logs. <em>Read the one line.</em></h2>
<div class="row">{cta.replace(' big', '')}<a class="pill-btn ghost" href="{esc(repo)}">View the code</a></div></section>
</main>
<footer class="site"><span>logAi, open source under the MIT licence.</span><a href="{esc(repo)}">{esc(repo.removeprefix("https://"))}</a></footer>
<script src="/static/landing.js" defer></script></body></html>"""
