"""The hosted web app: sign up, add sources, see errors with their file and line, bring your own keys.

Server-rendered HTML with the dashboard's styles; no JavaScript. Every form that changes something
carries the session's CSRF token, and POSTs from another origin are refused.
"""
from __future__ import annotations

import asyncio
import html
import json
import os
import re
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager

from starlette.applications import Starlette
from starlette.datastructures import MutableHeaders
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

from ..dashboard import CSS as DASH_CSS
from . import crypto, pipeline, sources, worker as worker_mod
from .store import Store, token_hash

esc = html.escape
SESSION_DAYS = 14
MAX_SOURCES = 20
MAX_BODY = 512 * 1024
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,24}$")
REPO = "https://github.com/sasusavage/LogAI"

MESSAGES = {
    "welcome": ("ok", "Account created. Add the first app you want watched."),
    "added": ("ok", "Source added. logAi reads it within a minute."),
    "deleted": ("ok", "Source deleted, with its errors and stats."),
    "saved": ("ok", "Saved."),
    "tested": ("ok", "Test message sent. Check Telegram."),
    "test_failed": ("crit", "Telegram didn't accept the message. Check the bot token and chat id, and send /start to your bot first."),
    "checked": ("ok", "Read the latest logs."),
    "rotated": ("ok", "New ingest URL created. The old one stops working now."),
    "explain_off": ("warn", "Add an AI key in Settings to get explanations."),
    "csrf": ("crit", "That form expired. Try again."),
}


# ---------------------------------------------------------------- page shell

FORM_CSS = """
.wrap>section:not(.verdict){border-top:1px solid var(--rule);padding:20px 0 26px}
.wrap{max-width:1120px;margin:0 auto;padding:28px 32px 8px}.narrow{max-width:440px;margin:56px auto;padding:0 20px}
form.stack{display:flex;flex-direction:column;gap:14px}label{display:flex;flex-direction:column;gap:5px;font-size:14px;font-weight:600}
label small{font-weight:400;color:var(--sub)}
input,select,textarea{font:inherit;font-weight:400;padding:9px 11px;border:1px solid var(--rule);border-radius:7px;background:var(--sheet);color:var(--ink)}
input:focus-visible,select:focus-visible,button:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
button,.btn{font:inherit;font-weight:600;font-size:14px;padding:9px 16px;border-radius:7px;border:1px solid var(--ink);background:var(--ink);color:var(--paper);cursor:pointer;text-decoration:none;display:inline-block}
button.quiet,.btn.quiet{background:transparent;color:var(--ink);border-color:var(--rule)}button.danger{background:transparent;color:var(--crit);border-color:var(--crit)}
button.link{background:none;border:0;padding:0;color:var(--accent);font-weight:500;text-decoration:underline;text-underline-offset:2px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.flash{padding:11px 14px;border-radius:8px;margin:0 0 20px;font-size:14px}
.flash.ok{background:var(--okbg);color:var(--ok)}.flash.warn{background:var(--warnbg);color:var(--warn)}.flash.crit{background:var(--critbg);color:var(--crit)}
pre{font-family:var(--mono);font-size:12.5px;background:var(--mutedbg);padding:12px 14px;border-radius:8px;overflow-x:auto;margin:6px 0 14px;line-height:1.5}
.kinds{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:8px 0 24px}
.kinds a{display:block;padding:14px 16px;border:1px solid var(--rule);border-radius:9px;background:var(--sheet);color:var(--ink);text-decoration:none}
.kinds a[aria-current]{border-color:var(--ink);box-shadow:inset 0 0 0 1px var(--ink)}.kinds b{display:block}.kinds span{font-size:13px;color:var(--sub)}
details summary{cursor:pointer;color:var(--accent);font-size:13.5px}details p{white-space:pre-wrap;margin:6px 0}
.explained{background:var(--paper);border-left:3px solid var(--accent);padding:8px 12px;margin-top:6px;border-radius:0 6px 6px 0;white-space:pre-wrap;font-size:14px}
.hero{max-width:760px;margin:64px auto 40px;padding:0 24px}.hero h1{max-width:22ch;font-size:clamp(30px,4.4vw,46px)}
.hero p{font-size:17px;color:var(--sub);max-width:60ch}.points{max-width:760px;margin:0 auto 64px;padding:0 24px}
.points li{margin:10px 0}.who{color:var(--sub);font-size:13.5px}
@media (max-width:760px){.wrap{padding:18px 16px}.kinds{grid-template-columns:1fr 1fr}}
"""


def page(title: str, body: str, user: dict | None = None, wide: bool = True) -> HTMLResponse:
    if user:
        nav = ('<nav aria-label="Main"><a href="/app">Overview</a><a href="/app/sources/new">Add a source</a>'
               '<a href="/app/settings">Settings</a></nav>'
               f'<form method="post" action="/logout" class="row" style="margin-left:auto">'
               f'<span class="who">{esc(user["email"])}</span><input type="hidden" name="csrf" value="{esc(user["csrf"])}">'
               '<button class="link" type="submit">Log out</button></form>')
    else:
        nav = ('<nav aria-label="Main" style="margin-left:auto"><a href="/login">Log in</a>'
               '<a href="/signup">Create an account</a></nav>')
    return HTMLResponse(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}: logAi</title><style>{DASH_CSS}{FORM_CSS}</style></head><body>
<header class="top"><a class="brand" href="{'/app' if user else '/'}" style="color:inherit;text-decoration:none">
<span class="mark" aria-hidden="true"></span>logAi</a>{nav}</header>
<main class="{'wrap' if wide else ''}">{body}</main>
<footer class="muted small">logAi is open source: <a href="{REPO}">{REPO.removeprefix("https://")}</a></footer></body></html>""")


def flash(request: Request) -> str:
    tone, text = MESSAGES.get(request.query_params.get("m", ""), (None, None))
    return f'<p class="flash {tone}" role="status">{esc(text)}</p>' if text else ""


def when(ts, now=None) -> str:
    if not ts:
        return "never"
    s = int((now or time.time()) - ts)
    return "just now" if s < 90 else f"{s // 60} min ago" if s < 5400 else f"{s // 3600} h ago" if s < 172800 else f"{s // 86400} days ago"


# ---------------------------------------------------------------- sessions and protection

class Limiter:
    def __init__(self, n: int, window: int):
        self.n, self.window, self.hits = n, window, defaultdict(deque)

    def hit(self, key: str) -> bool:
        """Record a hit; False when the key is over its limit."""
        now, q = time.time(), self.hits[key]
        while q and q[0] < now - self.window:
            q.popleft()
        if len(q) >= self.n:
            return False
        q.append(now)
        return True

    def over(self, key: str) -> bool:
        now, q = time.time(), self.hits[key]
        while q and q[0] < now - self.window:
            q.popleft()
        return len(q) >= self.n


def client_ip(request: Request) -> str:
    return (request.headers.get("cf-connecting-ip") or (request.client.host if request.client else "?"))[:64]


def current_user(request: Request) -> dict | None:
    tok = request.cookies.get("lsid")
    if not tok:
        return None
    store: Store = request.app.state.store
    return store.one("SELECT u.*, s.csrf, s.id AS sid FROM sessions s JOIN users u ON u.id=s.user_id "
                     "WHERE s.id=? AND s.expires_ts>?", token_hash(tok), int(time.time()))


def same_origin(request: Request) -> bool:
    origin = request.headers.get("origin") or request.headers.get("referer")
    if not origin:
        return True
    host = re.sub(r"^https?://", "", origin).split("/", 1)[0]
    return host == request.headers.get("host")


async def form_of(request: Request, user: dict | None) -> dict | None:
    """The posted form when it comes from this site with the session's CSRF token, else None."""
    if not same_origin(request):
        return None
    if int(request.headers.get("content-length") or 0) > 64 * 1024:
        return None
    form = dict(await request.form())
    if user is not None and form.get("csrf") != user["csrf"]:
        return None
    return {k: (v.strip() if isinstance(v, str) else "") for k, v in form.items()}


def start_session(request: Request, user_id: int, to: str) -> Response:
    store: Store = request.app.state.store
    tok, now = crypto.token(), int(time.time())
    store.run("INSERT INTO sessions(id, user_id, csrf, created_ts, expires_ts) VALUES (?,?,?,?,?)",
              token_hash(tok), user_id, crypto.token(16), now, now + SESSION_DAYS * 86400)
    resp = RedirectResponse(to, status_code=303)
    resp.set_cookie("lsid", tok, max_age=SESSION_DAYS * 86400, httponly=True, samesite="lax",
                    secure=request.app.state.secure_cookies, path="/")
    return resp


def need_user(fn):
    async def wrapped(request: Request):
        user = current_user(request)
        if not user:
            return RedirectResponse("/login", status_code=303)
        return await fn(request, user)
    return wrapped


# ---------------------------------------------------------------- public pages

async def home(request: Request):
    if current_user(request):
        return RedirectResponse("/app", status_code=303)
    body = f"""<section class="hero"><h1>Know when your app breaks, and which line broke it.</h1>
<p>logAi reads your app's logs on Vercel, Railway and Render, groups the errors by the file and line they came from,
and messages you in Telegram the first time a new one appears. Bring your own AI key and it explains each error in plain words.</p>
<p class="row"><a class="btn" href="/signup">Create an account</a><a class="btn quiet" href="/login">Log in</a></p></section>
<section class="points"><h2>What you get</h2><ul>
<li><b>Free plans work.</b> Vercel Hobby, Railway and Render are read through their own APIs with a token you create. No log drain or paid add-on.</li>
<li><b>Any other app</b> can post errors to a private URL with a few lines of code (Python, Node, Next.js, or curl).</li>
<li><b>Errors with their location.</b> Stack traces are read for the innermost frame of your code, so an alert says <code>app/api/checkout/route.ts:42</code>, not just "500".</li>
<li><b>Your keys stay yours.</b> AI and platform keys are encrypted at rest and only used for your own sources. Log text is scrubbed of tokens and passwords before it is stored or sent to the AI.</li>
<li><b>Open source.</b> Run it on your own server instead: <a href="{REPO}">{REPO.removeprefix("https://")}</a>.</li></ul></section>"""
    return page("Errors from your apps, with the line they came from", body, wide=False)


def auth_form(title: str, action: str, button: str, error: str = "", email: str = "", extra: str = "") -> str:
    err = f'<p class="flash crit" role="alert">{esc(error)}</p>' if error else ""
    return f"""<div class="narrow"><h1 style="font-size:28px">{esc(title)}</h1>{err}
<form class="stack" method="post" action="{action}">
<label>Email<input type="email" name="email" value="{esc(email)}" autocomplete="email" required maxlength="254"></label>
<label>Password<input type="password" name="password" required minlength="10" maxlength="200"
autocomplete="{'new-password' if action == '/signup' else 'current-password'}">
{'<small>At least 10 characters.</small>' if action == '/signup' else ''}</label>
<button type="submit">{esc(button)}</button></form>{extra}</div>"""


async def signup(request: Request):
    app = request.app.state
    if app.signup != "open":
        return page("Sign-up is closed", '<div class="narrow"><h1>Sign-up is closed</h1><p>Ask the person who runs this logAi for an account.</p></div>', wide=False)
    switch = '<p class="muted small">Already have an account? <a href="/login">Log in</a></p>'
    if request.method == "GET":
        return page("Create an account", auth_form("Create an account", "/signup", "Create account", extra=switch), wide=False)
    form = await form_of(request, None)
    if form is None:
        return page("Create an account", auth_form("Create an account", "/signup", "Create account", MESSAGES["csrf"][1], extra=switch), wide=False)
    email, pw = form.get("email", "").lower(), form.get("password", "")
    error = ("Enter a valid email address." if not EMAIL.match(email) else
             "Use at least 10 characters for the password." if len(pw) < 10 or len(pw) > 200 else "")
    if not error and not app.signup_limit.hit(client_ip(request)):
        error = "Too many accounts from this network in the last hour. Try again later."
    if not error and app.store.one("SELECT 1 FROM users WHERE email=?", email):
        error = "There is already an account with that email. Log in instead."
    if error:
        return page("Create an account", auth_form("Create an account", "/signup", "Create account", error, email, switch), wide=False)
    pw_hash = await asyncio.to_thread(crypto.hash_password, pw)
    uid = app.store.run("INSERT INTO users(email, pw, created_ts) VALUES (?,?,?)", email, pw_hash, int(time.time()))
    return start_session(request, uid, "/app/sources/new?m=welcome")


async def login(request: Request):
    app = request.app.state
    switch = ('<p class="muted small">New here? <a href="/signup">Create an account</a></p>'
              if app.signup == "open" else "")
    if request.method == "GET":
        if current_user(request):
            return RedirectResponse("/app", status_code=303)
        return page("Log in", auth_form("Log in", "/login", "Log in", extra=switch), wide=False)
    form = await form_of(request, None)
    if form is None:
        return page("Log in", auth_form("Log in", "/login", "Log in", MESSAGES["csrf"][1], extra=switch), wide=False)
    email, pw, ip = form.get("email", "").lower(), form.get("password", ""), client_ip(request)
    if app.login_fail.over(ip) or app.login_fail.over(email):
        return page("Log in", auth_form("Log in", "/login", "Log in", "Too many failed attempts. Wait 15 minutes and try again.", email, switch), wide=False)
    user = app.store.one("SELECT * FROM users WHERE email=?", email)
    ok = await asyncio.to_thread(crypto.check_password, pw, user["pw"] if user else crypto.DUMMY_HASH)
    if not (user and ok):
        app.login_fail.hit(ip)
        app.login_fail.hit(email)
        return page("Log in", auth_form("Log in", "/login", "Log in", "That email and password don't match an account.", email, switch), wide=False)
    return start_session(request, user["id"], "/app")


async def logout(request: Request):
    user = current_user(request)
    form = await form_of(request, user) if user else None
    if user and form is not None:
        request.app.state.store.run("DELETE FROM sessions WHERE id=?", user["sid"])
    resp = RedirectResponse("/", status_code=303)
    resp.delete_cookie("lsid", path="/")
    return resp


# ---------------------------------------------------------------- the app

def strip_svg(stats: list[dict], now: int) -> str:
    slots, start = 288, now - 288 * 300
    by = {}
    for s in stats:
        i = (s["bucket"] - start) // 300
        if 0 <= i < slots:
            b = by.setdefault(i, {"requests": 0, "s5xx": 0, "errors": 0})
            for k in b:
                b[k] += s[k]
    cells = []
    for i in range(slots):
        b = by.get(i)
        if not b:
            cells.append(f'<rect x="{i}" y="4" width=".8" height="4" class="m"/>')
        elif b["s5xx"] or b["errors"]:
            cells.append(f'<rect x="{i}" width=".8" height="12" class="c"><title>{b["errors"]} errors, '
                         f'{b["s5xx"]} 5xx, {b["requests"]} requests</title></rect>')
        else:
            cells.append(f'<rect x="{i}" width=".8" height="12" class="o"><title>{b["requests"]} requests</title></rect>')
    return (f'<svg viewBox="0 0 {slots} 12" preserveAspectRatio="none" class="strip" role="img" '
            f'aria-label="Last 24 hours in 5-minute slots">{"".join(cells)}</svg>'
            '<div class="axis"><span>24 h ago</span><span>12 h ago</span><span>now</span></div>'
            '<p class="legend small muted"><span class="k o"></span>traffic, no errors <span class="k c"></span>errors or 5xx '
            '<span class="k m"></span>nothing logged</p>')


def totals(stats: list[dict]) -> dict:
    out = {"requests": 0, "s4xx": 0, "s5xx": 0, "errors": 0}
    for s in stats:
        for k in out:
            out[k] += s[k]
    return out


def source_state(src: dict) -> tuple[str, str]:
    if src["last_error"]:
        return "crit", "can't read"
    if not src["last_ok_ts"]:
        return "muted", "waiting" if src["kind"] != "ingest" else "no data yet"
    return "ok", "streaming" if src["kind"] == "vercel" else "reading"


def errors_table(errs: list[dict], user: dict, now: int, show_source: bool = True) -> str:
    if not errs:
        return '<p class="muted">No errors in the last 24 hours.</p>'
    rows = ""
    for e in errs:
        fresh = ' <span class="pill warn">new</span>' if now - e["first_ts"] < 86400 else ""
        msg = e["message"]
        if e["location"] and msg.endswith(f" (at {e['location']})"):
            msg = msg[: -len(f" (at {e['location']})")]
        tb = (f'<details><summary>Stack trace</summary><pre>{esc(e["traceback"])}</pre></details>'
              if e.get("traceback") else "")
        explained = (f'<div class="explained">{esc(e["explained"])}</div>' if e.get("explained") else
                     f'<form method="post" action="/app/errors/{e["id"]}/explain"><input type="hidden" name="csrf" '
                     f'value="{esc(user["csrf"])}"><button class="link" type="submit">Explain with AI</button></form>')
        src = f'<td><a href="/app/sources/{e["source_id"]}">{esc(e["source"])}</a></td>' if show_source else ""
        where = f'<span class="where mono">{esc(e["location"])}</span>' if e["location"] else ""
        rows += (f'<tr id="e{e["id"]}"><td class="when">{when(e["last_ts"], now)}</td>{src}'
                 f'<td>{esc(msg)}{where}{tb}{explained}</td><td class="num">{e["count"]:,}×{fresh}</td></tr>')
    return f"<table>{rows}</table>"


@need_user
async def overview(request: Request, user: dict):
    store: Store = request.app.state.store
    now = int(time.time())
    srcs = store.sources(user["id"])
    if not srcs:
        return RedirectResponse("/app/sources/new", status_code=303)
    stats_all, rows = [], ""
    for s in srcs:
        st = store.stats(s["id"], now - 86400)
        stats_all += st
        t = totals(st)
        tone, label = source_state(s)
        rows += (f'<tr><td><a href="/app/sources/{s["id"]}"><b>{esc(s["name"])}</b></a> '
                 f'<span class="muted small">{esc(sources.KINDS.get(s["kind"], s["kind"]))}</span></td>'
                 f'<td><span class="pill {tone}">{label}</span></td><td class="num">{t["requests"]:,} requests</td>'
                 f'<td class="num">{t["s5xx"]:,} 5xx</td><td class="num">{t["errors"]:,} errors</td>'
                 f'<td class="when">{when(s["last_ok_ts"], now)}</td></tr>')
    errs = store.errors(user["id"], now - 86400)
    t = totals(stats_all)
    broken = [s for s in srcs if s["last_error"]]
    new = [e for e in errs if now - e["first_ts"] < 86400]
    if broken:
        tone, state, head = "crit", "Needs attention", f"logAi can't read {esc(broken[0]['name'])}."
        sub = esc(broken[0]["last_error"])
    elif new:
        tone, state = "warn", "New errors"
        head = f"{len(new)} new error{'s' if len(new) > 1 else ''} in the last 24 hours."
        sub = esc(new[0]["message"][:200])
    else:
        tone, state, head = "ok", "All quiet", "Nothing new is breaking."
        sub = f"Watching {len(srcs)} source{'s' if len(srcs) > 1 else ''}."
    facts = [("Requests, 24 h", f"{t['requests']:,}"), ("5xx, 24 h", f"{t['s5xx']:,}"),
             ("Errors, 24 h", f"{t['errors']:,}"), ("AI explanations today",
                                                    f"{user['ai_calls'] if user.get('ai_day') == time.strftime('%Y-%m-%d', time.gmtime()) else 0}"
                                                    f" of {pipeline.AI_DAILY_CAP}" if user.get("ai_key") else "no key")]
    facts_html = "".join(f'<div><dt>{esc(a)}</dt><dd><span class="v">{esc(b)}</span></dd></div>' for a, b in facts)
    alerts = "".join(f'<tr><td class="when">{when(a["ts"], now)}</td><td><span class="pill {"crit" if a["kind"] != "spike" else "warn"}">'
                     f'{esc(a["kind"])}</span></td><td>{esc(a["message"])}</td><td class="muted small">'
                     f'{"sent" if a["sent"] else "not sent: set up Telegram in Settings"}</td></tr>'
                     for a in store.alerts(user["id"], 15)) or '<tr><td class="muted">No alerts yet.</td></tr>'
    body = f"""{flash(request)}<section class="verdict {tone}"><p class="state">{state}</p><h1>{head}</h1><p class="sub">{sub}</p>
{strip_svg(stats_all, now)}<dl class="facts">{facts_html}</dl></section>
<section><h2>Sources</h2><table>{rows}</table>
<p><a href="/app/sources/new">Add a source</a></p></section>
<section><h2>Errors <span class="count">{len(errs) or ''}</span></h2>
<p class="note">Grouped by where they happened. The first of each group is sent to Telegram.</p>{errors_table(errs, user, now)}</section>
<section><h2>Alerts</h2><table>{alerts}</table></section>"""
    return page("Overview", body, user)


KIND_HELP = {
    "vercel": "Hobby plan included. Reads the runtime logs of your latest production deployment.",
    "railway": "Any plan. Reads deployment logs and HTTP logs every 5 minutes.",
    "render": "Any plan. Reads app and request logs every 5 minutes.",
    "ingest": "Your app posts errors to a private URL. Works anywhere, including Vercel log drains.",
}

KIND_FIELDS = {
    "vercel": [("token", "Vercel token", "password", "vercel.com → Account Settings → Tokens. Read access is enough."),
               ("project", "Project name or ID", "text", "As shown in the Vercel dashboard."),
               ("team_id", "Team ID (optional)", "text", "Only for projects owned by a team: Team Settings → General.")],
    "railway": [("token", "Railway API token", "password", "railway.com → Account Settings → Tokens (or a project token)."),
                ("token_kind", "Token type", "select:account=Account or team token,project=Project token", ""),
                ("service_id", "Service ID", "text", "Open the service: the URL is …/service/<b>&lt;service id&gt;</b>?environmentId=…"),
                ("environment_id", "Environment ID", "text", "The environmentId in that same URL.")],
    "render": [("token", "Render API key", "password", "dashboard.render.com → Account Settings → API Keys."),
               ("service_id", "Service ID", "text", "Starts with srv-. Service → Settings."),
               ("owner_id", "Workspace ID (optional)", "text", "Only needed if the key sees more than one workspace.")],
    "ingest": [],
}


def field_html(name: str, label: str, kind: str, help_: str, value: str = "") -> str:
    if kind.startswith("select:"):
        opts = "".join(f'<option value="{esc(v)}"{" selected" if v == value else ""}>{esc(t)}</option>'
                       for v, t in (o.split("=", 1) for o in kind[7:].split(",")))
        ctl = f'<select name="{name}">{opts}</select>'
    else:
        ctl = (f'<input type="{kind}" name="{name}" value="{esc(value)}" maxlength="300" autocomplete="off"'
               f'{" required" if "optional" not in label else ""}>')
    return f'<label>{esc(label)}{ctl}{f"<small>{help_}</small>" if help_ else ""}</label>'


@need_user
async def new_source(request: Request, user: dict):
    store: Store = request.app.state.store
    kind = request.query_params.get("kind", "vercel")
    kind = kind if kind in sources.KINDS else "vercel"
    error = ""
    values: dict = {}
    if request.method == "POST":
        form = await form_of(request, user)
        if form is None:
            return RedirectResponse("/app/sources/new?m=csrf", status_code=303)
        kind = form.get("kind") if form.get("kind") in sources.KINDS else "vercel"
        values = form
        name = form.get("name", "")[:60]
        conf = {k: form.get(k, "")[:200] for k, _, t, _ in KIND_FIELDS[kind] if k != "token" and form.get(k)}
        spike = form.get("spike", "")
        if spike.isdigit() and 1 <= int(spike) <= 100000:
            conf["spike"] = int(spike)
        missing = [lbl for k, lbl, t, _ in KIND_FIELDS[kind] if "optional" not in lbl and not t.startswith("select")
                   and not form.get(k)]
        if not name:
            error = "Give the source a name."
        elif missing:
            error = f"Fill in: {', '.join(missing)}."
        elif len(store.sources(user["id"])) >= MAX_SOURCES:
            error = f"You can add up to {MAX_SOURCES} sources."
        if not error:
            ingest = crypto.token(24) if kind == "ingest" else None
            secret = ingest or form.get("token")
            sid = store.run("INSERT INTO sources(user_id, kind, name, conf, secret, ingest_hash, created_ts, next_ts) "
                            "VALUES (?,?,?,?,?,?,?,0)", user["id"], kind, name, json.dumps(conf), crypto.seal(secret),
                            token_hash(ingest) if ingest else None, int(time.time()))
            return RedirectResponse(f"/app/sources/{sid}?m=added", status_code=303)
    tabs = "".join(f'<a href="/app/sources/new?kind={k}"{" aria-current=page" if k == kind else ""}>'
                   f'<b>{esc(v)}</b><span>{esc(KIND_HELP[k])}</span></a>' for k, v in sources.KINDS.items())
    fields = "".join(field_html(k, lbl, t, h, values.get(k, "") if t != "password" else "")
                     for k, lbl, t, h in KIND_FIELDS[kind])
    err = f'<p class="flash crit" role="alert">{esc(error)}</p>' if error else ""
    body = f"""{flash(request)}<h1 style="font-size:28px">Add a source</h1><p class="note">Where does the app run?</p>
<div class="kinds">{tabs}</div>{err}
<form class="stack" method="post" action="/app/sources/new" style="max-width:520px">
<input type="hidden" name="csrf" value="{esc(user['csrf'])}"><input type="hidden" name="kind" value="{kind}">
<label>Name<input name="name" value="{esc(values.get('name', ''))}" required maxlength="60" placeholder="checkout-api"><small>How alerts will call it.</small></label>
{fields}
<label>5xx alert threshold (optional)<input name="spike" inputmode="numeric" value="{esc(values.get('spike', ''))}" placeholder="20">
<small>Alert when a 5-minute window has at least this many 5xx responses.</small></label>
<p class="muted small">Keys are encrypted before they are stored, and only used to read this source.</p>
<div class="row"><button type="submit">Add source</button></div></form>"""
    return page("Add a source", body, user)


def ingest_help(base: str, token: str, conf: dict) -> str:
    url = f"{base}/ingest/{token}"
    py = f'''import json, logging, threading, traceback, urllib.request

LOGAI_URL = "{url}"

class LogAI(logging.Handler):
    def emit(self, r):
        rec = {{"level": r.levelname, "msg": r.getMessage(), "file": r.pathname, "line": r.lineno, "func": r.funcName}}
        if r.exc_info and r.exc_info[0]:
            rec |= {{"exc_type": r.exc_info[0].__name__, "exc_msg": str(r.exc_info[1]),
                    "traceback": "".join(traceback.format_exception(*r.exc_info))}}
        req = urllib.request.Request(LOGAI_URL, json.dumps(rec).encode(), {{"Content-Type": "application/json"}})
        threading.Thread(target=urllib.request.urlopen, args=(req,), kwargs={{"timeout": 5}}, daemon=True).start()

logging.getLogger().addHandler(LogAI(level=logging.ERROR))'''
    nextjs = f'''// instrumentation.ts at the root of a Next.js app (works on Vercel Hobby)
export async function onRequestError(err: unknown, request: {{ path: string; method: string }}) {{
  const e = err instanceof Error ? err : new Error(String(err));
  await fetch("{url}", {{
    method: "POST", headers: {{ "Content-Type": "application/json" }},
    body: JSON.stringify({{ level: "error", message: e.stack ?? e.message, path: request.path }}),
  }}).catch(() => {{}});
}}'''
    node = f'''const LOGAI_URL = "{url}";
const report = (err) => fetch(LOGAI_URL, {{
  method: "POST", headers: {{ "Content-Type": "application/json" }},
  body: JSON.stringify({{ level: "error", message: (err && err.stack) || String(err) }}),
}}).catch(() => {{}});
process.on("uncaughtException", report);
process.on("unhandledRejection", report);'''
    curl = f"""curl -X POST "{url}" -H "Content-Type: application/json" \\
  -d '{{"level": "error", "message": "TypeError: x is undefined\\n    at handler (/app/src/api.js:42:7)"}}'"""
    return f"""<h3>Your ingest URL</h3><pre>{esc(url)}</pre>
<p class="note">Anyone with this URL can send errors to this source, so keep it out of public code. Put it in an environment variable.</p>
<h3>Next.js (Vercel, any plan)</h3><pre>{esc(nextjs)}</pre>
<h3>Python</h3><pre>{esc(py)}</pre>
<h3>Node.js</h3><pre>{esc(node)}</pre>
<h3>Try it with curl</h3><pre>{esc(curl)}</pre>
<h3>Vercel log drain (Pro plan)</h3><p class="note">Vercel → Team Settings → Log Drains → add a JSON drain with the URL above.
If Vercel asks you to verify the endpoint, paste its verification value here.</p>"""


@need_user
async def source_page(request: Request, user: dict):
    store: Store = request.app.state.store
    sid = int(request.path_params["sid"])
    src = store.source(user["id"], sid)
    if not src:
        return page("Not found", '<h1>That source doesn\'t exist.</h1><p><a href="/app">Back to the overview</a></p>', user)
    now = int(time.time())
    conf = json.loads(src["conf"] or "{}")
    st = store.stats(sid, now - 86400)
    t = totals(st)
    tone, label = source_state(src)
    csrf = f'<input type="hidden" name="csrf" value="{esc(user["csrf"])}">'
    problem = (f'<p class="flash crit">logAi can\'t read this source: {esc(src["last_error"])}</p>'
               if src["last_error"] else "")
    if src["kind"] == "ingest":
        setup = ingest_help(request.app.state.base_url or str(request.base_url).rstrip("/"), crypto.unseal(src["secret"]), conf)
        setup += (f'<form class="row" method="post" action="/app/sources/{sid}/settings">{csrf}'
                  f'<input name="vercel_verify" value="{esc(conf.get("vercel_verify", ""))}" placeholder="Vercel verification value" maxlength="200">'
                  '<button class="quiet" type="submit">Save</button></form>'
                  f'<form method="post" action="/app/sources/{sid}/rotate" style="margin-top:16px">{csrf}'
                  '<button class="quiet" type="submit">Replace the ingest URL</button></form>')
    else:
        details = ", ".join(f"{k.replace('_', ' ')} {esc(str(v))}" for k, v in conf.items() if k != "spike")
        setup = f'<p class="note">{esc(sources.KINDS[src["kind"]])}: {details}.</p>'
        if src["kind"] in ("render", "railway"):
            setup += (f'<form method="post" action="/app/sources/{sid}/check">{csrf}'
                      '<button class="quiet" type="submit">Read logs now</button></form>')
        setup += (f'<details style="margin-top:14px"><summary>Replace the token</summary>'
                  f'<form class="row" method="post" action="/app/sources/{sid}/settings" style="margin-top:8px">{csrf}'
                  '<input type="password" name="token" placeholder="New token" maxlength="300" autocomplete="off">'
                  '<button class="quiet" type="submit">Save</button></form></details>')
    body = f"""{flash(request)}{problem}<p class="muted small"><a href="/app">Overview</a></p>
<h1 style="font-size:30px">{esc(src['name'])} <span class="pill {tone}" style="vertical-align:middle">{label}</span></h1>
<p class="note">Last read {when(src['last_ok_ts'], now)}. Last 24 hours: {t['requests']:,} requests, {t['s4xx']:,} 4xx,
{t['s5xx']:,} 5xx, {t['errors']:,} errors.</p>
{strip_svg(st, now)}
<section><h2>Errors</h2>{errors_table(store.errors(user['id'], now - 7 * 86400, sid), user, now, show_source=False)}</section>
<section><h2>Setup</h2>{setup}</section>
<section><h2>Delete</h2><p class="note">Removes this source with its errors and stats. The platform itself is not touched.</p>
<form method="post" action="/app/sources/{sid}/delete">{csrf}<button class="danger" type="submit">Delete {esc(src['name'])}</button></form></section>"""
    return page(src["name"], body, user)


async def _owned(request: Request, user: dict) -> tuple[dict | None, dict | None]:
    form = await form_of(request, user)
    src = request.app.state.store.source(user["id"], int(request.path_params["sid"]))
    return form, src


@need_user
async def source_action(request: Request, user: dict):
    store: Store = request.app.state.store
    form, src = await _owned(request, user)
    if form is None or src is None:
        return RedirectResponse("/app?m=csrf", status_code=303)
    action, sid = request.path_params["action"], src["id"]
    if action == "delete":
        store.run("DELETE FROM sources WHERE id=?", sid)
        return RedirectResponse("/app?m=deleted", status_code=303)
    if action == "check" and src["kind"] in ("render", "railway"):
        await asyncio.to_thread(worker_mod.pull_one, store, src)
        return RedirectResponse(f"/app/sources/{sid}?m=checked", status_code=303)
    if action == "rotate" and src["kind"] == "ingest":
        tok = crypto.token(24)
        store.run("UPDATE sources SET secret=?, ingest_hash=? WHERE id=?", crypto.seal(tok), token_hash(tok), sid)
        return RedirectResponse(f"/app/sources/{sid}?m=rotated", status_code=303)
    if action == "settings":
        conf = json.loads(src["conf"] or "{}")
        if "vercel_verify" in form:
            conf["vercel_verify"] = form["vercel_verify"][:200]
        store.run("UPDATE sources SET conf=? WHERE id=?", json.dumps(conf), sid)
        if form.get("token") and src["kind"] != "ingest":
            store.run("UPDATE sources SET secret=?, last_error=NULL, fails=0, next_ts=0 WHERE id=?",
                      crypto.seal(form["token"]), sid)
        return RedirectResponse(f"/app/sources/{sid}?m=saved", status_code=303)
    return RedirectResponse(f"/app/sources/{sid}", status_code=303)


@need_user
async def explain(request: Request, user: dict):
    store: Store = request.app.state.store
    form = await form_of(request, user)
    err = store.error(user["id"], int(request.path_params["eid"]))
    if form is None or err is None:
        return RedirectResponse("/app?m=csrf", status_code=303)
    back = request.headers.get("referer", "/app").split("#")[0]
    back = back if same_origin(request) and "://" in back else "/app"
    if not user.get("ai_key"):
        return RedirectResponse("/app/settings?m=explain_off", status_code=303)
    text = await asyncio.to_thread(pipeline.explain_error, store, user, err)
    if text and not err.get("explained"):
        store.run("UPDATE errors SET explained=? WHERE id=?", text[:4000], err["id"])
    return RedirectResponse(f"{back}#e{err['id']}", status_code=303)


@need_user
async def settings(request: Request, user: dict):
    store: Store = request.app.state.store
    if request.method == "POST":
        form = await form_of(request, user)
        if form is None:
            return RedirectResponse("/app/settings?m=csrf", status_code=303)
        what = form.get("what")
        if what == "ai":
            prov = form.get("provider") if form.get("provider") in pipeline.PROVIDERS else None
            store.run("UPDATE users SET ai_provider=?, ai_model=? WHERE id=?", prov, form.get("model", "")[:100] or None, user["id"])
            if form.get("remove"):
                store.run("UPDATE users SET ai_key=NULL WHERE id=?", user["id"])
            elif form.get("key"):
                store.run("UPDATE users SET ai_key=? WHERE id=?", crypto.seal(form["key"][:300]), user["id"])
        elif what == "telegram":
            chat = form.get("chat", "")[:40]
            store.run("UPDATE users SET tg_chat=? WHERE id=?", chat if re.fullmatch(r"-?\d{1,20}|@\w{4,32}", chat) else None, user["id"])
            if form.get("remove"):
                store.run("UPDATE users SET tg_token=NULL WHERE id=?", user["id"])
            elif form.get("token"):
                store.run("UPDATE users SET tg_token=? WHERE id=?", crypto.seal(form["token"][:100]), user["id"])
        elif what == "test":
            fresh = store.one("SELECT * FROM users WHERE id=?", user["id"])
            ok = await asyncio.to_thread(pipeline.send_telegram, fresh, "logAi test: alerts for your apps will arrive here.")
            return RedirectResponse(f"/app/settings?m={'tested' if ok else 'test_failed'}", status_code=303)
        elif what == "delete_account":
            if form.get("confirm", "").lower() == user["email"].lower():
                store.run("DELETE FROM users WHERE id=?", user["id"])
                resp = RedirectResponse("/", status_code=303)
                resp.delete_cookie("lsid", path="/")
                return resp
        return RedirectResponse("/app/settings?m=saved", status_code=303)
    csrf = f'<input type="hidden" name="csrf" value="{esc(user["csrf"])}">'
    prov_opts = "".join(f'<option value="{k}"{" selected" if user.get("ai_provider") == k else ""}>{esc(n)} (default {esc(m)})</option>'
                        for k, (n, m) in pipeline.PROVIDERS.items())
    ai_hint = crypto.hint(crypto.unseal(user.get("ai_key")))
    tg_hint = crypto.hint(crypto.unseal(user.get("tg_token")))
    body = f"""{flash(request)}<h1 style="font-size:28px">Settings</h1>
<div class="cols" style="grid-template-columns:repeat(2,minmax(0,1fr))">
<section class="sheet"><h2>AI explanations</h2><p class="note">Your own key, used only to explain your errors (up to {pipeline.AI_DAILY_CAP} a day).
Log text is scrubbed of tokens and passwords before it is sent.</p>
<form class="stack" method="post">{csrf}<input type="hidden" name="what" value="ai">
<label>Provider<select name="provider"><option value="">Off</option>{prov_opts}</select></label>
<label>Model (optional)<input name="model" value="{esc(user.get('ai_model') or '')}" maxlength="100" placeholder="the provider's default"></label>
<label>API key<input type="password" name="key" maxlength="300" autocomplete="off" placeholder="{esc(ai_hint or 'paste a key')}">
<small>{esc(ai_hint or 'Not set.')} Leave empty to keep the saved key.</small></label>
<label style="flex-direction:row;font-weight:400;gap:8px"><input type="checkbox" name="remove" value="1"> Remove the saved key</label>
<div class="row"><button type="submit">Save AI settings</button></div></form></section>
<section class="sheet"><h2>Telegram alerts</h2><p class="note">Alerts come from your own bot. Create one with
<a href="https://t.me/BotFather">@BotFather</a>, send it /start, then get your chat id from <a href="https://t.me/userinfobot">@userinfobot</a>.</p>
<form class="stack" method="post">{csrf}<input type="hidden" name="what" value="telegram">
<label>Bot token<input type="password" name="token" maxlength="100" autocomplete="off" placeholder="{esc(tg_hint or '123456:ABC…')}">
<small>{esc(tg_hint or 'Not set.')} Leave empty to keep the saved token.</small></label>
<label>Chat id<input name="chat" value="{esc(user.get('tg_chat') or '')}" maxlength="40" placeholder="123456789"></label>
<label style="flex-direction:row;font-weight:400;gap:8px"><input type="checkbox" name="remove" value="1"> Remove the saved token</label>
<div class="row"><button type="submit">Save Telegram settings</button></div></form>
<form method="post" style="margin-top:12px">{csrf}<input type="hidden" name="what" value="test"><button class="quiet" type="submit">Send a test message</button></form></section>
</div>
<section><h2>Delete account</h2><p class="note">Deletes your account, sources, errors and saved keys. Type your email to confirm.</p>
<form class="row" method="post">{csrf}<input type="hidden" name="what" value="delete_account">
<input name="confirm" placeholder="{esc(user['email'])}" maxlength="254" autocomplete="off"><button class="danger" type="submit">Delete my account</button></form></section>"""
    return page("Settings", body, user)


# ---------------------------------------------------------------- ingest

async def ingest(request: Request):
    app = request.app.state
    token = request.path_params["token"]
    src = app.store.source_by_ingest(token) if len(token) < 100 else None
    if not src:
        return PlainTextResponse("unknown ingest URL", status_code=404)
    conf = json.loads(src["conf"] or "{}")
    headers = {"x-vercel-verify": conf["vercel_verify"]} if conf.get("vercel_verify") else {}
    if request.method in ("GET", "HEAD"):
        return PlainTextResponse("ok", headers=headers)
    if not app.ingest_limit.hit(str(src["id"])):
        return PlainTextResponse("slow down", status_code=429, headers=headers | {"Retry-After": "60"})
    if int(request.headers.get("content-length") or 0) > MAX_BODY:
        return PlainTextResponse("body too large", status_code=413, headers=headers)
    raw = (await request.body())[:MAX_BODY].decode("utf-8", errors="replace")
    try:
        payload = json.loads(raw)
    except ValueError:
        payload = sources.from_lines(raw)
    events = sources.from_ingest(payload)
    result = await asyncio.to_thread(pipeline.process, app.store, src, events)
    app.store.mark(src["id"], True)
    return JSONResponse({"accepted": result["events"], "new_errors": result["new_errors"]}, headers=headers)


async def healthz(request: Request):
    request.app.state.store.one("SELECT 1 AS ok")
    return PlainTextResponse("ok")


# ---------------------------------------------------------------- app

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; "
                               "frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "interest-cohort=()",
}


class SecurityHeaders:
    """Adds SECURITY_HEADERS to every response, and no-store to signed-in pages."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        private = scope["path"].startswith("/app")

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                h = MutableHeaders(scope=message)
                for k, v in SECURITY_HEADERS.items():
                    if k not in h:
                        h[k] = v
                if private:
                    h["Cache-Control"] = "no-store"
            await send(message)
        await self.app(scope, receive, send_with_headers)


def create_app(db_path: str | None = None, secret: str | None = None, run_worker: bool = True) -> Starlette:
    crypto.init(secret or os.environ["LOGAI_SECRET_KEY"])
    store = Store(db_path or os.environ.get("LOGAI_DB", "/data/logai-hosted.db"))

    @asynccontextmanager
    async def lifespan(app):
        task = None
        if run_worker:
            app.state.worker = worker_mod.Worker(store)
            task = asyncio.create_task(app.state.worker.run())
        yield
        if task:
            app.state.worker.stop()
            task.cancel()

    routes = [
        Route("/", home), Route("/healthz", healthz),
        Route("/signup", signup, methods=["GET", "POST"]), Route("/login", login, methods=["GET", "POST"]),
        Route("/logout", logout, methods=["POST"]),
        Route("/app", overview), Route("/app/sources/new", new_source, methods=["GET", "POST"]),
        Route("/app/sources/{sid:int}", source_page),
        Route("/app/sources/{sid:int}/{action:str}", source_action, methods=["POST"]),
        Route("/app/errors/{eid:int}/explain", explain, methods=["POST"]),
        Route("/app/settings", settings, methods=["GET", "POST"]),
        Route("/ingest/{token:str}", ingest, methods=["GET", "HEAD", "POST"]),
    ]
    app = Starlette(routes=routes, lifespan=lifespan, middleware=[Middleware(SecurityHeaders)])
    app.state.store = store
    app.state.signup = os.environ.get("LOGAI_SIGNUP", "open")
    app.state.base_url = os.environ.get("LOGAI_BASE_URL", "").rstrip("/")
    app.state.secure_cookies = os.environ.get("LOGAI_INSECURE_COOKIES") != "1"
    app.state.login_fail = Limiter(10, 900)
    app.state.signup_limit = Limiter(5, 3600)
    app.state.ingest_limit = Limiter(300, 60)

    return app
