"""Markdown -> email-safe HTML (inline styles, no external assets)."""
from __future__ import annotations

import html

COLORS = {"critical": "#b42318", "warning": "#b54708", "ok": "#067647"}

CSS = """
body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1d2939;font-size:14px;line-height:1.5;max-width:860px;margin:0 auto;padding:16px}
h1{font-size:20px}h2{font-size:17px;border-bottom:1px solid #eaecf0;padding-bottom:4px;margin-top:28px}h3{font-size:15px}
table{border-collapse:collapse;width:100%;margin:8px 0;font-size:13px}
th,td{border:1px solid #eaecf0;padding:4px 8px;text-align:left;vertical-align:top;word-break:break-word}
th{background:#f9fafb}
code,pre{font-family:SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
pre{background:#f9fafb;border:1px solid #eaecf0;padding:8px;overflow-x:auto;white-space:pre-wrap}
blockquote{border-left:3px solid #fdb022;margin:8px 0;padding:4px 12px;background:#fffaeb}
.banner{color:#fff;padding:12px 16px;border-radius:6px;font-size:16px;font-weight:600}
.ai{background:#f5f8ff;border:1px solid #d1e0ff;border-radius:6px;padding:4px 16px;margin:16px 0}
.muted{color:#667085;font-size:12px}
"""


def md_to_html(text: str) -> str:
    """Raw HTML in the source is escaped, not passed through: log lines (paths, user
    agents) are attacker-controlled and must not become markup in the email."""
    import markdown
    md = markdown.Markdown(extensions=["tables", "fenced_code", "sane_lists"])
    md.preprocessors.deregister("html_block")
    md.inlinePatterns.deregister("html")
    return md.convert(text)


def email_html(*, title: str, status: str, status_label: str, findings_md: str,
               ai_md: str | None, ai_error: str | None, report_md: str) -> str:
    color = COLORS[status]
    ai_block = ""
    if ai_md:
        ai_block = f'<div class="ai"><p class="muted">AI summary (from the redacted report below)</p>{md_to_html(ai_md)}</div>'
    elif ai_error:
        ai_block = f'<p class="muted">AI summary unavailable: {html.escape(ai_error)}</p>'
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>{html.escape(title)}</title>
<style>{CSS}</style></head><body>
<div class="banner" style="background:{color}">{html.escape(status_label)} · {html.escape(title)}</div>
<h2>Findings (threshold-based)</h2>
{md_to_html(findings_md)}
{ai_block}
<hr>
{md_to_html(report_md)}
<p class="muted">Full data attached as report.json and report.md.</p>
</body></html>"""


def simple_html(title: str, body_md: str, status: str = "critical") -> str:
    return (f'<!doctype html><html><head><meta charset="utf-8"><style>{CSS}</style></head><body>'
            f'<div class="banner" style="background:{COLORS[status]}">{html.escape(title)}</div>'
            f'{md_to_html(body_md)}</body></html>')
