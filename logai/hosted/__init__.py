"""logAi hosted: the multi-user web version.

People sign up, add the apps they want watched (Render, Railway, Vercel, or anything that can send
an HTTP request), and bring their own AI key. logAi reads the platform logs every few minutes,
groups errors by where they happened (file and line), alerts on new errors and 5xx spikes in
Telegram, and explains an error with the user's own AI key when asked.

    LOGAI_SECRET_KEY=... python -m logai.hosted        # serves on 0.0.0.0:8000

Nothing here is needed for the single-server install; it only reuses logAi's parsing and redaction.
"""
