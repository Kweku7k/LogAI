"""The background loop inside the web process.

- Render and Railway sources are pulled every 5 minutes (backing off when a platform keeps failing).
- Each Vercel source keeps one runtime-log stream open to its latest production deployment, and
  reconnects every 10 minutes to follow new deployments. Entries seen twice (a reconnect can replay)
  are skipped by their rowId.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import deque
from datetime import datetime, timezone

from . import crypto, pipeline, sources

log = logging.getLogger("logai.hosted.worker")
PULL_EVERY = 300


def backoff(fails: int) -> int:
    return min(PULL_EVERY * 2 ** max(fails, 0), 3600)


def pull_one(store, src: dict, http=None, now: datetime | None = None) -> dict:
    """One Render or Railway source: read what's new, process it, remember where to continue."""
    now = now or datetime.now(timezone.utc)
    token = crypto.unseal(src.get("secret"))
    conf, state = json.loads(src["conf"] or "{}"), json.loads(src["state"] or "{}")
    fn = {"render": sources.render_pull, "railway": sources.railway_pull}[src["kind"]]
    try:
        if not token:
            raise sources.PlatformError("The API token is missing; add it again on the source page")
        events, state = fn(token, conf, state, now, http=http)
    except Exception as exc:  # noqa: BLE001 - one bad source must not stop the others
        msg = str(exc) if isinstance(exc, sources.PlatformError) else f"{type(exc).__name__}: {exc}"
        store.mark(src["id"], False, msg.replace(token, "***") if token else msg,
                   next_ts=int(now.timestamp()) + backoff(src["fails"] + 1))
        if src["fails"] + 1 == 3 and not store.recent_alert(src["id"], "source", 86400):
            user = store.one("SELECT * FROM users WHERE id=?", src["user_id"])
            ok = pipeline.send_telegram(user, f"logAi can't read <b>{src['name']}</b>: {msg[:300]}")
            store.add_alert(src["user_id"], src["id"], "source", f"Can't read {src['name']}: {msg}", ok)
        return {"error": msg}
    result = pipeline.process(store, src, events)
    store.set_state(src["id"], state)
    store.mark(src["id"], True, next_ts=int(now.timestamp()) + PULL_EVERY)
    return result


class Worker:
    def __init__(self, store):
        self.store = store
        self.streams: dict[int, asyncio.Task] = {}
        self._stop = asyncio.Event()
        self._last_prune = 0.0

    def stop(self) -> None:
        self._stop.set()
        for t in self.streams.values():
            t.cancel()

    async def run(self) -> None:
        while not self._stop.is_set():
            try:
                await asyncio.to_thread(self.pull_due)
                self.sync_streams()
                if time.time() - self._last_prune > 3600:
                    await asyncio.to_thread(self.store.prune, int(time.time()))
                    self._last_prune = time.time()
            except Exception:  # noqa: BLE001
                log.exception("worker tick failed")
            try:
                await asyncio.wait_for(self._stop.wait(), 30)
            except asyncio.TimeoutError:
                pass

    def pull_due(self) -> None:
        for src in self.store.all("SELECT * FROM sources WHERE kind IN ('render','railway') AND next_ts<=?",
                                  int(time.time())):
            pull_one(self.store, src)

    def sync_streams(self) -> None:
        wanted = {s["id"] for s in self.store.all("SELECT id FROM sources WHERE kind='vercel'")}
        for sid in list(self.streams):
            if sid not in wanted or self.streams[sid].done():
                self.streams.pop(sid).cancel()
        for sid in wanted - set(self.streams):
            self.streams[sid] = asyncio.create_task(self.vercel(sid))

    async def vercel(self, sid: int) -> None:
        import httpx
        seen: deque = deque(maxlen=20000)
        seen_set: set = set()
        fails = 0
        while not self._stop.is_set():
            src = await asyncio.to_thread(self.store.one, "SELECT * FROM sources WHERE id=?", sid)
            if not src:
                return
            token, conf = crypto.unseal(src.get("secret")), json.loads(src["conf"] or "{}")
            started = time.time()
            buf: list[dict] = []

            async def flush():
                if buf:
                    batch = buf[:]
                    buf.clear()
                    await asyncio.to_thread(pipeline.process, self.store, src, batch)

            async def flusher():
                while True:
                    await asyncio.sleep(10)
                    await flush()

            ft = None
            try:
                if not token:
                    raise sources.PlatformError("The Vercel token is missing; add it again on the source page")
                dep = await asyncio.to_thread(sources.vercel_latest, httpx, token, conf)
                state = json.loads(src["state"] or "{}") | {"deployment": dep}
                await asyncio.to_thread(self.store.set_state, sid, state)
                await asyncio.to_thread(self.store.mark, sid, True)
                fails = 0
                ft = asyncio.create_task(flusher())
                url = f"{sources.VERCEL_API}/v1/projects/{conf['project']}/deployments/{dep}/runtime-logs"
                async with httpx.AsyncClient(timeout=httpx.Timeout(30, read=None)) as client:
                    async with asyncio.timeout(600):
                        async with client.stream("GET", url, params=sources.vercel_params(conf),
                                                 headers={"Authorization": f"Bearer {token}"}) as r:
                            if r.status_code != 200:
                                body = (await r.aread()).decode(errors="replace")[:200]
                                raise sources.PlatformError(f"Vercel API HTTP {r.status_code}: {body}")
                            async for line in r.aiter_lines():
                                line = line.strip().rstrip(",").lstrip("[")
                                if not line or line == "]":
                                    continue
                                try:
                                    entry = json.loads(line)
                                except ValueError:
                                    continue
                                rid = entry.get("rowId") or f"{entry.get('timestampInMs')}|{entry.get('message', '')[:80]}"
                                if rid in seen_set:
                                    continue
                                if len(seen) == seen.maxlen:
                                    seen_set.discard(seen[0])
                                seen.append(rid)
                                seen_set.add(rid)
                                buf.extend(sources.from_vercel(entry))
                                if len(buf) >= 500:
                                    await flush()
            except (TimeoutError, asyncio.TimeoutError):
                pass  # the 10-minute session ended: reconnect and look for a newer deployment
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                fails += 1
                msg = str(exc) if isinstance(exc, sources.PlatformError) else f"{type(exc).__name__}: {exc}"
                await asyncio.to_thread(self.store.mark, sid, False, msg.replace(token, "***") if token else msg)
            finally:
                if ft:
                    ft.cancel()
                try:
                    await flush()
                except Exception:  # noqa: BLE001
                    log.exception("vercel flush failed")
            wait = backoff(fails) if fails else max(0, 20 - (time.time() - started))
            try:
                await asyncio.wait_for(self._stop.wait(), wait)
            except asyncio.TimeoutError:
                pass
