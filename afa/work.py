"""What takes longer than a click: reading a case, hashing what arrived. It runs beside the page, which asks how far it is."""

from __future__ import annotations

import secrets
import threading
import time
from collections.abc import Callable


class Busy(Exception):
    """Something else is still being done."""


class Work:
    """One piece of work at a time, because each ends with another case on the screen. The last ones are kept to be asked about."""

    def __init__(self, keep: int = 20):
        self._jobs: dict[str, dict] = {}
        self._lock, self._keep = threading.Lock(), keep

    def start(self, title: str, do: Callable[[Callable[[str], None]], dict | None]) -> dict:
        """`do` gets a function that says how far it is, and returns what the page needs. A ValueError or OSError is the answer to the person who pressed."""
        with self._lock:
            if open_ := next((j for j in self._jobs.values() if j["state"] == "running"), None):
                raise Busy(f"{open_['title']} is still running. One at a time.")
            job = {"id": f"work-{secrets.token_hex(6)}", "title": title, "state": "running", "step": "", "detail": "", "result": {}, "_began": time.monotonic(), "_took": None}
            self._jobs[job["id"]] = job
            for old in list(self._jobs)[:-self._keep]:
                del self._jobs[old]

        def run():
            try:
                result = do(lambda text: job.update(step=text)) or {}
                job.update(result=result, _took=time.monotonic() - job["_began"])
                job["state"] = "done"               # last, so that nobody reads a finished job without its result
            except Exception as exc:                # the thread has nobody else to tell
                said = str(exc) if isinstance(exc, (ValueError, OSError)) and str(exc) else f"It could not be finished: {type(exc).__name__} {exc}"
                job.update(detail=said, _took=time.monotonic() - job["_began"])
                job["state"] = "failed"
        threading.Thread(target=run, daemon=True).start()
        return self.state(job["id"])

    def state(self, job_id: str) -> dict:
        j = self._jobs.get(job_id)
        if not j:
            return {}
        return {**{k: v for k, v in j.items() if not k.startswith("_")}, "seconds": int(j["_took"] if j["_took"] is not None else time.monotonic() - j["_began"])}
