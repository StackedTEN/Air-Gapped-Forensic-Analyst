"""What takes longer than a click: reading a case, hashing what arrived. It runs beside the page, which asks how far it is."""

from __future__ import annotations

import secrets
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone


class Busy(Exception):
    """Something else is still being done."""


class Stopped(Exception):
    """Somebody pressed Stop."""


class Work:
    """One piece of work at a time, because each ends with another case on the screen. The last ones are kept to be asked about."""

    def __init__(self, keep: int = 20):
        self._jobs: dict[str, dict] = {}
        self._lock, self._keep = threading.Lock(), keep

    def start(self, title: str, do: Callable[[Callable[[str], None]], dict | None], by: str = "") -> dict:
        """`do` gets a function that says how far it is, and returns what the page needs. A ValueError or OSError is the answer to the person who pressed.
        Calling that function is also where a stop takes effect, so work that writes something calls it before it writes, and not in between."""
        with self._lock:
            if open_ := next((j for j in self._jobs.values() if j["state"] == "running"), None):
                raise Busy(f"{open_['title']} is still running. One at a time.")
            job = {"id": f"work-{secrets.token_hex(6)}", "title": title, "state": "running", "step": "", "detail": "", "result": {}, "by": by, "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "stopping": False, "_began": time.monotonic(), "_took": None}
            self._jobs[job["id"]] = job
            for old in list(self._jobs)[:-self._keep]:
                del self._jobs[old]

        def say(text: str = "") -> None:
            if job["stopping"]:
                raise Stopped
            if text:
                job.update(step=text)

        def run():
            try:
                result = do(say) or {}
                job.update(result=result, _took=time.monotonic() - job["_began"])
                job["state"] = "done"               # last, so that nobody reads a finished job without its result
            except Stopped:
                job.update(detail="Stopped. Nothing was changed.", _took=time.monotonic() - job["_began"])
                job["state"] = "stopped"
            except Exception as exc:                # the thread has nobody else to tell
                said = str(exc) if isinstance(exc, (ValueError, OSError)) and str(exc) else f"It could not be finished: {type(exc).__name__} {exc}"
                job.update(detail=said, _took=time.monotonic() - job["_began"])
                job["state"] = "failed"
        threading.Thread(target=run, daemon=True).start()
        return self.state(job["id"])

    def stop(self, job_id: str) -> dict:
        if (j := self._jobs.get(job_id)) and j["state"] == "running":
            j["stopping"] = True
        return self.state(job_id)

    def all(self) -> list[dict]:
        """Newest first, without what they gave back."""
        return [{k: v for k, v in self.state(j).items() if k != "result"} for j in reversed(list(self._jobs))]

    def state(self, job_id: str) -> dict:
        j = self._jobs.get(job_id)
        if not j:
            return {}
        return {**{k: v for k, v in j.items() if not k.startswith("_")}, "seconds": int(j["_took"] if j["_took"] is not None else time.monotonic() - j["_began"])}
