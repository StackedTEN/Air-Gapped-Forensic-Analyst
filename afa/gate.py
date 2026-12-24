"""Who may press anything in the console: one place for every route that starts, writes, opens or lists something.

  only this computer   the request has to come from the loopback address, to a loopback name. A web page that points its own
                       name at 127.0.0.1 is turned away by the name.
  only this page       a token made at each start, sent as a header. Another site can neither read it nor send the header,
                       because the console allows no other origin.
  not when only looking  `--view-only` turns all of it off.

Reading a page needs no token. What a press may touch (the engagement's exclusions) is decided where the press is carried out.
"""

from __future__ import annotations

import secrets

from fastapi import HTTPException, Request

LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]"}
VIEW_ONLY = "This console was started with --view-only, so it only shows what is open."


def loopback_name(host: str) -> bool:
    """Is the Host header a name of this computer itself?"""
    name = host.rsplit(":", 1)[0] if host.count(":") == 1 or host.startswith("[") and not host.endswith("]") else host
    return name.lower() in LOOPBACK


class Gate:
    def __init__(self, token: str, allowed: bool = True):
        self.token, self.allowed = token, allowed

    def here(self, request: Request, what: str = "This") -> None:
        host = request.headers.get("host", "")
        origin, peer = request.headers.get("origin"), request.client.host if request.client else ""
        if peer not in ("127.0.0.1", "::1") or not loopback_name(host) or (origin is not None and origin.lower() != f"http://{host}".lower()):
            raise HTTPException(status_code=403, detail=f"{what} works only from the computer on which the console runs.")

    def press(self, request: Request, what: str = "This") -> None:
        self.here(request, what)
        if not secrets.compare_digest(request.headers.get("x-afa-token", "").encode(), self.token.encode()):
            raise HTTPException(status_code=403, detail="This page is from an earlier start of the console. Load it again.")

    def change(self, request: Request, what: str = "This") -> None:
        """A press that --view-only turns off. The collection has its own words for that (collecting.py)."""
        self.press(request, what)
        if not self.allowed:
            raise HTTPException(status_code=409, detail=VIEW_ONLY)
