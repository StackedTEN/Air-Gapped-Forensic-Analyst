"""AFA's own collection from vCenter Server, through its documented interface, with an account that may only read (plan, v3.5 item 5).

What is asked is in CALLS, and nothing else can be sent: a call that is not there raises an error. Each one reads, or makes and ends something that
belongs to this session alone (the sign-in, a place in the list of events, a view of the list of machines). The reference is Broadcom's
vSphere Web Services API, https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/ (EventManager, EventHistoryCollector,
AuthorizationManager, ViewManager, PropertyCollector, SessionManager). A role with "Read-only" on the whole vCenter Server is enough.

  the certificate   as with an SSH key: the first time its fingerprint is shown and a person says yes. From then on only that certificate is taken, and
                    a changed one ends the run. The check is never switched off: the one that was confirmed is the only one that is trusted.
  the password      asked for in the terminal where this runs. It goes to that server and nowhere else: to no file, no log and no page. No proxy is used.
  what is left out  the names that were typed at a refused sign-in, because people type passwords there, and the numbers of sessions, which would let
                    somebody in.

The result is one JSON file in the form of an event export, so afa/vcenter.py reads it like one that a person made.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import json
import math
import os
import re
import socket
import ssl
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from .vcenter import TYPES

FORM = "afa vcenter 1"
CALLS = ("RetrieveServiceContent", "CurrentTime", "Login", "CreateCollectorForEvents", "SetCollectorPageSize", "ResetCollector", "ReadPreviousEvents", "DestroyCollector",
         "RetrieveAllPermissions", "CreateContainerView", "RetrievePropertiesEx", "ContinueRetrievePropertiesEx", "DestroyView", "Logout")
MOST_EVENTS, PAGE, MOST_BYTES = 200_000, 1000, 32 << 20         # events and objects of one collection; in one answer; bytes of one answer
MOST_TEXT = 200 << 20                                            # bytes of all events: afa/vcenter.py reads files up to 256 MB
DEADLINE, TIRED = 300, 3                                         # seconds for one answer, however slowly it comes; answers in a row that bring nothing new
CLOCK_TOLERANCE = 5
LOCKED = {"esx.audit.account.locked", "esx.audit.account.loginfailures"}         # beside what vcenter.py calls rejected: they name an account after wrong passwords
OTHER = "the server showed another certificate than the one that was confirmed. Somebody may stand in between. No password was sent"
_XSI = "{http://www.w3.org/2001/XMLSchema-instance}type"
_TARGET = re.compile(r"(?:(?P<account>[^\s:/]{1,200})@)?(?:\[(?P<six>[0-9A-Fa-f:]{2,45})\]|(?P<host>[A-Za-z0-9][A-Za-z0-9.-]{0,252}))(?::(?P<port>\d{1,5}))?")


class Refused(Exception):
    """The run was not started, or brought nothing."""


class Fault(Refused):
    """The server's whole and well-formed no to one call."""


def _known_file() -> Path:
    from .opening import _memory
    return _memory().parent / "known_vcenters.json"


def _known() -> dict:
    try:
        d = json.loads(_known_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def _remember(where: str, print_: str) -> None:
    from .engagement import put
    f = _known_file()
    f.parent.mkdir(parents=True, exist_ok=True)
    put(f, json.dumps({**_known(), where: print_}, indent=1))


def _plain(v, most: int = 2000) -> str:
    return "" if v is None else "".join(c if c.isprintable() else " " for c in str(v)[:most]).strip()


def _tag(e) -> str:
    return e.tag.rpartition("}")[2]


def _kid(e, *path: str):
    for name in path:
        e = next((x for x in e if _tag(x) == name), None) if e is not None else None
    return e


def _text(e, *path: str, most: int = 2000) -> str:
    e = _kid(e, *path)
    return _plain(e.text, most) if e is not None else ""


def _allowed(m) -> str:
    """A character that is written as a number stays only when XML has room for it."""
    n = int(m[1][1:], 16) if m[1][0] == "x" else int(m[1])
    return m[0] if n in (9, 10, 13) or 32 <= n <= 0xD7FF or 0xE000 <= n <= 0xFFFD or 0x10000 <= n <= 0x10FFFF else " "


def _shown(host: str, port: int) -> bytes:
    """The certificate that a server shows. This only looks: nothing is sent over the connection."""
    with socket.create_connection((host, port), 30) as s:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        with context.wrap_socket(s, server_hostname=host) as t:
            return t.getpeercert(True) or b""


class Connection:
    """One session. Every request goes to the one server whose certificate was confirmed."""

    def __init__(self, host: str, port: int, pem: str, timeout: int = 60):
        context = ssl.create_default_context(cadata=pem)
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN            # this very certificate is the root of all trust here
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT                  # Python 3.13 asks for fields that many vCenter certificates leave out
        context.check_hostname = False                                   # and it is this one, whatever name it was reached by
        self._print = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
        self._http = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)            # knows no proxy
        self._cookie, self._sock, self._late = "", None, False
        self.taken = 0                                                   # bytes of what was kept, of all parts together

    def call(self, name: str, this: tuple[str, str], body: str = ""):
        """Sends one of CALLS and gives its answer's elements."""
        if name not in CALLS:
            raise Refused(f"{name} is not among the calls that AFA sends")
        kind, ref = this
        text = ('<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">'
                f'<soapenv:Body><{name} xmlns="urn:vim25"><_this type="{escape(kind)}">{escape(ref)}</_this>{body}</{name}></soapenv:Body></soapenv:Envelope>')
        self.open()
        self._sock, self._late = self._http.sock, False                   # http.client lets go of it in the middle of some answers
        late = threading.Timer(DEADLINE, self._cut)
        late.daemon = True
        late.start()
        try:
            return self._answer(name, text)
        except Fault:
            raise
        except Exception as exc:                                          # half an answer may still lie in the connection: the next call begins on a fresh one
            self._http.close()
            if self._late:
                raise Refused(f"no whole answer came within {DEADLINE} seconds") from None
            if isinstance(exc, (Refused, OSError, http.client.HTTPException)):
                raise
            raise Refused(f"the answer could not be read ({type(exc).__name__})") from None
        finally:
            late.cancel()

    def open(self) -> None:
        """Connects, and lets nothing pass before the certificate was seen to be the confirmed one."""
        if self._http.sock is None:
            try:
                self._http.connect()
            except ssl.SSLCertVerificationError as exc:
                now = b""
                with contextlib.suppress(OSError, ValueError):
                    now = _shown(self._http.host, self._http.port)
                if hashlib.sha256(now).hexdigest() != self._print:
                    raise Refused(OTHER) from None
                raise Refused(f"the certificate is the one that was confirmed, and it is not valid: {_plain(exc.verify_message)}. Look at its dates, and at this computer's clock. AFA does not go on with a certificate that is not valid") from None
            if hashlib.sha256(self._http.sock.getpeercert(True) or b"").hexdigest() != self._print:
                self._http.close()
                raise Refused(OTHER)

    def _cut(self) -> None:
        self._late = True
        with contextlib.suppress(OSError, AttributeError, ValueError):
            self._sock.shutdown(socket.SHUT_RDWR)

    def _answer(self, name: str, text: str) -> list:
        self._http.request("POST", "/sdk", text.encode("utf-8"), {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": "urn:vim25/6.5", "User-Agent": "AFA", **({"Cookie": self._cookie} if self._cookie else {})})
        r = self._http.getresponse()
        parts, size, end = [], 0, time.monotonic() + DEADLINE
        while piece := r.read1(1 << 16):
            parts.append(piece)
            size += len(piece)
            if size > MOST_BYTES:
                raise Refused("the server's answer is larger than what is read at once")
            if time.monotonic() > end:
                self._late = True
                raise Refused("too late")
        if r.length:
            raise http.client.IncompleteRead(b"", r.length)
        data = b"".join(parts)
        for c in r.headers.get_all("Set-Cookie") or []:
            if c.startswith("vmware_soap_session="):
                self._cookie = c.split(";")[0]
        said = data.decode("utf-8", "replace")
        if "\0" in said or "<!DOCTYPE" in said or "<!ENTITY" in said:               # another encoding would hide the other two
            raise Refused("the server's answer is in no form that is read here")
        said = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", " ", re.sub(r"&#(x[0-9A-Fa-f]{1,8}|[0-9]{1,8});", _allowed, said))                   # XML has no room for them, and one in a name would cost the whole answer
        try:
            answer = _kid(ET.fromstring(said), "Body")
        except (ET.ParseError, LookupError, ValueError):
            raise Refused(f"the server did not answer as vCenter does (HTTP {r.status})") from None
        if answer is None or not len(answer):
            raise Refused(f"the server did not answer as vCenter does (HTTP {r.status})")
        if _tag(answer[0]) == "Fault":
            what = _kid(answer[0], "detail")
            kind = _tag(what[0]).removesuffix("Fault") if what is not None and len(what) else ""
            kind = kind if re.fullmatch(r"[A-Za-z]{1,60}", kind) else ""
            if name == "Login" and kind == "InvalidLogin":
                raise Fault("the server did not take this account and password")
            # never the server's own words: they may repeat what was sent, or name this session
            raise Fault(f"{'the sign-in' if name == 'Login' else name} was refused{f' ({kind})' if kind else ''}")
        return list(answer[0])

    def one(self, name: str, this: tuple[str, str], body: str = ""):
        """The same for a call that always answers with something."""
        got = self.call(name, this, body)
        if not got:
            raise Refused(f"{name}: the server gave no answer in it")
        return got[0]

    def close(self) -> None:
        self._http.close()


def target_of(text: str) -> tuple[str, str, int]:
    """(account, host, port). The account may hold an @ of its own: administrator@vsphere.local@vc-01."""
    m = _TARGET.fullmatch(text or "")
    port = int(m["port"] or 443) if m else 0
    if not m or not 1 <= port <= 65535:
        raise Refused("the server has to be a name or an address, with an account before it if you like: reader@vsphere.local@vc-01")
    return m["account"] or "", (m["host"] or m["six"]).rstrip("."), port


def certificate(host: str, port: int, ask, say) -> str:
    """The server's certificate, confirmed: known from before, or a person says yes to its fingerprint now."""
    try:
        der = _shown(host, port)
    except (OSError, ValueError) as exc:
        raise Refused(f"no answer from {host}, port {port}: {_plain(exc)}") from None
    shown, where, known = hashlib.sha256(der).hexdigest().upper(), f"{host.lower()}:{port}", _known()
    print_ = ":".join(shown[i:i + 2] for i in range(0, 64, 2))
    if where in known and known[where] != shown:
        raise Refused(f"the certificate of {host} is not the one that was confirmed before. Somebody may stand in between, or it was renewed. Ask the vCenter administrator. Its SHA-256 is now {print_}. "
                      f"To take the new one, remove the line for {where} from {_known_file()}")
    if where not in known:
        say(f"\r\nAFA does not know the certificate of {host} yet. Its SHA-256 fingerprint is\r\n  {print_}\r\nCompare it with what the vCenter administrator sees in the browser (the lock beside the address, Certificate).\r\n")
        if ask("Is it the same? Type yes to go on: ").strip().lower() != "yes":
            raise Refused("the certificate was not confirmed")
        _remember(where, shown)
    return ssl.DER_cert_to_PEM_cert(der)


def _whole(e) -> str:
    text = _text(e, "fullFormattedMessage", most=20_001)
    return text if len(text) <= 20_000 else text[:20_000] + " (AFA cut the rest)"


def _event(e) -> dict:
    """One event as the export of PowerCLI names its fields."""
    kind = (e.get(_XSI) or "").rpartition(":")[2] or "Event"
    known = _text(e, "eventTypeId") or kind
    hidden = any(TYPES.get(k) == "rejected" or k in LOCKED for k in (x.lower().removeprefix("vmware.vim.").removeprefix("vim.event.") for x in (kind, known)))
    out = {"Key": _text(e, "key"), "CreatedTime": _text(e, "createdTime"), "EventTypeId": known, "UserName": "" if hidden else _text(e, "userName"), "Vm": _text(e, "vm", "name"), "Host": _text(e, "host", "name"),
           "Datacenter": _text(e, "datacenter", "name"), "IpAddress": _text(e, "ipAddress"), "UserAgent": _text(e, "userAgent"), "FullFormattedMessage": "" if hidden else _whole(e)}
    return {k: v for k, v in out.items() if v}


def _withheld(answers, what: str, out: dict) -> None:
    """What the server says it left out, each kind once: a list without it would look whole."""
    for got in answers:
        for m in (x for x in got.iter() if _tag(x) == "missingSet"):
            fault = _kid(m, "fault", "fault")
            why = f"{_text(m, 'path')}: {((fault.get(_XSI) or '') if fault is not None else '').rpartition(':')[2] or 'not given'}"
            if (row := {"what": f"part of the {what}", "why": why}) not in out["not_read"]:
                if len(out["not_read"]) >= 50:
                    out["not_read"][50:] = [{"what": "more of it", "why": "there are more kinds of what was kept back than are listed here"}]
                    return
                out["not_read"].append(row)


def _objects(c: Connection, content, kind: str, paths: list[str], what: str, out: dict, stop) -> None:
    """The properties of every object of one kind, through a view that belongs to this session."""
    rows, tired = out.setdefault(what, []), 0
    view = c.one("CreateContainerView", ("ViewManager", _text(content, "viewManager")), f'<container type="Folder">{escape(_text(content, "rootFolder"))}</container><type>{kind}</type><recursive>true</recursive>')
    ref = _plain(view.text)
    spec = (f'<specSet><propSet><type>{kind}</type>{"".join(f"<pathSet>{p}</pathSet>" for p in paths)}</propSet><objectSet><obj type="ContainerView">{escape(ref)}</obj><skip>true</skip>'
            '<selectSet xsi:type="TraversalSpec"><name>view</name><type>ContainerView</type><path>view</path><skip>false</skip></selectSet></objectSet></specSet><options><maxObjects>500</maxObjects></options>')
    collector = ("PropertyCollector", _text(content, "propertyCollector"))
    got = c.call("RetrievePropertiesEx", collector, spec)
    while got:
        before = len(rows)
        _withheld(got, what, out)
        for o in (x for x in got[0] if _tag(x) == "objects"):
            row = {"id": _text(o, "obj")}
            for p in (x for x in o if _tag(x) == "propSet"):
                if _text(p, "name") in paths:
                    row[_text(p, "name")] = _text(p, "val")
            rows.append(row)
            c.taken += len(json.dumps(row))
        token, tired = _text(got[0], "token"), 0 if len(rows) > before else tired + 1
        if not token:
            break
        if len(rows) >= MOST_EVENTS or c.taken >= MOST_TEXT or tired >= TIRED or stop and stop():
            out["not_read"].append({"what": f"the rest of the {what}", "why": f"{len(rows):,} were read, and there are more"})
            break
        got = c.call("ContinueRetrievePropertiesEx", collector, f"<token>{escape(token)}</token>")
    with contextlib.suppress(Refused, OSError, http.client.HTTPException):
        c.call("DestroyView", ("ContainerView", ref))


def read(c: Connection, account: str, password: str, days: int, say, stop=None, most: int = MOST_EVENTS) -> dict:
    """Signs in, reads, signs out. A part that the account may not see is said and costs nothing else."""
    content = c.one("RetrieveServiceContent", ("ServiceInstance", "ServiceInstance"))
    about = _kid(content, "about")
    if about is None or _text(about, "apiType") != "VirtualCenter":
        raise Refused("this is no vCenter Server. An ESXi host is collected over SSH" if about is not None and _text(about, "apiType") == "HostAgent" else "this does not answer as vCenter Server does")
    out: dict = {"afa": FORM, "about": {k: _text(about, k) for k in ("fullName", "version", "build", "instanceUuid")}, "days": days, "not_read": [], "stopped": False, "value": []}
    manager = ("SessionManager", _text(content, "sessionManager"))
    c.call("Login", manager, f"<userName>{escape(account)}</userName><password>{escape(password)}</password>")
    try:
        now, way = None, 0.0
        for _ in range(3):                                                # what the way took is not known to be the same both ways, so the quickest answer counts
            here = time.time()
            said = _when(_plain(c.one("CurrentTime", ("ServiceInstance", "ServiceInstance")).text))
            took = max(0.0, time.time() - here)
            if said and (now is None or took < way):
                now, way = said, took
                out["clock"] = {"offset": round(now.timestamp() - (here + took / 2)), "tolerance": max(CLOCK_TOLERANCE, math.ceil(took / 2) + 1), "at": datetime.fromtimestamp(here, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
            if not said or took < 2:
                break
        since = (now or datetime.now(timezone.utc)) - timedelta(days=days)
        parts = (("events", lambda: _events(c, content, since, say, stop, most, out)), ("permissions", lambda: _permissions(c, content, out)),
                 ("hosts", lambda: _objects(c, content, "HostSystem", ["name", "summary.config.product.fullName", "runtime.bootTime", "runtime.connectionState"], "hosts", out, stop)),
                 ("machines", lambda: _objects(c, content, "VirtualMachine", ["name", "runtime.powerState", "runtime.host"], "machines", out, stop)))
        for name, get in parts:
            if stop and stop():
                out["stopped"] = True
                break
            say(f"Reading: {name}.\r\n")
            try:
                get()
            except (Refused, OSError, http.client.HTTPException) as exc:            # what came before it is kept, and the other parts are still asked for
                had = len(out.get("value" if name == "events" else name) or [])
                if not had:
                    out.pop(name, None)
                out["not_read"].append({"what": f"the rest of the {name}, after the {had:,} that came," if had else name, "why": _plain(exc, 300) or type(exc).__name__})
    finally:
        with contextlib.suppress(Refused, OSError, http.client.HTTPException):
            c.call("Logout", manager)
    return out


def _when(text: str) -> datetime | None:
    from . import timeutil
    try:
        d = timeutil.parse(text) if text else None
    except (ValueError, OverflowError):
        return None
    return d if d and 2000 <= d.year <= 2100 else None


def _events(c: Connection, content, since: datetime, say, stop, most: int, out: dict) -> None:
    """The newest first, so that a limit costs the oldest."""
    made = c.one("CreateCollectorForEvents", ("EventManager", _text(content, "eventManager")), f"<filter><time><beginTime>{since.strftime('%Y-%m-%dT%H:%M:%SZ')}</beginTime></time><disableFullMessage>false</disableFullMessage></filter>")          # without the last one vCenter leaves the texts away
    ref = ("EventHistoryCollector", _plain(made.text))
    rows, seen, tired = out["value"], set(), 0

    def keep(got) -> int:
        fresh = 0
        for e in got:
            row = _event(e)
            c.taken += len(json.dumps(row, ensure_ascii=False).encode("utf-8", "replace"))
            if row.get("Key", "") not in seen or not row.get("Key"):
                seen.add(row.get("Key", ""))
                rows.append(row)
                fresh += 1
        return fresh
    try:
        c.call("SetCollectorPageSize", ref, f"<maxCount>{PAGE}</maxCount>")
        c.call("ResetCollector", ref)
        # the page that the collector stands on is no part of what is behind it
        spec = '<specSet><propSet><type>EventHistoryCollector</type><pathSet>latestPage</pathSet></propSet><objectSet><obj type="EventHistoryCollector">' + escape(ref[1]) + "</obj></objectSet></specSet><options/>"
        for got in c.call("RetrievePropertiesEx", ("PropertyCollector", _text(content, "propertyCollector")), spec):
            _withheld([got], "newest events", out)
            for o in got.iter():
                if _tag(o) == "val":
                    keep(list(o))
        while True:
            if stop and stop():
                out["stopped"] = True
                break
            got = c.call("ReadPreviousEvents", ref, f"<maxCount>{PAGE}</maxCount>")
            if not got:
                break
            if len(rows) >= most or c.taken >= MOST_TEXT:
                out["cut"] = len(rows)
                break
            tired = 0 if keep(got) else tired + 1
            if tired >= TIRED:
                out["not_read"].append({"what": "older events", "why": f"the server gave the same ones again, after {len(rows):,}"})
                break
            say(f"\r{len(rows):,} events")
        say("\r\n")
    finally:
        with contextlib.suppress(Refused, OSError, http.client.HTTPException):
            c.call("DestroyCollector", ref)


def _permissions(c: Connection, content, out: dict) -> None:
    """Who has which role where. The names of the roles are asked too."""
    manager = ("AuthorizationManager", _text(content, "authorizationManager"))
    spec = f'<specSet><propSet><type>AuthorizationManager</type><pathSet>roleList</pathSet></propSet><objectSet><obj type="AuthorizationManager">{escape(manager[1])}</obj></objectSet></specSet><options/>'
    roles = {}
    for got in c.call("RetrievePropertiesEx", ("PropertyCollector", _text(content, "propertyCollector")), spec):
        _withheld([got], "roles", out)
        for r in got.iter():
            if _tag(r) == "AuthorizationRole":
                roles[_text(r, "roleId")] = _text(r, "info", "label") or _text(r, "name")
    out["permissions"] = [{"principal": _text(p, "principal"), "group": _text(p, "group") == "true", "role": roles.get(_text(p, "roleId"), _text(p, "roleId")), "role_id": _text(p, "roleId"), "on": _text(p, "entity"), "below": _text(p, "propagate") == "true"}
                          for p in c.call("RetrieveAllPermissions", manager)]


def _secret(prompt: str) -> str:
    """Asked at the terminal without showing it. Where the terminal cannot be made silent, nothing is typed at all."""
    import getpass
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except getpass.GetPassWarning:
            raise Refused("this window cannot hide what is typed, so no password is asked for") from None


def collect(target: str, out: Path, days: int = 30, ask=input, secret=None, say=print, stop=None) -> dict:
    """Collects one vCenter Server: {file, sha256, trouble}. `ask` and `secret` ask the person at the terminal."""
    account, host, port = target_of(target)
    if not 1 <= days <= 3650:
        raise Refused("the days go from 1 to 3650")
    out = Path(out)
    if out.suffix != ".json":
        raise Refused("the file's name has to end in .json")
    if os.path.lexists(out):
        raise Refused(f"{out} is there already, and nothing is written over")
    pem = certificate(host, port, ask, say)
    account = account or ask(f"Account on {host} (one that may only read is enough): ").strip()
    if not account:
        raise Refused("no account was given")
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise Refused(f"{out.parent} cannot be made: {_plain(exc.strerror)}") from None
    if not os.access(out.parent, os.W_OK):
        raise Refused(f"nothing can be written into {out.parent}")
    c = Connection(host, port, pem)
    try:
        c.open()                                                          # a certificate that is not valid is said before the password is asked for
        c.close()                                                         # typing takes a while, and a server hangs up on whoever says nothing
        got = read(c, account, (secret or _secret)(f"Password of {account} on {host}: "), days, say, stop)
    except (OSError, http.client.HTTPException) as exc:
        raise Refused(f"the connection to {host} ended: {_plain(exc) or type(exc).__name__}") from None
    except (LookupError, ArithmeticError, TypeError, AttributeError, ValueError, RecursionError) as exc:       # a server's odd answer must not cost the servers after it
        raise Refused(f"{host} answered in a way that AFA does not understand ({type(exc).__name__})") from None
    finally:
        c.close()
    got = {"afa": got.pop("afa"), "server": host, "account": account, "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "certificate_sha256": hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper(), **got}
    events = got.pop("value")
    text = json.dumps({**got, "value": []}, indent=1, ensure_ascii=False).removesuffix("[]\n}") + "[\n" + ",\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n]\n}\n"
    data = text.encode("utf-8", "replace")
    with os.fdopen(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600), "wb") as f:
        try:
            f.write(data)
            f.flush()
        except OSError as exc:
            f.close()
            with contextlib.suppress(OSError):
                out.unlink()                                              # half a file would look like a whole one
            raise Refused(f"{out} could not be written: {_plain(exc.strerror)}") from None
    trouble = [f"{x['what']} could not be read: {x['why']}." for x in got["not_read"]] + ([f"There are more events than the newest {got['cut']:,}. The older ones were not read."] if got.get("cut") else []) + (["It was stopped before the end."] if got["stopped"] else [])
    return {"file": str(out), "sha256": hashlib.sha256(data).hexdigest().upper(), "trouble": trouble}
