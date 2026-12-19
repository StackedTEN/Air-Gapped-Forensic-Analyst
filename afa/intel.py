"""Parse and classify an intel / IOC list for the fleet sweep.

An incident starts from indicators: hashes, addresses, domains, file names,
registry keys, accounts. This module turns an analyst's list (a file, a pasted
block, or an in-memory list) into normalized, typed IOCs the sweep can run across
every collected package. It classifies for display and reporting only; the sweep
itself matches each value against the evidence the same grounded way a single
`find_indicator` does, so a wrong type guess never hides a real hit.

List format (one IOC per line):
    203.0.113.45                      # bare value, type inferred
    sha256=ABC...                     # explicit type (type=value or type:value)
    updates.example-c2.test  # C2     # trailing "  # ..." is a label/comment
    # a full-line comment is ignored
"""

from __future__ import annotations

import re
from pathlib import Path

_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_SHA1 = re.compile(r"^[0-9a-fA-F]{40}$")
_MD5 = re.compile(r"^[0-9a-fA-F]{32}$")
_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_IPV6 = re.compile(r"^[0-9a-fA-F:]+$")
_URL = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_REGISTRY = re.compile(r"^(HKLM|HKCU|HKU|HKCR|HKEY_)", re.IGNORECASE)
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+$")
_FILENAME = re.compile(r"^[^\\/:*?\"<>|]+\.[A-Za-z0-9]{1,8}$")
_ACCOUNT = re.compile(r"^[A-Za-z0-9._$-]+$")
# extensions that mean "this dotted token is a file name, not a domain" (version.dll, not a host)
_FILE_EXT = {"exe", "dll", "sys", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse",
             "wsf", "hta", "scr", "com", "pif", "cpl", "msi", "msp", "jar", "lnk", "dat",
             "bin", "tmp", "log", "txt", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf",
             "zip", "rar", "7z", "gz", "iso", "img", "reg", "inf", "ini", "conf", "so",
             "elf", "sh", "py", "php", "aspx", "asp", "jsp", "dmp"}

# an explicit "type=value" / "type:value" prefix, and how each alias normalizes
_TYPE_PREFIX = re.compile(
    r"^(sha256|sha1|md5|hash|ip|ipv4|ipv6|domain|host|url|file|filename|path|registry|reg|account|user|email)"
    r"\s*[=:]\s*(.+)$", re.IGNORECASE)
_TYPE_ALIAS = {"hash": "sha256", "ip": "ipv4", "host": "domain", "file": "filename",
               "reg": "registry", "user": "account"}


def classify(value: str) -> str:
    """Best-effort IOC type, for display and the report. Matching never depends on it."""
    v = (value or "").strip()
    if not v:
        return "other"
    if _URL.match(v):
        return "url"
    if _EMAIL.match(v):
        return "email"
    if _SHA256.match(v):
        return "sha256"
    if _SHA1.match(v):
        return "sha1"
    if _MD5.match(v):
        return "md5"
    if _IPV4.match(v):
        return "ipv4"
    if _REGISTRY.match(v):
        return "registry"
    if "\\" in v or (v.startswith("/") and len(v) > 1):
        return "path"
    if ":" in v and v.count(":") >= 2 and _IPV6.match(v):
        return "ipv6"
    if "." in v:
        ext = v.rsplit(".", 1)[1].lower()
        if ext in _FILE_EXT and _FILENAME.match(v):
            return "filename"
        if _DOMAIN.match(v):
            return "domain"
        if _FILENAME.match(v):
            return "filename"
        return "other"
    if _ACCOUNT.match(v):
        return "account"
    return "other"


def _read_lines(source) -> list[str]:
    if isinstance(source, (list, tuple)):
        return [str(x) for x in source]
    s = str(source)
    try:
        p = Path(s)
        if p.exists() and p.is_file():
            return p.read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        pass
    return s.splitlines()


def parse_intel(source) -> list[dict]:
    """Normalize an intel list into deduped typed IOCs: [{value, type, label}].

    `source` may be a file path, a newline block, or a list of values.
    """
    out: list[dict] = []
    seen: set[str] = set()
    for raw in _read_lines(source):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        label = ""
        # a trailing "  # ..." is a label; a "#" with no leading space stays (URL fragments)
        cut = line.find(" #")
        if cut != -1:
            label = line[cut + 2:].strip()
            line = line[:cut].strip()
        typ = ""
        m = _TYPE_PREFIX.match(line)
        if m:
            typ = m.group(1).lower()
            line = m.group(2).strip()
        value = line.strip().strip('"').strip("'")
        if not value:
            continue
        typ = _TYPE_ALIAS.get(typ, typ) or classify(value)
        key = value.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append({"value": value, "type": typ, "label": label})
    return out
