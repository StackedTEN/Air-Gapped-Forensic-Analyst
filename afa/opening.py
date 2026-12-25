"""The console's start page: what lies in a folder of this computer, and opening it.

A browser cannot hand a path over, so the console lists folders itself: names only, never what is in a file. The one thing it
looks into is whether a folder or a .zip is a collection package (it reads the manifest.json) or an engagement (it has a scope.json).

What was opened lately is remembered in one small file of the person who is signed in, and a button clears it. It holds paths
and case numbers, nothing from the evidence.
"""

from __future__ import annotations

import json
import os
import string
import sys
import zipfile
from pathlib import Path

from . import engagement as eng

ROWS = 1500                 # names shown of one folder; what is over is counted
PEEK = 300                  # .zip files, and folders, looked into in one folder
MANIFEST_MOST = 20_000_000
SAMPLES = Path(__file__).resolve().parent.parent / "examples" / "sample-case"
BASES = ("packages", "linux", "esxi")       # any of these makes a case; the rest goes beside one
KEYS = ("packages", "velociraptor", "vpn", "vpn_zone", "vpn_year", "esxi", "linux", "linux_zone", "linux_year", "vcenter")


# ---- what a folder is ----------------------------------------------------------------

def _ours(raw: bytes) -> bool:
    """Is this a collection's manifest? Many programs call a file of theirs manifest.json."""
    try:
        m = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        return False
    return isinstance(m, dict) and isinstance(m.get("files"), list) and bool(m["files"]) and m.get("kind") != "light check"


def _is_package(folder: Path) -> bool:
    p = folder / "manifest.json"
    try:
        return p.is_file() and p.stat().st_size <= MANIFEST_MOST and _ours(p.read_bytes())
    except OSError:
        return False


def _zip_is_package(path: Path) -> bool:
    try:
        if not path.is_file():              # a pipe of that name would never end
            return False
        with zipfile.ZipFile(path) as z:
            for i in z.infolist():
                n = i.filename.replace("\\", "/")
                if (n == "manifest.json" or n.endswith("/manifest.json") and n.count("/") == 1) and i.file_size <= MANIFEST_MOST:
                    with z.open(i) as f:
                        if _ours(f.read(MANIFEST_MOST + 1)):
                            return True
    except Exception:                       # a damaged .zip fails in many ways, and none of them is a package
        return False
    return False


def _server(path: Path) -> str:
    """Which kind of server a file of AFA's own collectors is from, or ''."""
    from .esxilive import is_stream as esxi
    from .linuxlive import is_stream as linux
    if path.suffix.lower() != ".afa" or path.stem.endswith("-not-finished"):
        return ""
    return "linux" if linux(path) else "esxi" if esxi(path) else ""


def found_in(folder: Path) -> dict:
    """What can be opened out of a folder: its packages, and the Linux and ESXi hosts beside them."""
    out: dict = {}
    for p in sorted(folder.iterdir()):
        if p.is_file() and (kind := _server(p)):
            out.setdefault(kind, []).append(str(p))
    if any(_is_package(p) if p.is_dir() else p.suffix.lower() == ".zip" and _zip_is_package(p) for p in folder.iterdir()):
        out["packages"] = str(folder)
    return out


def _is_engagement(folder: Path) -> bool:
    try:
        return (folder / "scope.json").is_file()
    except OSError:
        return False


def _holds_packages(folder: Path) -> bool:
    """A quick look for a folder in a list: is a package or a server's file among its first names? Opening the folder looks at all of them."""
    try:
        with os.scandir(folder) as it:
            for n, e in enumerate(it):
                if n >= 60:
                    return False
                if e.is_dir() and (Path(e.path) / "manifest.json").is_file() and _is_package(Path(e.path)) or e.name.lower().endswith(".zip") and n < 20 and _zip_is_package(Path(e.path)) or _server(Path(e.path)):
                    return True
    except OSError:
        pass
    return False


def _showable(name: str) -> bool:
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:          # not a name in this system's writing: it could not come back from the page unchanged
        return False
    return not name.startswith((".", "$"))


def places() -> list[dict]:
    """Where to begin: the person's own folders, where the console was started, and the drives. No drive is opened to make this list."""
    home = Path.home()
    out = [("Home folder", home)] + [(n, home / n) for n in ("Desktop", "Documents", "Downloads")] + [("Where AFA was started", Path.cwd())]
    if sys.platform == "win32":
        import ctypes
        bits = ctypes.windll.kernel32.GetLogicalDrives()
        drives = [(f"Drive {c}:", Path(f"{c}:\\")) for i, c in enumerate(string.ascii_uppercase) if bits >> i & 1]
    else:
        drives = [("Whole computer", Path("/"))] + [(str(p), p) for p in (Path("/media"), Path("/mnt"), Path("/Volumes")) if p.is_dir()]
    seen, rows = set(), []
    for name, p in out:
        if str(p) not in seen and p.is_dir():
            seen.add(str(p))
            rows.append({"name": name, "path": str(p)})
    return rows + [{"name": n, "path": str(p)} for n, p in drives if str(p) not in seen]


def _folder(path) -> Path:
    text = str(path or "")
    if not text.strip() or "\0" in text:
        raise ValueError("say which folder")
    try:
        p = Path(text).expanduser()
    except RuntimeError as exc:             # "~somebody" whom this computer does not know
        raise ValueError(f"there is no folder {text}") from exc
    if not p.is_absolute():
        raise ValueError("write the whole path of the folder")
    return Path(os.path.abspath(p))


def look(path, files: bool = False) -> dict:
    """The names in a folder, what each folder is, and what this one can be opened as."""
    p = _folder(path)
    if not p.exists():
        raise ValueError(f"there is no folder {p}")
    if not p.is_dir():
        raise ValueError(f"{p} is a file, not a folder")
    folders, plain, zips, hidden, unread = [], [], 0, 0, 0
    try:
        with os.scandir(p) as it:
            entries = sorted(it, key=lambda e: e.name.lower())
    except OSError as exc:
        raise ValueError(f"this folder cannot be read: {exc.strerror or exc}") from None
    for e in entries:
        if not _showable(e.name):
            hidden += 1
            continue
        try:
            is_dir = e.is_dir()
        except OSError:
            continue
        full = p / e.name
        if is_dir:
            folders.append((e.name, full))
        elif e.name.lower().endswith(".zip"):
            zips += 1
            unread += zips > PEEK
            plain.append({"name": e.name, "path": str(full), "is": "package" if zips <= PEEK and _zip_is_package(full) else ""})
        elif e.name.lower().endswith(".afa") and (kind := _server(full)):
            plain.append({"name": e.name, "path": str(full), "is": kind})
        elif files:
            plain.append({"name": e.name, "path": str(full), "is": ""})
    rows = [{"name": n, "path": str(f), "is": "engagement" if _is_engagement(f) else "package" if _is_package(f) else "case" if i < PEEK and _holds_packages(f) else ""} for i, (n, f) in enumerate(folders[:ROWS])]
    if not files:
        plain = [f for f in plain if f["is"]]
    packages = sum(r["is"] == "package" for r in rows) + sum(f["is"] == "package" and not (Path(f["path"]).with_suffix("") / "manifest.json").exists() for f in plain)
    servers = sum(f["is"] in ("linux", "esxi") for f in plain)
    kind = "engagement" if _is_engagement(p) else "package" if _is_package(p) else "case" if packages or servers else ""
    return {"servers": servers, "path": str(p), "name": p.name or str(p), "parent": str(p.parent) if p.parent != p else "", "is": kind, "packages": packages, "folders": rows, "files": plain[:ROWS],
            "more": max(len(folders) - ROWS, 0) + max(len(plain) - ROWS, 0), "hidden": hidden, "not_looked_into": unread}


# ---- opening -------------------------------------------------------------------------

def sources_of(folder: Path) -> dict:
    """The case behind an engagement, as `afa engage use` or the console wrote it down ({} when nothing was named yet)."""
    p = Path(folder) / "sources.json"
    if not p.exists():
        return {}
    try:
        s = json.loads(p.read_text(encoding="utf-8-sig"))
    except (ValueError, RecursionError):
        raise ValueError(f"{p} is not a list of sources") from None
    if not isinstance(s, dict):
        raise ValueError(f"{p} is not a list of sources")
    return s


def read_case(spec: dict, say=lambda text: None) -> dict:
    """Read everything a list of sources names. Returns what the console needs: the case, and the logs beside it as they were read."""
    from . import esxi, linux, vcenter, vpn
    from .correlate import open_case
    got: dict = {}
    if spec.get("vpn"):
        say("Reading the VPN logs")
        got["vpn"] = vpn.load(spec["vpn"], spec.get("vpn_zone") or "", spec.get("vpn_year") or "")
    if spec.get("esxi"):
        say("Reading the ESXi logs")
        got["esxi"] = esxi.load(spec["esxi"])
    if spec.get("linux"):
        say("Reading the Linux collections")
        got["linux"] = linux.load(spec["linux"], spec.get("linux_zone") or "", spec.get("linux_year") or "")
    if spec.get("vcenter"):
        say("Reading the vCenter files")
        got["vcenter"] = vcenter.load(spec["vcenter"])
    say("Checking the hashes and reading the packages")
    velociraptor = spec.get("velociraptor") or None
    memory = {}
    for host, paths in (spec.get("volatility") or {}).items():
        from .memory import load
        memory[host] = load([Path(p) for p in paths])
    case = open_case(spec.get("packages") or [], velociraptor=velociraptor, memory=memory, **got)
    if lost := [h for h in memory if not case.resolve_host(h)]:
        raise ValueError(f"There is Volatility output for {', '.join(lost)}, and no package of that host.")
    if not case.campaign["hosts"] and (spec.get("packages") or not case.servers):
        why = [f"{Path(r['package']).name}: {r['reason']}" for r in case.campaign["rejected"]]
        raise ValueError("No package here can be used. " + ("; ".join(why[:5]) + (f"; and {len(why) - 5} more" if len(why) > 5 else "") if why else "None was found."))
    checks = spec.get("checks") or []
    if checks:
        from .hostcheck import load as light
        checks = [{"folder": c, **light(c)} for c in ([checks] if isinstance(checks, str) else checks)]
    return {**got, "packages": spec.get("packages") or [], "velociraptor": velociraptor, "checks": checks, "case": case, "spec": spec}


def open_path(path, say=lambda text: None) -> dict:
    """What the console shows after this folder or .zip was opened. A single package opens as a case of one host, so that other evidence can come beside it."""
    p = _folder(path)
    if not p.exists():
        raise ValueError(f"{p} is not there any more. If it is on another drive, connect that first.")
    if p.is_dir() and _is_engagement(p):
        s = eng.scope(p)
        got = {"kind": "engagement", "engagement": p, "case_id": s["case_id"]}
        try:
            got["spec"] = sources_of(p)
            if any(got["spec"].get(k) for k in BASES):
                got.update(read_case(got["spec"], say))
        except (OSError, ValueError) as exc:        # the evidence may lie on a drive that is not connected: the engagement still opens
            got["problem"] = f"The case behind this engagement could not be read: {exc}"
        return got
    spec = {"packages": str(p)}
    if p.is_dir() and _is_package(p) or p.is_file() and p.suffix.lower() == ".zip" and _zip_is_package(p):
        kind = "package"
    elif p.is_file() and (server := _server(p)):
        kind, spec = "case", {server: [str(p)]}
    elif p.is_dir() and look(p)["is"] == "case":
        kind, spec = "case", found_in(p)
    else:
        raise ValueError(f"{p} is no package, no case and no engagement")
    got = read_case(spec, say)
    return {**got, "kind": kind, "case_id": got["case"].campaign["case_id"]}


def begin(folder, case_id: str, customer: str = "") -> Path:
    """A new engagement: a folder named after its case number, inside the folder that was chosen."""
    p = _folder(folder)
    if not p.is_dir():
        raise ValueError(f"there is no folder {p}")
    case_id = eng._case_id(str(case_id).strip())
    new = p / case_id
    if new.exists() and (not new.is_dir() or any(new.iterdir())):
        raise ValueError(f"{new} exists already and is not empty")
    eng.start(new, case_id, str(customer or ""))
    return new


# ---- what was opened lately ----------------------------------------------------------

def _memory() -> Path:
    if own := os.environ.get("AFA_STATE_DIR"):
        return Path(own) / "recent.json"
    base = os.environ.get("LOCALAPPDATA") if sys.platform == "win32" else os.environ.get("XDG_STATE_HOME")
    return Path(base or (Path.home() / ("AppData/Local" if sys.platform == "win32" else ".local/state"))) / "air-gapped-forensic-analyst" / "recent.json"


def recent() -> list[dict]:
    try:
        rows = json.loads(_memory().read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return []
    keep = ("path", "kind", "case_id", "at")
    return [{k: r[k] for k in keep} for r in rows if isinstance(r, dict) and all(isinstance(r.get(k), str) for k in keep)][:12] if isinstance(rows, list) else []


def remember(path, kind: str, case_id: str) -> None:
    p, row = _memory(), {"path": str(_folder(path)), "kind": kind, "case_id": str(case_id or ""), "at": eng.now_utc()}
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        rows = [row] + [r for r in recent() if r["path"] != row["path"]]
        p.write_text(json.dumps(rows[:12], indent=1) + "\n", encoding="utf-8")
        p.chmod(0o600)
    except OSError:                 # only a convenience: a case opens without it
        pass


def forget() -> None:
    _memory().unlink(missing_ok=True)
