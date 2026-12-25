"""Adding evidence to what is open in the console (plan, v3.2).

Always in this order: hash it into the engagement's evidence register, then check and read it, then read the case again with
it. What cannot be used stays in the register, because it did arrive, and does not change the case. Nothing is copied or
moved: the engagement's `sources.json` names the files where they lie, as `afa engage use` does.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from . import engagement as eng
from .opening import BASES, KEYS, _folder, read_case, sources_of
from .register import intake, read
from .register import verify as verify_chain

MOST = 200_000              # files in one go; more is almost always the wrong folder
# what can be added, its name on the page, and what to choose
KINDS = [
    ("packages", "Collection packages", "Folders or .zip files that the collector made, or a folder of them."),
    ("vpn", "VPN logs", "Cisco ASA, FortiGate, GlobalProtect, SonicWall or NetScaler: a file or a folder."),
    ("esxi", "ESXi hosts", "The files that AFA's own ESXi collector made (.afa), a folder of logs per host, or a support bundle (.tgz)."),
    ("linux", "Linux hosts and Macs", "The files that AFA's own Linux and macOS collectors made (.afa), a UAC archive per host, its unpacked folder, or a folder of them."),
    ("vcenter", "vCenter Server", "audit_events.log and an event export (CSV or JSON), or a folder with them."),
    ("velociraptor", "Velociraptor collection", "Its .zip or folder. It goes beside the host it names."),
    ("volatility", "Volatility 3 output", "JSON files of one host's memory image. Say which host it was."),
    ("checks", "Light checks", "The folder checks that a sweep made."),
    ("image", "Memory of a machine", "The files of a snapshot with memory, or a memory image. AFA records where they lie, their size and their hash, and reads nothing in them."),
    ("other", "Anything else", "DHCP, DNS or proxy logs, cloud exports, notes: AFA records them and does not read them."),
]
ONLY_RECORDED = ("image", "other")
MEMORY = (".vmem", ".vmsn", ".vmss", ".vmrs", ".raw", ".mem", ".lime", ".dmp", ".img", ".bin", ".elf", ".core")
SECRET = "SENSITIVE: a machine's memory. It holds passwords and keys"
POINTER = 16 << 20          # bytes: no machine has less memory, and a .vmem below it is the pointer that vSAN gives (Broadcom, article 388931)
_NAMES = {k: n for k, n, _ in KINDS}


def _list(v) -> list:
    return list(v) if isinstance(v, (list, tuple)) else [v] if v else []


def _files(paths: list[Path]) -> list[Path]:
    out = []
    for p in paths:
        if p.is_file():
            out.append(p)
            continue
        for base, _, names in os.walk(p, onerror=_stop):
            out += [Path(base) / n for n in names]
            if len(out) > MOST:
                raise ValueError(f"{p} holds more than {MOST:,} files. Choose the folder of the evidence itself.")
    return out


def _stop(exc: OSError):
    raise ValueError(f"{exc.filename} cannot be read: {exc.strerror}")


def look(folder, spec: dict, kind: str, paths) -> dict:
    """How much it is, before anybody says yes. ValueError says why it cannot be added at all."""
    if kind not in _NAMES:
        raise ValueError("say what kind of evidence it is")
    ps = list(dict.fromkeys(_folder(x) for x in _list(paths)))
    if not ps:
        raise ValueError("choose the files or the folder")
    home = Path(folder).resolve()
    now = spec.get(kind) or []
    had = {str(Path(x)).lower() for x in ([x for v in now.values() for x in _list(v)] if isinstance(now, dict) else _list(now))}
    for p in ps:
        if not p.exists():
            raise ValueError(f"{p} is not there")
        if home == p.resolve() or home in p.resolve().parents or p.resolve() in home.parents:
            raise ValueError(f"{p} and the engagement's own folder lie in each other. Keep the evidence beside the engagement, not in it.")
        if str(p).lower() in had:
            raise ValueError(f"{p} is already part of this case")
    files = _files(ps)
    if not files:
        raise ValueError("there is no file in what you chose")
    if kind == "packages":
        from .correlate import resolve_packages
        if not resolve_packages([str(p) for p in ps]):
            raise ValueError("there is no collection package in what you chose")
    if kind == "image":
        _image(files)
    return {"paths": [str(p) for p in ps], "files": len(files), "bytes": sum(f.stat().st_size for f in files if f.exists())}


def _image(files: list[Path]) -> None:
    """Whether these can be a machine's memory, by their names and sizes only. ValueError says what is wrong."""
    if odd := [f.name for f in files if f.suffix.lower() not in MEMORY]:
        disk = [n for n in odd if n.lower().endswith((".vmdk", ".vhd", ".vhdx", ".avhdx", ".qcow2", ".vdi"))]
        raise ValueError(f"{disk[0]} is a disk and holds no memory. Choose only the memory files of the snapshot" if disk else f"{odd[0]} is not named like a memory file ({', '.join(MEMORY)}). Unpack a .zip first, and choose the memory files only")
    if none := [f.name for f in files if not f.stat().st_size]:
        raise ValueError(f"{none[0]} is empty")
    if small := [f.name for f in files if f.suffix.lower() == ".vmem" and f.stat().st_size < POINTER]:
        raise ValueError(f"{small[0]} is too small for a machine's memory. On vSAN and vVol a single download gives only a pointer: mark the .vmem and the .vmsn file together in the datastore browser and download both as one .zip")


def next_for(files: list[Path]) -> list[str]:
    """What the analyst does with a machine's memory. AFA does not read it."""
    ends = {f.suffix.lower() for f in files}
    out = ["These files hold passwords and keys. Keep them on an encrypted disk that only the people of this case can open, and delete them when the case allows it."]
    if ".vmem" in ends and not ends & {".vmsn", ".vmss"}:
        out.append("A .vmem file needs the .vmsn or .vmss file of the same snapshot beside it. It is not here: ask for it.")
    if ends & {".vmsn", ".vmss"} and ".vmem" not in ends:
        if all(f.stat().st_size < POINTER for f in files):
            out.append("What came is too small for a machine's memory. On vSAN and vVol it can be a pointer only: ask for the .vmem and the .vmsn file, downloaded together.")
        out.append("There is no .vmem file beside it. Some machines keep the memory inside the .vmsn file, and then that is enough. Otherwise ask for it.")
    if ".vmrs" in ends:
        out.append("A .VMRS file of Hyper-V has to be converted before most tools can read it.")
    out.append("Read it with Volatility 3 on a computer of your own, and write its results as JSON. Then add them here as Volatility 3 output, and AFA holds them against the host's records.")
    return out


def _plain(spec: dict) -> dict:
    """A list of sources in one form, to compare two: a single path and a list of one are the same."""
    return {k: v if isinstance(v, dict) or k.endswith(("_zone", "_year")) else sorted(map(str, _list(v))) for k, v in spec.items() if v}


def _still(folder, spec: dict) -> None:
    """What is open has to be what the engagement names. Otherwise adding would write over evidence that is not on the screen."""
    if _plain(sources_of(folder)) not in ({}, _plain(spec)):
        raise ValueError("The engagement names other evidence than what is open here, so nothing is added. Open the engagement again from the start page first")


def paths_of(spec: dict) -> list[str]:
    return [str(x) for k in (*KEYS, "volatility", "checks") if not k.endswith(("_zone", "_year")) for v in [spec.get(k)] for x in ([y for part in v.values() for y in _list(part)] if isinstance(v, dict) else _list(v))]


def unrecorded(folder, spec: dict) -> list[str]:
    """What the case rests on and the register does not have: it was open before there was an engagement."""
    had = {str(e.get("item")) for e in read(Path(folder) / "evidence-register.jsonl")}
    return [p for p in dict.fromkeys(paths_of(spec)) if p not in had]


def record(folder, spec: dict, by: str, say=lambda text="": None) -> list[dict]:
    """Hash into the register what the case rests on already."""
    reg = Path(folder) / "evidence-register.jsonl"
    if reg.exists() and not verify_chain(reg)["ok"]:
        raise ValueError(f"{reg.name} was changed after it was written, so nothing is added")
    todo = unrecorded(folder, spec)
    say(f"Hashing {len(todo)} item(s) into the evidence register")
    return intake(todo, reg, eng.scope(folder)["case_id"], "", "", "It was part of the case before the register began", by, say) if todo else []


def _merged(spec: dict, kind: str, paths: list[str], opts: dict) -> dict:
    new = {**{k: spec[k] for k in (*KEYS, "volatility", "checks") if spec.get(k)}}
    if kind == "volatility":
        host = str(opts.get("host") or "")
        vol = dict(new.get("volatility") or {})
        vol[host] = _list(vol.get(host)) + paths
        new["volatility"] = vol
    else:
        new[kind] = _list(new.get(kind)) + paths
    for k in ("vpn_zone", "vpn_year", "linux_zone", "linux_year"):
        if kind == k.split("_")[0] and str(opts.get(k.split("_")[1]) or "").strip():
            new[k] = str(opts[k.split("_")[1]]).strip()
    return new


def _unused(kind: str, paths: list[str], got: dict, hosts=()) -> str:
    """Why nothing of what was added could be used, or ''. `hosts` were in the case before."""
    case = got.get("case")
    if gone := sorted(h for h in hosts if not case.resolve_host(h)):
        return (f"{', '.join(gone)} was in this case and does not pass its check any more: "
                + "; ".join(f"{Path(r['package']).name}: {r['reason']}" for r in case.campaign["rejected"][:5]) + ". The case stays as it was. Look at Chain of custody first")
    if kind == "packages":
        from .correlate import resolve_packages
        mine = {str(p) for p in resolve_packages(paths)}
        if bad := [r for r in case.campaign["rejected"] if r["package"] in mine]:
            return "; ".join(f"{Path(r['package']).name}: {r['reason']}" for r in bad[:5])
        if not mine & {str(p) for p in case.every_package()}:       # another collection of a host joins it (joined.py); the very same one brings nothing
            return "; ".join(n.rstrip(".") for n in case.campaign["notes"] if any(n.startswith(f"{p} is the same collection as") for p in mine)) or "nothing in it could be used"
    elif kind == "velociraptor":
        tail = [n for n in case.campaign["notes"] if n.startswith("Velociraptor collection ")] if case else []
        names = {Path(p).name for p in paths}
        if bad := [n for n in tail if any(x in n for x in names)]:
            return bad[0].rstrip(".")
    return ""


def _alone(kind: str, paths: list[str], opts: dict) -> str:
    """Read the new files by themselves: is there anything in them that AFA reads? '' when there is."""
    from . import esxi, linux, vcenter, vpn
    z, y = str(opts.get("zone") or "").strip(), str(opts.get("year") or "").strip()
    if kind == "vpn":
        files, notes = (v := vpn.load(paths, z, y))["files"], v["notes"]
    elif kind in ("esxi", "linux", "vcenter"):
        hosts = linux.load(paths, z, y) if kind == "linux" else {"esxi": esxi, "vcenter": vcenter}[kind].load(paths)
        files, notes = [f for h in hosts for f in h.get("files", [])], [n for h in hosts for n in h.get("notes", [])]
    elif kind == "volatility":
        from .memory import load
        files = load([Path(p) for p in paths])["files"]
        return "" if any(not f["error"] for f in files) else "; ".join(f"{f['name']} {f['error']}" for f in files[:4]) or "there is no JSON file in it"
    elif kind == "checks":
        from .hostcheck import load as checks
        for p in paths:
            if not Path(p).is_dir():
                return f"{p} is not a folder of light checks"
            c = checks(p)
            if not c["asked"]:
                return "; ".join(f"{r['file']}: {r['reason']}" for r in c["rejected"][:4]) or "there is no light check in it"
        return ""
    else:
        return ""
    if any(f["used"] for f in files):
        return ""
    return "no line in it is one that AFA reads" + (f" ({'; '.join(str(n).rstrip('.') for n in notes[:3])})" if notes else "")


def write_sources(folder, spec: dict) -> None:
    p, new = Path(folder) / "sources.json", Path(folder) / "sources.json.new"
    new.write_text(json.dumps(spec, indent=1) + "\n", encoding="utf-8")
    os.replace(new, p)                      # whole or not at all


def add(folder, spec: dict, kind: str, paths, opts: dict, say=lambda text="": None, hosts=()) -> dict:
    """Record, check, read. Returns what the console shows next, with the register's new entries. `spec` is what is open now, `hosts` its machines."""
    _still(folder, spec)
    seen = look(folder, spec, kind, paths)
    s, chosen, by = eng.scope(folder), seen["paths"], str(opts.get("by") or "").strip()
    rid = str(opts.get("request") or "").strip()
    if kind == "volatility" and not str(opts.get("host") or "").strip():
        raise ValueError("say which host the memory image is from")
    reg = Path(folder) / "evidence-register.jsonl"
    for p in (reg, Path(folder) / "requests.jsonl"):
        if p.exists() and not verify_chain(p)["ok"]:
            raise ValueError(f"{p.name} was changed after it was written, so nothing is added")
    if rid and not any(r["id"] == rid for r in eng.requests(folder)["items"]):
        raise ValueError(f"no such request: {rid}")
    say(f"Hashing {seen['files']:,} file(s) into the evidence register")
    note = " ".join(x for x in (f"{rid}:" if rid else "", str(opts.get("note") or "").strip(), f"({_NAMES[kind]})", f"{SECRET}." if kind == "image" else "") if x)
    rows = intake(chosen, reg, s["case_id"], str(opts.get("from") or "").strip(), str(opts.get("via") or "").strip(), note, by, say)
    entries = f"#{rows[0]['seq']}" + (f" to #{rows[-1]['seq']}" if len(rows) > 1 else "")
    from .work import Stopped
    kept = f" It is recorded in the evidence register ({entries}), because it arrived, and it is not used."
    try:
        say(f"Reading what was added ({_NAMES[kind]})")
        why = _alone(kind, chosen, opts)
        new = _merged(spec, kind, chosen, opts) if kind not in ONLY_RECORDED else {}
        got = {}
        if not why and any(new.get(k) for k in BASES):
            got = read_case(new, say)
            why = _unused(kind, chosen, got, hosts)
        _still(folder, spec)
    except (ValueError, OSError) as exc:
        why = str(exc)
    except Stopped:
        why = "It was stopped before it was read"
    if rid:                                 # what cannot be used does not settle a request
        eng.set_request(folder, rid, "part" if why or opts.get("part") else "received", by, note=f"It came and could not be used: {why}" if why else "", entries=[r["seq"] for r in rows])
    if why:
        raise ValueError(f"{why.rstrip('.')}.{kept}")
    if kind in ONLY_RECORDED:
        return {"only_recorded": True, "entries": entries, "recorded": len(rows), "next": next_for(_files([Path(p) for p in chosen])) if kind == "image" else []}
    write_sources(folder, new)
    return {**got, "engagement": Path(folder), "spec": new, "kind": "engagement", "case_id": s["case_id"], "entries": entries, "recorded": len(rows)}


def begin_for(folder, spec: dict, case_id: str, customer: str = "") -> Path:
    """An engagement for the case that is open: it names the same evidence."""
    from .opening import begin
    new = begin(folder, case_id, customer)
    write_sources(new, spec)
    return new


def register(folder, last: int = 200) -> dict:
    """The evidence register for the page: its own check, and the newest entries."""
    p = Path(folder) / "evidence-register.jsonl"
    if not p.exists():
        return {"count": 0, "ok": True, "problems": [], "rows": []}
    rows, v = read(p), verify_chain(p)
    keep = ("seq", "recorded_at", "file", "size", "sha256", "received_from", "received_via", "note", "recorded_by")
    return {"count": len(rows), "ok": v["ok"], "problems": v["chain_problems"], "rows": [{k: r.get(k, "") for k in keep} | {"custody": (r.get("package_custody") or {}).get("ok")} for r in reversed(rows[-last:])]}


__all__ = ["KINDS", "add", "begin_for", "look", "record", "register", "sources_of", "unrecorded", "write_sources"]
