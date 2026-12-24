"""What Windows is told to load into LSASS: security packages, authentication packages and password filters.

The collector (2.13+) reads the lists in the registry and who signed each file. Where the operator
also had process memory read (2.15+), it lists the files LSASS has loaded, by name and signature, so
a package that was added while Windows ran, without a registry entry, shows too. Single sign-on, smart card and password policy products add packages of their own, so
one that is not signed as part of Windows is a lead and maps to no technique.
"""

from __future__ import annotations

from . import coverage
from .findings import item
from .joined import each
from .livemem import _in_windows, _low, _rows

LIMITS = ["These are the packages Windows is told to load. LSASS was not asked what it has loaded, and its memory was not read.",
          "A package added while Windows was running, without a registry entry, does not show."]
NOT_READ = "The packages LSASS loads were not collected on this host, so nothing is said about them. A new collection of this host brings them."


@each("registry")
def lsa_packages(ev) -> dict:
    """The security packages, authentication packages and password filters Windows is told to load into LSASS, with who signed each file; one that is not signed as part of Windows is a lead."""
    rows = [r for r in ev.registry if r.get("category") == "lsa"]
    setting = next((str(r.get("value_data") or "") for r in ev.registry if r.get("category") == "lsa_setting"), None)
    state = coverage.source_state(ev, "LSA packages")
    held = next((p for p in _rows((getattr(ev, "process_memory", None) or {}).get("processes")) if p.get("code_only") is True), None)
    loaded = [x for x in _rows((held or {}).get("loaded_files")) if x.get("path") and isinstance(x["path"], str)]
    whole = bool(loaded) and held.get("listed_whole") is True and not held.get("files_unnamed") and not held.get("error")       # the list is all of them
    if not rows and not loaded:
        why = NOT_READ if state == coverage.NOT_COLLECTED else f"The packages LSASS loads could not be read ({state}). That is not a clean result."
        return {"count": 0, "present": False, "items": [], "packages": [], "protected": "", "note": why, "quiet": "", "limits": LIMITS, "files_loaded": []}
    items, packages, unchecked = [], [], []
    for r in rows:
        path, signer, status = str(r.get("path") or ""), str(r.get("signer") or ""), str(r.get("signature") or "")
        ours = status == "Valid" and r.get("microsoft") is True and _in_windows(path)
        there = None if not loaded or not path else any(_low(x.get("path")) == _low(path) for x in loaded) or (False if whole else None)
        packages.append({"loaded": there, "name": r.get("value_data"), "list": r.get("value_name"), "path": path, "signature": status, "signer": signer, "windows": ours})
        if ours:
            continue
        what = {"Notification Packages": "a password filter, which sees every new password"}.get(str(r.get("value_name")), "a package that sees logons")
        problem = "whose file was not found" if not path else f"whose signature is {status or 'not known'}" if status != "Valid" else "from outside the Windows folder" if r.get("microsoft") is True else f"signed by {signer or 'a signer with no name'}, not as part of Windows"
        items.append(item("package loaded into LSASS", "", "lead", "", f"Windows is told to load {r.get('value_data')} into LSASS as {what}, {problem}.",
                          [f"{ev.host} registry.json: {r.get('hive')}\\{r.get('key')} {r.get('value_name')} names {r.get('value_data')}" + (f"; file {path}, signature {status or 'not known'}, signer {signer or 'none'}" if path else "")]
                          + ([f"{ev.host} process_memory.json: LSASS {'has this file loaded' if there else 'did not have this file loaded at collection'}"] if there is not None else []),
                          "Single sign-on, smart card and password policy products do this. A name left behind by a product that was removed has no file.",
                          ["which product on this host installed it", "when the registry value was last changed"], name=str(r.get("value_data") or "")))
    known = {_low(p["path"]) for p in packages if p["path"]}
    for x in loaded:                                                        # loaded, and in none of the lists
        path, signer, status = str(x.get("path") or ""), str(x.get("signer") or ""), str(x.get("signature") or "")
        if _low(path) in known or (status == "Valid" and x.get("microsoft") is True and _in_windows(path)):
            continue
        if status in ("not reached", "not read"):
            unchecked.append(path)
            continue
        problem = f"whose signature is {status or 'not known'}" if status != "Valid" else "from outside the Windows folder" if x.get("microsoft") is True else f"signed by {signer or 'a signer with no name'}, not as part of Windows"
        items.append(item("file loaded into LSASS", "", "lead", "", f"LSASS has {path} loaded, {problem}. None of the lists in the registry names it.",
                          [f"{ev.host} process_memory.json: LSASS ({held.get('pid')}) has {path} loaded; signature {status or 'not known'}, signer {signer or 'none'}"],
                          "Security products, smart card and single sign-on software load files into LSASS, and a listed package can bring files of its own.",
                          ["which product on this host installed the file", "when the file appeared on disk"], name=path))
    items.sort(key=lambda i: ("signed by" in i["statement"], i["name"].lower()))          # unsigned and missing files first
    guard = {None: "Whether LSASS runs as a protected process was not recorded.", "": "No setting asks for LSASS to run as a protected process."}.get(
        setting, "LSASS is not set to run as a protected process." if setting == "0" else f"LSASS is set to run as a protected process (RunAsPPL = {setting}).")
    note = guard + (" Some of the lists could not be read, so this is not all of them." if state not in ("read", coverage.NOT_COLLECTED) else "")
    if loaded:
        note += f" LSASS had {len(loaded)} files loaded at collection."
        if not whole:
            note += " That is not all of them: some had no name, or the list was cut short."
        if unchecked:
            note += f" The signature of {len(unchecked)} of them was not checked: {', '.join(unchecked[:5])}{' and more' if len(unchecked) > 5 else ''}."
    if not rows:
        note += " The lists in the registry were not read, so only what was loaded is judged."
    quiet = "" if items else (f"All {len(packages)} packages are Windows' own, signed by Microsoft." if packages else "") + (
        " Every file LSASS had loaded is signed as part of Windows." if whole and not unchecked else "")
    limits = LIMITS if not held else ["The lists say what Windows is told to load. The loaded files are those of one moment, by the name Windows gives for them."]
    return {"count": len(items), "present": True, "items": items, "packages": packages, "protected": setting or "", "note": note,
            "quiet": quiet.strip(), "limits": limits, "files_loaded": loaded}
