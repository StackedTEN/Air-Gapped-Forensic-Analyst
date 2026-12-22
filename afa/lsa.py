"""What Windows is told to load into LSASS: security packages, authentication packages and password filters.

The collector (2.13+) reads the lists in the registry and who signed each file. LSASS itself is
not read. A package can also be added while Windows runs, without a registry entry; that does not
show here. Single sign-on, smart card and password policy products add packages of their own, so
one that is not signed as part of Windows is a lead and maps to no technique.
"""

from __future__ import annotations

from . import coverage
from .findings import item
from .livemem import _in_windows

LIMITS = ["These are the packages Windows is told to load. LSASS was not asked what it has loaded, and its memory was not read.",
          "A package added while Windows was running, without a registry entry, does not show."]
NOT_READ = "The packages LSASS loads were not collected on this host (collector 2.13 or later reads them), so nothing is said about them."


def lsa_packages(ev) -> dict:
    """The security packages, authentication packages and password filters Windows is told to load into LSASS, with who signed each file; one that is not signed as part of Windows is a lead."""
    rows = [r for r in ev.registry if r.get("category") == "lsa"]
    setting = next((str(r.get("value_data") or "") for r in ev.registry if r.get("category") == "lsa_setting"), None)
    state = coverage.source_state(ev, "LSA packages")
    if not rows:
        why = NOT_READ if state == coverage.NOT_COLLECTED else f"The packages LSASS loads could not be read ({state}). That is not a clean result."
        return {"count": 0, "present": False, "items": [], "packages": [], "protected": "", "note": why, "quiet": "", "limits": LIMITS}
    items, packages = [], []
    for r in rows:
        path, signer, status = str(r.get("path") or ""), str(r.get("signer") or ""), str(r.get("signature") or "")
        ours = status == "Valid" and r.get("microsoft") is True and _in_windows(path)
        packages.append({"name": r.get("value_data"), "list": r.get("value_name"), "path": path, "signature": status, "signer": signer, "windows": ours})
        if ours:
            continue
        what = {"Notification Packages": "a password filter, which sees every new password"}.get(str(r.get("value_name")), "a package that sees logons")
        problem = "whose file was not found" if not path else f"whose signature is {status or 'not known'}" if status != "Valid" else "from outside the Windows folder" if r.get("microsoft") is True else f"signed by {signer or 'a signer with no name'}, not as part of Windows"
        items.append(item("package loaded into LSASS", "", "lead", "", f"Windows is told to load {r.get('value_data')} into LSASS as {what}, {problem}.",
                          [f"{ev.host} registry.json: {r.get('hive')}\\{r.get('key')} {r.get('value_name')} names {r.get('value_data')}" + (f"; file {path}, signature {status or 'not known'}, signer {signer or 'none'}" if path else "")],
                          "Single sign-on, smart card and password policy products do this. A name left behind by a product that was removed has no file.",
                          ["which product on this host installed it", "when the registry value was last changed"], name=str(r.get("value_data") or "")))
    items.sort(key=lambda i: ("signed by" in i["statement"], i["name"].lower()))          # unsigned and missing files first
    guard = {None: "Whether LSASS runs as a protected process was not recorded.", "": "No setting asks for LSASS to run as a protected process."}.get(
        setting, "LSASS is not set to run as a protected process." if setting == "0" else f"LSASS is set to run as a protected process (RunAsPPL = {setting}).")
    note = guard + (" Some of the lists could not be read, so this is not all of them." if state not in ("read", coverage.NOT_COLLECTED) else "")
    return {"count": len(items), "present": True, "items": items, "packages": packages, "protected": setting or "", "note": note,
            "quiet": "" if items else f"All {len(packages)} packages are Windows' own, signed by Microsoft.", "limits": LIMITS}
