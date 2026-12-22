"""Write examples/sample-velociraptor: a synthetic Velociraptor collection for the sample case's DB-02.

It follows the layout of an offline collection (client_info.json, results/<artifact>.json, one JSON
object per line) and the column names in Velociraptor's artifact reference. Everything in it is made
up: no file, name or time comes from a real host.

    python examples/make_sample_journal.py
"""

from __future__ import annotations

import json
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent / "sample-velociraptor" / "Collection-DB-02.zip"
DAY = datetime(2026, 5, 2, tzinfo=timezone.utc)
# files per minute from 10:20 on, as in the file scan of the sample package
PER_MINUTE = (212, 940, 1033, 871, 148)
FOLDERS = 412


def z(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def usn_rows() -> list[dict]:
    rows, usn = [], 91_750_400

    def add(when, name, folder, reason, mft, parent, seq=3):
        nonlocal usn
        rows.append({"Timestamp": z(when), "Filename": name, "OSPath": f"{folder}\\{name}", "_Links": [f"{folder}\\{name}"], "Reason": reason, "MFTId": mft,
                     "Sequence": seq, "ParentMFTId": parent, "ParentSequence": 1, "FileAttributes": ["ARCHIVE"], "SourceInfo": 0, "Usn": usn})
        usn += 96 + 2 * len(name)
    # ordinary days before
    for i in range(400):
        add(DAY - timedelta(days=4) + timedelta(minutes=14 * i), f"report-{i}.log", "D:\\Logs", ["FILE_CREATE", "DATA_EXTEND", "CLOSE"], 40000 + i, 901)
    at = DAY + timedelta(hours=9, minutes=31)
    add(at, "svchost.exe", "C:\\Users\\Public", ["FILE_CREATE"], 51200, 733)
    add(at + timedelta(minutes=27), "rclone.exe", "C:\\ProgramData\\sync", ["FILE_CREATE"], 51310, 740)
    add(at + timedelta(minutes=27, seconds=6), "rclone.exe", "C:\\ProgramData\\sync", ["RENAME_OLD_NAME"], 51310, 740)
    add(at + timedelta(minutes=27, seconds=6), "svcsync.exe", "C:\\ProgramData\\sync", ["RENAME_NEW_NAME"], 51310, 740)
    add(at + timedelta(minutes=27, seconds=6), "svcsync.exe", "C:\\ProgramData\\sync", ["RENAME_NEW_NAME", "CLOSE"], 51310, 740)
    n = 0
    for m, count in enumerate(PER_MINUTE):
        for i in range(count):
            when = DAY + timedelta(hours=10, minutes=20 + m, seconds=4 + 55 * i / count)
            folder = f"D:\\Shares\\dept-{n % FOLDERS:03d}"
            name = ("budget.xlsx", "contracts.docx", "plan.pdf")[n % 3].replace(".", f"-{n}.")
            if n < FOLDERS:
                add(when, "HOW_TO_RESTORE_FILES.txt", folder, ["FILE_CREATE", "DATA_EXTEND", "CLOSE"], 90000 + n, 2000 + n)
            add(when, name, folder, ["DATA_OVERWRITE", "RENAME_OLD_NAME"], 60000 + n, 2000 + n % FOLDERS)
            add(when, name + ".k7sample", folder, ["DATA_OVERWRITE", "RENAME_NEW_NAME"], 60000 + n, 2000 + n % FOLDERS)
            add(when, name + ".k7sample", folder, ["DATA_OVERWRITE", "RENAME_NEW_NAME", "CLOSE"], 60000 + n, 2000 + n % FOLDERS)
            n += 1
    add(DAY + timedelta(hours=10, minutes=25, seconds=30), "enc.exe", "C:\\Users\\Public", ["FILE_DELETE", "CLOSE"], 51402, 733)
    return rows


def mft_rows() -> list[dict]:
    def row(entry, path, created, in_use, size):
        name = path.rpartition("\\")[2]
        t = {f"{k}{a}": created for k in ("Created", "LastModified", "LastRecordChange", "LastAccess") for a in ("0x10", "0x30")}
        return {"EntryNumber": entry, "InUse": in_use, "ParentEntryNumber": 733, "OSPath": path, "_Links": [path], "FileName": name, "FileSize": size, "ReferenceCount": 1,
                "IsDir": False, **t, "HasADS": False, "SI_Lt_FN": False, "uSecZeros": False, "Copied": False, "FileNames": [name], "FileNameTypes": "Win32"}
    return [row(5000, "C:\\Windows\\System32\\cmd.exe", "2026-01-10T10:00:00.1234567Z", True, 289792),
            row(51200, "C:\\Users\\Public\\svchost.exe", "2026-05-02T09:31:00.2214518Z", True, 412672),
            row(51402, "C:\\Users\\Public\\enc.exe", "2026-05-02T10:19:41.7731902Z", False, 188416)]


def main() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    files = {"client_info.json": json.dumps({"Hostname": "DB-02", "OS": "windows", "Platform": "Microsoft Windows Server 2022"}, indent=1),
             "results/Windows.Forensics.Usn.json": "\n".join(json.dumps(r) for r in usn_rows()) + "\n",
             "results/Windows.NTFS.MFT.json": "\n".join(json.dumps(r) for r in mft_rows()) + "\n"}
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as out:
        for name, text in files.items():
            info = zipfile.ZipInfo(name, (2026, 5, 2, 12, 0, 0))      # a fixed date, so the file is the same every time
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            out.writestr(info, text)
    print(f"wrote {OUT} ({OUT.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
