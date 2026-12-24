"""Load forensic artifacts from disk into memory."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_DIR = Path(__file__).resolve().parent.parent / "artifacts"


@dataclass
class Evidence:
    """The whole case, in memory. Read-only as far as the tools are concerned."""

    registry: list[dict] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)
    processes: list[dict] = field(default_factory=list)
    network: list[dict] = field(default_factory=list)
    users: list[dict] = field(default_factory=list)
    services: list[dict] = field(default_factory=list)
    drivers: list[dict] = field(default_factory=list)       # kernel drivers registered (2.10+)
    programs: list[dict] = field(default_factory=list)
    # deeper forensic sources (each is one normalizer + one tool)
    prefetch: list[dict] = field(default_factory=list)      # execution: run counts + times
    shimcache: list[dict] = field(default_factory=list)     # Amcache/Shimcache presence
    filesystem: list[dict] = field(default_factory=list)    # $MFT / file-system timeline
    browser: list[dict] = field(default_factory=list)       # browser history + downloads
    wmi: list[dict] = field(default_factory=list)           # WMI event-subscription persistence
    tasks: list[dict] = field(default_factory=list)         # scheduled tasks present at collection
    sysmon: list[dict] = field(default_factory=list)        # Sysmon events (optional; [] when not deployed)
    amcache: list[dict] = field(default_factory=list)       # Amcache.hve: files and drivers inventoried
    srum: list[dict] = field(default_factory=list)          # SRUDB.dat: bytes and resource use per program
    file_scan: dict = field(default_factory=dict)           # names, sizes and times across the drives (2.9+)
    transfer_tools: list[dict] = field(default_factory=list)  # rclone, WinSCP, MEGAsync settings and logs
    memory: dict = field(default_factory=dict)              # an existing Volatility 3 run (afa/memory.py)
    process_memory: dict = field(default_factory=dict)      # what reading process memory showed (2.13+, only when asked for)
    volatile: dict = field(default_factory=dict)            # what a reboot erases: compared lists, loaded drivers, pipes, sessions (2.15+)
    live_memory: dict = field(default_factory=dict)         # what each process had mapped (2.11+, only when asked for)
    journal: dict = field(default_factory=dict)             # a Velociraptor collection's $UsnJrnl and $MFT (afa/journal.py)
    dhcp: dict = field(default_factory=dict)                # a DHCP server's audit log: leases (2.16+)
    dns_server: dict = field(default_factory=dict)          # a DNS server's debug log: who asked for which name (2.16+)
    raw_files: list[dict] = field(default_factory=list)     # files copied whole (manifest raw_files)
    parsed_files: dict = field(default_factory=dict)        # what parsing each of them gave (afa/execution.py)
    collection_warnings: list[str] = field(default_factory=list)
    # what the event-log reading reached, per log and per event ID (collector 2.3+);
    # and who/where/when the collection ran, so the collector's own logon is set aside
    coverage: dict = field(default_factory=dict)
    collection: dict = field(default_factory=dict)
    host_meta: dict = field(default_factory=dict)
    source: str = ""
    host_name: str = ""
    # v2.8: each event log exported whole (channel, file in the package, hashes), and how
    # the package was made (collector + its hash, settings, raw-log staging) — the method
    # a report has to document so another examiner can reproduce it
    memory_capture: dict = field(default_factory=dict)      # a memory image taken first, by path and hash (2.17+)
    raw_logs: list[dict] = field(default_factory=list)
    method: dict = field(default_factory=dict)
    # several collections of this host, read as one (afa/joined.py): what each package is, and each one's own pictures of
    # the running host beside the joined logs. Both are empty on a host that was collected once
    collections: list[dict] = field(default_factory=list)
    parts: list = field(default_factory=list)
    label: str = ""

    @property
    def host(self) -> str:
        if self.host_name:
            return self.host_name
        for ev in self.events:
            if ev.get("computer"):
                return ev["computer"]
        return "unknown-host"


def load_evidence(
    directory: str | Path | None = None,
    events_path: str | Path | None = None,
    registry_path: str | Path | None = None,
    prefetch_path: str | Path | None = None,
    shimcache_path: str | Path | None = None,
    mft_path: str | Path | None = None,
    browser_path: str | Path | None = None,
    wmi_path: str | Path | None = None,
    sysmon_path: str | Path | None = None,
) -> Evidence:
    """Load evidence.

    With no arguments, loads the bundled native artifacts. Pass any of the export
    paths to ingest your own evidence (JSON / JSONL / CSV / .reg, plus the common
    forensic-tool exports) — they are auto-detected and normalized into the
    internal schema.
    """
    exports = (events_path, registry_path, prefetch_path, shimcache_path,
               mft_path, browser_path, wmi_path, sysmon_path)
    if any(exports):
        from .normalize import (normalize_browser, normalize_events, normalize_mft,
                                normalize_prefetch, normalize_registry,
                                normalize_shimcache, normalize_sysmon, normalize_wmi)
        src = " + ".join(str(p) for p in exports if p)
        ev = Evidence(
            events=normalize_events(events_path) if events_path else [],
            registry=normalize_registry(registry_path) if registry_path else [],
            prefetch=normalize_prefetch(prefetch_path) if prefetch_path else [],
            shimcache=normalize_shimcache(shimcache_path) if shimcache_path else [],
            filesystem=normalize_mft(mft_path) if mft_path else [],
            browser=normalize_browser(browser_path) if browser_path else [],
            wmi=normalize_wmi(wmi_path) if wmi_path else [],
            sysmon=normalize_sysmon(sysmon_path) if sysmon_path else [],
            source=src,
        )
        # an export that carried record numbers (EvtxECmd, Hayabusa, Get-WinEvent) still
        # points each row at its record in the host's own log
        from .sources import annotate
        annotate(ev.events, [], "")
        return ev

    d = Path(directory) if directory else DEFAULT_DIR
    registry = json.loads((d / "registry.json").read_text(encoding="utf-8-sig"))
    events = []
    with (d / "events.jsonl").open(encoding="utf-8-sig") as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return Evidence(registry=registry, events=events, source=str(d))
