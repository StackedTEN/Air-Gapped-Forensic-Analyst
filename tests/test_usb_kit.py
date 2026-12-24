"""A USB drive for hosts without WinRM (plan, v3.3, item 6): what is written, what stops on an excluded computer, what is taken."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from test_add_evidence import CASE
from test_console_navigation import _open, _serve, browser  # noqa: F401  (browser is a fixture)
from test_engage_pages import at
from test_start_page import finish, own_memory  # noqa: F401  (own_memory is a fixture)

from afa import adding, usbkit
from afa import engagement as eng
from afa.package import verify_package

PS = shutil.which("powershell") or shutil.which("pwsh")
RUN = Path("collector/Invoke-AfaUsbRun.ps1").resolve()


@pytest.fixture
def ir(tmp_path):
    folder = tmp_path / "ir"
    eng.start(folder, "IR-2026-045", "Example Corp")
    eng.answer(folder, {"exclude": "med-*, 10.0.9.0/24"})
    (tmp_path / "usb").mkdir()
    return folder


def collected(kit, name="web-01"):
    src = next(p for p in sorted(Path(CASE).iterdir()) if p.is_dir() and name in p.name.lower())
    shutil.copytree(src, kit / "collections" / src.name)
    return kit / "collections" / src.name


class TestWriting:
    def test_what_is_on_the_drive(self, ir, tmp_path):
        kit = usbkit.write(ir, tmp_path / "usb", "map", {"days": 20}, "A. Analyst")
        s = json.loads((kit / "settings.json").read_text())
        assert kit.name == "AFA-IR-2026-045" and s["exclude"] == ["med-*", "10.0.9.0/24"] and s["days"] == 20
        assert s["live_memory_seconds"] and not s["process_memory_seconds"]
        assert {p.name for p in (kit / "collector").iterdir()} == set(usbkit.SCRIPTS)
        assert b'set "PSModulePath="' in (kit / usbkit.START).read_bytes()       # a start from PowerShell 7 once lost Get-FileHash
        assert b"\r\n" in (kit / usbkit.START).read_bytes() and not list((tmp_path / "usb").glob(".*"))
        assert all((kit / "collector" / n).read_bytes() == (usbkit.COLLECTOR / n).read_bytes() for n in usbkit.SCRIPTS)

    def test_every_script_the_collector_asks_for_is_there(self):
        import re
        named = set(re.findall(r"Join-Path \$PSScriptRoot '(\w+\.ps1)'", (usbkit.COLLECTOR / "Invoke-AfaCollect.ps1").read_text(encoding="utf-8")))
        assert named and named <= set(usbkit.SCRIPTS)

    def test_not_before_the_customer_was_asked(self, tmp_path):
        eng.start(tmp_path / "ir", "IR-1", "Example Corp")
        with pytest.raises(ValueError, match="never be touched"):
            usbkit.write(tmp_path / "ir", tmp_path, "map", {}, "A")
        eng.answer(tmp_path / "ir", {"exclude": "none"})
        assert json.loads((usbkit.write(tmp_path / "ir", tmp_path, "none", {}, "A") / "settings.json").read_text())["exclude"] == []

    def test_nothing_is_written_over(self, ir, tmp_path):
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        (kit / "collections").mkdir()
        (kit / "collections" / "x").write_text("evidence")
        with pytest.raises(ValueError, match="exists already"):
            usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        assert (kit / "collections" / "x").read_text() == "evidence"

    @pytest.mark.parametrize("bad", [{"days": 0}, {"days": "7; calc"}, {"nonsense": 1}])
    def test_only_the_collectors_own_choices(self, ir, tmp_path, bad):
        with pytest.raises(ValueError):
            usbkit.write(ir, tmp_path / "usb", "map", bad, "A")
        assert not list((tmp_path / "usb").iterdir())


@pytest.mark.skipif(not PS, reason="no PowerShell")
class TestOnTheComputer:
    def go(self, tmp_path, rules, names, addresses, settings=None):
        (tmp_path / "settings.json").write_text(json.dumps({"case_id": "IR-1", "profile": "full", "days": 5, "file_scan_seconds": 1, "journal_seconds": 1, "max_events": 10, "live_memory_seconds": 0,
                                                            "process_memory_seconds": 0, "hash_all": True, "no_raw_logs": False, "no_lsass_read": False, **({} if rules is None else {"exclude": rules}), **(settings or {})}))
        stand_in = tmp_path / "stand-in.ps1"
        stand_in.write_text("param($CaseId,$OutputPath,$CollectionProfile,$Days,$FileScanSeconds,$JournalSeconds,$MaxEvents,$LiveMemorySeconds,$ProcessMemorySeconds,[switch]$HashAll,[switch]$NoRawLogs,[switch]$NoLsassRead)\n"
                            "$d = Join-Path $OutputPath 'one'; [void](New-Item -ItemType Directory -Path $d); \"$CaseId $Days $HashAll $NoRawLogs\" | Set-Content (Join-Path $d 'manifest.json')\n")
        quote = lambda xs: "@(" + ",".join(f"'{x}'" for x in xs) + ")"  # noqa: E731
        return subprocess.run([PS, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", f"& '{RUN}' -Settings '{tmp_path / 'settings.json'}' -Collector '{stand_in}' -Names {quote(names)} -Addresses {quote(addresses)}; exit $LASTEXITCODE"],
                              capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)

    @pytest.mark.parametrize("rules, names, addresses", [
        (["med-*"], ["med-7"], ["10.0.4.7"]), (["MED-7"], ["med-7", "med-7.corp.example"], []), (["med-7.corp.example"], ["med-7"], []),
        (["*.plant.example"], ["x", "x.plant.example"], []), (["plant.example"], ["x", "x.plant.example"], []), (["med-*.corp.example"], ["med-7"], []),
        (["10.0.9.0/24"], ["x"], ["10.0.4.7", "10.0.9.200"]), (["10.0.9.7"], ["x"], ["10.0.9.7"]), (["10.0.8.0/22"], ["x"], ["10.0.11.255"]), (["fd00:9::/32"], ["x"], ["fd00:9::1"]),
        (["10.0.9.0/99"], ["x"], ["10.0.4.7"]), (["what is this"], ["x"], []),
        (["10.0.9.0/24"], ["x"], ["127.0.0.1", "::1", "169.254.3.4", "fe80::1"]), (["*.plant.example"], ["hmi1"], ["10.0.4.7"]), (["*.ot.*"], ["hmi1"], []), (["*lab.example"], ["hmi1"], []),
        (["::ffff:10.0.9.7"], ["x"], ["10.0.9.7"]), (["::ffff:10.0.9.0/120"], ["x"], ["10.0.9.8"])])
    def test_an_excluded_computer_is_left_alone(self, tmp_path, rules, names, addresses):
        r = self.go(tmp_path, rules, names, addresses)
        assert r.returncode == 3 and "STOP" in r.stdout and not (tmp_path / "collections").exists(), r.stdout + r.stderr

    def test_the_others_are_collected_with_what_was_chosen(self, tmp_path):
        r = self.go(tmp_path, ["med-*", "10.0.9.0/24", "web-2", "*.plant.example", "med-*.corp.example", "web-1.other.example", "10.0.12.0/22"], ["web-1", "web-1.corp.example"], ["10.0.4.7", "10.0.11.255", "::1"])
        assert r.returncode == 0, r.stdout + r.stderr
        assert (tmp_path / "collections" / "one" / "manifest.json").read_text(encoding="utf-8-sig").strip() == "IR-1 5 True False"

    @pytest.mark.parametrize("culture", ["tr-TR", "az-Latn-AZ"])
    def test_a_turkish_windows_knows_its_name(self, tmp_path, culture):
        text = RUN.read_text(encoding="utf-8")
        text = text[text.index("function Get-MyNames"):text.index("\ntry {\n$kit")]
        probe = tmp_path / "probe.ps1"
        probe.write_text(f"[System.Threading.Thread]::CurrentThread.CurrentCulture = '{culture}'\n{text}\n\"[$(Get-Exclusion @('MEDIC-1') @('MEDIC-1'.ToLowerInvariant()) @('10.1.1.1') $true)]\"\n", encoding="utf-8")
        assert "medic-1 is meant by MEDIC-1" in subprocess.run([PS, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(probe)], capture_output=True, text=True, timeout=60).stdout
        assert ".ToLower()" not in text

    def test_a_drive_without_the_list_collects_nothing(self, tmp_path):
        r = self.go(tmp_path, None, ["web-1"], [])
        assert r.returncode and not (tmp_path / "collections").exists()

    @pytest.mark.parametrize("name, at_", [("med-7.corp.example", "10.0.4.7"), ("web-1.corp.example", "10.0.9.3"), ("web-1.corp.example", "10.0.4.7"), ("a.plant.example", "10.0.4.7"), ("hmi1", "10.0.4.7"), ("web-1.corp.example", "")])
    def test_the_console_and_the_drive_agree(self, tmp_path, name, at_):
        rules = ["med-*", "10.0.9.0/24", "*.plant.example"]
        assert (self.go(tmp_path, rules, [name.split(".")[0], name], [at_] if at_ else ["127.0.0.1"]).returncode == 3) == bool(eng.off_limits(name, [at_] if at_ else [], rules))


class TestTaking:
    def test_what_came_back_joins_the_case(self, ir, tmp_path):
        c = at(ir)
        r = c.post("/api/kits", json={"folder": str(tmp_path / "usb"), "check": "map", "options": {}})
        assert r.status_code == 200, r.text
        kit = Path(r.json()["path"])
        pkg = collected(kit)
        (kit / "collections" / "broken-off").mkdir()
        row = c.get("/api/kits").json()["kits"][0]
        assert row["new"] == 1 and {p["state"] for p in row["packages"]} == {"new", "not finished"}
        job = finish(c, c.post("/api/kits/take", json={"path": str(kit)}))
        assert job["state"] == "done", job
        mine = tmp_path / "ir-collections" / pkg.name
        assert verify_package(mine)["ok"] and pkg.exists()
        assert str(mine) in adding.paths_of(adding.sources_of(ir)) and "USB drive" in (ir / "evidence-register.jsonl").read_text()
        shutil.rmtree(kit)                                   # the drive has gone
        c = at(ir)
        assert c.get("/api/mode").json()["mode"] == "case" and c.get("/api/kits").json()["kits"][0]["there"] is False

    def test_a_changed_package_is_not_taken(self, ir, tmp_path):
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        (collected(kit) / "events.json").write_text("[]")
        with pytest.raises(ValueError, match="does not pass its check"):
            usbkit.take(ir, {}, str(kit), "A")
        (kit / "collections" / "nameless").mkdir()
        (kit / "collections" / "nameless" / "manifest.json").write_text(json.dumps({"schema": "afa-collection/1", "host": {"computer": "N"}, "files": [{"sha256": "0"}], "case_id": "x"}))
        assert not list((tmp_path / "ir-collections").iterdir()) and not adding.sources_of(ir)

    def test_a_damaged_one_does_not_hold_the_others_back(self, ir, tmp_path):
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        (collected(kit) / "events.json").write_text("[]")
        good = collected(kit, "db-02")
        (good / "notes.txt").write_text("not from the collector")
        got = usbkit.take(ir, {}, str(kit), "A")
        assert len(got["taken"]) == 1 and any("does not pass" in x for x in got["left"]) and any("notes.txt" in x for x in got["left"])
        assert not (tmp_path / "ir-collections" / good.name / "notes.txt").exists()
        assert [p["state"] for p in usbkit.status(ir)["kits"][0]["packages"] if p["name"] == good.name] == ["taken"]

    def test_one_that_cannot_be_read_does_not_either(self, ir, tmp_path):
        import hashlib
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        bad, good = collected(kit), collected(kit, "db-02")
        (bad / "events.json").write_text("[{")
        m = json.loads((bad / "manifest.json").read_text(encoding="utf-8-sig"))
        next(f for f in m["files"] if f["name"] == "events.json")["sha256"] = hashlib.sha256(b"[{").hexdigest()
        (bad / "manifest.json").write_text(json.dumps(m))
        got = usbkit.take(ir, {}, str(kit), "A")
        assert len(got["taken"]) == 1 and any(x.startswith(bad.name) for x in got["left"]) and adding.paths_of(adding.sources_of(ir)) == [str(tmp_path / "ir-collections" / good.name)]

    def test_a_link_brings_nothing_along(self, ir, tmp_path):
        kit, own = usbkit.write(ir, tmp_path / "usb", "map", {}, "A"), tmp_path / "own"
        own.mkdir()
        (own / "private.txt").write_text("mine")
        try:
            (collected(kit) / "extra").symlink_to(own, target_is_directory=True)
        except OSError:
            pytest.skip("this account may not make links")
        with pytest.raises(ValueError, match="holds a link"):
            usbkit.take(ir, {}, str(kit), "A")
        assert not list((tmp_path / "ir-collections").rglob("private.txt"))

    def test_a_copy_that_never_reached_the_case_is_still_new(self, ir, tmp_path, monkeypatch):
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        pkg = collected(kit)
        real = adding.add

        def fails(*a, **k):
            raise ValueError("it could not be read")
        monkeypatch.setattr(adding, "add", fails)
        with pytest.raises(ValueError, match="could not be read"):
            usbkit.take(ir, {}, str(kit), "A")
        assert (tmp_path / "ir-collections" / pkg.name).exists() and usbkit.status(ir)["kits"][0]["new"] == 1
        monkeypatch.setattr(adding, "add", real)
        assert usbkit.take(ir, {}, str(kit), "A")["taken"] and usbkit.status(ir)["kits"][0]["new"] == 0

    def test_a_list_that_changed_afterwards(self, ir, tmp_path):
        c = at(ir)
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        collected(kit)
        assert not usbkit.status(ir)["kits"][0]["stale"]
        eng.answer(ir, {"exclude": "web-01"})
        row = usbkit.status(ir)["kits"][0]
        assert row["stale"] and row["packages"][0]["state"] == "excluded by the customer" and not row["new"]
        assert c.post("/api/kits/list", json={"path": str(kit)}).status_code == 200
        assert json.loads((kit / "settings.json").read_text())["exclude"] == ["web-01"] and not usbkit.status(ir)["kits"][0]["stale"]
        assert c.post("/api/kits/list", json={"path": str(tmp_path)}).status_code == 409

    def test_a_second_collection_of_a_host_of_the_case_joins_it(self, ir, tmp_path):
        from test_joined import again
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        pkg = collected(kit)
        assert usbkit.take(ir, {}, str(kit), "A")["taken"] == ["WEB-01"]
        again(pkg, pkg.with_name(f"{pkg.name}-later"), "2026-05-05T10:30:00Z")
        got = usbkit.take(ir, adding.sources_of(ir), str(kit), "A", hosts=["WEB-01"])
        assert got["taken"] == ["WEB-01"] and not got["left"] and got["case"].campaign["host_count"] == 1 and len(got["case"].packages_of("WEB-01")) == 2

    def test_only_a_drive_of_this_engagement(self, ir, tmp_path):
        with pytest.raises(ValueError, match="not written for this"):
            usbkit.take(ir, {}, str(tmp_path / "usb"), "A")

    def test_with_the_mouse(self, browser, ir, tmp_path):  # noqa: F811
        from afa.opening import open_path
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        collected(kit)
        server, url = _serve(open_path(ir))
        try:
            page = _open(browser, url + "#e_usb", width=390, height=844)
            page.wait_for_selector("[data-take-kit]")
            assert page.evaluate("document.documentElement.scrollWidth") <= 390
            page.fill("#who", "A. Analyst")
            page.click("[data-take-kit]")
            page.wait_for_selector("#usb .tag.ok", timeout=60000)
            assert "taken from the drive" in page.inner_text("#usb") and not page.errors
            page.context.close()
            page = _open(browser, url + "#e_usb", width=1280, height=900)
            page.wait_for_selector("#us-go")
            assert page.is_disabled("#us-go")
            page.context.close()
        finally:
            server.should_exit = True
