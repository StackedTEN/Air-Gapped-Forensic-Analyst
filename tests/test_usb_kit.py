"""A USB drive for hosts without a way in over the network (plan, v3.3, item 6, and v3.7, item 1): what is written, what stops on an excluded computer, what is taken."""

import hashlib
import json
import re
import shutil
import subprocess
import sys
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
SH = Path("collector/afa-usb-run.sh").resolve()
SHELLS = [["sh"], ["bash"], ["busybox", "sh"]]
unix = pytest.mark.skipif(sys.platform == "win32" or not shutil.which("sh"), reason="needs a shell of its own system")
# (the customer's rules, the computer's names, its addresses). Both runners, for Windows and for the shell, are held against the same two lists
STOPS = [
    (["med-*"], ["med-7"], ["10.0.4.7"]), (["MED-7"], ["med-7", "med-7.corp.example"], []), (["med-7.corp.example"], ["med-7"], []),
    (["*.plant.example"], ["x", "x.plant.example"], []), (["plant.example"], ["x", "x.plant.example"], []), (["med-*.corp.example"], ["med-7"], []),
    (["10.0.9.0/24"], ["x"], ["10.0.4.7", "10.0.9.200"]), (["10.0.9.7"], ["x"], ["10.0.9.7"]), (["10.0.8.0/22"], ["x"], ["10.0.11.255"]), (["fd00:9::/32"], ["x"], ["fd00:9::1"]),
    (["10.0.9.0/99"], ["x"], ["10.0.4.7"]), (["what is this"], ["x"], []),
    (["10.0.9.0/24"], ["x"], ["127.0.0.1", "::1", "169.254.3.4", "fe80::1"]), (["*.plant.example"], ["hmi1"], ["10.0.4.7"]), (["*.ot.*"], ["hmi1"], []), (["*lab.example"], ["hmi1"], []),
    (["::ffff:10.0.9.7"], ["x"], ["10.0.9.7"]), (["::ffff:10.0.9.0/120"], ["x"], ["10.0.9.8"]), (["10.0.12.0/22", "web-1"], ["web-1"], ["10.0.4.7"]), (["fd00:9:0:0:0:0:0:0/33"], ["x"], ["fd00:9:7fff::1"])]
GOES = (["med-*", "10.0.9.0/24", "web-2", "*.plant.example", "med-*.corp.example", "web-1.other.example", "10.0.12.0/22", "fd00:9:8000::/33"], ["web-1", "web-1.corp.example"], ["10.0.4.7", "10.0.11.255", "fd00:9:7fff::1", "::1"])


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
        assert {p.name for p in (kit / "collector").iterdir()} == {*usbkit.SCRIPTS, *usbkit.UNIX}
        assert b'set "PSModulePath="' in (kit / usbkit.START).read_bytes()       # a start from PowerShell 7 once lost Get-FileHash
        assert b"\r\n" in (kit / usbkit.START).read_bytes() and not list((tmp_path / "usb").glob(".*"))
        assert all((kit / "collector" / n).read_bytes() == (usbkit.COLLECTOR / n).read_bytes() for n in (*usbkit.SCRIPTS, *usbkit.UNIX))
        for n in (usbkit.START_MAC, usbkit.START_LINUX):
            assert b"\r" not in (kit / n).read_bytes() and (sys.platform == "win32" or (kit / n).stat().st_mode & 0o100)
        assert (kit / "settings.txt").read_bytes() == b"AFA-DRIVE 1\nnumber IR-2026-045\ndays 20\nmemory maps\nalso none\nexclude med-*\nexclude 10.0.9.0/24\nend 2\n"

    def test_the_lists_of_a_mac_only_when_they_were_asked_for(self, ir, tmp_path):
        kit = Path(at(ir).post("/api/kits", json={"folder": str(tmp_path / "usb"), "check": "none", "options": {}, "mac_downloads": True, "mac_permissions": "yes"}).json()["path"])
        assert "\nalso downloads\n" in (kit / "settings.txt").read_text() and json.loads((kit / "settings.json").read_text())["mac_permissions"] is False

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

    @pytest.mark.parametrize("rules, names, addresses", STOPS)
    def test_an_excluded_computer_is_left_alone(self, tmp_path, rules, names, addresses):
        r = self.go(tmp_path, rules, names, addresses)
        assert r.returncode == 3 and "STOP" in r.stdout and not (tmp_path / "collections").exists(), r.stdout + r.stderr

    def test_the_others_are_collected_with_what_was_chosen(self, tmp_path):
        r = self.go(tmp_path, *GOES)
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


def run_sh(tmp_path, *args, rules=("med-*",), shell=("sh",), settings=None, script=None, days=1, **kw):
    kit = tmp_path / "kit"
    (kit / "collector").mkdir(parents=True, exist_ok=True)
    for n in usbkit.UNIX:
        shutil.copyfile(usbkit.COLLECTOR / n, kit / "collector" / n)
    if script:
        (kit / "collector" / SH.name).write_text(script, encoding="utf-8")
    text = usbkit._for_shell({"case_id": "IR-1", "days": days, "live_memory_seconds": 0, "process_memory_seconds": 0, "exclude": []}).replace("end 0", "".join(f"exclude {r}\n" for r in rules) + f"end {len(rules)}")
    (kit / "settings.txt").write_text(text if settings is None else settings)
    return subprocess.run([*shell, str(kit / "collector" / SH.name), *args], capture_output=True, text=True, timeout=600, stdin=subprocess.DEVNULL, **kw)


@unix
class TestOnAMacOrALinuxServer:
    @pytest.mark.parametrize("rules, names, addresses", STOPS)
    def test_an_excluded_computer_is_left_alone(self, tmp_path, rules, names, addresses):
        r = run_sh(tmp_path, "check", " ".join(names), " ".join(addresses), rules=rules)
        assert r.returncode == 3 and "STOP" in r.stdout and not r.stderr, r.stdout + r.stderr

    def test_no_script_needs_an_awk_that_can_do_math(self):
        """A small BusyBox has an awk without it: "Math support is not compiled in". The check of the exclusions stopped there, so nothing was collected."""
        for f in usbkit.COLLECTOR.glob("*.sh"):
            text = re.sub(r"(?m)^\s*#.*", "", f.read_text(encoding="utf-8"))
            assert not re.search(r"[\w)] ?(?:\^|\*\*) ?[\d(]|\b(?:log|exp|sqrt|sin|cos|atan2)\(", text), f.name

    @pytest.mark.parametrize("shell", SHELLS, ids=lambda s: s[0])
    def test_the_others_are_not(self, tmp_path, shell):
        if not shutil.which(shell[0]):
            pytest.skip(f"no {shell[0]}")
        rules, names, addresses = GOES
        r = run_sh(tmp_path, "check", " ".join(names), " ".join(addresses), rules=rules, shell=shell)
        assert (r.returncode, r.stdout, r.stderr) == (0, "free\n", "")
        for rules, names, addresses in STOPS:
            assert run_sh(tmp_path, "check", " ".join(names), " ".join(addresses), rules=rules, shell=shell).returncode == 3, rules

    @pytest.mark.parametrize("bad", ["300.1.1.1", "10.0.9.0/", "10.0.9.0/2/4", "1:2", "1::2::3", "fd00::12345", "10.0.9.01", "fd00:9::/129", "a$(id)", "[a-z]*", "med\\-7"])
    def test_a_rule_that_cannot_be_read_stops_it(self, tmp_path, bad):
        r = run_sh(tmp_path, "check", "x", "10.0.4.7", rules=[bad])
        assert r.returncode == 3 and "cannot be read" in r.stdout and "uid=" not in r.stdout, r.stdout

    def test_a_domain_that_it_may_be_in(self, tmp_path):
        """A search domain is no proof of a membership. It can stop the run, and it cannot settle a doubt."""
        assert run_sh(tmp_path, "check", "hmi1 ?hmi1.plant.example", "10.0.4.7", rules=["*.plant.example"]).returncode == 3
        assert "in no domain" in run_sh(tmp_path, "check", "hmi1 ?hmi1.corp.example", "10.0.4.7", rules=["*.plant.example"]).stdout
        for end in ("localdomain", "lan", "home.arpa", "internal"):
            assert "in no domain" in run_sh(tmp_path, "check", f"hmi1.{end} hmi1", "10.0.4.7", rules=["*.plant.example"]).stdout, end
            assert run_sh(tmp_path, "check", f"med-7.{end}", "10.0.4.7", rules=["med-7.corp.example"]).returncode == 3, end
        assert "in no domain" in run_sh(tmp_path, "check", "mac-1 mac-1.local", "10.0.4.7", rules=["mac-*.plant.example"]).stdout
        assert run_sh(tmp_path, "check", "mac-1 mac-1.corp.local", "10.0.4.7", rules=["mac-*.plant.example"]).returncode == 0

    @pytest.mark.parametrize("name, at_", [("med-7.corp.example", "10.0.4.7"), ("web-1.corp.example", "10.0.9.3"), ("web-1.corp.example", "10.0.4.7"), ("a.plant.example", "10.0.4.7"), ("hmi1", "10.0.4.7"), ("web-1.corp.example", "")])
    def test_the_console_and_the_drive_agree(self, tmp_path, name, at_):
        rules = ["med-*", "10.0.9.0/24", "*.plant.example"]
        assert (run_sh(tmp_path, "check", f"{name.split('.')[0]} {name}", at_ or "127.0.0.1", rules=rules).returncode == 3) == bool(eng.off_limits(name, [at_] if at_ else [], rules))

    @pytest.mark.parametrize("settings", ["", "AFA-DRIVE 1\nnumber IR-1\ndays 1\nexclude x\n", "AFA-DRIVE 1\nnumber IR-1\ndays 1\nexclude x\nend 2\n", "AFA-DRIVE 1\ndays 1\nend 0\nexclude x\n"])
    def test_a_list_that_is_not_whole_collects_nothing(self, tmp_path, settings):
        r = run_sh(tmp_path, settings=settings)
        assert r.returncode == 1 and "not whole" in r.stdout and not (tmp_path / "kit" / "collections").exists()

    def test_it_writes_nowhere_else(self):
        code = re.sub(r"MATCH='.*?^END.*?$", "", SH.read_text(encoding="utf-8"), flags=re.S | re.M)
        body = "\n".join(x for x in code.splitlines() if not x.lstrip().startswith("#"))
        assert set(re.findall(r"\d?>>?\s*(\"?[/$&][^\s;|)}]+)", re.sub(r"'[^']*'", "''", body))) <= {"/dev/null", '"$part"', '"$file.sha256"'}
        assert "<<" not in body                    # an older bash writes a here-document to /tmp
        for word in ("curl", "ping", "nslookup", "dig ", "host -", "hostname -f", "launchctl", "systemsetup", "spctl", "xattr", "chmod", "sudo -S", "getent"):
            assert word not in body, word
        assert re.findall(r"\brm (.*?);", body) == ['-f "$part"']

    # what macOS's own programs say, in their form
    MAC = {"scutil": 'case "$1$2" in --getHostName) exit 1 ;; --getLocalHostName) echo Macs-1 ;; --getComputerName) echo "A Mac 2.0" ;; --dns) printf "resolver #1\\n  search domain[0] : lab.example\\n  nameserver[0] : 10.0.4.1\\n" ;; esac',
           "uname": "case $1 in -s) echo Darwin ;; *) echo Macs-1.local ;; esac", "hostname": "echo Macs-1.local", "dsconfigad": "exit 0",
           "ifconfig": 'printf "lo0: flags=8049<UP,LOOPBACK> mtu 16384\\n\\tinet 127.0.0.1 netmask 0xff000000\\nen0: flags=8863<UP,BROADCAST> mtu 1500\\n\\tether 02:00:00:00:00:01\\n\\tinet6 fe80::1%%en0 prefixlen 64 scopeid 0x4\\n\\tinet 10.0.4.7 netmask 0xffffff00 broadcast 10.0.4.255\\n\\tinet6 fd00:4::7 prefixlen 64 autoconf\\nbridge100: flags=8863<UP> mtu 1500\\n\\tinet 192.168.64.1 netmask 0xffffff00\\n"',
           "netstat": 'printf "Routing tables\\n\\nInternet:\\nDestination Gateway Flags Netif Expire\\ndefault 10.0.4.1 UGScg en0\\n\\nInternet6:\\ndefault fe80::%%utun0 UGcIg utun0\\n"'}

    def mac(self, tmp_path, rules, **other):
        fake = tmp_path / "fake"
        fake.mkdir(exist_ok=True)
        for n, text in {**self.MAC, **other}.items():
            (fake / n).write_text(f"#!/bin/sh\n{text}\n")
            (fake / n).chmod(0o755)
        script = SH.read_text(encoding="utf-8").replace("PATH=/usr/sbin", f"PATH={fake}:/usr/sbin", 1).replace("/etc/hosts", "/dev/null").replace("/etc/resolv.conf", "/dev/null").replace("/etc/krb5.conf", "/dev/null").replace("\n  collect\n}", '\n  printf "%s\\n--\\n%s\\n" "$names" "$addresses"\n}')
        return run_sh(tmp_path, rules=rules, script=script)

    def test_what_a_mac_says_of_itself(self, tmp_path):
        r = self.mac(tmp_path, [])
        names, _, at_ = r.stdout.partition("--\n")
        assert names.split("\n")[:-1] == ["macs-1", "?a mac 2.0", "?macs-1.local", "?macs-1.lab.example"] and set(at_.split()) == {"10.0.4.7", "127.0.0.1", "192.168.64.1", "fd00:4::7", "fe80::1"}, r.stdout + r.stderr
        for rules in (["macs-1"], ["10.0.4.0/24"], ["*.lab.example"], ["192.168.64.0/24"], ["fd00:4::/64"], ["*.plant.example"]):
            assert self.mac(tmp_path, rules).returncode == 3, rules
        assert self.mac(tmp_path, ["med-*", "10.0.9.0/24", "fd00:9::/32"]).returncode == 0

    def test_a_mac_in_a_domain_and_one_that_was_cut_off(self, tmp_path):
        joined = {"dsconfigad": 'echo "Active Directory Domain          = corp.example"'}
        assert self.mac(tmp_path, ["*.plant.example"], **joined).returncode == 0 and self.mac(tmp_path, ["*.corp.example"], **joined).returncode == 3
        other = {"dsconfigad": 'printf "Active Directory Domain          = corp.example\\nComputer Account                 = med-7$\\n"'}
        assert "med-7 is meant by med-7" in self.mac(tmp_path, ["med-7"], **other).stdout and self.mac(tmp_path, ["med-7.corp.example"], **other).returncode == 3
        off = {"netstat": "exit 0"}
        assert "no connection that leads anywhere" in self.mac(tmp_path, ["10.0.9.0/24"], **off).stdout and self.mac(tmp_path, ["med-*"], **off).returncode == 0

    def test_macos_own_shell_can_read_it(self):
        """bash 3.2 ends $( ... ) at the bracket of a `case` pattern that has no opening one."""
        depth, at = 0, SH.read_text(encoding="utf-8")
        for m in re.finditer(r"\$\((?!\()", re.sub(r"'[^']*'", "''", at)):
            inner, depth = "", 1
            for c in re.sub(r"'[^']*'", "''", at)[m.end():]:
                depth += (c == "(") - (c == ")")
                if not depth:
                    break
                inner += c
            assert inner.count("case ") <= inner.count(" in ("), inner[:200]

    def test_a_system_that_has_no_collector(self, tmp_path):
        r = self.mac(tmp_path, [], uname="echo VMkernel")
        assert r.returncode == 1 and "no collector for VMkernel" in r.stdout


@unix
@pytest.mark.skipif(sys.platform != "linux", reason="collects from this computer, which has to be a Linux host. tests/live_macos.py does it on a Mac")
class TestALinuxServerIsCollected:
    def test_and_joins_the_case(self, ir, tmp_path):
        eng.answer(ir, {"exclude": "med-*"})
        kit = usbkit.write(ir, tmp_path / "usb", "none", {"days": 1}, "A")
        r = subprocess.run(["sh", str(kit / usbkit.START_LINUX)], capture_output=True, text=True, timeout=900, stdin=subprocess.DEVNULL, env={"AFA_NO_PAUSE": "1"})
        if "sudo" in r.stdout and r.returncode:
            pytest.skip("this account may not use sudo here")
        assert r.returncode == 0 and "Done:" in r.stdout, r.stdout + r.stderr
        file, = (kit / "collections").glob("*.afa")
        assert not list((kit / "collections").glob("*not-finished*"))
        row, = usbkit.status(ir)["kits"][0]["packages"]
        assert row["state"] == "new" and row["system_name"] == "Linux" and row["host"]
        got = usbkit.take(ir, {}, str(kit), "A")
        assert got["taken"] == [row["host"]] and not got["left"] and got["case"].servers and usbkit.status(ir)["kits"][0]["new"] == 0
        assert str(tmp_path / "ir-collections" / file.name) in adding.paths_of(adding.sources_of(ir))

    def test_an_excluded_one_is_not(self, ir, tmp_path):
        import socket
        eng.answer(ir, {"exclude": socket.gethostname().split(".")[0]})
        kit = usbkit.write(ir, tmp_path / "usb", "none", {"days": 1}, "A")
        r = subprocess.run(["sh", str(kit / usbkit.START_LINUX)], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, env={"AFA_NO_PAUSE": "1"})
        assert r.returncode == 3 and "STOP" in r.stdout and not (kit / "collections").exists()

    def test_one_that_broke_off_is_never_taken_for_a_whole_one(self, tmp_path):
        script = SH.read_text(encoding="utf-8")
        kit = tmp_path / "kit"
        (kit / "collector").mkdir(parents=True)
        cut = script.replace('"$@" < "$KIT/collector/$collector" > "$part"', "printf 'AFA-LINUX 1 1.0\\nS text live:host\\n|now 1\\nZ 1\\nE read \\n' > \"$part\"")
        assert cut != script
        r = run_sh(tmp_path, script=cut)
        assert r.returncode == 1 and "ONLY A PART" in r.stdout and [p.name.endswith(usbkit.UNFINISHED) for p in (kit / "collections").iterdir()] == [True], r.stdout + r.stderr


def a_stream(kit, host="lin-1", mac=False, whole=True, summed=True):
    from test_linux_collector import stream
    (kit / "collections").mkdir(exist_ok=True)
    p = stream(kit / "collections", ("live:host", "read", "", "at 2026-05-02T10:00:00Z\nnow 1777716000\nuid 0\nself 900\ndays 30\nsystem Linux 6.1 x86_64"), ("file:/etc/hostname", "read", "", host),
               *([("live:programs", "read", "", "    1     0     0 Sat May  2 08:00:00 2026     /sbin/launchd"), ("live:files", "read", "", "p1\nftxt\nn/sbin/launchd")] if mac else [("live:processes", "read", "", "P 1\nstat 1 (init) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5\nexe /sbin/init\nuid 0")]), ("file:/private/etc/crontab" if mac else "file:/etc/crontab", "read", "", "0 5 * * * root /usr/bin/true"), ("live:end", "read", "", "older_logs 0"), name=f"{host}-20260502T100000Z.afa")
    data = p.read_bytes().replace(b"AFA-LINUX 1 ", b"AFA-MACOS 1 " if mac else b"AFA-LINUX 1 ", 1)
    p.write_bytes(data if whole else data[:data.rindex(b"\nZ ") + 1])
    if summed:
        p.with_name(p.name + ".sha256").write_text(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n")
    return p


class TestTakingFromMacsAndLinuxServers:
    def test_beside_a_windows_computer(self, ir, tmp_path):
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        collected(kit)
        a_stream(kit)
        a_stream(kit, "mac-1", mac=True)
        (kit / "collections" / "._mac-1-20260502T100000Z.afa").write_bytes(b"\0\5\26\7")       # what macOS leaves beside a file on such a drive
        rows = usbkit.status(ir)["kits"][0]["packages"]
        assert {(p["host"], p["system_name"], p["state"]) for p in rows} == {("WEB-01", "Windows", "new"), ("lin-1", "Linux", "new"), ("mac-1", "macOS", "new")}
        got = usbkit.take(ir, {}, str(kit), "A")
        assert got["taken"] == ["WEB-01", "lin-1", "mac-1"] and not got["left"] and " and " in got["entries"]
        assert set(got["case"].servers) == {"lin-1", "mac-1"} and list(got["case"].evidence) == ["WEB-01"]
        assert usbkit.status(ir)["kits"][0]["new"] == 0

    def test_what_was_changed_or_cut_off_stays_on_the_drive(self, ir, tmp_path):
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        changed, cut = a_stream(kit, "a-1"), a_stream(kit, "b-1", whole=False)
        changed.write_bytes(changed.read_bytes().replace(b"6.1", b"6.2"))
        assert {p["host"]: p["state"] for p in usbkit.status(ir)["kits"][0]["packages"]} == {"a-1": "new", "b-1": "not finished"}
        with pytest.raises(ValueError, match="not what was collected"):
            usbkit.take(ir, {}, str(kit), "A")
        assert not list((tmp_path / "ir-collections").iterdir()) and not adding.sources_of(ir) and cut.exists()

    def test_one_that_lost_its_middle(self, ir, tmp_path):
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        p = a_stream(kit, summed=False)
        p.write_bytes(re.sub(rb"S text file:/etc/hostname\n\|[^\n]*\nE [^\n]*\n", b"", p.read_bytes().replace(b"\r", b"").replace(b"S base64", b"S text")))
        with pytest.raises(ValueError, match="not whole"):
            usbkit.take(ir, {}, str(kit), "A")

    def test_one_without_a_hash_says_so(self, ir, tmp_path):
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        a_stream(kit, summed=False)
        got = usbkit.take(ir, {}, str(kit), "A")
        assert got["taken"] == ["lin-1"] and "wrote none" in got["left"][0]

    def test_a_server_that_does_not_say_its_name(self, ir, tmp_path):
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        p = a_stream(kit, "med-3", summed=False)
        p.write_bytes(re.sub(rb"(file:/etc/hostname\n(?:\|[^\n]*\n)*)E read", rb"\1E link", p.read_bytes().replace(b"\r", b"")))
        assert [(x["host"], x["state"]) for x in usbkit.status(ir)["kits"][0]["packages"]] == [("med-3", "excluded by the customer")]

    def test_one_that_may_not_be_read_hides_no_other(self, ir, tmp_path, monkeypatch):
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        a_stream(kit, "a-1")
        a_stream(kit, "b-1")
        real = usbkit._begins

        def closed(path, *a):
            if "a-1" in path:
                raise PermissionError("no")
            return real(path, *a)
        monkeypatch.setattr(usbkit, "_begins", closed)
        assert {x["host"]: x["state"] for x in usbkit.status(ir)["kits"][0]["packages"]} == {"a-1": "this account may not read it", "b-1": "new"}

    def test_a_link_and_an_excluded_one_are_left(self, ir, tmp_path):
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        a_stream(kit, "med-3")
        (tmp_path / "own.afa").write_bytes(a_stream(kit, "x-1").read_bytes())
        (kit / "collections" / "x-1-20260502T100000Z.afa").unlink()
        try:
            (kit / "collections" / "y-1-20260502T100000Z.afa").symlink_to(tmp_path / "own.afa")
        except OSError:
            pytest.skip("this account may not make links")
        assert [(p["host"], p["state"]) for p in usbkit.status(ir)["kits"][0]["packages"]] == [("med-3", "excluded by the customer")]

    @pytest.mark.parametrize("wrong", [ValueError, OSError, KeyError])
    def test_what_cannot_be_read_keeps_the_other_kind(self, ir, tmp_path, monkeypatch, wrong):
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        collected(kit)
        a_stream(kit)
        real = adding.add

        def fails(e, spec, kind, *a, **k):
            if kind == "linux":
                raise wrong("it could not be read")
            return real(e, spec, kind, *a, **k)
        monkeypatch.setattr(adding, "add", fails)
        got = usbkit.take(ir, {}, str(kit), "A")
        assert got["taken"] == ["WEB-01"] and "could not be read" in got["left"][0] and adding.sources_of(ir) == got["spec"]

    def test_the_new_list_reaches_both_files(self, ir, tmp_path):
        kit = usbkit.write(ir, tmp_path / "usb", "map", {}, "A")
        eng.answer(ir, {"exclude": "mac-*"})
        assert usbkit.status(ir)["kits"][0]["stale"]
        usbkit.renew(ir, str(kit))
        assert "exclude mac-*\nend 1\n" in (kit / "settings.txt").read_text() and not usbkit.status(ir)["kits"][0]["stale"]
        (kit / "settings.txt").write_text((kit / "settings.txt").read_text().replace("mac-*", "nobody"))
        assert usbkit.status(ir)["kits"][0]["stale"]
        (kit / "settings.txt").unlink()              # a drive from before v3.7
        assert not usbkit.status(ir)["kits"][0]["stale"]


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
