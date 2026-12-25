"""AFA's own ESXi collector and what is read from it (plan, v3.5). A stand-in answers for the host: AFA has not met a real one yet."""

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from afa import esxi, esxilive, overssh
from afa.correlate import open_case

sys.path.insert(0, str(Path(__file__).parent / "lab"))
import esxi_host  # noqa: E402

SCRIPT = (Path(__file__).parent.parent / "collector/afa-collect-esxi.sh").read_text(encoding="utf-8")
standin = pytest.mark.skipif(not sys.platform.startswith("linux") or not shutil.which("busybox"), reason="needs BusyBox")
# every command that the script may run on a host. All of them are in Broadcom's ESXCLI reference and only show something
ALLOWED = {"date -u +%Y-%m-%dT%H:%M:%SZ", "ps -c", "vim-cmd vmsvc/getallvms", *(f"esxcli {c}" for c in esxi_host.ANSWERS)}


def collect(folder: Path, script: bytes) -> Path:
    out = folder / "esx.afa"
    with out.open("wb") as f:
        subprocess.run([shutil.which("busybox"), "sh", "-c", script.decode()], stdout=f, stderr=subprocess.DEVNULL, env={"PATH": "/nowhere"}, check=False)
    return out


@pytest.fixture(scope="module")
def host(tmp_path_factory):
    folder, script = esxi_host.build(tmp_path_factory.mktemp("esx") / "host")
    return folder, collect(folder, script)


class TestTheScript:
    def test_it_asks_only_what_shows_something(self):
        asked = [re.sub(r" --formatter=csv", "", m[1]) for m in re.finditer(r"^ask \S+ (.*)$", SCRIPT, re.M)]
        assert len(asked) == len(set(asked)) > 15 and set(asked) == ALLOWED
        assert all(re.search(r" (?:list|get|verify)$", a) for a in asked if a.startswith("esxcli"))

    def test_nothing_else_is_in_it(self):
        code = "\n".join(x for x in SCRIPT.splitlines() if not x.startswith("#")).replace("/etc/ssh/keys-*/authorized_keys", "")
        # no word of a shell that writes, stops or fetches, and no output that goes to a file
        assert not re.search(r"\b(?:rm|mv|cp|kill|wget|curl|nc|chmod|chown|touch|mkdir|vi|tee|dd|set|add|remove|start|stop|enable|disable|install|update|power|snapshot|python|ssh|scp)\b(?! --)", code.replace("-u +%Y", ""))
        assert set(re.findall(r">+\s*([^\s;&})]+)", code)) <= {"/dev/null", "&3", "&4", "&1"} and "shadow" not in code
        assert not re.search(r"\b(?:base64|tr|id)\b", code)           # ESXi's BusyBox has none of them

    def test_what_goes_over_can_be_read_in_the_hosts_own_log(self):
        line = overssh.command("root@esx-07", system="esxi")
        assert "-tt" not in line and "-T" in line and "StrictHostKeyChecking=ask" in line and line[-2] == "root@esx-07"
        assert "# AFA collects evidence. It only reads." in line[-1] and "esxcli" in line[-1] and "base64" not in line[-1]


@standin
class TestOneHost:
    def test_the_whole_host_comes_back(self, host):
        folder, out = host
        assert not (folder / "answers/unknown").exists() and esxilive.is_stream(out)
        h, = esxi.load(out)
        assert h["host"] == "esx-07.corp.example" and h["live"]["release"] == "8.0.2 Releasebuild-22380479 update 2"
        assert sorted(f["log"] for f in h["files"]) == ["auth", "auth", "hostd", "shell", "vobd"] and len(h["findings"]) == 2       # the sample's own story, from the archive
        assert "never$read" not in out.read_bytes().decode("latin-1")
        assert not any("not in the collection" in n or "cut off" in n for n in h["notes"])

    def test_what_stands_out(self, host):
        h, = esxi.load(host[1])
        kinds = {x["kind"] for x in h["leads"]}
        assert {"esxi_odd_place", "esxi_hidden_machine", "esxi_package", "esxi_acceptance", "esxi_key", "esxi_starts", "esxi_firewall"} <= kinds
        assert all(x["level"] == "lead" for x in h["leads"])
        assert "helper" in next(x["statement"] for x in h["leads"] if x["kind"] == "esxi_hidden_machine")
        assert any("support2" in f for f in h["live"]["facts"]) and any("in memory only" in n for n in h["notes"])
        assert {"value": "203.0.113.45", "type": "ipv4"} in [{k: p[k] for k in ("value", "type")} for p in h["points"]]

    def test_an_ordinary_host_stays_quiet(self, tmp_path):
        a = esxi_host.ANSWERS
        folder, script = esxi_host.build(tmp_path / "h", {
            "vm process list": a["vm process list"].split("/vmfs/volumes/5f1/x")[0], "software acceptance get": "PartnerSupported\n", "network firewall get": "   Enabled: true\n",
            "software vib signature verify": "\n".join(a["software vib signature verify"].splitlines()[:2]) + "\n", "network ip connection list": "\n".join(a["network ip connection list"].splitlines()[:3]) + "\n"}, clean=True)
        for f in (folder / "scratch/log").iterdir():
            f.unlink()
        h, = esxi.load(collect(folder, script))
        assert not h["leads"] and not h["findings"] and not h["points"]
        assert any("holds no log" in n for n in h["notes"]) and any("not a clean result" in n for n in h["notes"])

    def test_what_the_host_does_not_answer_is_said(self, tmp_path):
        folder, script = esxi_host.build(tmp_path / "h")
        (folder / "bin/esxcli").write_text(f"#!{shutil.which('busybox')} sh\nexit 1\n")
        h, = esxi.load(collect(folder, script))
        assert sum("read only in part" in n for n in h["notes"]) >= 5 and h["host"] == "esx"

    @pytest.mark.parametrize("keep", [0.2, 0.6, 0.999])
    def test_a_stream_that_breaks_off(self, host, tmp_path, keep):
        data = host[1].read_bytes()
        (tmp_path / "x.afa").write_bytes(data[:int(len(data) * keep)])
        h, = esxi.load(tmp_path / "x.afa")
        assert any("cut off" in n for n in h["notes"]) and overssh._trouble(tmp_path / "x.afa", "esxi")

    def test_in_a_case_of_its_own(self, host):
        case = open_case([], esxi=esxi.load(host[1]))
        s, = case.campaign["servers"]
        assert s["host"] == "esx-07.corp.example" and s["findings"] == 2 and "no Windows host" in case.campaign["root_cause"]
        assert any(r["host"] == s["host"] for r in case.campaign["timeline"])
