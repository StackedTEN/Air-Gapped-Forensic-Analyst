"""The engagement (v3.1): scoping answers, the first plan, runbooks, evidence requests, and the document writer."""

import io
import json
import re
import time
import zipfile
import zlib
from datetime import date
from pathlib import Path
from xml.dom import minidom

import pytest
from typer.testing import CliRunner

from afa import document as doc
from afa import engagement as eng
from afa.cli import app
from afa.register import verify

run = lambda *a: CliRunner().invoke(app, ["engage", *map(str, a)])
DAY = date(2026, 5, 10)


@pytest.fixture
def case(tmp_path):
    eng.start(tmp_path / "e", "IR-2026-045", "Example Corp")
    return tmp_path / "e"


def _plan(folder, **answers):
    return eng.make_plan(eng.answer(folder, answers), DAY)


def _step(plan, key):
    return next((x for x in plan["steps"] if x["key"] == key), None)


class TestScope:
    def test_answers_are_kept_with_who_gave_them_and_a_replaced_one_stays(self, case):
        eng.answer(case, {"esxi": "yes"}, by="A")
        s = eng.answer(case, {"esxi": "No"}, by="B")
        assert s["answers"]["esxi"]["value"] == "no" and s["answers"]["esxi"]["by"] == "B"
        assert s["changed"][0]["value"] == "yes" and s["changed"][0]["by"] == "A"

    @pytest.mark.parametrize("key,bad", [("affected", "fs01;Remove-Item"), ("affected", "a'b"), ("affected", "$(calc)"), ("affected", "0x10"), ("affected", "-Credential"), ("affected", "fe80::1%'|calc|'"), ("exclude", "fe80::1%\u2019|calc|\u2019"),
                                         ("exclude", "the MRI scanners"), ("exclude", ".ot.corp.example"), ("exclude", "10.9.1.x"), ("exclude", "10.9.1.1-10.9.1.50"),
                                         ("exclude", "'; x"), ("exclude", "*"), ("exclude", "10.*"), ("domain", "corp"), ("domain", "corp.example -X"), ("esxi", "maybe"), ("noticed_at", "yesterday"),
                                         ("noticed_at", "2999-01-01"), ("nonsense", "x")])
    def test_what_could_end_up_in_a_command_is_checked(self, case, key, bad):
        if key == "affected" and bad == "fs01;Remove-Item":
            assert eng.check_answer(key, bad) == ["fs01", "Remove-Item"]       # split into two names, never a command
            return
        with pytest.raises(ValueError):
            eng.answer(case, {"esxi": "yes", key: bad})
        assert "esxi" not in eng.scope(case)["answers"], "one wrong answer changes nothing"

    def test_a_file_edited_by_hand_is_checked_too(self, case):
        p = case / "scope.json"
        s = json.loads(p.read_text())
        s["answers"]["affected"] = {"value": ["x' ; calc"], "by": "", "at": ""}
        p.write_text(json.dumps(s))
        with pytest.raises(ValueError):
            eng.scope(case)

    @pytest.mark.parametrize("bad", [{"case_id": "IR 1; calc"}, {"case_id": None}, {"answers": {"esxi": "yes"}}, {"answers": []}, {"answers": {"affected": {"value": [1, "a b"]}}}])
    def test_a_broken_file_is_one_clear_line(self, case, bad):
        p = case / "scope.json"
        p.write_text(json.dumps({**json.loads(p.read_text()), **bad}))
        r = run("plan", case)
        assert r.exit_code == 1 and not isinstance(r.exception, (KeyError, AttributeError, TypeError))

    def test_not_known_is_an_answer_and_stays_open(self, case):
        eng.answer(case, {"esxi": "not known"})
        assert eng.scope(case)["open"] == len(eng.QUESTIONS)

    def test_an_engagement_is_never_started_over(self, case):
        with pytest.raises(ValueError):
            eng.start(case, "IR-1")
        with pytest.raises(ValueError):
            eng.start(case / "x", "IR 1; calc")


class TestPlan:
    def test_what_nobody_answered_stays_in_the_plan_and_says_so(self, case):
        p = _plan(case)
        assert _step(p, "esxi")["assumed"] and _step(p, "vcenter")["assumed"] and len(p["open"]) == len(eng.QUESTIONS)
        assert not _step(p, "windows")["commands"], "no machine is named, so there is no command"

    def test_a_no_takes_a_step_out(self, case):
        p = _plan(case, esxi="no", vcenter="no", linux="no", cloud="no", dhcp_dns="no", vpn="none", backups="yes", safe_channel="yes")
        assert not any(_step(p, k) for k in ("esxi", "vcenter", "linux", "cloud", "names", "vpn", "backups", "channel", "stop"))
        assert not _step(_plan(case, esxi="yes"), "esxi")["assumed"]

    def test_the_order_is_what_is_lost_first(self, case):
        keys = [x["key"] for x in _plan(case, encrypting_now="yes", affected="web01", domain_controllers="dc01")["steps"]]
        assert keys == ["stop", "channel", "rules", "backups", "esxi", "memory", "vpn", "windows", "storage", "names", "cloud", "vcenter", "linux", "macs", "central", "analyze"]

    def test_the_command_is_the_collectors_own(self, case):
        c = _step(_plan(case, affected="web01,dc01", domain_controllers="dc01", noticed_at="2026-05-02", exclude="none"), "windows")["commands"][0]
        assert "-ComputerName 'dc01','web01' -CaseId IR-2026-045 -Days 365 " in c             # the beginning is looked for on these hosts
        known = (eng.RUNBOOKS.parent.parent / "collector" / "Invoke-AfaCollect.ps1").read_text(encoding="utf-8-sig").split("\n)\n")[0]
        for name in re.findall(r" -(\w+)", c.split("-Credential")[0]):
            assert f"${name}" in known, name
        p = _plan(case, domain="corp.example", exclude="hmi-*,10.9.0.0/16")
        sweep = _step(p, "analyze")["commands"][-1]
        known = (eng.RUNBOOKS.parent.parent / "collector" / "Invoke-AfaSweep.ps1").read_text(encoding="utf-8-sig").split("\n)\n")[0]
        assert "-Exclude 'hmi-*','10.9.0.0/16'" in sweep and all(f"${n}" in known for n in re.findall(r" -(\w+)", sweep.replace("(Get-Credential)", "")))

    @pytest.mark.parametrize("host,rule,want", [
        ("hmi-02", "hmi-*", "yes"), ("HMI-03.corp.example", "hmi-*", "yes"), ("plc.corp.example", "PLC", "yes"), ("plc", "plc.corp.example", "yes"),
        ("plc1.ot.corp.example", "*.ot.corp.example", "yes"), ("plc1.ot.corp.example", "ot.corp.example", "yes"), ("web01", "*.ot.corp.example", "unsure"), ("dc01.corp.example", "*.ot.corp.example", ""),
        ("db.corp.example", "db.other.example", ""), ("10.9.1.1", "10.9.0.0/16", "yes"), ("::ffff:10.9.1.5", "10.9.0.0/16", "yes"), ("10.9.1.5", "::ffff:10.9.1.0/120", "yes"),
        ("10.8.0.1", "10.9.0.0/16", ""), ("10.9.1.5", "hmi-*", "unsure"), ("web01", "10.9.0.0/16", "unsure"), ("web01", "fe80::/10", "unsure"), ("10.0.0.1", "fe80::/10", "")])
    def test_who_is_excluded(self, host, rule, want):
        eng.check_answer("exclude", rule)
        assert eng._excluded(host, [rule]) == want

    def test_nothing_excluded_is_ever_in_a_command(self, case):
        p = _plan(case, affected="hmi-02,plc.corp.example,10.9.1.1,web01", domain_controllers="dc01", exclude="hmi-*,plc")
        w = _step(p, "windows")
        assert "-ComputerName 'dc01','web01' " in w["commands"][0] and "hmi-02" in p["notes"][0]
        assert any("Not in the line" in d and "10.9.1.1" in d for d in w["do"])

    def test_no_line_to_copy_before_somebody_said_what_must_not_be_touched(self, case):
        p = _plan(case, affected="web01", domain="corp.example")
        assert not _step(p, "windows")["commands"] and any("never be touched" in d for d in _step(p, "windows")["do"])
        assert not any("Sweep" in c for c in _step(p, "analyze")["commands"])
        assert _step(_plan(case, exclude="none"), "windows")["commands"]

    def test_how_far_back(self, case):
        assert _plan(case)["days"] == eng.LOOK_BACK
        p = _plan(case, noticed_at="2024-01-01")
        assert p["days"] == 365 and any("does not reach" in n for n in p["notes"])

    def test_the_day_it_was_noticed_is_the_latest_day_it_can_have_begun(self, case):
        """It is the day the defenders caught up. The logs are read to 30 days before it, and those of the hosts where the beginning is looked for as far back as a collection goes."""
        p = _plan(case, affected="web01", domain_controllers="dc01", noticed_at="2026-05-02", exclude="none")
        w = _step(p, "windows")
        assert p["days"] == eng.look_back(eng.scope(case), DAY) == (DAY - date(2026, 5, 2)).days + 30
        assert "-Days 365 " in w["commands"][0] and "as far back as a collection goes (365 days" in w["why"] and "only the latest day it can have begun" in w["why"]
        assert f"Every other host is read {p['days']} days back: to 2026-05-02 and 30 days before it" in w["why"]
        hint = next(q[2] for q in eng.QUESTIONS if q[0] == "noticed_at")
        assert hint == "The latest date the intrusion could have begun. Logs are read from at least 30 days before it."

    def test_without_remoting_it_runs_by_hand(self, case):
        c = _step(_plan(case, winrm="no", affected="web01"), "windows")["commands"][0]
        assert "-ComputerName" not in c and "-ExecutionPolicy Bypass" in c

    def test_every_step_names_the_answers_it_rests_on(self, case):
        for x in _plan(case, encrypting_now="yes", affected="a")["steps"]:
            assert x["because"] and x["lost"] or x["key"] == "analyze"
            assert not x["runbook"] or eng.runbook(x["runbook"])


class TestRunbooks:
    def test_the_esxi_page_says_not_to_restart_and_why(self):
        t = eng.runbook("esxi-hosts")
        assert "Do not restart the host" in t and "a restart erases" in t and "317690" in t

    @pytest.mark.parametrize("name", eng.runbook_names())
    def test_each_page_is_plain_and_complete(self, name):
        t = eng.runbook(name)
        assert t.startswith("# ") and "\nFor: " in t and "## " in t and not re.search("[\u2013\u2014]", t)
        blocks = doc.from_markdown(t)
        assert blocks[0][0] == "title" and "**" not in doc.to_text(blocks) and "`" not in doc.to_text(blocks)
        nums = [b[2] for b in blocks if b[0] == "num"]
        assert all(b in (a + 1, 1) for a, b in zip(nums, nums[1:]))

    def test_the_vcenter_command_is_the_one_the_reader_was_built_for(self):
        guide = (eng.RUNBOOKS.parent.parent / "docs" / "field-guides" / "v3.0.md").read_text(encoding="utf-8")
        code = re.search(r"```powershell\n(.*?)```", eng.runbook("vcenter"), re.S).group(1)
        assert code in guide

    def test_an_unknown_page_is_refused(self):
        with pytest.raises(ValueError):
            eng.runbook("../../../etc/passwd")


class TestRequests:
    def _with(self, case):
        eng.request_from_plan(case, _plan(case))
        return eng.requests(case)

    def test_the_plan_asks_once(self, case):
        n = self._with(case)["count"]
        assert n > 5 and self._with(case)["count"] == n

    def test_received_needs_the_file_itself(self, case, tmp_path):
        self._with(case)
        for entries in ([], [1]):
            with pytest.raises(ValueError):
                eng.set_request(case, "R-01", "received", entries=entries)
        f = tmp_path / "vpn.log"
        f.write_text("x")
        eng.receive(case, "r-01", [f], "J. Admin", "SFTP", part=True)
        assert eng.requests(case)["items"][0]["state"] == "part"
        eng.receive(case, "R-01", [f])
        r = eng.requests(case)["items"][0]
        assert r["state"] == "received" and [x["file"] for x in r["files"]] == ["vpn.log"] * 2 and len(r["files"][0]["sha256"]) == 64
        assert verify(case / "evidence-register.jsonl")["ok"]

    def test_what_cannot_be_had_needs_a_reason(self, case):
        self._with(case)
        with pytest.raises(ValueError):
            eng.set_request(case, "R-02", "unavailable")
        eng.set_request(case, "R-02", "unavailable", note="the log was never kept")
        assert eng.requests(case)["items"][1]["history"][-1]["note"] == "the log was never kept"

    def test_nothing_enters_the_register_when_the_list_was_changed(self, case, tmp_path):
        self._with(case)
        (tmp_path / "f").write_text("x")
        p = case / "requests.jsonl"
        p.write_text(p.read_text().replace("ESXi", "other", 1))
        with pytest.raises(ValueError):
            eng.receive(case, "R-01", [tmp_path / "f"])
        assert not (case / "evidence-register.jsonl").exists()

    def test_overdue(self, case):
        self._with(case)
        eng.set_request(case, "R-01", "asked", to="J", due="2026-05-09")
        assert eng.requests(case, DAY)["overdue"] == 1 and eng.requests(case, date(2026, 5, 9))["overdue"] == 0
        with pytest.raises(ValueError):
            eng.set_request(case, "R-01", "asked", due="soon")

    def test_a_changed_list_is_named_and_takes_nothing_more(self, case):
        self._with(case)
        p = case / "requests.jsonl"
        p.write_text(p.read_text().replace("ESXi", "other", 1))
        assert eng.requests(case)["problems"]
        with pytest.raises(ValueError):
            eng.request(case, "more")

    def test_a_register_that_lost_the_file_is_named(self, case, tmp_path):
        self._with(case)
        f = tmp_path / "a"
        f.write_text("x")
        eng.receive(case, "R-01", [f])
        (case / "evidence-register.jsonl").write_text("")
        assert any("R-01 names entry 1" in p for p in eng.requests(case)["problems"])

    def test_nothing_is_recorded_when_nothing_came(self, case, tmp_path):
        self._with(case)
        (tmp_path / "empty").mkdir()
        for what in (tmp_path / "empty", tmp_path / "gone"):
            with pytest.raises((ValueError, FileNotFoundError)):
                eng.receive(case, "R-01", [what])
        assert eng.requests(case)["items"][0]["state"] == "open"


class TestCli:
    def test_from_start_to_the_first_file(self, tmp_path):
        e = tmp_path / "e"
        assert run("start", e, "--case", "IR-1").exit_code == 0
        r = run("scope", e, "--set", "esxi=yes", "--set", "affected=web01", "--by", "T")
        assert r.exit_code == 0 and "2 of 25" in r.output
        assert run("scope", e, "--set", "affected=a b'c").exit_code == 1
        r = run("plan", e)
        assert r.exit_code == 0, r.output
        made = {p.name for p in (e / "for-the-customer").iterdir()}
        assert {"first-hour.docx", "esxi-hosts.pdf", "what-we-need.docx", "send-files.pdf"} <= made and (e / "plan.docx").exists()
        (tmp_path / "f.log").write_text("x")
        assert run("request", e, "--asked", "R-02", "--to", "J", "--due", "2020-01-01").exit_code == 0
        assert "overdue" in run("requests", e).output
        assert run("receive", e, "R-02", tmp_path / "f.log").exit_code == 0
        assert run("request", e).exit_code == 1 and run("request", e, "The firewall's rules").exit_code == 0

    def test_a_folder_without_an_engagement(self, tmp_path):
        for cmd in ("scope", "plan", "requests"):
            r = run(cmd, tmp_path)
            assert r.exit_code == 1 and "no engagement" in r.output

    def test_the_questions_one_by_one(self, case):
        r = CliRunner().invoke(app, ["engage", "scope", str(case), "--ask"], input="maybe\nyes\n" + "\n" * 40)
        assert r.exit_code == 0 and eng.scope(case)["answers"]["safe_channel"]["value"] == "yes"


BLOCKS = [("title", "T & <b>"), ("h1", "Head"), ("p", "one\ntwo **not bold**"), ("num", "a"), ("num", "b"), ("code", "x  y\n  z"), ("num", "c", 3), ("sub", "s"), ("li", "l"),
          ("note", "n"), ("table", ["A", "B"], [["1", "C:\\Users\\Public\\" + "x" * 300], ["only one"]], [1, 3]), ("break",), ("small", "end")]


def pdf_text(data: bytes) -> str:
    out = []
    for m in re.finditer(rb"stream\n(.*?)\nendstream", data, re.S):
        raw = zlib.decompress(m.group(1))
        out += [re.sub(rb"\\(.)", rb"\1", t).decode("cp1252") for t in re.findall(rb"\(((?:\\.|[^\\()])*)\) Tj", raw)]
    return "\n".join(out)


class TestDocument:
    def test_word(self):
        z = zipfile.ZipFile(io.BytesIO(doc.to_docx(BLOCKS, "T&", "DRAFT <1>", "foot")))
        for n in z.namelist():
            minidom.parseString(z.read(n))
        text = z.read("word/document.xml").decode()
        assert "T &amp; &lt;b&gt;" in text and "**not bold**" in text and "DRAFT &lt;1&gt;" in z.read("word/header1.xml").decode()

    def test_pdf_offsets_and_text(self):
        data = doc.to_pdf(BLOCKS, "T (x) \\", "DRAFT", "foot")
        start = int(re.search(rb"startxref\n(\d+)", data).group(1))
        for i, m in enumerate(re.finditer(rb"(\d{10}) 00000 n", data[start:]), 1):
            assert data[int(m.group(1)):].startswith(f"{i} 0 obj".encode())
        t = pdf_text(data)
        assert "T & <b>" in t and "DRAFT" in t and "3." in t.split("\n") and t.replace("\n", "").count("x" * 300) == 1

    def test_the_same_blocks_give_the_same_bytes(self):
        assert doc.to_docx(BLOCKS) == doc.to_docx(BLOCKS) and doc.to_pdf(BLOCKS) == doc.to_pdf(BLOCKS)

    def test_a_character_nobody_sees_is_written_out(self):
        evil = "in\u202egpj.exe \x00\x1b[31m\u200b\ud800"
        want = "in\\u202egpj.exe \\u0000\\u001b[31m\\u200b\\ud800"
        assert want in doc.to_text([("p", evil)]) and want in doc.to_html([("p", evil)])
        assert want in pdf_text(doc.to_pdf([("p", evil)]))
        minidom.parseString(zipfile.ZipFile(io.BytesIO(doc.to_docx([("p", evil)]))).read("word/document.xml"))

    def test_other_scripts_are_never_dropped(self):
        assert "[U+4E2D]" in pdf_text(doc.to_pdf([("p", "中")])) and "中" in zipfile.ZipFile(io.BytesIO(doc.to_docx([("p", "中")]))).read("word/document.xml").decode()
        assert "é" in pdf_text(doc.to_pdf([("p", "e\u0301")]))

    def test_a_row_longer_than_a_page_goes_on(self):
        words = " ".join(f"w{i}" for i in range(4000))
        t = pdf_text(doc.to_pdf([("table", ["A", "B"], [["k", words]], None)]))
        assert "w0 " in t and "w3999" in t and t.count("Page ") > 3

    def test_odd_tables(self):
        for t in (("table", list("ab") * 35, [["x"] * 70], None), ("table", ["a", "b"], [["1", "2", "LAST"]], [1, 0.0001]), ("table", [], [["LAST"]], [0]), ("table", [], [], None)):
            assert ("LAST" in str(t)) == ("LAST" in pdf_text(doc.to_pdf([t])).replace("\n", "")) and doc.to_docx([t])

    def test_an_unclosed_fence_keeps_its_text(self):
        assert doc.from_markdown("a\n```\nb") == [("p", "a"), ("code", "b")]

    def test_html_is_text_only(self):
        h = doc.to_html([("p", "<script>x</script>"), ("table", ["<a>"], [["<img>"]], None), ("code", "<b>")], "<t>")
        assert "<script" not in h and "<img" not in h and "http" not in h

    def test_long_text_without_a_break_does_not_stall(self):
        import time
        t = time.monotonic()
        doc.to_pdf([("p", "A" * 200_000), ("code", "B" * 100_000), ("p", " " * 100_000)])
        assert time.monotonic() - t < 10

    def test_unknown_kind_of_file(self, tmp_path):
        with pytest.raises(ValueError):
            doc.write(tmp_path / "x.rtf", BLOCKS)


def test_the_answers_can_be_read_while_they_are_written(tmp_path):
    """The console's pages read the file while a press writes it. Half a file once ended a collection's way into the case."""
    import threading
    eng.start(tmp_path / "e", "IR-1")
    done, wrong = threading.Event(), []

    def read():
        while not done.is_set():
            try:
                eng.scope(tmp_path / "e")
            except Exception as e:              # a refusal too: Windows gives one while the file is put in place
                wrong.append(repr(e))
            time.sleep(0.002)
    readers = [threading.Thread(target=read) for _ in range(3)]
    for t in readers:
        t.start()
    for n in range(150):
        eng.answer(tmp_path / "e", {"noticed": f"note {n} " + "x" * 1500}, "A")
    done.set()
    for t in readers:
        t.join()
    assert not wrong and [p.name for p in (tmp_path / "e").iterdir()] == ["scope.json"]


def test_a_refused_read_is_tried_again_and_a_lasting_one_is_said(tmp_path, monkeypatch):
    eng.start(tmp_path / "e", "IR-1")
    real, left = Path.read_text, [3]

    def refused(self, *a, **k):
        if self.name == "scope.json" and left[0]:
            left[0] -= 1
            raise PermissionError(13, "Permission denied")
        return real(self, *a, **k)
    monkeypatch.setattr(Path, "read_text", refused)
    monkeypatch.setattr(eng.time, "sleep", lambda s: None)
    assert eng.scope(tmp_path / "e")["case_id"] == "IR-1" and not left[0]
    left[0] = 1000
    with pytest.raises(PermissionError):
        eng.scope(tmp_path / "e")
