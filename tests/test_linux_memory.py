"""The memory checks for Linux (plan, v3.4 item 5): what the script reads and what it never reads, the plants of tests/lab/linux_memory.py on this very machine, and the reader with an everyday twin beside each lead."""

import base64
import gzip
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest
from test_linux_collector import CODE, HOST, SCRIPT, host, process

from afa import linux, linuxlive, linuxmem, overssh

LAB = Path(__file__).resolve().parent / "lab" / "linux_memory.py"
SHELLS = [s for s in ("dash", "bash", "busybox") if shutil.which(s) and sys.platform != "win32"]


def _root():
    """How a program is started as root here. None when it cannot be."""
    if not sys.platform.startswith("linux") or not SHELLS:
        return None
    if os.geteuid() == 0:
        return []
    return ["sudo", "-n"] if shutil.which("sudo") and subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0 else None


ROOT = _root()
as_root = pytest.mark.skipif(ROOT is None, reason="needs root on a Linux machine")


class TestWhatItReads:
    def test_memory_is_read_in_two_places_only(self):
        code = "\n".join(x for x in CODE.splitlines() if not x.lstrip().startswith("#"))
        assert code.count("/mem\"") == 2 and code.count("waits 5 dd \"if=/proc/") == 2 and "of=" not in code and "/proc/kcore" not in code and "/dev/mem" not in code
        # one reads 4 bytes, after a heap, a stack and everything that is data were turned away; the other only pages that can be executed and not written
        marked, compared = code[code.index("marked() {"):code.index("changed() {")], code[code.index("compared() {"):code.index("memory() {")]
        assert "bs=4 " in marked and "count=1 " in marked and "still " in marked[marked.index("/mem"):]             # what it leaves alone: the plants below
        assert 'still "$1" "$2" r-x' in compared
        assert "if (a[2] !~ /w/) { if (p !~ /^\\/dev\\// || p ~ /^\\/dev\\/shm\\//) at = pid" in code                            # what goes on to compared() cannot be written

    def test_it_is_off_unless_asked_for(self):
        assert "MEMORY=${3:-none}" in CODE and "then finish skipped" in CODE
        line = overssh.command("a@web-9")[-1]
        assert " maps" not in line.split("base64")[0] and "sh -s 30;" in line

    @pytest.mark.parametrize("word", ["all", "code;id", "MAPS"])
    def test_no_other_word(self, word):
        with pytest.raises(overssh.Refused):
            overssh.command("a@web-9", memory=word)
        if SHELLS:
            assert subprocess.run([SHELLS[0], str(SCRIPT), "1", "1000", word], capture_output=True).returncode == 2

    def test_the_whole_command_fits_on_windows(self):
        line = overssh.command("a@web-9", days=3650, memory="code", mark="AFA-" + "0" * 32)
        there = overssh.remote(overssh.SCRIPT.read_bytes(), 3650, True, "AFA-" + "0" * 32, "code", True, packed=True)
        assert sum(len(x) + 3 for x in line[:-1]) + len(there) < 28_000 and "gzip -dc" in there and "sh -s 3650 268435456 code packages" in there
        if sys.platform != "win32":
            assert "gzip" not in line[-1] and len(line[-1]) < 131_000              # the most that Linux takes for one argument
            for one in (line[-1], there):                  # both bring the very script
                sent = re.search(r"printf %s (\S+) \|", one)[1]
                assert base64.b64decode(sent) == overssh.SCRIPT.read_bytes() or gzip.decompress(base64.b64decode(sent)) == overssh.SCRIPT.read_bytes()
        with pytest.raises(overssh.Refused):
            overssh.command("root@esx-1", system="esxi", memory="maps")


@as_root
class TestOnThisMachine:
    PLANTS = ("anonymous", "image", "changed", "breakpoint", "data", "forged", "heap", "stack", "leader", "everything")

    @pytest.fixture(scope="class")
    def here(self, tmp_path_factory):
        python = os.path.realpath(sys.executable)
        running = [subprocess.Popen([python, str(LAB), "300", w], stdout=subprocess.PIPE) for w in self.PLANTS]
        try:
            for p in running:
                assert p.stdout.readline() == b"ready\n"
            out = {}
            for shell in SHELLS:
                for word in ("maps", "code"):
                    f = tmp_path_factory.mktemp("afa") / "me.afa"
                    with f.open("wb") as g:
                        done = subprocess.run([*ROOT, shell, *(["sh"] if shell == "busybox" else []), str(SCRIPT), "1", "1000000", word], stdout=g, stderr=subprocess.PIPE, timeout=600)
                    assert done.returncode == 0 and done.stderr == b""
                    out[shell, word] = f
            assert all(p.poll() is None for p in running)                 # none was stopped, and none ended
            assert [Path(f"/proc/{p.pid}/stat").read_text().rpartition(")")[2].split()[0] for p in running] == ["Z" if w == "leader" else "S" for w in self.PLANTS]
            yield {w: p.pid for w, p in zip(self.PLANTS, running)}, out
        finally:
            for p in running:
                p.kill()
                p.wait()
                p.stdout.close()

    def about(self, h, pid):
        return [i for i in h["leads"] if re.search(rf"\b{pid}\b", i["statement"]) or any(f"/proc/{pid}/" in e for e in i["evidence"])]

    @pytest.mark.parametrize("shell", SHELLS)
    def test_code_finds_each_and_says_what_it_is(self, here, shell):
        pids, out = here
        h, = linux.load(out[shell, "code"])
        kind = {w: {i["kind"] for i in self.about(h, pid)} - {"odd place", "library from an odd place"} for w, pid in pids.items()}
        assert "program loaded by hand" in kind["image"] and kind["changed"] >= {"changed code"} and kind["breakpoint"] >= {"breakpoint in code"} and not kind["data"], (kind, h["notes"])
        said = next(i for i in self.about(h, pids["changed"]) if i["kind"] == "changed code")
        assert "1 place(s), 1 of them a jump" in said["statement"] and re.match(r"[0-9a-f]+: \d byte\(s\) differ, a jump \[/proc/\d+/mem beside ", said["evidence"][0])
        assert all(i["level"] == "lead" and not i["technique"] for i in h["leads"]) and h["live"]["memory"] == "code"

    @pytest.mark.parametrize("shell", SHELLS)
    def test_a_name_cannot_write_lines_of_its_own(self, here, shell):
        """dash's echo turns \\012 back into a line break."""
        pids, out = here
        notes = []
        names = [n for n, *_ in linuxlive.sections(out[shell, "code"], notes)]
        h, = linux.load(out[shell, "code"])
        assert not notes and names.count("live:memory") == 1 and not any(i["kind"] == "library forced into every program" and "forged" in i["statement"] for i in h["leads"])
        assert "library from memory" in {i["kind"] for i in self.about(h, pids["forged"])}

    @pytest.mark.parametrize("shell", SHELLS)
    def test_data_is_not_read_and_a_piece_of_it_that_runs_is_a_lead(self, here, shell):
        pids, out = here
        text = next(d for n, _, _, d in linuxlive.sections(out[shell, "code"], []) if n == "live:memory").decode()
        of = {int(x.split()[0]): x for x in re.split(r"^P ", text, flags=re.M)[1:]}
        for w, name in (("heap", r"\[heap\]"), ("stack", r"\[stack\]")):
            assert re.search(rf"^X \S+ rwxp - {name}", of[pids[w]], re.M) and not re.search(r"^X \S+ \S+ (?:other|empty|program)", of[pids[w]], re.M), of[pids[w]]
        assert of[pids["everything"]].split("\n")[0].endswith(" 2") and not re.search(r"^(?:X \S+ \S+ [a-z]|D \d)", of[pids["everything"]], re.M)
        h, = linux.load(out[shell, "code"])
        for w in ("heap", "stack"):
            assert any("of its own heap or stack made executable" in i["statement"] for i in self.about(h, pids[w])), w
        assert any(i["kind"] == "hidden behind an ended thread" and "not looked at" in i["statement"] for i in self.about(h, pids["leader"]))
        assert not {i["kind"] for i in self.about(h, pids["everything"])} - {"odd place", "library from an odd place"} and any(f"({pids['everything']}" in f or f"{pids['everything']}" in f and "without the mark" in f for f in h["live"]["facts"])

    def test_maps_reads_no_memory_and_says_what_it_does_not_know(self, here):
        pids, out = here
        h, = linux.load(out[SHELLS[0], "maps"])
        changed = next(i for i in self.about(h, pids["changed"]) if i["kind"] == "changed code")
        assert "1 page(s) of the code of" in changed["statement"] and "What was changed was not read" in changed["statement"]
        assert not any(i["kind"] in ("program loaded by hand", "breakpoint in code") for i in h["leads"]) and any("memory of programs was not read" in n for n in h["notes"])

    def test_no_byte_of_the_memory_leaves(self, here):
        _, out = here
        for f in out.values():
            text = next(d for n, _, _, d in linuxlive.sections(f, []) if n == "live:memory").decode()
            assert "MUST-NOT-LEAVE" not in text and text.rstrip().endswith("|whole".strip("|"))
            assert all(re.fullmatch(r"asked (?:maps|code)|whole|(?:refused|more|probed|gone) \d+|L(?: \d+){4}|F \d+ /.*|f(?: \d+)+|P \d+ \d+ \d+ [012]|X [0-9a-f]+-[0-9a-f]+ [rwxps-]{4} (?:-|program|empty|other|gone|unread|late) .*|T [0-9a-f]+-[0-9a-f]+ \d+ \d*|D (?:same|unread|late|limit|data|more \d+|\d+ \d+ \d+ (?:jump|breakpoint|other))", x) for x in text.split("\n") if x), [x for x in text.split("\n") if x][:5]


NOW = "8640000"                                 # the start that process() writes


def section(*procs, end="refused 0\nwhole", asked="code", state="read", detail=""):
    """procs: (pid, files, lines)"""
    files = list(dict.fromkeys(f for _, fs, _ in procs for f in fs))
    out = [f"asked {asked}", *(f"F {n + 1} {f}" for n, f in enumerate(files))]
    for pid, fs, lines in procs:
        out += [f"P {pid} 1 {NOW} 0", "f " + " ".join(str(files.index(f) + 1) for f in fs), *(re.sub(r"\{(.*?)\}", lambda m: str(files.index(m[1]) + 1), x) for x in lines)]
    return ("live:memory", state, detail, "\n".join([*out, end]))


LIBC, JIT = "/usr/lib/x86_64-linux-gnu/libc.so.6", "X 7f0000000000-7f0000200000 rwxp other "


class TestTheReader:
    def read(self, tmp_path, exe, files, lines, **how):
        h = host(tmp_path, ("live:processes", "read", "", process(10, exe, "x", name="app")), section((10, [*([exe] if exe.startswith("/") else []), *files], lines), **how))
        return [i for i in h["leads"] if i["kind"] in KINDS], h

    @pytest.mark.parametrize("exe, files, lines, kind", [
        ("/usr/sbin/nginx", [LIBC], [JIT], "code without a file"),
        ("/usr/sbin/nginx", [LIBC, "/usr/lib/libpcre2-8.so.0"], [JIT], "code without a file"),                     # far more than a search pattern needs
        ("/usr/sbin/nginx", [LIBC, "/tmp/libjvm.so"], [JIT], "code without a file"),                               # Java's name in the wrong place excuses nothing
        ("/usr/lib/jvm/bin/java", ["/usr/lib/jvm/lib/server/libjvm.so"], ["X 7f0000000000-7f0000200000 r-xp program "], "program loaded by hand"),
        ("/usr/sbin/nginx", [LIBC], ["X 7f0000000000-7f0000001000 rwxs - /dev/zero (deleted)"], "code without a file"),
        ("/usr/sbin/nginx", [LIBC], ["X 7f0000000000-7f0000200000 r-xp - /anon_hugepage (deleted)"], "code without a file"),
        ("/usr/sbin/sshd", [LIBC, "/usr/lib/libpcre2-8.so.0"], ["X 7f0000000000-7f0000010000 rwxp other "], "code without a file"),           # nothing is ordinary in a program that lets people in
        ("/usr/sbin/nginx", [LIBC, "/home/a/libpcre2-8.so.0"], ["X 7f0000000000-7f0000010000 rwxp other "], "code without a file"),
        ("/usr/sbin/nginx", [LIBC], ["X 5500000000-5500010000 rwxp - [heap] part"], "code without a file"),
        ("/usr/sbin/nginx", [LIBC], ["X 5500000000-5500010000 rwxp - [heap]"], "code without a file"),
        ("/usr/bin/python3", [LIBC, "/usr/lib/libffi.so.8", "/memfd:libffi (deleted)"], ["X 7f0000000000-7f0000100000 rwxs - /memfd:libffi (deleted)"], "library from memory"),
        ("/usr/bin/x", [LIBC, "/home/a/y.so (deleted)"], ["gone 3"], "library removed"),
        ("/usr/sbin/sshd", [LIBC, "/memfd:x (deleted)"], [], "library from memory"),
        ("/usr/sbin/sshd", [LIBC, "/dev/shm/x.so"], [], "library from an odd place"),
        ("/usr/sbin/sshd", [LIBC, "/usr/lib/.x/y.so"], [], "library from an odd place"),
        ("/usr/sbin/sshd", [LIBC], ["T 7f0000000000-7f0000100000 {%s} 1" % LIBC, "D 16 5 5 jump"], "changed code"),
        ("/usr/sbin/sshd", ["/usr/lib/libpam.so.0"], ["T 7f0000000000-7f0000100000 {/usr/lib/libpam.so.0} 1", "D 16 1 1 breakpoint"], "breakpoint in code"),
        ("/usr/sbin/sshd", [LIBC], ["T 7f0000000000-7f0000100000 {%s} 1" % LIBC, "D unread"], "changed code"),
        ("/opt/old/tool", [LIBC], ["X 400000-500000 rwxp - /opt/old/tool"], "code that can be written")])
    def test_what_stands_out(self, tmp_path, exe, files, lines, kind):
        leads, h = self.read(tmp_path, exe, files, lines)
        assert [i["kind"] for i in leads if i["kind"] == kind or not any("/tmp/" in x for x in files)] == [kind] and leads[0]["needs"] and leads[0]["caveat"] and leads[0]["evidence"] and "{file}" not in leads[0]["statement"]
        assert leads[0]["ts"].startswith("2026-05-02") and leads[0]["technique"] == ""

    @pytest.mark.parametrize("exe, files, lines, fact", [
        ("/usr/lib/jvm/bin/java", ["/usr/lib/jvm/lib/server/libjvm.so"], [JIT], "Java: java (10)"),
        ("/usr/bin/node", [LIBC], [JIT], "Node.js: node (10)"),
        ("/usr/share/dotnet/dotnet", ["/usr/share/dotnet/shared/libcoreclr.so", "/memfd:doublemapper (deleted)"], [JIT], ".NET: dotnet (10)"),
        ("/usr/bin/grep", ["/usr/lib/libpcre2-8.so.0.11.2"], ["X 7f0000000000-7f0000010000 rwxp other "], "library for search patterns"),
        ("/usr/bin/python3.12", ["/usr/lib/libffi.so.8.1.4", "/memfd:libffi (deleted)"], [], "in 1 process(es)"),
        ("/usr/sbin/nginx (deleted)", [LIBC + " (deleted)"], [], "was replaced or removed"),                          # an update without a restart
        ("/usr/sbin/sshd", [LIBC], ["T 7f0000000000-7f0000100000 {%s} 1" % LIBC, "D same"], "the same as their file again"),
        ("/opt/old/tool", [LIBC], ["X 7ffd00000000-7ffd00021000 rwxp - [stack]"], "without the mark that forbids it: tool (10)")])
    def test_the_everyday_twin_is_a_fact(self, tmp_path, exe, files, lines, fact):
        leads, h = self.read(tmp_path, exe, files, lines)
        assert not leads and fact in " ".join(h["live"]["facts"])

    def test_many_processes_of_one_program_are_one_lead(self, tmp_path):
        procs = "\n".join(process(n, "/usr/sbin/nginx", "nginx: worker", name="nginx") for n in range(10, 50))
        h = host(tmp_path, ("live:processes", "read", "", procs), section(*((n, ["/usr/sbin/nginx"], [f"X 7f00000{n}000-7f00000{n}f00 r-xp other "]) for n in range(10, 50))))
        leads = [i for i in h["leads"] if i["kind"] in KINDS]
        assert len(leads) == 1 and leads[0]["statement"].startswith("40 processes, from /usr/sbin/nginx, stand out in the same way (10, 11,") and "Each, such as nginx (10)" in leads[0]["statement"]

    def test_the_most_telling_process_speaks_for_the_others(self, tmp_path):
        """A harmless twin that was started first must not hide the one that matters."""
        procs = "\n".join(process(n, "/usr/sbin/sshd", name="sshd") for n in (10, 11))
        t = "T 7f0000000000-7f0000100000 {%s} 1" % LIBC
        h = host(tmp_path, ("live:processes", "read", "", procs), section((10, [LIBC], [t, "D 16 1 1 other"]), (11, [LIBC], [t, "D 512 12 12 jump"])))
        said = next(i for i in h["leads"] if i["kind"] in KINDS)
        assert "(10, 11). They differ. The one with the most, sshd (11)" in said["statement"] and "12 byte(s) differ, a jump" in said["evidence"][0]

    @pytest.mark.parametrize("why, says", [("late", "The time for the memory checks ran out before the details were read of: sshd (10)"), ("limit", "Only the first of many changed places were read of: sshd (10)"), ("unread", "could not be held against its file in: sshd (10)")])
    def test_what_was_left_out_is_named(self, tmp_path, why, says):
        leads, h = self.read(tmp_path, "/usr/sbin/sshd", [LIBC], ["T 7f0000000000-7f0000100000 {%s} 3" % LIBC, f"D {why}"])
        assert [i["kind"] for i in leads] == ["changed code"] and "3 page(s)" in leads[0]["statement"] and any(says in n for n in h["notes"])

    def test_dotnet_and_its_own_files(self, tmp_path):
        core, t = "/usr/share/dotnet/shared/libcoreclr.so", "T 7f0000000000-7f0000100000 {%s} 1"
        leads, h = self.read(tmp_path, "/usr/share/dotnet/dotnet", [core, "/usr/share/app/a.dll", LIBC], [t % "/usr/share/app/a.dll", "D 16 4 4 other", t % LIBC, "D 16 5 5 jump"])
        assert [i["kind"] for i in leads] == ["changed code"] and LIBC in leads[0]["statement"] and any(".NET changes its own" in f for f in h["live"]["facts"])

    def test_its_own_program_is_gone_from_memory(self, tmp_path):
        h = host(tmp_path, ("live:processes", "read", "", process(10, "/usr/bin/sleep")), section((10, [LIBC], [JIT])))
        assert "its own program file is not mapped as code any more" in next(i for i in h["leads"] if i["kind"] in KINDS)["statement"]

    def test_the_collector_itself_and_a_number_given_out_again(self, tmp_path):
        """What the collector started is left out, by its own number or its parent's. A process number alone never ties two lists together."""
        body = section((900, [LIBC], [JIT]), (10, [LIBC], [JIT]))[3].replace(f"P 10 1 {NOW}", "P 10 1 777") + f"\nP 905 900 {NOW} 0\n{JIT}"
        h = host(tmp_path, ("live:processes", "read", "", process(10, "/usr/lib/jvm/bin/java", name="java") + "\n" + process(900, "/usr/bin/dash")), ("live:memory", "read", "", body))
        said = [i["statement"] for i in h["leads"] if i["kind"] in KINDS]
        assert len(said) == 1 and "a program that started during the collection (10)" in said[0] and "java" not in said[0]

    @pytest.mark.parametrize("sections, says", [
        ((), "not asked for"), ((("live:memory", "skipped", "it was not asked for", ""),), "not asked for"),
        ((("live:memory", "absent", "this host has no program called timeout", ""),), "did not run: this host has no program called timeout"),
        ((section(end="refused 3\nwhole"),), "3 process(es) did not show their memory"), ((section((10, [], ["T 7f0000000000-7f0000001000 0 1", "D late"])),), "line(s) of the memory checks"),
        ((section(end=""),), "did not get through everything"), ((section(end="refused 0\nmore 12\nwhole"),), "12 more piece(s)"),
        ((section(end="refused 0\nwhole\nX zz rwxp other \nT 1-2\n???"),), "3 line(s) of the memory checks could not be read"), ((section(asked="maps"),), "memory of programs was not read")])
    def test_what_was_not_looked_at_is_said(self, tmp_path, sections, says):
        h = host(tmp_path, ("live:processes", "read", "", process(10, "/usr/bin/bash")), *sections)
        assert any(says in n for n in h["notes"]) and not any(i["kind"] in KINDS for i in h["leads"])

    def test_a_crafted_name_shows_no_secret_and_moves_no_cursor(self, tmp_path):
        leads, _ = self.read(tmp_path, "/usr/bin/x", ["/tmp/p4ssw0rd=hunter2 \x1b[2J/x.so", "/memfd:\x1b[31mred (deleted)"], [])
        assert len(leads) == 2 and not any("\x1b" in str(i) or "hunter2" in str(i) for i in leads)


KINDS = {"program loaded by hand", "code without a file", "code that can be written", "library from memory", "library removed", "hidden behind an ended thread", "library from an odd place", "breakpoint in code", "changed code"}
assert HOST and linuxmem.LIMITS
