"""Capturing a Linux host's memory with a tool that the operator brings (plan, v3.4 item 7). The tool here is a harmless stand-in that writes a file of zeros."""

import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from test_linux_collector import host, without_quoted
from test_linux_memory import ROOT, SHELLS

from afa import linux, linuxhost

SCRIPT = Path(__file__).resolve().parent.parent / "collector" / "afa-capture-linux.sh"
CODE = SCRIPT.read_text(encoding="utf-8")
as_root = pytest.mark.skipif(ROOT is None, reason="needs root on a Linux machine")


class TestTheScript:
    def test_it_brings_no_tool_and_loads_nothing(self):
        body = without_quoted("\n".join(re.sub(r"\s#\s.*", "", x) for x in CODE.splitlines() if not x.lstrip().startswith("#")))
        for word in ("curl", "wget", "insmod", "modprobe", "kexec", "mokutil", "setenforce", "sysctl", "rm", "mv", "cp", "chmod", "mount", "dd", "ssh", "eval"):
            assert not re.search(rf"(?:^|[|;&(]|\$\(|\bthen|\bdo|\belse)\s*{word}\s", body, re.M), word
        assert "> /sys" not in body and "> /proc" not in body and body.count("/proc/self/fd/5") == 3          # hashed, started and hashed again: the same open file

    @pytest.mark.parametrize("shell", SHELLS or [pytest.param("", marks=pytest.mark.skip)])
    def test_every_shell_reads_it(self, shell):
        assert subprocess.run([shell, *(["sh"] if shell == "busybox" else []), "-n", str(SCRIPT)], capture_output=True).returncode == 0


@as_root
class TestOnThisMachine:
    @pytest.fixture
    def tool(self, tmp_path):
        t = tmp_path / "tool"
        t.write_text('#!/bin/sh\necho "|state captured"; printf "E read\\nZ 1\\n"\n[ -e "$0.fails" ] || head -c 100000 /dev/zero > "$1"\nexit ${AFA_CODE:-0}\n')
        t.chmod(0o755)
        return t

    def run(self, shell, tool, image, *more, sha="", **env):
        # a collector of its own beside it, so that not the whole machine is read each time
        folder = tool.parent / "kit"
        folder.mkdir(exist_ok=True)
        shutil.copy(SCRIPT, folder)
        (folder / "afa-collect-linux.sh").write_text('echo "AFA-LINUX 1 1.0.0"\nprintf "S text live:host\\n|days $1\\n|Z 9\\nE read \\nZ 1\\n"\n')
        env = [f"{k}={v}" for k, v in env.items()]
        done = subprocess.run([*ROOT, "env", *env, shell, *(["sh"] if shell == "busybox" else []), str(folder / SCRIPT.name), str(tool), sha or hashlib.sha256(tool.read_bytes()).hexdigest().upper(), str(image), *more], capture_output=True, timeout=120)
        out = tool.parent / "x.afa"
        out.write_bytes(done.stdout)
        return done, out

    @pytest.mark.parametrize("shell", SHELLS)
    def test_an_image_is_taken_named_and_hashed(self, tool, tmp_path, shell):
        done, out = self.run(shell, tool, tmp_path / "web 9.lime", "on-host-disk", "7")
        text = out.read_text()
        assert done.returncode == 0 and text.count("S text live:capture") == 1 and text.endswith("Z 2\n") and "|days 7\n|Z 9\n" in text
        h, = linux.load(out)
        assert not any("cut off" in n or "no form" in n for n in h["notes"])
        said = h["live"]["facts"][0]
        assert said.startswith("Memory was captured before anything else") and "100,000 bytes" in said and hashlib.sha256(b"\0" * 100000).hexdigest() in said and "Whoever collected accepted" in h["live"]["facts"][1]
        assert b"The capture: captured" in done.stderr

    @pytest.mark.parametrize("why, more, change", [("was not given", (), {}), ("not the one that was given", ("on-host-disk",), {"sha": "0" * 64}), ("nothing is written over", ("on-host-disk",), {"there": True}), ("no plain file", ("on-host-disk",), {"link": True})])
    def test_what_is_refused(self, tool, tmp_path, why, more, change):
        image = tmp_path / "a.lime"
        if change.pop("there", False):
            image.write_text("mine")
        if change.pop("link", False):
            (tmp_path / "other").symlink_to(tool)
            change["sha"], tool = hashlib.sha256(tool.read_bytes()).hexdigest(), tmp_path / "other"
        _, out = self.run(SHELLS[0], tool, image, *more, **change)
        h, = linux.load(out)
        assert any(n.startswith("No memory image was captured") and why in n for n in h["notes"]) and not any("Memory was captured" in f for f in h["live"]["facts"])
        assert not image.exists() or image.read_text() == "mine"

    def test_a_folder_in_memory_is_refused(self, tool):
        if not os.path.ismount("/dev/shm"):
            pytest.skip("no /dev/shm")
        _, out = self.run(SHELLS[0], tool, "/dev/shm/afa-check.lime", "on-host-disk")
        assert "lies in memory itself" in out.read_text() and not Path("/dev/shm/afa-check.lime").exists()

    def test_nobody_else_may_read_the_image(self, tool, tmp_path):
        self.run(SHELLS[0], tool, tmp_path / "a.lime", "on-host-disk")
        assert (tmp_path / "a.lime").stat().st_mode & 0o77 == 0

    def test_a_tool_that_was_changed_while_it_ran_is_said(self, tool, tmp_path):
        tool.write_text(f'#!/bin/sh\nhead -c 1000 /dev/zero > "$1"\necho "# more" >> {tool}\n')
        h, = linux.load(self.run(SHELLS[0], tool, tmp_path / "a.lime", "on-host-disk")[1])
        assert any("was changed while it ran" in n for n in h["notes"])

    def test_why_it_could_not_start(self, tool, tmp_path):
        tool.chmod(0o644)
        h, = linux.load(self.run(SHELLS[0], tool, tmp_path / "a.lime", "on-host-disk")[1])
        assert any("noexec" in n and "ended with the code 126" in n and "ermission denied" in n for n in h["notes"])

    @pytest.mark.parametrize("shell", SHELLS)
    def test_a_collector_that_fails_costs_no_record_of_the_image(self, tool, tmp_path, shell, monkeypatch):
        real = Path.write_text
        monkeypatch.setattr(Path, "write_text", lambda p, t, *a, **k: real(p, "exit 3\n" if p.name == "afa-collect-linux.sh" else t, *a, **k))
        done, out = self.run(shell, tool, tmp_path / "a.lime", "on-host-disk")
        monkeypatch.undo()
        h, = linux.load(out)
        assert done.returncode == 1 and b"did not end well (code 3)" in done.stderr and any("Memory was captured" in f for f in h["live"]["facts"]) and any("cut off" in n for n in h["notes"])

    @pytest.mark.parametrize("shell", SHELLS)
    @pytest.mark.parametrize("device, kind, disk, want", [("/dev/sdb1", "ext4", "usb1", "external"), ("/dev/sda1", "ext4", "ata1", "own"), ("/dev/sdb1", "btrfs", "usb1", "own"), ("/dev/mapper/x", "xfs", "virtual", "own"), ("127.0.0.1:/srv", "nfs4", "", "own"), ("nobody-knows.invalid:/srv", "nfs4", "", "own"),
                                                          ("tmpfs", "tmpfs", "", "memory"), ("overlay", "overlay", "", "own")])
    def test_what_kind_of_place(self, shell, device, kind, disk, want):
        """`df` and the list under /sys are stand-ins. The folder's path holds a space, as desktops make it."""
        made = CODE[CODE.index("kind_of() {"):CODE.index("\ncapture() {")].replace("/proc/mounts", '"$T/mounts"').replace("/proc/swaps", "/dev/null")
        code = f'''T=$(mktemp -d); printf '%s\\n' '{device} /media/me/My\\040Disk {kind} rw 0 0' '/dev/sda1 / ext4 rw 0 0' > "$T/mounts"
df() {{ printf 'x\\n%s 16000 8000 8000 1%% /media/me/My Disk\\n' '{device}'; }}
{made}
disk_of() {{ case "$1" in /dev/sda1) echo /sys/devices/ata1/block/sda ;; *) echo "/sys/devices/{disk}/1-1/block/sdb" ;; esac; }}
kind_of "/media/me/My Disk"; rm -r "$T"'''
        assert subprocess.run([shell, *(["sh"] if shell == "busybox" else []), "-c", code], capture_output=True, text=True).stdout.strip() == want

    @pytest.mark.parametrize("path", ["/media/plain", "/media/me/My Passport", "/media/50% off/x"])
    def test_the_room_is_read_right(self, path):
        line = next(x for x in CODE.splitlines() if "room=$(df" in x)
        code = f"df() {{ printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\\n/dev/sdb1 16000 8001 7999 50%% %s\\n' '{path.replace('%', '%%')}'; }}; {line.strip()}; echo \"$room\""
        assert subprocess.run([SHELLS[0], "-c", code], capture_output=True, text=True).stdout.strip() == "7999"

    def test_a_tool_that_fails_is_said(self, tool, tmp_path):
        _, out = self.run(SHELLS[0], tool, tmp_path / "a.lime", "on-host-disk", AFA_CODE="3")
        assert any("most likely not whole" in n and "code 3" in n for n in linux.load(out)[0]["notes"])
        Path(str(tool) + ".fails").touch()
        assert "state captured" not in re.findall(r"^\|(state .*)$", out.read_text(), re.M)

    @pytest.mark.parametrize("given", [[], ["a"], ["a", "b", "c"], ["a", "0" * 64, "c", "yes"]])
    def test_wrong_words(self, given):
        assert subprocess.run([SHELLS[0], str(SCRIPT), *given], capture_output=True).returncode == 2


class TestTheReader:
    def test_a_module_that_stayed_and_a_locked_kernel(self, tmp_path):
        h = host(tmp_path, ("live:capture", "read", "", "tool /mnt/t\nimage /mnt/a\nlockdown none [integrity] confidentiality\nstate captured\nsize 5\nmodule_left lime\nexit_code 0"))
        assert any("New kernel modules after the capture: lime" in f for f in h["live"]["facts"]) and any("locked down" in n for n in h["notes"]) and any("whole is not known" in n for n in h["notes"])

    def test_a_host_without_a_capture_says_nothing_of_it(self, tmp_path):
        h = host(tmp_path)
        assert not any("aptur" in x for x in h["notes"] + h["live"]["facts"])
        assert linuxhost.capture("", str, lambda v, most=300: v[:most]) == ([], [])


assert sys
