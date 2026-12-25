"""A Linux host over SSH with the workstation's own ssh (plan, v3.4 item 2). Where sshd is installed, a real one runs for these tests: for this account, on the loopback address, with keys made here."""

import getpass
import io
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from afa import esxi, esxilive, linux, overssh
from afa.cli import app

sys.path.insert(0, str(Path(__file__).parent / "lab"))

SSHD = shutil.which("sshd", path=os.environ.get("PATH", "") + ":/usr/sbin")
real = pytest.mark.skipif(not sys.platform.startswith("linux") or not SSHD or not shutil.which("ssh"), reason="needs a Linux machine with sshd")
MARK = "AFA-0123456789abcdef"
WHOLE = b"AFA-LINUX 1 1.0.0\r\nS text live:end\r\nE read \r\nZ 1\r\n"


class Pieces(io.BytesIO):
    """A connection that brings a few bytes at a time."""

    def read1(self, n=-1):
        return super().read(3)


class TestTheCommand:
    @pytest.mark.parametrize("host", ["-oProxyCommand=id", "a b", "web-01;id", "web-01\n", "", "admin@-x", "$(id)", "a@b@c", "web/01", "--"])
    def test_a_name_never_becomes_an_option_or_a_command(self, host):
        with pytest.raises(overssh.Refused):
            overssh.command(host)

    def test_names_that_are_fine(self):
        for host in ("web-01", "admin@web-01.example.test", "root@192.0.2.7", "ops@2001:db8::7"):
            line = overssh.command(host)
            assert line[-2] == host and line[-3] == "--"

    def test_the_host_key_is_always_checked_and_nothing_is_forwarded(self):
        line = " ".join(overssh.command("web-01")[:-1])
        for part in ("StrictHostKeyChecking=ask", "UserKnownHostsFile=~/.ssh/known_hosts", "ClearAllForwardings=yes", "ForwardAgent=no", "PermitLocalCommand=no", "ControlPath=none", "GSSAPIDelegateCredentials=no", "RemoteCommand=none", "BatchMode=no"):
            assert part in line
        code = overssh.Path(overssh.__file__).read_text(encoding="utf-8")
        assert not re.search(r"StrictHostKeyChecking=(?:no|off|accept-new)|sshpass|SSH_ASKPASS|getpass|systemctl", code)

    @real
    def test_options_that_an_older_ssh_does_not_know(self, tmp_path):
        assert "KnownHostsCommand=none" in overssh.newer(shutil.which("ssh"))
        old = tmp_path / "ssh"
        old.write_text("#!/bin/sh\ncase \"$*\" in *SessionType*|*StdinNull*) exit 255 ;; esac\n")
        old.chmod(0o755)
        assert overssh.newer(str(old)) == ["-o", "KnownHostsCommand=none", "-o", "ForkAfterAuthentication=no"]
        old.write_text("#!/bin/sh\nexit 255\n")               # it cannot be asked: all of them, so that nothing is left open in silence
        assert len(overssh.newer(str(old))) == 8

    def test_no_password_can_be_given(self):
        said = CliRunner().invoke(app, ["collect-linux", "--help"]).output.lower()
        assert "--password" not in said and "passwords here in the terminal" in re.sub(r"[\s│]+", " ", said)

    def test_it_fits_a_windows_command_line(self, monkeypatch):
        monkeypatch.setattr(overssh.sys, "platform", "win32")
        assert sum(map(len, overssh.command("admin@" + "a" * 200, 3650))) < 30_000

    def test_wrong_numbers_and_files(self, tmp_path):
        for given in ({"days": 0}, {"port": 70000}, {"identity": str(tmp_path / "none")}):
            with pytest.raises(overssh.Refused):
                overssh.command("web-01", **given)


class TestWhatComesBack:
    def test_the_words_before_it_are_shown_and_not_kept(self):
        out, said = io.BytesIO(), []
        digest = overssh.take(Pieces(b"AFA-LINUX 1 x\r\nS text file:/etc/hostname\r\nWarning: AFA-0\x1b[2J\x07sudo asks: \n\n" + MARK.encode() + b"\n" + WHOLE), out, said.append, MARK)
        assert out.getvalue() == WHOLE and "".join(said).endswith("Warning: AFA-0[2Jsudo asks: \r\n") and len(digest) == 64

    def test_a_mac_says_so_at_once(self):
        with pytest.raises(overssh.OtherSystem) as e:
            overssh.take(Pieces(b"hello\r\nAFA: this is a Mac. " + MARK.encode() + b"-macos\r\n"), io.BytesIO(), lambda t: None, MARK)
        assert e.value.system == "macos"
        for said in (b"AFA: this is a Mac. AFA-ffff-macos\r\n", b"macos\r\n", MARK.encode() + b"-esxi\r\n"):            # words that anybody could have put there
            with pytest.raises(overssh.Refused) as e:
                overssh.take(Pieces(said), io.BytesIO(), lambda t: None, MARK)
            assert not isinstance(e.value, overssh.OtherSystem)

    def test_a_question_is_shown_at_once(self):
        class Waits:
            left = [b"sudo asks for the password: ", b"\n" + MARK.encode() + b"\n" + WHOLE]

            def read1(self, n):
                return self.left.pop(0) if self.left else b""
        said = []
        overssh.take(Waits(), io.BytesIO(), said.append, MARK)
        assert said[0] == "sudo asks for the password: "

    def test_a_connection_that_never_begins(self):
        with pytest.raises(overssh.Refused):
            overssh.take(Pieces(b"Permission denied"), io.BytesIO(), str, MARK)

    def test_a_host_that_never_stops(self, monkeypatch):
        monkeypatch.setattr(overssh, "MOST", 20)
        with pytest.raises(overssh.Refused, match="more than"):
            overssh.take(Pieces(b"\n" + MARK.encode() + b"\n" + WHOLE), io.BytesIO(), str, MARK)
        monkeypatch.setattr(overssh, "BEFORE", 1000)
        with pytest.raises(overssh.Refused, match="never starts"):
            overssh.take(Pieces(b"la " * 1000), io.BytesIO(), str, MARK)

    def test_nothing_is_written_over(self, tmp_path):
        (tmp_path / "a").write_text("new")
        (tmp_path / "b.afa").write_text("old")
        with pytest.raises(overssh.Refused):
            overssh._keep(tmp_path / "a", tmp_path / "b.afa")
        assert (tmp_path / "b.afa").read_text() == "old" and (tmp_path / "a").exists()


@real
class TestARealServer:
    @pytest.fixture(scope="class")
    def server(self, tmp_path_factory):
        d = tmp_path_factory.mktemp("ssh")
        for k in ("host", "me", "other"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / k)], check=True)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        (d / "config").write_text(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host\nPidFile {d}/pid\nAuthorizedKeysFile {d}/me.pub\nStrictModes no\nUsePAM no\nPasswordAuthentication no\n")
        if os.getuid() == 0:
            os.makedirs("/run/sshd", exist_ok=True)
        p = subprocess.Popen([SSHD, "-D", "-e", "-f", str(d / "config")], stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        yield d, port
        p.terminate()
        p.wait()

    def known(self, d, port, key):
        f = d / f"known-{key}"
        f.write_text(f"[127.0.0.1]:{port} {(d / f'{key}.pub').read_text()}")
        return ["-o", f"UserKnownHostsFile={f}"]

    def test_it_brings_the_whole_host(self, server, tmp_path):
        d, port = server
        got = overssh.collect(f"{getpass.getuser()}@127.0.0.1", tmp_path / "me.afa", 1, port, str(d / "me"), sudo=False, say=str, extra=self.known(d, port, "host"))
        assert not got["trouble"] and got["file"] == str(tmp_path / "me.afa") and (tmp_path / "me.afa").stat().st_mode & 0o77 == 0
        h, = linux.load(got["file"])
        assert not any("cut off" in n or "no form that is read" in n for n in h["notes"]) and h["live"]["processes"] > 1
        assert h["clock"]["measured"] and abs(h["clock"]["offset"]) <= 2             # it is the same machine
        passwd, = [f for f in h["files"] if f["name"] == "/etc/passwd"]
        import hashlib
        assert passwd["sha256"] == hashlib.sha256(open("/etc/passwd", "rb").read()).hexdigest().upper()      # the terminal in between changed nothing
        with pytest.raises(overssh.Refused):            # and nothing is written over
            overssh.collect("web-01", tmp_path / "me.afa")

    def test_a_linux_host_in_the_field_for_macs_says_so(self, server, tmp_path):
        d, port = server
        said = []
        with pytest.raises(overssh.OtherSystem, match="use collect-linux") as e:
            overssh.collect(f"{getpass.getuser()}@127.0.0.1", tmp_path / "x.afa", 1, port, str(d / "me"), sudo=False, say=said.append, extra=self.known(d, port, "host"), system="macos")
        assert e.value.system == "linux" and "no Mac but a Linux host" in "".join(said) and not list(tmp_path.iterdir())

    @pytest.mark.skipif(not shutil.which("busybox"), reason="needs BusyBox")
    def test_it_brings_an_esxi_host(self, server, tmp_path):
        """A stand-in for ESXi behind a real connection. Its log archive holds every byte value, and nothing on the way may change one."""
        import esxi_host
        d, port = server
        folder, script = esxi_host.build(tmp_path / "host")
        odd = bytes(range(256)) * 400 + b"\r\n\n\r~.\n"
        (folder / "scratch/log/vobd.0.log").write_bytes(odd)
        got = overssh.collect(f"{getpass.getuser()}@127.0.0.1", tmp_path / "esx.afa", 1, port, str(d / "me"), say=str, extra=self.known(d, port, "host"), system="esxi", script=script)
        assert not got["trouble"]
        with tarfile.open(fileobj=io.BufferedReader(esxilive.Part(got["file"])), mode="r|") as t:
            assert next(t.extractfile(m).read() for m in t if m.name.endswith("vobd.0.log")) == odd
        h, = esxi.load(got["file"])
        assert h["host"] == "esx-07.corp.example" and len(h["findings"]) == 2
        with pytest.raises(overssh.Refused):            # and nothing is written over
            overssh.collect("root@esx-07", tmp_path / "esx.afa", system="esxi")

    def test_what_is_typed_meanwhile_is_not_in_the_file(self, server, tmp_path):
        """An operator who expects sudo to ask types the password although nobody asked."""
        import pty
        import select
        d, port = server
        code = f"from afa.overssh import *\nprint(collect({getpass.getuser() + '@127.0.0.1'!r}, {str(tmp_path / 't.afa')!r}, 1, {port}, {str(d / 'me')!r}, False, extra={self.known(d, port, 'host')!r}))"
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(overssh.Path(overssh.__file__).parent.parent)
            os.execv(sys.executable, [sys.executable, "-c", code])
        seen, end = b"", time.time() + 100
        while time.time() < end:
            if select.select([fd], [], [], 0.2)[0]:
                try:
                    seen += os.read(fd, 65536)
                except OSError:
                    break
            elif b"without root" in seen or (tmp_path / "t-not-finished.afa").exists():
                try:
                    os.write(fd, b"MyS3cretPw\r")
                except OSError:
                    break
        os.waitpid(pid, 0)
        assert b"'trouble': []" in seen, seen
        kept = [x for x in (tmp_path / "t.afa").read_bytes().split(b"\n") if not x.startswith(b"|cmd ")]         # another program's command line can be this very test
        assert not any(b"S3cret" in x for x in kept)

    def test_settings_of_the_workstation_do_not_weaken_it(self, server, tmp_path):
        """A setting that would accept every host key, ones that would break the run, and one that only another ssh knows."""
        d, port = server
        (d / "mine").write_text("IgnoreUnknown UseKeychain\nUseKeychain yes\nKnownHostsCommand /bin/echo %H %t %K\nStrictHostKeyChecking no\nRemoteCommand id\nSessionType none\nBatchMode yes\nLogLevel ERROR\n")
        for key, fine in (("host", True), ("other", False)):
            extra = ["-F", str(d / "mine"), *self.known(d, port, key)]
            if fine:
                assert not overssh.collect(f"{getpass.getuser()}@127.0.0.1", tmp_path / "s.afa", 1, port, str(d / "me"), sudo=False, say=str, extra=extra)["trouble"]
            else:
                with pytest.raises(overssh.Refused):
                    overssh.collect(f"{getpass.getuser()}@127.0.0.1", tmp_path / "o.afa", 1, port, str(d / "me"), sudo=False, say=str, extra=extra)

    @pytest.mark.parametrize("key", ["other", None])
    def test_a_changed_or_unknown_key_ends_it(self, server, tmp_path, key):
        """Without a person at a terminal, an unknown key is a no as well."""
        d, port = server
        extra = self.known(d, port, key) if key else ["-o", f"UserKnownHostsFile={d}/nobody"]
        code = f"import sys; from afa.overssh import *\ntry: collect({getpass.getuser() + '@127.0.0.1'!r}, {str(tmp_path / 'x.afa')!r}, 1, {port}, {str(d / 'me')!r}, False, extra={extra!r})\nexcept Refused as e: print('REFUSED', e)"
        done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60, start_new_session=True, stdin=subprocess.DEVNULL, cwd=overssh.Path(overssh.__file__).parent.parent)
        assert "REFUSED nothing was collected" in done.stdout and not list(tmp_path.iterdir()), done
