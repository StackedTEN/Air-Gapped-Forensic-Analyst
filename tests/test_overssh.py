"""A Linux host over SSH with the workstation's own ssh (plan, v3.4 item 2). Where sshd is installed, a real one runs for these tests: for this account, on the loopback address, with keys made here."""

import getpass
import io
import os
import re
import shutil
import socket
import subprocess
import sys
import time

import pytest
from typer.testing import CliRunner

from afa import linux, overssh
from afa.cli import app

SSHD = shutil.which("sshd", path=os.environ.get("PATH", "") + ":/usr/sbin")
real = pytest.mark.skipif(not sys.platform.startswith("linux") or not SSHD or not shutil.which("ssh"), reason="needs a Linux machine with sshd")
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
        for part in ("StrictHostKeyChecking=ask", "UserKnownHostsFile=~/.ssh/known_hosts", "ClearAllForwardings=yes", "ForwardAgent=no", "PermitLocalCommand=no", "ControlPath=none"):
            assert part in line
        code = overssh.Path(overssh.__file__).read_text(encoding="utf-8")
        assert not re.search(r"StrictHostKeyChecking=(?:no|off|accept-new)|sshpass|SSH_ASKPASS|getpass|systemctl", code)

    def test_no_password_can_be_given(self):
        said = CliRunner().invoke(app, ["collect-linux", "--help"]).output.lower()
        assert "--password" not in said and "passwords here in the terminal" in re.sub(r"[\s│]+", " ", said)

    def test_it_fits_a_windows_command_line(self):
        assert sum(map(len, overssh.command("admin@" + "a" * 200, 3650))) < 30_000

    def test_wrong_numbers_and_files(self, tmp_path):
        for given in ({"days": 0}, {"port": 70000}, {"identity": str(tmp_path / "none")}):
            with pytest.raises(overssh.Refused):
                overssh.command("web-01", **given)


class TestWhatComesBack:
    def test_the_words_before_it_are_shown_and_not_kept(self):
        out, said = io.BytesIO(), []
        whole, digest = overssh.take(Pieces(b"Warning: AFA-LIN\x1b[2J\x07sudo asks: \r\n" + WHOLE), out, said.append)
        assert whole and out.getvalue() == WHOLE and "".join(said) == "Warning: AFA-LIN[2Jsudo asks: \r\n" and len(digest) == 64

    def test_a_question_is_shown_at_once(self):
        class Waits:
            left = [b"sudo asks for the password: ", WHOLE]

            def read1(self, n):
                return self.left.pop(0) if self.left else b""
        said = []
        overssh.take(Waits(), io.BytesIO(), said.append)
        assert said[0] == "sudo asks for the password: "

    def test_a_connection_that_breaks_off(self):
        assert not overssh.take(Pieces(WHOLE[:-6]), io.BytesIO(), str)[0]
        with pytest.raises(overssh.Refused):
            overssh.take(Pieces(b"Permission denied"), io.BytesIO(), str)

    def test_a_host_that_never_stops(self, monkeypatch):
        monkeypatch.setattr(overssh, "MOST", 20)
        with pytest.raises(overssh.Refused):
            overssh.take(Pieces(WHOLE), io.BytesIO(), str)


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
        assert got["whole"] and got["file"] == str(tmp_path / "me.afa") and (tmp_path / "me.afa").stat().st_mode & 0o77 == 0
        h, = linux.load(got["file"])
        assert not any("cut off" in n or "no form that is read" in n for n in h["notes"]) and h["live"]["processes"] > 1
        passwd, = [f for f in h["files"] if f["name"] == "/etc/passwd"]
        import hashlib
        assert passwd["sha256"] == hashlib.sha256(open("/etc/passwd", "rb").read()).hexdigest().upper()      # the terminal in between changed nothing
        with pytest.raises(overssh.Refused):            # and nothing is written over
            overssh.collect("web-01", tmp_path / "me.afa")

    @pytest.mark.parametrize("key", ["other", None])
    def test_a_changed_or_unknown_key_ends_it(self, server, tmp_path, key):
        """Without a person at a terminal, an unknown key is a no as well."""
        d, port = server
        extra = self.known(d, port, key) if key else ["-o", f"UserKnownHostsFile={d}/nobody"]
        code = f"import sys; from afa.overssh import *\ntry: collect({getpass.getuser() + '@127.0.0.1'!r}, {str(tmp_path / 'x.afa')!r}, 1, {port}, {str(d / 'me')!r}, False, extra={extra!r})\nexcept Refused as e: print('REFUSED', e)"
        done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60, start_new_session=True, stdin=subprocess.DEVNULL, cwd=overssh.Path(overssh.__file__).parent.parent)
        assert "REFUSED nothing was collected" in done.stdout and not list(tmp_path.iterdir()), done
