"""AFA's own collection from vCenter Server (plan, v3.5): what it may send, whose certificate it takes, and what it never writes down.

The server here is made up and answers in the form of vCenter's reference. Where `vcsim` (govmomi's simulator, Apache-2.0) is on the
path, the same collection runs against that too. No real vCenter Server was ever collected.
"""

from __future__ import annotations

import json
import re
import shutil
import ssl
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from afa import serverruns, vcapi, vcenter
from afa.investigating import Investigations, asked
from afa.vcapi import Refused

pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl makes the certificate of the made-up server")
SECRET, TYPED = "p<&\"w-reader", "Summer2026-typed-in-the-wrong-field"
AHEAD = 3600
WANT = {"kind": "servers", "linux": "", "esxi": "", "exclude": "", "nothing_excluded": True, "by": "A"}


@pytest.fixture(autouse=True)
def own_memory(tmp_path, monkeypatch):
    monkeypatch.setenv("AFA_STATE_DIR", str(tmp_path / "state"))


def stamp(minutes: int) -> str:
    """A time of the server, whose clock is an hour ahead."""
    return (datetime.now(timezone.utc) + timedelta(seconds=AHEAD, minutes=-minutes)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def event(key: int, kind: str, user: str, text: str, minutes: int, vm: str = "", more: str = "") -> str:
    return (f'<{{tag}} xsi:type="{kind}"><key>{key}</key><chainId>{key}</chainId><createdTime>{{at:{minutes}}}</createdTime><userName>{user}</userName>'
            + (f"<vm><name>{vm}</name><vm type=\"VirtualMachine\">vm-1</vm></vm>" if vm else "") + f"<fullFormattedMessage>{text}</fullFormattedMessage>{more}</{{tag}}>")


NEWEST = [event(9, "UserLoginSessionEvent", "CORP\\\\ops", "User CORP\\\\ops@192.0.2.9 logged in", 50, more="<ipAddress>192.0.2.9</ipAddress><userAgent>VMware</userAgent>"),
          event(8, "BadUsernameSessionEvent", TYPED, f"Cannot login {TYPED}@192.0.2.9", 55, more="<ipAddress>192.0.2.9</ipAddress>")]
OLDER = [event(n, "VmPoweredOffEvent", "CORP\\\\ops", f"srv-{n} is powered off", 60 + n, f"srv-{n}") for n in range(7, 1, -1)]


class Made:
    """A server in vCenter's form. `change` replaces answers by name; every call is kept."""

    def __init__(self, folder: Path, name: str = "vc", over: bool = False):
        self.cert, self.key = folder / f"{name}.pem", folder / f"{name}.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(self.key), "-out", str(self.cert), "-days", "2", "-subj", "/CN=vc-01.corp.example"], check=True, capture_output=True)
        if over:                    # one whose time is over
            how = ["openssl", "x509", "-in", str(self.cert), "-signkey", str(self.key), "-out", str(self.cert) + ".old"]
            if subprocess.run([*how, "-days", "-1"], capture_output=True).returncode:              # newer versions refuse that and take dates
                subprocess.run([*how, "-not_before", "20240101000000Z", "-not_after", "20240201000000Z"], check=True, capture_output=True)
            self.cert = Path(str(self.cert) + ".old")
        self.calls, self.change, self.older, self.raw = [], {}, [OLDER, []], {}
        me = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                text = self.rfile.read(int(self.headers["Content-Length"])).decode()
                call = re.search(r"<soapenv:Body><(\w+)", text)[1]
                me.calls.append((call, text, self.path, self.headers.get("Cookie") or ""))
                if call in me.raw:                          # an answer that is not in order
                    self.close_connection = True
                    return me.raw[call](self.wfile)
                body = re.sub(r"\{at:(\d+)\}", lambda m: stamp(int(m[1])), me.answer(call, text))             # the time of the answer, not of the import
                data = ('<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>'
                        + (body if "Fault" in body[:20] else f'<{call}Response xmlns="urn:vim25">{body}</{call}Response>') + "</soapenv:Body></soapenv:Envelope>").encode()
                self.send_response(200)
                if call == "Login":
                    self.send_header("Set-Cookie", 'vmware_soap_session="s3ss10n"; Path=/; HttpOnly; Secure;')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass
        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.srv.handle_error = lambda *a: None
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(self.cert, self.key)
        self.srv.socket = c.wrap_socket(self.srv.socket, server_side=True)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    @staticmethod
    def fault(kind: str, text: str) -> str:
        return f'<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>{text}</faultstring><detail><{kind}Fault xmlns="urn:vim25" xsi:type="{kind}"/></detail></soapenv:Fault>'

    def answer(self, call: str, text: str) -> str:
        if call in self.change:
            return self.change[call]
        if call == "RetrieveServiceContent":
            return ('<returnval><rootFolder type="Folder">group-d1</rootFolder><propertyCollector type="PropertyCollector">pc</propertyCollector><viewManager type="ViewManager">vm</viewManager><about><name>VMware vCenter Server</name>'
                    '<fullName>VMware vCenter Server 8.0.3 build-1</fullName><version>8.0.3</version><build>1</build><apiType>VirtualCenter</apiType></about><sessionManager type="SessionManager">sm</sessionManager>'
                    '<authorizationManager type="AuthorizationManager">am</authorizationManager><eventManager type="EventManager">em</eventManager></returnval>')
        if call == "Login":
            return "<returnval><key>s3ss10n-key</key></returnval>" if "<password>p&lt;&amp;\"w-reader</password>" in text else self.fault("InvalidLogin", "Cannot complete login due to an incorrect user name or password.")
        if call == "CurrentTime":
            return f"<returnval>{stamp(0)}</returnval>"
        if call == "CreateCollectorForEvents":
            return '<returnval type="EventHistoryCollector">session[1]ec</returnval>'
        if call == "ReadPreviousEvents":
            return "".join(e.replace("{tag}", "returnval") for e in (self.older.pop(0) if self.older else []))
        if call == "CreateContainerView":
            return '<returnval type="ContainerView">view-1</returnval>'
        if call == "RetrieveAllPermissions":
            return "".join(f"<returnval><entity type=\"Folder\">group-d1</entity><principal>{p}</principal><group>{g}</group><roleId>{r}</roleId><propagate>true</propagate></returnval>" for p, g, r in (("VSPHERE.LOCAL\\\\Administrators", "true", -1), ("CORP\\\\ops", "false", -1), ("CORP\\\\reader", "false", -2)))
        if call in ("RetrievePropertiesEx", "ContinueRetrievePropertiesEx"):
            prop = lambda n, v: f"<propSet><name>{n}</name><val>{v}</val></propSet>"            # noqa: E731
            if "latestPage" in text:
                return f'<returnval><objects><obj type="EventHistoryCollector">x</obj><propSet><name>latestPage</name><val xsi:type="ArrayOfEvent">{"".join(e.replace("{tag}", "Event") for e in NEWEST)}</val></propSet></objects></returnval>'
            if "roleList" in text:
                return '<returnval><objects><obj type="AuthorizationManager">am</obj><propSet><name>roleList</name><val xsi:type="ArrayOfAuthorizationRole"><AuthorizationRole><roleId>-1</roleId><name>Admin</name><info><label>Administrator</label></info></AuthorizationRole></val></propSet></objects></returnval>'
            if "<type>HostSystem</type>" in text:
                return f'<returnval><objects><obj type="HostSystem">host-1</obj>{prop("name", "esx-01")}{prop("runtime.connectionState", "connected")}{prop("runtime.bootTime", stamp(600))}</objects></returnval>'
            if call == "RetrievePropertiesEx":
                return f'<returnval><token>1</token><objects><obj type="VirtualMachine">vm-1</obj>{prop("name", "srv-2")}{prop("runtime.powerState", "poweredOff")}</objects></returnval>'
            return f'<returnval><objects><obj type="VirtualMachine">vm-2</obj>{prop("name", "srv-3")}{prop("runtime.powerState", "poweredOn")}</objects></returnval>'
        return ""


@pytest.fixture
def made(tmp_path):
    m = Made(tmp_path)
    yield m
    m.srv.shutdown()
    m.srv.server_close()


def go(m: Made, tmp_path, name="vc-01/vc-01.json", answer="yes", secret=SECRET, **more):
    said, out = [], tmp_path / name
    got = vcapi.collect(f"reader@vsphere.local@127.0.0.1:{m.port}", out, ask=lambda q: said.append(q) or answer, secret=lambda q: secret, say=said.append, **more)
    return got, json.loads(out.read_text(encoding="utf-8")), "".join(said)


class TestWhatItSends:
    def test_a_whole_collection(self, made, tmp_path):
        got, d, said = go(made, tmp_path)
        sent = [c[0] for c in made.calls]
        assert "</time><disableFullMessage>false</disableFullMessage>" in next(c[1] for c in made.calls if c[0] == "CreateCollectorForEvents")       # else vCenter leaves the texts away
        assert set(sent) == set(vcapi.CALLS) and sent[-1] == "Logout" and got["trouble"] == [] and all(c[2] == "/sdk" for c in made.calls)
        assert [e["Key"] for e in d["value"]] == ["9", "8", "7", "6", "5", "4", "3", "2"] and [m["name"] for m in d["machines"]] == ["srv-2", "srv-3"] and d["hosts"][0]["name"] == "esx-01"
        assert abs(d["clock"]["offset"] - AHEAD) <= 2 and d["permissions"][0]["role"] == "Administrator" and d["permissions"][2]["role"] == "-2"
        assert all('s3ss10n' in c[3] for c in made.calls[2:])                                  # the session goes back to the server, and nowhere else

    def test_no_secret_is_written_down(self, made, tmp_path):
        go(made, tmp_path)
        text = "".join(p.read_text(encoding="utf-8") for p in tmp_path.rglob("*.json"))
        assert "reader@vsphere.local" in text and not any(x in text for x in ("w-reader", "s3ss10n", TYPED)) and "BadUsernameSessionEvent" in text

    def test_only_what_reads_can_be_sent(self, made):
        """A call that is not on the list raises before anything leaves. What is on it reads, or ends something of this session alone."""
        assert not [c for c in vcapi.CALLS if re.search(r"Task$|Power|Destroy(?!Collector|View)|Remove|Delete|Update|Set(?!CollectorPageSize)|Add|Reconfig|Terminate|Create(?!CollectorForEvents|ContainerView)", c)]
        c = vcapi.Connection("127.0.0.1", made.port, made.cert.read_text())
        for name in ("PowerOffVM_Task", "Destroy_Task", "TerminateSession", "SetEntityPermissions", "EnableHyperThreading"):
            with pytest.raises(Refused):
                c.call(name, ("VirtualMachine", "vm-1"))
        source = Path(vcapi.__file__).read_text(encoding="utf-8")
        assert not made.calls and set(re.findall(r'c\.(?:call|one)\(\s*"(\w+)"', source)) == set(vcapi.CALLS)

    def test_a_proxy_of_the_environment_is_not_used(self, made, tmp_path, monkeypatch):
        for k in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY"):
            monkeypatch.setenv(k, "http://127.0.0.1:9")
        assert go(made, tmp_path)[1]["value"]


class TestTheCertificate:
    def test_it_is_asked_once(self, made, tmp_path):
        _, d, said = go(made, tmp_path)
        shown = re.search(r"((?:[0-9A-F]{2}:){31}[0-9A-F]{2})", said)[1]
        real = subprocess.run(["openssl", "x509", "-in", str(made.cert), "-noout", "-fingerprint", "-sha256"], capture_output=True, text=True).stdout
        assert shown in real and d["certificate_sha256"] == shown.replace(":", "")
        made.older = [OLDER, []]
        assert "fingerprint" not in go(made, tmp_path, "again/again.json")[2]

    @pytest.mark.parametrize("answer", ["", "no", "y"])
    def test_without_a_yes_nothing_is_sent(self, made, tmp_path, answer):
        with pytest.raises(Refused, match="not confirmed"):
            go(made, tmp_path, answer=answer)
        assert not made.calls and not (tmp_path / "vc-01").exists()
        with pytest.raises(Refused, match="not confirmed"):                 # and a no is not remembered as a yes
            go(made, tmp_path, answer="no")

    def test_another_one_ends_the_run_before_the_password(self, made, tmp_path):
        go(made, tmp_path)
        f = vcapi._known_file()
        f.write_text(json.dumps({f"127.0.0.1:{made.port}": "AB" * 32}), encoding="utf-8")
        before = len(made.calls)
        with pytest.raises(Refused, match="not the one that was confirmed"):
            go(made, tmp_path, "b/b.json")
        assert len(made.calls) == before

    def test_a_server_that_changes_it_after_the_look_gets_nothing(self, made, tmp_path):
        """The certificate is looked at first and the password goes over a second connection. That one takes only what was confirmed."""
        other = Made(tmp_path, "other")
        try:
            c = vcapi.Connection("127.0.0.1", other.port, made.cert.read_text())
            with pytest.raises(Refused, match="another certificate than the one that was confirmed"):
                c.call("RetrieveServiceContent", ("ServiceInstance", "ServiceInstance"))
            assert not other.calls
        finally:
            other.srv.shutdown()


class TestWhatWentWrong:
    def test_a_refused_password(self, made, tmp_path):
        with pytest.raises(Refused, match="did not take this account"):
            go(made, tmp_path, secret="wrong")
        assert not (tmp_path / "vc-01" / "vc-01.json").exists() and [c[0] for c in made.calls][-1] == "Login"

    def test_a_part_that_the_account_may_not_see(self, made, tmp_path):
        made.change["RetrieveAllPermissions"] = made.fault("NoPermission", "Permission to perform this operation was denied.")
        got, d, _ = go(made, tmp_path)
        assert "permissions could not be read" in got["trouble"][0] and d["value"] and d["machines"]
        h = vcenter.load([tmp_path / "vc-01"])[0]
        assert any("permissions could not be read" in n for n in h["notes"]) and not any("role of an administrator" in f for f in h["facts"])

    def test_an_esxi_host_is_sent_to_its_own_way(self, made, tmp_path):
        made.change["RetrieveServiceContent"] = "<returnval><about><apiType>HostAgent</apiType></about></returnval>"
        with pytest.raises(Refused, match="over SSH"):
            go(made, tmp_path)
        assert "Login" not in [c[0] for c in made.calls]

    @pytest.mark.parametrize("body", ["", "<x", '<!DOCTYPE a [<!ENTITY b "c">]><a/>'])
    def test_an_answer_in_another_form(self, made, body):
        made.answer = lambda call, text: body
        with pytest.raises(Refused):
            vcapi.read(vcapi.Connection("127.0.0.1", made.port, made.cert.read_text()), "a", "b", 1, print)

    def test_a_limit_and_a_stop_are_said(self, made, tmp_path, monkeypatch):
        monkeypatch.setattr(vcapi.read, "__defaults__", (None, 4))
        made.older = [OLDER, OLDER[:1], []]
        got, d, _ = go(made, tmp_path)
        assert d["cut"] == 8 and "more events" in got["trouble"][0]
        made.older = [OLDER, []]
        got, d, _ = go(made, tmp_path, "s/s.json", stop=lambda: True)
        assert d["stopped"] and "stopped" in got["trouble"][0] and made.calls[-1][0] == "Logout"
        assert any("stopped before its end" in n for n in vcenter.load([tmp_path / "s"])[0]["notes"])

    def test_the_password_comes_back_in_no_message(self, made, tmp_path):
        """A server that repeats what it was sent. Nothing of its words about a sign-in is kept."""
        made.change["Login"] = made.fault("InvalidRequest", "bad value p&lt;&amp;&quot;w-reader here")
        with pytest.raises(Refused) as e:
            go(made, tmp_path)
        assert "w-reader" not in str(e.value) and "InvalidRequest" in str(e.value)

    def test_a_server_that_never_ends(self, made, tmp_path):
        """The same events for ever, and a list that always has more: both end and are said."""
        real = made.answer
        made.answer = lambda call, text: "".join(e.replace("{tag}", "returnval") for e in OLDER) if call == "ReadPreviousEvents" else "<returnval><token>1</token></returnval>" if call == "ContinueRetrievePropertiesEx" else real(call, text)
        got, d, _ = go(made, tmp_path)
        assert len(d["value"]) == 8 and any("same ones again" in t for t in got["trouble"]) and any("rest of the machines" in t for t in got["trouble"])

    def test_an_answer_that_never_comes(self, made, tmp_path, monkeypatch):
        monkeypatch.setattr(vcapi, "DEADLINE", 1)
        real = made.answer
        made.answer = lambda call, text: (time.sleep(4) if call == "RetrieveAllPermissions" else None) or real(call, text)
        began = time.monotonic()
        got, d, _ = go(made, tmp_path)
        assert any(t.startswith("permissions could not") for t in got["trouble"]) and d["value"] and d["machines"] and time.monotonic() - began < 30

    HEAD = b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nConnection: close\r\nContent-Length: %d\r\n\r\n"

    @pytest.mark.parametrize("how,why", [("large", "larger than what is read"), ("broken", "could not be read"), ("drip", "within 2 seconds"), ("drip head", "within 2 seconds")])
    def test_one_odd_answer_costs_one_part(self, made, tmp_path, monkeypatch, how, why):
        monkeypatch.setattr(vcapi, "DEADLINE", 2)
        monkeypatch.setattr(vcapi, "MOST_BYTES", 200_000)

        def odd(out):
            try:
                if how == "large":
                    out.write(self.HEAD % 900_000 + b"x" * 900_000)
                elif how == "broken":
                    out.write(self.HEAD % 900 + b"<x>")
                else:
                    out.write(self.HEAD % 900 if how == "drip" else b"HTTP/1.1 200 OK\r\nX: ")
                    for _ in range(60):
                        time.sleep(0.1)
                        out.write(b"x")
                        out.flush()
            except OSError:
                pass
        made.raw["RetrieveAllPermissions"] = odd
        began = time.monotonic()
        got, d, _ = go(made, tmp_path)
        assert len(got["trouble"]) == 1 and why in got["trouble"][0] and len(d["hosts"]) == 1 and len(d["machines"]) == 2 and d["value"] and time.monotonic() - began < 20, got["trouble"]

    def test_the_servers_own_words_are_not_kept(self, made, tmp_path):
        """vCenter names a collector by the number of its session, and somebody could sign in with that."""
        made.change["RetrieveAllPermissions"] = made.fault("ManagedObjectNotFound", "The object EventHistoryCollector:session[52a1b2c3]5287 p&lt;&amp;&quot;w-reader is gone")
        got, d, _ = go(made, tmp_path)
        assert "52a1b2c3" not in json.dumps([got, d]) and "w-reader" not in json.dumps([got, d]) and "ManagedObjectNotFound" in got["trouble"][0]

    def test_a_slow_typist(self, made, tmp_path):
        """No connection is held open while a person types: a server hangs up on it."""
        made.srv.RequestHandlerClass.timeout = 1
        out = tmp_path / "t.json"
        vcapi.collect(f"r@127.0.0.1:{made.port}", out, ask=lambda q: "yes", secret=lambda q: time.sleep(2) or SECRET, say=lambda t: None)
        assert json.loads(out.read_text(encoding="utf-8"))["value"]

    def test_a_slow_way_widens_the_tolerance(self, made, tmp_path, monkeypatch):
        real = made.answer
        monkeypatch.setattr(vcapi, "CLOCK_TOLERANCE", 1)
        made.answer = lambda call, text: (time.sleep(2.2) if call == "CurrentTime" else None) or real(call, text)
        assert go(made, tmp_path)[1]["clock"]["tolerance"] == 3 and [c[0] for c in made.calls].count("CurrentTime") == 3

    def test_a_character_that_xml_has_no_room_for(self, made, tmp_path):
        made.older = [[event(1, "VmRemovedEvent", "u", "a&#x7;b\x07c", 70, "srv")], []]
        assert any(e.get("FullFormattedMessage") == "a b c" for e in go(made, tmp_path)[1]["value"])

    def test_what_came_before_a_break_is_kept(self, made, tmp_path):
        real, n = made.answer, []

        def answer(call, text):
            if call == "ReadPreviousEvents":
                n.append(1)
                if len(n) > 1:
                    return made.fault("NotAuthenticated", "The session is not authenticated.")
            return real(call, text)
        made.answer = answer
        got, d, _ = go(made, tmp_path)
        assert len(d["value"]) == 8 and "after the 8 that came" in got["trouble"][0] and d["machines"]

    def test_what_the_server_kept_back_is_said(self, made, tmp_path):
        """Not a fault but a list without it: vCenter names it in missingSet."""
        real = made.answer
        made.answer = lambda call, text: '<returnval><objects><obj type="EventHistoryCollector">x</obj><missingSet><path>latestPage</path><fault><fault xsi:type="NoPermission"/></fault></missingSet></objects></returnval>' if "latestPage" in text else real(call, text)
        got, d, _ = go(made, tmp_path)
        assert "latestPage: NoPermission" in got["trouble"][0] and len(d["value"]) == 6
        assert any("newest events could not be read" in n for n in vcenter.load([tmp_path / "vc-01"])[0]["notes"])

    @pytest.mark.parametrize("now", ["0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "soon"])
    def test_a_clock_that_cannot_be(self, made, tmp_path, now):
        made.change["CurrentTime"] = f"<returnval>{now}</returnval>"
        _, d, _ = go(made, tmp_path)
        h = vcenter.load([tmp_path / "vc-01"])[0]
        assert "clock" not in d and not h["clock"]["measured"] and any("could not be measured" in n for n in h["notes"])

    @pytest.mark.parametrize("kind", ["com.vmware.sso.loginFailure", "vim.event.BadUsernameSessionEvent", "esx.audit.account.loginfailures"])
    def test_a_typed_name_in_any_spelling(self, made, tmp_path, kind):
        made.older = [[event(1, "EventEx", TYPED, f"no {TYPED}", 70, more=f"<eventTypeId>{kind}</eventTypeId>")], []]
        go(made, tmp_path)
        assert TYPED not in (tmp_path / "vc-01" / "vc-01.json").read_text(encoding="utf-8")

    def test_a_certificate_that_ran_out_is_said_before_the_password(self, tmp_path):
        m = Made(tmp_path, "old", over=True)
        try:
            with pytest.raises(Refused, match="expired"):
                vcapi.collect(f"r@127.0.0.1:{m.port}", tmp_path / "a.json", ask=lambda q: "yes", secret=lambda q: 1 / 0, say=lambda t: None)
            assert not m.calls
        finally:
            m.srv.shutdown()

    @pytest.mark.parametrize("target", ["", "a b", "vc:0", "vc:99999", "-oProxy", "vc/..", "x@"])
    def test_what_is_no_server(self, target, tmp_path):
        with pytest.raises(Refused):
            vcapi.collect(target, tmp_path / "a.json", ask=lambda q: 1 / 0)

    def test_nothing_is_written_over(self, tmp_path):
        (tmp_path / "a.json").write_text("mine")
        with pytest.raises(Refused, match="there already"):
            vcapi.collect("vc", tmp_path / "a.json", ask=lambda q: 1 / 0)


class TestReadBack:
    def test_the_page_and_the_clock(self, made, tmp_path):
        go(made, tmp_path)
        h = vcenter.load([tmp_path / "vc-01"])[0]
        assert h["clock"]["measured"] and any("ahead of" in n for n in h["notes"]) and h["host"] == "vc-01"
        off = next(x for x in h["leads"] if "off" in x["statement"])
        first = datetime.fromisoformat(off["ts"].replace("Z", "+00:00"))
        assert 60 <= (datetime.now(timezone.utc) - first).total_seconds() / 60 <= 70             # an hour ahead was taken out
        facts = " ".join(h["facts"])
        assert "CORP\\ops" in facts.replace("\\\\", "\\") and "a group" in facts and "reader" not in facts.split("administrator:")[1].split(".")[0] and "srv-2" in facts and TYPED not in json.dumps(h)

    def test_the_same_event_in_two_files_counts_once(self, made, tmp_path):
        """An export that a person made holds vCenter's own times. AFA's file is corrected, and both hold one event."""
        go(made, tmp_path)
        d = json.loads((tmp_path / "vc-01" / "vc-01.json").read_text(encoding="utf-8"))
        (tmp_path / "vc-01" / "by-hand.json").write_text(json.dumps(d["value"]), encoding="utf-8")
        h = vcenter.load([tmp_path / "vc-01"])[0]
        assert h["command_count"] == 6 and any("counted once" in n for n in h["notes"]) and any("by-hand.json: its times are as vCenter wrote them" in n for n in h["notes"]) and not h["clock"]["measured"]

    def test_a_damaged_file_never_stops_a_case(self, tmp_path):
        for n, d in enumerate(({"clock": 3, "about": [], "permissions": [1, {"role_id": -1}], "hosts": {}, "machines": [None, {}], "not_read": "x", "value": [1, {}]}, {"clock": {"offset": True, "tolerance": "x"}, "value": 3}, {"clock": {"offset": 10**12, "tolerance": 5}, "value": []})):
            odd = n == 2
            p = tmp_path / str(n) / "a.json"
            p.parent.mkdir()
            p.write_text(json.dumps({"afa": "afa vcenter 1", **d}), encoding="utf-8")
            h = vcenter.load([p.parent])[0]
            assert h["host"] == str(n) and not h["clock"]["measured"] and any("so far off" in x for x in h["notes"]) is odd


class TestThePage:
    def test_what_was_typed(self):
        rows = asked({**WANT, "linux": "web-9", "vcenter": "reader@vsphere.local@vc-01, vc-02:8443 [2001:db8::5]"})["servers"]["rows"]
        assert [(r["system"], r["account"], r["host"], r["port"]) for r in rows[1:]] == [("vcenter", "reader@vsphere.local", "vc-01", 0), ("vcenter", "", "vc-02", 8443), ("vcenter", "", "2001:db8::5", 0)]

    @pytest.mark.parametrize("change,why", [({"vcenter": "vc 1;x"}, ""), ({"vcenter": "vc/1"}, "cannot be read"), ({"vcenter": "10.0.0.999"}, "cannot be read"), ({"vcenter": "vc-01"}, "none by itself"), ({"linux": "vc-01", "vcenter": "vc-01"}, "two lists")])
    def test_what_is_refused(self, change, why):
        from afa.collecting import Refused as Not
        with pytest.raises(Not, match=why):
            asked({**WANT, **change})

    def test_alone_it_joins_an_open_engagement(self):
        assert asked({**WANT, "vcenter": "vc-01"}, {"exclude": [], "domain": "", "case_id": "IR-1"})["servers"]["rows"]

    def test_the_run_keeps_the_exclusions_and_the_folders(self, tmp_path):
        """An excluded server is not contacted. Two servers get a folder each, and ssh is asked about neither."""
        met = []

        def ask(target, out, days, say, stop):
            met.append((target, days))
            if "vc-03" in target:
                raise Refused("the certificate was not confirmed")
            Path(out).parent.mkdir(parents=True)
            Path(out).write_text("{}")
            return {"file": str(out), "sha256": "AB", "trouble": []}
        rows = asked({**WANT, "linux": "web-9", "vcenter": "vc-01 r@vc-02:8443 vc-03 vc-04", "server_days": 7})["servers"]
        rows["rows"] = rows["rows"][1:]
        fence = serverruns.Fence(["vc-04"], addresses=lambda n: [], names=lambda a: [])
        r = serverruns.run({**rows, "exclude": ["vc-04"]}, tmp_path / "servers", fence=fence, real=lambda *a: 1 / 0, ask_vcenter=ask)
        assert met == [("vc-01", 7), ("r@vc-02:8443", 7), ("vc-03", 7)] and [x["state"] for x in r["servers"]] == ["done", "done", "failed", "left"]
        assert Investigations._server_folders(tmp_path) == {"vcenter": [str(tmp_path / "servers" / "vcenter" / n) for n in ("vc-01", "vc-02-8443")]}

    def test_a_password_in_the_entry_is_not_repeated(self):
        from afa.collecting import Refused as Not
        with pytest.raises(Not) as e:
            asked({**WANT, "linux": "web-9", "vcenter": "reader:hunter2@vc-01"})
        assert "hunter2" not in str(e.value)

    def test_only_the_vcenter_came_back(self, tmp_path):
        """No case can be made of it. The page says where its file is, and offers no button that fails."""
        inv = Investigations(tmp_path / "out", start=lambda j, e: None, ready=lambda: "")
        s = inv.start(asked({**WANT, "linux": "web-9", "vcenter": "vc-01"}), "A")
        folder = Path(s["folder"])
        f = folder / "servers" / "vcenter" / "vc-01" / "vc-01.json"
        f.parent.mkdir(parents=True)
        f.write_text("{}")
        rows = [{**r, "state": "done" if r["system"] == "vcenter" else "failed", "why": "x"} for r in json.loads((folder / "job.json").read_text())["servers"]["rows"]]
        (folder / "servers" / "run.json").write_text(json.dumps({"servers": rows, "finished_at": "2026-01-01"}))
        (folder / "state.json").write_text(json.dumps({"state": "done", "detail": ""}))
        s = inv.state(s["id"])
        assert not s["can_open"] and str(f.parent) in s["detail"] and s["server_count"] == 1
        with pytest.raises(ValueError, match="Its file is kept"):
            inv.settle(s["id"], "A")

    def test_the_only_new_one_beside_an_open_case(self, tmp_path):
        """An investigation that goes on from a case with a Linux server has something to open, though only the vCenter Server came."""
        inv = Investigations(tmp_path / "out", start=lambda j, e: None, ready=lambda: "")
        s = inv.start(asked({**WANT, "linux": "web-9", "vcenter": "vc-01"}), "A", beside={"linux": [str(tmp_path / "web-1.afa")]})
        f = Path(s["folder"]) / "servers" / "vcenter" / "vc-01" / "vc-01.json"
        f.parent.mkdir(parents=True)
        f.write_text("{}")
        (Path(s["folder"]) / "servers" / "run.json").write_text(json.dumps({"servers": [{"system": "vcenter", "host": "vc-01", "state": "done", "why": ""}]}))
        (Path(s["folder"]) / "state.json").write_text(json.dumps({"state": "done", "detail": ""}))
        assert inv.state(s["id"])["can_open"]

    def test_is_it_complete_gives_the_right_advice(self, tmp_path):
        from afa.complete import _answered

        class Case:
            resolve_server = staticmethod(lambda n: "")
        rows = [{"system": "vcenter", "host": "vc-01", "state": "done", "why": "permissions could not be read"}]
        state, because, nxt = _answered(Case, {}, [{"rows": rows}])
        assert state == "no" and "vc-01" in because[0] and "Read-only" in nxt[-1] and "SSH" not in " ".join(nxt)
        assert "SSH" in " ".join(_answered(Case, {}, [{"rows": [{"system": "linux", "host": "a", "state": "failed", "why": "x"}]}])[2])

    def test_from_the_run_into_the_case(self, made, tmp_path, monkeypatch):
        """A Linux server and a vCenter Server, collected in one run, open as one case with both."""
        from test_serverruns import collector, fence, wait
        real = serverruns.run

        def start(job, elevated):
            ask = lambda t, out, days, say, stop: vcapi.collect(t, out, days, ask=lambda q: "yes", secret=lambda q: SECRET, say=say)        # noqa: E731
            run = lambda j, folder, **k: real(j, folder, collect=collector({"web-9": "ls\n"}, []), fence=fence(), real=lambda *a: "", ask_vcenter=ask, **k)      # noqa: E731
            threading.Thread(target=serverruns.main, args=(str(job),), kwargs={"run_": run}, daemon=True).start()
        inv = Investigations(tmp_path / "out", start=start, ready=lambda: "")
        s = wait(inv, inv.start(asked({**WANT, "linux": "admin@web-9", "vcenter": f"reader@127.0.0.1:{made.port}", "case_id": "IR-8"}), "A")["id"])
        assert [x["state"] for x in s["servers"]["rows"]] == ["done", "done"], s["servers"]
        got = inv.settle(s["id"], "A")
        h = got["case"].campaign["vcenter"]["hosts"][0]
        assert s["id"] in h["collection"] and h["leads"] and ".json" in (Path(got["engagement"]) / "evidence-register.jsonl").read_text(encoding="utf-8")


@pytest.mark.skipif(not shutil.which("vcsim"), reason="vcsim is not installed")
def test_against_the_simulator(tmp_path):
    port = 18989
    p = subprocess.Popen(["vcsim", "-l", f"127.0.0.1:{port}", "-username", "reader", "-password", SECRET], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            time.sleep(0.1)
            try:
                got = vcapi.collect(f"reader@127.0.0.1:{port}", tmp_path / "v.json", ask=lambda q: "yes", secret=lambda q: SECRET, say=lambda t: None)
                break
            except Refused as e:
                if "no answer" not in str(e):
                    raise
        d = json.loads((tmp_path / "v.json").read_text(encoding="utf-8"))
        assert got["trouble"] == [] and d["value"] and d["hosts"] and d["machines"] and d["permissions"]
        assert vcenter.load([tmp_path / "v.json"])[0]["facts"]
    finally:
        p.terminate()
