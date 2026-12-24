"""How the web reports look. A long record (a hash, a path, a command) once squeezed the text beside it into a column one letter
wide, on seven of nine reports, and no test saw it: the files opened and held the right words. So every report is measured in
a real browser here, on a laptop and on a phone. Without Playwright and its Chromium the measuring is skipped."""

import re
from pathlib import Path

import pytest

from afa import results, sysmon
from afa.correlate import open_case

CASES = {"case": "examples/sample-case", "fleet": "examples/sample-fleet"}
SIZES = {"laptop": (1440, 900), "phone": (412, 840)}
# text past the edge of the screen, text past its own box, and longer text in a column of a few letters
MEASURE = """W=>{ const bad=[], walk=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT); let n;
  while(n=walk.nextNode()){ const t=n.data.trim(), e=n.parentElement; if(!t||e.closest('svg')) continue;
    const r=document.createRange(); r.selectNodeContents(n); const b=r.getBoundingClientRect(), box=e.getBoundingClientRect(), out=e.parentElement.getBoundingClientRect(); if(!b.width) continue;
    if(b.right>W+1) bad.push('past the screen: '+t.slice(0,60));
    else if(b.right>out.right+2) bad.push('past its box: '+t.slice(0,60));
    else if(t.length>14&&b.width<60&&b.height>90) bad.push('squeezed: '+t.slice(0,60)); }
  return bad; }"""


@pytest.fixture(scope="module")
def reports(tmp_path_factory):
    out = {}
    for name, path in CASES.items():
        case, home = open_case(path), tmp_path_factory.mktemp(name)
        for kind in ("campaign", "sweep", "stack"):
            results.write(kind, results.Desk(case=case), home)
        for host in sorted(case.evidence)[:3]:
            for kind in ("host-report", "host-attack"):
                results.write(kind, results.Desk(case=case, host=host, evidence=case.evidence[host]), home)
        out.update({f"{name}/{p.name}": p for p in sorted((home / "results").glob("*.html"))})
    return out


@pytest.fixture(scope="module")
def browser():
    api = pytest.importorskip("playwright.sync_api")
    with api.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except api.Error as e:
            pytest.skip(f"no Chromium: {e}")
        yield b
        b.close()


@pytest.mark.parametrize("size", SIZES)
def test_no_text_is_squeezed_or_runs_out(reports, browser, size):
    assert len(reports) == 18
    page, wrong = browser.new_page(viewport={"width": SIZES[size][0], "height": SIZES[size][1]}), {}
    for name, path in reports.items():
        page.goto(path.as_uri())
        if bad := page.evaluate(MEASURE, SIZES[size][0]):
            wrong[name] = (len(bad), bad[:3])
    page.close()
    assert wrong == {}


def test_the_measure_sees_the_old_fault(browser):
    """The row as it was: three columns, the last one never breaking."""
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    page.set_content('<div style="width:872px"><div style="display:grid;grid-template-columns:160px 1fr auto;gap:12px"><span>raw/Amcache.hve</span><span style="word-break:break-word">C:\\Windows\\appcompat\\Programs\\Amcache.hve</span>'
                     f'<span style="white-space:nowrap">SHA-256 {"8917E197" * 8} and a note that is long enough to fill the row and to run past its end</span></div></div>')
    assert any(x.startswith("squeezed") for x in page.evaluate(MEASURE, 1440))
    page.close()


def test_a_report_says_who_answered_and_names_findings_in_words(reports):
    text = Path(reports["case/WEB-01-report.html"]).read_text(encoding="utf-8")
    assert "No model was used" in text and "AI analyst" not in text
    assert "Process injection" in text and "remote_thread" not in text


def test_the_console_and_the_reports_use_the_same_names():
    page = Path("afa/static/index.html").read_text(encoding="utf-8")
    labels = dict(re.findall(r'(\w+):"([^"]*)"', re.search(r"const labels=\{(remote_thread.*?)\};", page).group(1)))
    assert labels == sysmon.NAMES


def test_no_column_of_the_console_is_squeezed(browser):
    """A login's "how" once stood in a column of a few letters beside a long "from"."""
    import socket
    import threading
    import time

    import uvicorn

    from afa import esxi
    from afa.gui import create_app
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(create_app({"packages": CASES["case"], "esxi": esxi.load([Path("examples/sample-esxi")])}), host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    until = time.monotonic() + 20
    while not server.started and time.monotonic() < until:
        time.sleep(0.05)
    wrong = {}
    try:
        for size, (w, h) in SIZES.items():
            page = browser.new_page(viewport={"width": w, "height": h})
            page.goto(f"http://127.0.0.1:{port}/")
            page.wait_for_selector("#nav button[data-host]", state="attached")
            names = page.evaluate("[...document.querySelectorAll('#nav button[data-v]')].map(b=>b.dataset.v)")
            page.goto(f"http://127.0.0.1:{port}/#host/WEB-01/overview")
            page.reload()
            page.wait_for_selector(".back-btn", state="attached")
            names += ["host/WEB-01/" + v for v in page.evaluate("[...document.querySelectorAll('#nav button[data-v]')].map(b=>b.dataset.v)")]
            for name in dict.fromkeys(names):
                page.goto("about:blank")
                page.goto(f"http://127.0.0.1:{port}/#{name}")
                page.wait_for_function("document.querySelector('#main').innerText.trim().length>20")
                page.wait_for_timeout(150)
                if bad := [x for x in page.evaluate(MEASURE, w) if x.startswith("squeezed")]:
                    wrong[f"{size} {name}"] = bad[:3]
            page.close()
    finally:
        server.should_exit = True
    assert wrong == {}
