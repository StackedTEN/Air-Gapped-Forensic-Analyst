"""Getting around the console: a way back to the first page that is always in view, a Back button that goes back one page,
and pages that fit a phone. The first class reads the page as it is served. The second drives a real browser and runs only
where Playwright and its Chromium are installed: a machine without them skips it."""

import re
import socket
import threading
import time

import pytest
from fastapi.testclient import TestClient

from afa.gui import create_app

CASE, PKG = "examples/sample-case", "examples/sample-collection"


@pytest.fixture(scope="module")
def page():
    return TestClient(create_app({"packages": CASE})).get("/").text


class TestServedPage:
    def test_the_way_back_stands_outside_what_scrolls_and_is_redrawn(self, page):
        bar, main = page.index('<div class="bar">'), page.index('<main id="main">')
        assert page.index("</aside>") < bar < page.index('onclick="goHome()">Main screen</button>') < main
        assert re.search(r"\.bar\{position:sticky;top:0", page)

    def test_a_page_is_a_step_that_back_can_undo(self, page):
        assert '"pushState":"replaceState"' in page and 'addEventListener("popstate"' in page

    def test_the_bar_brings_no_colour_of_its_own(self, page):
        css = page[page.index("/* the bar that stays in view"):page.index("/* theme switch */")]
        assert not re.search(r"#[0-9a-fA-F]{3,8}\b(?=[;}])|rgba?\(", css)


@pytest.fixture(scope="module")
def browser():
    api = pytest.importorskip("playwright.sync_api")
    with api.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except api.Error:
            pytest.skip("Chromium for Playwright is not installed")
        yield b
        b.close()


def _serve(source):
    import uvicorn
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(create_app(source), host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    until = time.monotonic() + 20
    while not server.started and time.monotonic() < until:
        time.sleep(0.05)
    assert server.started
    return server, f"http://127.0.0.1:{port}/"


@pytest.fixture(scope="module")
def case_url(browser):
    server, url = _serve({"packages": CASE})
    yield url
    server.should_exit = True


@pytest.fixture(scope="module")
def host_url(browser):
    server, url = _serve({"package": PKG})
    yield url
    server.should_exit = True


def _open(browser, url, width, height=720, phone=False):
    page = browser.new_context(viewport={"width": width, "height": height}, is_mobile=phone, has_touch=phone).new_page()
    page.errors = []
    page.on("pageerror", lambda e: page.errors.append(str(e)))
    page.goto(url)
    page.wait_for_selector("#main .view")
    return page


def _at(page, address):
    page.wait_for_function("a => decodeURIComponent(location.hash) === a && document.querySelector('#main .view')", arg="#" + address, timeout=8000)
    page.wait_for_function("() => !returning", timeout=8000)


def _reachable(page, selector):
    """In view, and nothing lies over it."""
    return page.evaluate("""s => { const r = document.querySelector(s).getBoundingClientRect();
        const e = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2); return !!e && !!e.closest(s); }""", selector)


class TestInABrowser:
    @pytest.mark.parametrize("width, phone", [(390, True), (412, True), (1280, False)])
    def test_from_every_host_there_is_a_way_back(self, browser, case_url, width, phone):
        page = _open(browser, case_url, width, phone=phone)
        for host in ("WEB-01", "DB-02", "DC-01"):
            for way, there in (("#homebtn", 0), ("#homebtn", 99999), (".back-btn", 0)):
                if phone:
                    page.click("#menubtn")
                page.click(f"#nav button[data-host='{host}']")
                _at(page, f"host/{host}/overview")
                page.evaluate("y => scrollTo(0, y)", there)
                if phone and way == ".back-btn":
                    page.click("#menubtn")
                assert _reachable(page, way), (host, way, there)
                page.click(way)
                _at(page, "c_overview")
        assert not page.errors

    def test_back_and_forward_go_one_page(self, browser, case_url):
        page = _open(browser, case_url, 1280)
        page.click("#nav button[data-v=c_path]")
        page.click("#nav button[data-v=c_path]")                      # the same page again is no step
        page.click("#nav button[data-host='DB-02']")
        _at(page, "host/DB-02/overview")
        assert page.inner_text("#where").startswith("DB-02")
        for step, address in ((page.go_back, "c_path"), (page.go_back, "c_overview"), (page.go_forward, "c_path"), (page.go_forward, "host/DB-02/overview")):
            step()
            _at(page, address)
            assert page.inner_text("#where").startswith("DB-02") == address.startswith("host/")
        page.evaluate("history.go(-1); setTimeout(() => history.go(-1), 0)")   # faster than a host loads
        _at(page, "c_overview")
        page.wait_for_function("() => document.querySelector('#where').textContent === 'Overview'")

    def test_an_address_that_names_nothing_opens_the_first_page(self, browser, case_url):
        for bad in ("#host/NOPE-9/overview", "#nothing", "#%E0%A4%A"):
            page = _open(browser, case_url + bad, 1280)
            assert page.inner_text("#where") == "Overview" and not page.errors

    def test_one_host_has_the_same_bar(self, browser, host_url):
        page = _open(browser, host_url, 390, phone=True)
        page.click("#menubtn")
        page.click("#nav button[data-v=events]")
        _at(page, "events")
        page.click("#homebtn")
        _at(page, "overview")
        page.go_back()
        _at(page, "events")
        assert not page.errors

    @pytest.mark.parametrize("width", [390, 412])
    def test_no_page_is_wider_than_a_phone(self, browser, case_url, width):
        page = _open(browser, case_url, width, phone=True)
        views = "[...document.querySelectorAll('#nav button[data-v]')].map(b => b.dataset.v)"
        wide = []
        def look(name):
            if max(page.evaluate("[document.documentElement.scrollWidth, innerWidth]")) > width:
                wide.append(name)
        for v in page.evaluate(views):
            page.evaluate("v => show(v)", v)
            page.wait_for_load_state("networkidle")
            look(v)
        for host in ("WEB-01", "DB-02", "DC-01"):
            page.evaluate("h => openHost(h)", host)
            for v in page.evaluate(views):
                page.evaluate("v => show(v)", v)
                look(f"{host}/{v}")
        assert not wide and not page.errors

    @pytest.mark.parametrize("width, phone", [(390, True), (1280, False)])
    def test_the_memory_box_writes_what_is_ticked(self, browser, case_url, width, phone):
        page = _open(browser, case_url + "#host/DB-02/memory", width, phone=phone)
        line = lambda: page.inner_text("#cm-line")
        assert "-ComputerName 'DB-02.corp.example'" in line() and "-LiveMemorySeconds" in line() and "-ProcessMemorySeconds" in line()
        page.click("label:has(#cm-skip)")
        assert line().count("-NoLsassRead") == 1
        page.click("label:has(input[value=local])")
        assert line().startswith("powershell ") and "-ComputerName" not in line() and "-NoLsassRead" in line()
        page.click("label:has(#cm-read)")
        assert "-ProcessMemorySeconds" not in line() and "-NoLsassRead" not in line() and page.is_disabled("#cm-skip")
        page.context.grant_permissions(["clipboard-read", "clipboard-write"])
        page.click("#cm-copy")
        page.wait_for_function("() => document.querySelector('#cm-copy').textContent === 'Copied'")
        assert page.evaluate("navigator.clipboard.readText()") == line()
        page.click("label:has(#cm-map)")
        assert "Tick" in line() and not page.is_visible("#cm-copy") and page.is_disabled("#cm-read")
        page.click("label:has(#cm-map)")
        assert "-LiveMemorySeconds" in line() and not page.errors
        assert max(page.evaluate("[document.documentElement.scrollWidth, innerWidth]")) <= width
