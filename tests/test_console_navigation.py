"""Getting around the console: a way back to the first page that is always in view, a Back button that goes back one page,
and pages that fit a phone. The first class reads the page as it is served. The second drives a real browser and runs only
where Playwright and its Chromium are installed: a machine without them skips it."""

import re
import socket
import threading
import time

import pytest
from fastapi.testclient import TestClient

from afa import engagement, esxi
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

    @pytest.mark.parametrize("way", ["start", "host", "case", "engagement", "servers"])
    def test_every_page_is_in_the_menu_and_opens_from_it(self, browser, tmp_path, monkeypatch, way):
        """What the console can show stands in its menu, whichever way it was opened, and one press leads there."""
        monkeypatch.setenv("AFA_STATE_DIR", str(tmp_path / "state"))
        engagement.start(tmp_path / "eng", case_id="IR-1", customer="X")
        server, url = _serve({"start": {"start": True}, "host": {"package": PKG}, "case": {"packages": CASE}, "engagement": {"engagement": tmp_path / "eng"},
                              "servers": {"esxi": esxi.load("examples/sample-esxi")}}[way])
        try:
            page = _open(browser, url, 1280)
            menu = lambda: page.evaluate("[...document.querySelectorAll('#nav button[data-v]')].map(b => b.dataset.v)")          # noqa: E731
            can = page.evaluate("Object.keys(RENDER).filter(canShow)")
            assert sorted(menu()) == sorted(can) and {"s_inv", "s_wide", "s_coll", "s_srv", "s_runs", "s_start"} <= set(can), way
            for v in menu():
                page.click(f"#nav button[data-v={v}]")
                _at(page, v)
                assert page.inner_text("#where") and page.locator("#nav button.active").count() == 1 and len(page.inner_text("#main")) > 15, v
                page.click("#homebtn")
                assert page.evaluate("document.querySelector('#nav button.active').dataset.v === firstPage()"), v
            assert not page.errors
        finally:
            server.should_exit = True

    def test_from_one_host_to_the_next_on_the_same_page(self, browser, case_url):
        page = _open(browser, case_url + "#host/WEB-01/memory", 1280)
        assert page.inner_text("#nav-others summary") == "Other hosts (2)"
        page.click("#nav-others button[data-host='DC-01']")
        _at(page, "host/DC-01/memory")
        page.click("#nav-others summary")                             # folded away, it stays so on the next host
        page.click("#nav button[data-v=logons]")
        page.click("#nav-others summary")
        page.click("#nav-others button[data-host='DB-02']")
        _at(page, "host/DB-02/logons")
        page.go_back()
        _at(page, "host/DC-01/logons")
        page.evaluate("location.hash = '#host/WEB-01/s_inv'")         # no page of a host: its first one
        page.wait_for_function("() => document.querySelector('#where').textContent === 'WEB-01 \u203a Root cause'", timeout=8000)
        assert not page.errors

    def test_ask_without_a_question_leads_to_the_box(self, browser, case_url):
        page = _open(browser, case_url + "#c_ask", 1280)
        page.click("#main button:has-text('Ask')")
        assert page.evaluate("document.activeElement.id") == "q" and not page.inner_text("#answers")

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
