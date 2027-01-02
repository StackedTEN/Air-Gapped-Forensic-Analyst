"""The console's menu: it fits on a laptop, its groups fold and stay folded, a page is called what its menu entry is called,
many hosts do not make it longer, and it can be used with the keyboard. These run in a real browser and are skipped without one.
The words are those of incident response, and the engine's response steps name their phase."""

import pytest

from afa import casebook
from afa.advice import AFTER, BEFORE, PHASES, TOGETHER, advise
from afa.complete import judge
from afa.correlate import open_case
from test_console_navigation import _menu, _open, _serve, browser, case_url, host_url  # noqa: F401

CASE, FLEET = "examples/sample-case", "examples/sample-fleet"
# labels that only the tool's authors understood; a page says them in the words of incident response now
SHORTHAND = ("whole window", "Whole window", "Kept/read", "lean in what was read", "Cannot be told", "Too little to go on", "Read this first", "Nothing stands out", "apped IDs",
             "What happened to each source", "How it was read", "What a reboot erases", "Ran or only present",
             "Scoping questionnaire", "Ask this first", "The rest, as you learn it", "Days back", "Never touch")
GROUPS = "[...document.querySelectorAll('#nav details[data-g]')].map(d => [d.dataset.g, d.open])"


@pytest.fixture(scope="module")
def fleet_url(browser):  # noqa: F811
    server, url = _serve({"packages": FLEET})
    yield url
    server.should_exit = True


class TestTheMenu:
    @pytest.mark.parametrize("height", [768, 900])
    def test_the_whole_menu_is_in_view_on_a_laptop(self, browser, case_url, height):  # noqa: F811
        page = _open(browser, case_url, 1366, height)
        assert page.evaluate("(() => { const n = document.querySelector('#nav'); return n.scrollHeight <= n.clientHeight + 1; })()")
        assert dict(page.evaluate(GROUPS)) == {"Case": True, "Hosts": True, "Hunting and triage": False, "Other sources": False, "Evidence": False,
                                               "Collect and hunt": False, "Engagement": False, "Console": False}

    def test_six_hosts_are_in_view_too(self, browser, tmp_path):  # noqa: F811
        """Six is the most that the menu lists without a search box: three Windows hosts, an ESXi host and two Linux servers."""
        from afa import esxi, linux
        from test_servers import server as made
        for name in ("web-9", "db-7"):
            made(tmp_path / "in", name)
        server, url = _serve({"packages": CASE, "linux": linux.load([tmp_path / "in"]), "esxi": esxi.load("examples/sample-esxi")})
        try:
            page = _open(browser, url, 1366, 768)
            assert page.evaluate("document.querySelectorAll('#nav details[data-g=Hosts] button').length") == 6 and not page.query_selector("#hostfind")
            assert page.evaluate("(() => { const n = document.querySelector('#nav'); return n.scrollHeight <= n.clientHeight + 1; })()")
            assert min(page.evaluate("[...document.querySelectorAll('#nav details[open] button')].map(b => b.offsetHeight)")) >= 24      # still a target that a pointer hits
        finally:
            server.should_exit = True

    def test_a_group_folds_and_stays_folded(self, browser, case_url):  # noqa: F811
        page = _open(browser, case_url, 1366, 900)
        page.click("#nav details[data-g='Evidence'] summary")
        page.click("#nav details[data-g='Hosts'] summary")
        assert page.is_visible("#nav button[data-v=c_clocks]") and not page.is_visible("#nav button[data-host='WEB-01']")
        page.reload()
        page.wait_for_selector("#main .view")
        now = dict(page.evaluate(GROUPS))
        assert now["Evidence"] and not now["Hosts"] and now["Case"]                 # the group of the page that is open is always unfolded

    def test_a_page_in_a_folded_group_opens_with_its_group(self, browser, case_url):  # noqa: F811
        page = _open(browser, case_url + "#c_sweep", 1366, 900)
        page.wait_for_selector("#nav button[data-v=c_sweep].active")
        assert page.is_visible("#nav button[data-v=c_sweep]") and page.get_attribute("#nav button[data-v=c_sweep]", "aria-current") == "page"
        assert page.evaluate("document.querySelectorAll('#nav [aria-current]').length") == 1
        page.evaluate("show('c_overview')")                                     # opened by the page, not by the reader: it is not kept
        page.reload()
        page.wait_for_selector("#main .view")
        assert not dict(page.evaluate(GROUPS))["Hunting and triage"]

    def test_a_group_that_opened_for_a_page_folds_again_behind_it(self, browser, case_url):  # noqa: F811
        page = _open(browser, case_url, 1366, 900)
        page.evaluate("show('c_sweep')")
        page.wait_for_selector("#nav button[data-v=c_sweep].active")
        assert dict(page.evaluate(GROUPS))["Hunting and triage"]
        page.evaluate("show('c_timeline')")
        page.wait_for_selector("#nav button[data-v=c_timeline].active")
        assert not dict(page.evaluate(GROUPS))["Hunting and triage"]
        _menu(page, "c_sweep")                                                  # the reader unfolds it: now it stays
        page.evaluate("show('c_timeline')")
        page.wait_for_selector("#nav button[data-v=c_timeline].active")
        assert dict(page.evaluate(GROUPS))["Hunting and triage"]

    def test_groups_that_only_start_open_are_not_taken_for_a_choice(self, browser):  # noqa: F811
        """On the start page every group is open. Opening a case from there must not bring them along."""
        from pathlib import Path
        server, url = _serve({"start": True})
        try:
            page = _open(browser, url, 1366, 768)
            assert all(dict(page.evaluate(GROUPS)).values())
            page.fill("#start-path", str(Path("examples").resolve()))
            page.press("#start-path", "Enter")
            page.click("#start-pick [data-go$='sample-case']")
            page.wait_for_function("() => /3 packages/.test(document.querySelector('#start-pick .foot').textContent)")
            page.click("#start-pick [data-take]")
            page.wait_for_function("() => MODE === 'case' && document.querySelector('#nav button[data-v=c_overview].active')", timeout=30000)
            now = dict(page.evaluate(GROUPS))
            assert now["Case"] and now["Hosts"] and not now["Collect and hunt"] and not now["Console"]
            assert page.evaluate("(() => { const n = document.querySelector('#nav'); return n.scrollHeight <= n.clientHeight + 1; })()")
        finally:
            server.should_exit = True

    def test_the_folds_are_headings_that_can_be_read(self, browser, case_url):  # noqa: F811
        """Small capitals on the sidebar: the contrast that WCAG AA asks of small text, in both themes."""
        page = _open(browser, case_url, 1366, 900)
        ratio = """(() => { const lum = c => { const v = c.match(/[\\d.]+/g).slice(0, 3).map(x => { x /= 255; return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4; }); return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]; };
            const back = e => { const layers = []; for (; e; e = e.parentElement) { const v = (getComputedStyle(e).backgroundColor.match(/[\\d.]+/g) || []).map(Number); if (v.length === 3) v.push(1); if (v.length === 4 && v[3] > 0) { layers.push(v); if (v[3] === 1) break; } }
                let c = [255, 255, 255]; for (const v of layers.reverse()) c = c.map((x, i) => v[i] * v[3] + x * (1 - v[3])); return `rgb(${c.join(',')})`; };
            return [...document.querySelectorAll('#nav summary.navhead, #nav .navnote, #nav .htag, .brand small')].map(e => { const a = lum(getComputedStyle(e).color), b = lum(back(e)); return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05); }); })()"""
        assert min(page.evaluate(ratio)) >= 4.5
        page.click("#themebtn")
        assert min(page.evaluate(ratio)) >= 4.5

    def test_one_host_has_its_pages_in_two_groups(self, browser, host_url):  # noqa: F811
        page = _open(browser, host_url, 1366, 768)
        now = dict(page.evaluate(GROUPS))
        assert now["Analysis"] and not now["Artifacts"] and page.inner_text("#homebtn") == "Host overview"
        assert page.evaluate("(() => { const n = document.querySelector('#nav'); return n.scrollHeight <= n.clientHeight + 1; })()")


class TestManyHosts:
    def test_six_are_shown_and_the_rest_are_one_press_or_a_few_letters_away(self, browser, fleet_url):  # noqa: F811
        page = _open(browser, fleet_url, 1366, 900)
        every = page.evaluate("CAMP.hosts.length + (CAMP.servers || []).length")
        shown = lambda: page.evaluate("[...document.querySelectorAll('#hostlist button[data-host]')].map(b => b.dataset.host)")  # noqa: E731
        assert every > 6 and len(shown()) == 6 and f"Show all {every} hosts" in page.inner_text("#hostall")
        assert str(every) in page.inner_text("#nav details[data-g='Hosts'] summary")
        page.fill("#hostfind", "app-1")
        assert shown() and all("app-1" in h.lower() for h in shown())
        page.fill("#hostfind", "no such host")
        assert not shown() and "No host" in page.inner_text("#hostlist")
        page.fill("#hostfind", "")
        page.click("#hostall")
        assert len(shown()) == every
        last = shown()[-1]
        page.click(f"#hostlist button[data-host='{last}']")
        page.wait_for_function("h => decodeURIComponent(location.hash).startsWith('#host/' + h + '/')", arg=last)
        assert not page.errors

    def test_the_sample_case_needs_no_search(self, browser, case_url):  # noqa: F811
        page = _open(browser, case_url, 1366, 900)
        assert not page.query_selector("#hostfind") and not page.query_selector("#hostall")


class TestNamesAndKeys:
    @pytest.mark.parametrize("which", ["case", "host"])
    def test_a_page_is_called_what_its_menu_entry_is_called(self, browser, case_url, host_url, which):  # noqa: F811
        page = _open(browser, case_url if which == "case" else host_url, 1366, 900)
        listed = "[...document.querySelectorAll('#nav button[data-v]')].map(b => [b.dataset.v, b.textContent.trim()])"
        other = []

        def walk(names):
            for view, label in names:
                page.evaluate("v => show(v)", view)
                try:
                    page.wait_for_function("v => document.querySelector('#main .view h1') && (document.querySelector('#nav button.active') || {dataset: {}}).dataset.v === v", arg=view, timeout=8000)
                except Exception:
                    other.append((view, label, "did not open"))
                    continue
                title = page.inner_text("#main .view h1").strip()
                if title != label:
                    other.append((view, label, title))
                said = page.inner_text("#main")
                other.extend((view, "the tool's own shorthand", word) for word in SHORTHAND if word in said)

        first = page.evaluate(listed)
        walk(first)
        if which == "case":                                                       # and the pages of one of its hosts
            page.evaluate("campaignHome('c_overview')")
            page.click("#nav button[data-host='WEB-01']")
            page.wait_for_selector("#nav button[data-v=overview]")
            hosts = page.evaluate(listed)
            walk(hosts)
            assert len(first) > 25 and len(hosts) > 25
        assert not other and not page.errors

    def test_the_first_key_skips_the_menu(self, browser, case_url):  # noqa: F811
        page = _open(browser, case_url, 1366, 900)
        page.keyboard.press("Tab")
        assert page.evaluate("document.activeElement.textContent") == "Skip to page"
        page.keyboard.press("Enter")
        assert page.evaluate("document.activeElement.id") == "main"
        page.keyboard.press("Tab")
        assert page.evaluate("!!document.activeElement.closest('#main')")

    def test_the_words_of_incident_response(self, browser, case_url):  # noqa: F811
        page = _open(browser, case_url, 1366, 900)
        menu = page.evaluate("[...document.querySelectorAll('#nav summary.navhead span:first-child, #nav button')].map(b => b.textContent.trim())")
        for word in ("Case overview", "Investigation status", "MITRE ATT&CK", "Hunting and triage", "Shared IOCs", "IOC sweep", "Pending collection", "Clock skew", "Collect hosts", "Enterprise threat hunt"):
            assert word in menu, word
        assert not [m for m in menu if "achine" in m or m in ("Look closer", "Is it complete?", "Rare items", "What runs")]
        assert "Patient zero" in page.inner_text("#nav details[data-g='Hosts']")
        _menu(page, "c_findings")
        page.wait_for_selector("#findings .find")
        said = page.inner_text("#findings")
        assert "Response actions" in said and "Containment" in said and "Eradication" in said and "What to do" not in said


class TestLabelsInsideAPage:
    def test_collection_coverage_says_complete_or_truncated(self, browser, case_url):  # noqa: F811
        """The page that showed "Whole window": what was collected, in words that need no explaining."""
        page = _open(browser, case_url + "#host/DB-02/coverage", 1366, 900)
        page.wait_for_selector("#main table")
        said = page.inner_text("#main")
        assert "Lookback period" in said and "Event log coverage by event ID" in said and "Artifact collection status" in said and "Events kept / found" in said
        assert "Complete" in page.evaluate("[...document.querySelectorAll('#main .tag')].map(t => t.innerText)") and "in the lookback period" in said
        page.evaluate("openHost('DC-01', 'coverage')")                          # a busy domain controller: its logons were cut off
        page.wait_for_function("() => document.querySelector('#main').innerText.includes('Truncated event IDs')")
        assert "Truncated" in page.evaluate("[...document.querySelectorAll('#main .tag')].map(t => t.innerText)") and "complete back to" in page.inner_text("#main")
        assert "Access denied" in page.evaluate("[...document.querySelectorAll('#main .tag')].map(t => t.innerText)")

    def test_a_review_is_named_as_the_trade_names_it(self):
        assert casebook.DECISIONS == {"confirmed": "true positive", "dismissed": "false positive", "open": "needs investigation"}


class TestTheEngineSaysTheSame:
    def test_every_response_step_names_its_phase_and_the_order_stays(self):
        case = open_case(CASE)
        steps = advise(case, casebook.register_of(case))["steps"]
        order = [TOGETHER, AFTER, BEFORE]
        assert steps and all(s["phase"] in PHASES for s in steps) and [order.index(s["when"]) for s in steps] == sorted(order.index(s["when"]) for s in steps)
        first = next(s for s in steps if s["do"].startswith("Isolate these hosts"))
        assert first["phase"] == "Containment" and first["when"] == TOGETHER
        assert next(s for s in steps if "persistence" in s["do"])["phase"] == "Eradication" and next(s for s in steps if s["do"].startswith("Validate a backup"))["phase"] == "Recovery"
        assert not [s for s in steps if "machine" in s["do"].replace("virtual machine", "")]

    @pytest.mark.parametrize("reason", ["only things that many hosts have were found on it", "only things that many machines have were found on it"])
    def test_a_run_written_before_the_words_changed_is_still_read(self, reason):
        """The sweep's reason for leaving a host out is matched by its words, and older runs say 'machines'."""
        run = {"stopped": "the last round added no host", "rounds": [{"indicators": 3}], "left": [{"host": "app-3", "reason": reason}], "ordinary": [{"value": "cmd.exe", "hosts": 9, "of": 12}]}
        searched = next(q for q in judge(open_case(CASE), run)["questions"] if q["id"] == "searched")
        assert searched["state"] == "unsure" and "app-3" in " ".join(searched["because"]) and "many hosts have" in " ".join(searched["because"])
