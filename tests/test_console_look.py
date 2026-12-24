"""How the console looks. The colors are the owner's and stay as they are (2026-12-23): a new look may move, group and
resize, and it takes its colors from these variables. The menu lists every page, and only a page's one conclusion is set large."""

import re

import pytest
from fastapi.testclient import TestClient

from afa.gui import create_app

LIGHT = """--ink:#f7f2e8 --ink2:#efe7d7 --panel:#fffbf3 --line:#ddd0bb --ember:#b4441d --ember-soft:rgba(180,68,29,.08)
--ember-line:rgba(180,68,29,.30) --gold:#8a6110 --teal:#1d7466 --text:#2a2016 --text-strong:#1f170f --text-soft:#3b3025 --text-code:#4a3e31
--muted:#65574a --faint:#7d6e5a --on-accent:#fff8ef""".split()


@pytest.fixture(scope="module")
def page():
    return TestClient(create_app({"packages": "examples/sample-case"})).get("/").text


def css(page):
    return page[page.index("<style>"):page.index("</style>")]


def test_the_colors_are_the_owners(page):
    root = css(page).split(":root{", 1)[1].split("\n  }", 1)[0]
    assert [c for c in LIGHT if c + ";" not in root] == []


def test_every_color_comes_from_the_palette(page):
    rest = re.sub(r'(:root|\[data-theme="dark"\])\{.*?\n  \}', "", css(page), flags=re.S)
    rest = re.sub(r"url\([^)]*\)", "", rest)
    assert re.findall(r"#[0-9a-fA-F]{3,8}(?=[;} ,])|rgba?\([^)]*\)", rest) == []


def test_every_page_of_a_case_is_in_the_menu(page):
    menu = page.split("const CAMP_NAV=[", 1)[1].split("];", 1)[0]
    listed = re.findall(r'\["(c_\w+)"', menu)
    drawn = set(re.findall(r"^  (c_\w+)\(\)\{", page, flags=re.M))
    assert len(listed) == len(set(listed)) and set(listed) == drawn


def test_every_page_has_a_title_and_only_conclusions_are_set_large(page):
    assert '<p class="vhead">' not in page and page.count('<header class="vhead"><h1>') >= 30
    assert page.count('class="callout lead"') == 3  # the case's root cause, a host's root cause, whether LSASS was dumped


def test_what_sysmon_found_has_a_name_in_words(page):
    """The labels once named keys that the engine does not use, so its code words stood on the screen."""
    kinds = set(re.findall(r'"kind": "(\w+)"', open("afa/sysmon.py", encoding="utf-8").read()))
    labels = page.split("const labels={remote_thread", 1)[1].split("};", 1)[0]
    assert kinds and [k for k in kinds if f"{k}:" not in "remote_thread" + labels] == []


def test_a_host_without_memory_evidence_never_looks_clean(page):
    assert page.count('v.present?"') >= 3 and "without any memory evidence" in page


def test_a_finding_is_marked_the_same_on_every_page(page):
    marks = set(re.findall(r'level==="finding"\?"(\w+)":"(\w+)"\}"', page))
    assert marks == {("ext", "susp")}
