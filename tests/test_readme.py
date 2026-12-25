"""The README says what the code does: every part of it is named there, and everything it names exists."""
import re
from pathlib import Path

import typer

from afa.case_tools import case_tool_names
from afa.cli import app
from afa.tools import tool_names

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
PROSE = re.sub(r"```.*?```", "", README, flags=re.S)


def test_every_part_is_named():
    parts = [p.name for d, kind in (("afa", "*.py"), ("collector", "*.ps1"), ("collector", "*.sh")) for p in (ROOT / d).glob(kind) if p.name != "__init__.py"]
    assert len(parts) > 60 and not [p for p in parts if p not in README]


def test_every_command_is_named_and_no_other():
    there = typer.main.get_command(app).commands
    assert not [c for c in there if not re.search(rf"(?<![\w-]){re.escape(c)}(?![\w-])", README)]
    assert not {c for c in re.findall(r"(?:afa\.cli|`afa) ([a-z][a-z-]+)", README)} - set(there)


def test_the_tools_and_their_numbers():
    host, case = tool_names(), case_tool_names()
    assert not [t for t in (*host, *case) if t not in README]
    assert f"{len(host)} of them" in README and {int(n) for n in re.findall(r"(\d+) (?:deterministic )?case tools", README)} == {len(case)}


def test_every_link_leads_somewhere():
    heads = {re.sub(r"[^\w\- ]", "", h.lower()).strip().replace(" ", "-") for h in re.findall(r"^#+ (.+)$", PROSE, flags=re.M)}
    links = [x for x in re.findall(r"\]\(([^)\s]+)\)", PROSE) if not x.startswith("http")]
    assert len(links) > 40 and not [x for x in links if (x[1:] not in heads if x.startswith("#") else not (ROOT / x.split("#")[0]).exists())]


def test_every_setting_of_the_collector_exists():
    code = "".join((ROOT / "collector" / f).read_text(encoding="utf-8-sig") for f in ("Invoke-AfaCollect.ps1", "Invoke-AfaSweep.ps1"))
    known = set(re.findall(r"\$(\w+)", code)) | set(re.findall(r"\[Alias\('(\w+)'\)\]", code))
    lines = [x for x in README.splitlines() if "Invoke-Afa" in x and x.lstrip().startswith(".\\")]
    assert len(lines) >= 6 and not {o for x in lines for o in re.findall(r" -([A-Z]\w+)", x.split("(Get-Credential")[0])} - known
