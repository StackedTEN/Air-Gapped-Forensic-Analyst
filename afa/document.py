"""One document, written as Word, PDF, HTML or plain text (v3.1). Standard library only, no network.

A document is a list of blocks, so the runbooks, the plan, the readout and the report share one writer:

  ("title" | "h1" | "h2" | "p" | "li" | "sub" | "code" | "note" | "small", text)     "sub" is a point under a point
  ("num", text) or ("num", text, its number)  without a number it follows the one right before it, or starts at 1
  ("table", [header, ...], [[cell, ...], ...], [relative column widths] or None)
  ("break",)                                 a new page

Text is taken as it is: nothing in it is read as markup, because evidence quotes what an attacker wrote.
`from_markdown` reads the few marks of our own runbooks, and only those. Control characters, invisible
characters and the ones that turn the direction of text are written out as `\\u202e`, so that a file name cannot
look like another one on paper. The same blocks always give the same bytes.
"""

from __future__ import annotations

import html as _html
import io
import re
import unicodedata
import zipfile
import zlib

_HIDDEN = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\xad\u034f\u2800\u061c\u115f\u1160\u180b-\u180f\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\uffff\ud800-\udfff]"
                     "|[\U0001d173-\U0001d17a\U000e0000-\U000e0fff]")


def clean(text) -> str:
    """What can be printed: a character nobody can see is written as its number."""
    s = str("" if text is None else text).replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
    return _HIDDEN.sub(lambda m: f"\\u{ord(m.group()):04x}", s)


# ---- our own runbooks ----------------------------------------------------------------

def from_markdown(text: str) -> list[tuple]:
    """The marks our runbooks use: # headings, - and 1. lists, ``` code, | tables, > notes. Bold and `code` marks inside a line are removed."""
    def plain(s: str) -> str:
        s = re.sub(r"\*\*([^*]+)\*\*", r"\1", s)
        s = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", r"\1 (\2)", s)
        return re.sub(r"`([^`]+)`", r"\1", s).strip()

    out: list[tuple] = []
    para: list[str] = []
    rows: list[list[str]] = []
    code: list[str] | None = None

    def flush() -> None:
        nonlocal rows
        if para:
            out.append(("p", plain(" ".join(para))))
            para.clear()
        if rows:
            out.append(("table", rows[0], rows[1:], None))
            rows = []

    for line in text.splitlines():
        if line.strip().startswith("```"):
            if code is None:
                flush()
                code = []
            else:
                out.append(("code", "\n".join(code)))
                code = None
            continue
        if code is not None:
            code.append(line)
            continue
        if line.startswith("|"):
            if para:
                flush()
            cells = [plain(c) for c in line.strip().strip("|").split("|")]
            if not all(re.fullmatch(r":?-+:?", c) for c in cells):
                rows.append(cells)
            continue
        if (m := re.match(r"\s+- (.*)", line)):
            flush()
            out.append(("sub", plain(m.group(1))))
            continue
        m = re.match(r"(#{1,3}|-|>|\d+\.)\s+(.*)", line)
        if m:
            flush()
            kind = {"#": "title", "##": "h1", "###": "h2", "-": "li", ">": "note"}.get(m.group(1), "num")
            out.append((kind, plain(m.group(2))) + ((int(m.group(1)[:-1]),) if kind == "num" else ()))
        elif not line.strip():
            flush()
        elif line.startswith("  ") and out and not para and out[-1][0] in ("li", "num", "note", "sub"):
            out[-1] = (out[-1][0], out[-1][1] + " " + plain(line), *out[-1][2:])
        else:
            para.append(line.strip())
    flush()
    if code:
        out.append(("code", "\n".join(code)))
    return out


def _numbered(blocks: list[tuple]):
    """Each block with its number (0 for everything but a numbered point)."""
    n = 0
    for b in blocks:
        n = (b[2] if len(b) > 2 else n + 1) if b[0] == "num" else 0
        yield b, n


def to_text(blocks: list[tuple]) -> str:
    out = []
    for b, n in _numbered(blocks):
        kind = b[0]
        if kind == "table":
            out += ["", " | ".join(clean(c) for c in b[1])] + [" | ".join(clean(c).replace("\n", " ") for c in r) for r in b[2]] + [""]
        elif kind == "break":
            out.append("")
        else:
            t = clean(b[1])
            out.append({"title": f"{t}\n{'=' * min(len(t), 78)}\n", "h1": f"\n{t}\n{'-' * min(len(t), 78)}", "h2": f"\n{t}", "li": f"  - {t}", "sub": f"     - {t}",
                        "num": f"  {n}. {t}", "code": "\n" + "\n".join("    " + x for x in t.split("\n")) + "\n", "note": f"\n! {t}\n"}.get(kind, t + "\n"))
    return "\n".join(out).strip() + "\n"


# ---- HTML ----------------------------------------------------------------------------

_CSS = """body{margin:0;background:#fbf8f1;color:#241c14;font:16px/1.55 system-ui,"Segoe UI",sans-serif}main{max-width:860px;margin:0 auto;padding:40px 24px 80px}
h1{font:600 32px/1.15 Georgia,serif;margin:0 0 18px}h2{font:600 22px/1.25 Georgia,serif;margin:34px 0 10px}h3{font-size:16px;margin:22px 0 6px}
table{border-collapse:collapse;width:100%;margin:12px 0;font-size:14px}th,td{border:1px solid #d9ccb5;padding:6px 9px;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#efe6d3}
pre{background:#f1ead9;border:1px solid #d9ccb5;padding:10px 12px;white-space:pre-wrap;overflow-wrap:anywhere;font-size:13px}.note{border-left:4px solid #b4441d;background:#f8ebe2;padding:9px 14px;margin:14px 0}
.sub{margin-left:24px}.small{font-size:13px;color:#5f5245;overflow-wrap:anywhere}.banner{background:#8c3313;color:#fff;padding:8px 24px;text-align:center;font-weight:600}@media print{body{background:#fff}}"""


def to_html(blocks: list[tuple], title: str = "", banner: str = "") -> str:
    esc = lambda s: _html.escape(clean(s)).replace("\n", "<br>")
    out, opened = [], ""
    for b, n in _numbered(blocks):
        want = {"li": "ul", "sub": "ul", "num": "ol"}.get(b[0], "")
        if want != opened:
            out.append((f"</{opened}>" if opened else "") + (f"<{want}>" if want else ""))
            opened = want
        if b[0] == "table":
            out.append("<table><thead><tr>" + "".join(f"<th>{esc(c)}</th>" for c in b[1]) + "</tr></thead><tbody>"
                       + "".join("<tr>" + "".join(f"<td>{esc(c)}</td>" for c in r) + "</tr>" for r in b[2]) + "</tbody></table>")
        elif b[0] == "code":
            out.append(f"<pre>{_html.escape(clean(b[1]))}</pre>")
        elif b[0] != "break":
            tag, cls = {"title": ("h1", ""), "h1": ("h2", ""), "h2": ("h3", ""), "li": ("li", ""), "num": ("li", ""), "sub": ("li", "sub"), "note": ("p", "note"), "small": ("p", "small")}.get(b[0], ("p", ""))
            out.append(f"<{tag}" + (f' class="{cls}"' if cls else "") + (f' value="{n}"' if n else "") + f">{esc(b[1])}</{tag}>")
    if opened:
        out.append(f"</{opened}>")
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{esc(title)}</title>'
            f"<style>{_CSS}</style></head><body>" + (f'<div class="banner">{esc(banner)}</div>' if banner else "") + "<main>" + "\n".join(out) + "</main></body></html>\n")


# ---- Word ----------------------------------------------------------------------------

_W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
_R = 'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
_HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
_WIDE = 9360            # twentieths of a point between one-inch margins on Letter paper


def _x(s) -> str:
    return _html.escape(clean(s), quote=True)


def _run(text: str, props: str = "") -> str:
    parts = clean(text).split("\n")
    inner = "<w:br/>".join(f'<w:t xml:space="preserve">{_html.escape(p)}</w:t>' for p in parts)
    return f"<w:r>{f'<w:rPr>{props}</w:rPr>' if props else ''}{inner}</w:r>"


def _shares(cols: int, widths) -> list[float]:
    w = list(widths) if widths and len(widths) == cols and min(widths) > 0 else [1] * cols
    return [x / sum(w) for x in w]


def _whole(head: list, rows: list) -> tuple[list, list]:
    """A table in which every row has as many cells as the widest one: nothing is cut off in silence."""
    n = max([len(head), 1, *(len(r) for r in rows)])
    return [*head, *[""] * (n - len(head))], [[*r, *[""] * (n - len(r))] for r in rows]


def _styles() -> str:
    def st(sid, name, size, extra="", para="", based="Normal", bold=False, color=""):
        return (f'<w:style w:type="paragraph" w:styleId="{sid}"><w:name w:val="{name}"/>' + (f'<w:basedOn w:val="{based}"/><w:next w:val="Normal"/>' if based else "") + '<w:qFormat/>'
                f'<w:pPr>{para}</w:pPr><w:rPr>{extra}{"<w:b/>" if bold else ""}{f"<w:color w:val={chr(34)}{color}{chr(34)}/>" if color else ""}<w:sz w:val="{size}"/></w:rPr></w:style>')
    mono = '<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas"/>'
    return (_HEAD + f'<w:styles {_W}><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="Calibri" w:cs="Calibri"/><w:sz w:val="22"/><w:lang w:val="en-US"/></w:rPr></w:rPrDefault></w:docDefaults>'
            + '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/><w:pPr><w:spacing w:after="120" w:line="269" w:lineRule="auto"/></w:pPr></w:style>'
            + st("Title", "Title", 44, para='<w:spacing w:after="200"/>', bold=True)
            + st("Heading1", "heading 1", 30, para='<w:keepNext/><w:spacing w:before="320" w:after="100"/><w:outlineLvl w:val="0"/>', bold=True, color="8C3313")
            + st("Heading2", "heading 2", 24, para='<w:keepNext/><w:spacing w:before="200" w:after="60"/><w:outlineLvl w:val="1"/>', bold=True)
            + st("ListBullet", "List Bullet", 22, para='<w:numPr><w:numId w:val="1"/></w:numPr><w:spacing w:after="60"/>')
            + st("ListBullet2", "List Bullet 2", 22, para='<w:numPr><w:numId w:val="1"/></w:numPr><w:spacing w:after="40"/><w:ind w:left="900" w:hanging="300"/>')
            + st("ListNumber", "List Number", 22, para='<w:spacing w:after="60"/>')
            + st("Code", "Code", 18, mono, '<w:shd w:val="clear" w:color="auto" w:fill="F1EAD9"/><w:spacing w:before="60" w:after="120" w:line="240" w:lineRule="auto"/>')
            + st("Note", "Note", 22, para='<w:pBdr><w:left w:val="single" w:sz="24" w:space="8" w:color="B4441D"/></w:pBdr><w:shd w:val="clear" w:color="auto" w:fill="F8EBE2"/>')
            + st("Small", "Small", 18, para='<w:spacing w:after="80"/>', color="5F5245")
            + st("Cell", "Table Cell", 19, para='<w:spacing w:after="0" w:line="240" w:lineRule="auto"/>') + "</w:styles>")


def to_docx(blocks: list[tuple], title: str = "", banner: str = "", footer: str = "") -> bytes:
    body, lists, prev = [], [], 0
    style = {"title": "Title", "h1": "Heading1", "h2": "Heading2", "li": "ListBullet", "sub": "ListBullet2", "num": "ListNumber", "code": "Code", "note": "Note", "small": "Small"}
    for b, n in _numbered(blocks):
        kind = b[0]
        if kind == "table":
            head, rows = _whole(b[1], b[2])
            grid = [round(s * _WIDE) for s in _shares(len(head), b[3] if len(b) > 3 else None)]

            def row(cells, head: bool) -> str:
                tcs = "".join(f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>{"<w:shd w:val=%sclear%s w:color=%sauto%s w:fill=%sEFE6D3%s/>" % ((chr(34),) * 6) if head else ""}</w:tcPr>'
                              f'<w:p><w:pPr><w:pStyle w:val="Cell"/></w:pPr>{_run(c, "<w:b/>" if head else "")}</w:p></w:tc>' for c, w in zip(cells, grid))
                return f'<w:tr><w:trPr>{"<w:tblHeader/>" if head else ""}</w:trPr>{tcs}</w:tr>'
            edge = "".join(f'<w:{e} w:val="single" w:sz="4" w:space="0" w:color="D9CCB5"/>' for e in ("top", "left", "bottom", "right", "insideH", "insideV"))
            body.append(f'<w:tbl><w:tblPr><w:tblW w:w="{sum(grid)}" w:type="dxa"/><w:tblBorders>{edge}</w:tblBorders><w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="50" w:type="dxa"/><w:left w:w="90" w:type="dxa"/><w:bottom w:w="50" w:type="dxa"/><w:right w:w="90" w:type="dxa"/></w:tblCellMar></w:tblPr>'
                        f'<w:tblGrid>{"".join(f"<w:gridCol w:w={chr(34)}{g}{chr(34)}/>" for g in grid)}</w:tblGrid>{row(head, True)}{"".join(row(r, False) for r in rows)}</w:tbl><w:p><w:pPr><w:pStyle w:val="Cell"/></w:pPr></w:p>')
        elif kind == "break":
            body.append('<w:p><w:r><w:br w:type="page"/></w:r></w:p>')
        else:
            num = ""
            if kind == "num":
                if n != prev + 1 or not lists:
                    lists.append(n)                            # a new list, from this number on
                prev = n
                num = f'<w:numPr><w:ilvl w:val="0"/><w:numId w:val="{len(lists) + 1}"/></w:numPr>'
            sid = style.get(kind)
            body.append("<w:p>" + (f'<w:pPr><w:pStyle w:val="{sid}"/>{num}</w:pPr>' if sid else "") + _run(b[1]) + "</w:p>")
    sect = (f'<w:sectPr><w:headerReference w:type="default" r:id="rId4"/><w:footerReference w:type="default" r:id="rId3"/><w:pgSz w:w="12240" w:h="15840"/>'
            '<w:pgMar w:top="1440" w:right="1440" w:bottom="1300" w:left="1440" w:header="600" w:footer="600" w:gutter="0"/></w:sectPr>')

    def level(fmt, text) -> str:
        return f'<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="{fmt}"/><w:lvlText w:val="{text}"/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="500" w:hanging="300"/></w:pPr></w:lvl>'
    nums = "".join(f'<w:num w:numId="{i + 2}"><w:abstractNumId w:val="1"/><w:lvlOverride w:ilvl="0"><w:startOverride w:val="{at}"/></w:lvlOverride></w:num>' for i, at in enumerate(lists))
    rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    ct = "application/vnd.openxmlformats-officedocument.wordprocessingml"
    field = '<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> PAGE </w:instrText></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>'
    files = {
        "[Content_Types].xml": _HEAD + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
                               + "".join(f'<Override PartName="/word/{p}.xml" ContentType="{ct}.{t}+xml"/>' for p, t in (("document", "document.main"), ("styles", "styles"), ("numbering", "numbering"), ("footer1", "footer"), ("header1", "header")))
                               + '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>',
        "_rels/.rels": _HEAD + f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{rel}/officeDocument" Target="word/document.xml"/>'
                       '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>',
        "docProps/core.xml": _HEAD + f'<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>{_x(title)}</dc:title><dc:language>en-US</dc:language></cp:coreProperties>',
        "word/document.xml": _HEAD + f'<w:document {_W} {_R}><w:body>{"".join(body)}{sect}</w:body></w:document>',
        "word/styles.xml": _styles(),
        "word/numbering.xml": _HEAD + f'<w:numbering {_W}><w:abstractNum w:abstractNumId="0"><w:multiLevelType w:val="singleLevel"/>{level("bullet", "•")}</w:abstractNum><w:abstractNum w:abstractNumId="1"><w:multiLevelType w:val="singleLevel"/>{level("decimal", "%1.")}</w:abstractNum>'
                              f'<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num>{nums}</w:numbering>',
        "word/footer1.xml": _HEAD + f'<w:ftr {_W}><w:p><w:pPr><w:pStyle w:val="Small"/></w:pPr>{_run((footer + "   " if footer else "") + "Page ")}{field}</w:p></w:ftr>',
        "word/header1.xml": _HEAD + f'<w:hdr {_W}><w:p><w:pPr><w:pStyle w:val="Small"/></w:pPr>{_run(banner, "<w:b/>") if banner else ""}</w:p></w:hdr>',
        "word/_rels/document.xml.rels": _HEAD + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                                        + "".join(f'<Relationship Id="rId{i}" Type="{rel}/{t}" Target="{f}.xml"/>' for i, t, f in ((1, "styles", "styles"), (2, "numbering", "numbering"), (3, "footer", "footer1"), (4, "header", "header1"))) + "</Relationships>",
    }
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.compress_type, info.create_system = zipfile.ZIP_DEFLATED, 0
            z.writestr(info, text.encode("utf-8"))
    return out.getvalue()


# ---- PDF -----------------------------------------------------------------------------

# How wide each character of Windows' Western code page is in the two standard fonts, from 32 on (Adobe's published font metrics).
_REG = [int(x) for x in """278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 278 278 584 584 584 556 1015 667 667 722 722 667 611 778 722 278 500 667 556 833 722 778 667 778 722 667 611 722 667 944 667 667 611 278 278 278 469 556 333 556 556 500 556 556 278 556 556 222 222 500 222 833 556 556 556 556 333 500 278 556 500 722 500 500 500 334 260 334 584 761 556 0 222 556 333 1000 556 556 333 1000 667 333 1000 0 611 0 0 222 222 333 333 350 556 1000 333 1000 500 333 944 0 500 667 278 333 556 556 556 556 260 556 333 737 370 556 584 333 737 333 400 584 333 333 333 556 537 278 333 333 365 556 834 834 834 611 667 667 667 667 667 667 1000 722 667 667 667 667 278 278 278 278 722 722 778 778 778 778 778 584 778 722 722 722 722 667 667 611 556 556 556 556 556 556 889 500 556 556 556 556 278 278 278 278 556 556 556 556 556 556 556 584 611 556 556 556 556 500 556 500""".split()]
_BOLD = [int(x) for x in """278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 333 333 584 584 584 611 975 722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 667 778 722 667 611 722 667 944 667 667 611 333 278 333 584 556 333 556 611 556 611 556 333 611 611 278 278 556 278 889 611 611 611 611 389 556 333 611 556 778 556 556 500 389 280 389 584 761 556 0 278 556 500 1000 556 556 333 1000 667 333 1000 0 611 0 0 278 278 500 500 350 556 1000 333 1000 556 333 944 0 500 667 278 333 556 556 556 556 280 556 333 737 370 556 584 333 737 333 400 584 333 333 333 611 556 278 333 333 365 556 834 834 834 611 722 722 722 722 722 722 1000 722 667 667 667 667 278 278 278 278 722 722 778 778 778 778 778 584 778 722 722 722 722 667 667 611 556 556 556 556 556 556 889 556 556 556 556 556 278 278 278 278 611 611 611 611 611 611 611 584 611 611 611 611 611 556 611 556""".split()]
_PAGE_W, _PAGE_H, _SIDE, _TOP, _LOW = 612, 792, 64, 70, 62


def _western(text: str) -> bytes:
    """The bytes the standard fonts can show. Any other character is written as its number: [U+4E00]. The Word file has it as it is."""
    out = b""
    for ch in unicodedata.normalize("NFC", clean(text)).replace("→", "->").replace("↔", "<->"):
        try:
            out += ch.encode("cp1252")
        except UnicodeEncodeError:
            out += f"[U+{ord(ch):04X}]".encode()
    return out


def _width(b: bytes, font: str, size: float) -> float:
    if font == "F3":
        return len(b) * 0.6 * size
    table = _BOLD if font == "F2" else _REG
    return sum(table[c - 32] if c >= 32 else 0 for c in b) * size / 1000


def _wrap(text: str, font: str, size: float, room: float) -> list[bytes]:
    lines: list[bytes] = []
    room = max(room, size * 1.2)                               # one character always fits
    for para in clean(text).split("\n"):
        cur, wide, gap = b"", 0.0, b""
        for part in re.findall(rb" +|[^ ]+", _western(para)):
            if part[:1] == b" ":
                gap = part[:200] if cur or font == "F3" else b""
                continue
            piece = gap + part
            w = _width(piece, font, size)
            if wide + w <= room:
                cur, wide, gap = cur + piece, wide + w, b""
                continue
            if cur:
                lines.append(cur)
                piece = part
            gap = b""
            at, most = 0, int(room / (size * 0.18)) + 1        # no character is narrower, so a line never holds more
            while True:                                        # a hash or a path can be longer than the line
                rest = piece[at:at + most]
                if _width(rest, font, size) <= room and at + most >= len(piece):
                    break
                n, used = 0, 0.0
                while n < len(rest) and used + (step := _width(rest[n:n + 1], font, size)) <= room:
                    used, n = used + step, n + 1
                lines.append(rest[:max(n, 1)])
                at += max(n, 1)
            cur = piece[at:]
            wide = _width(cur, font, size)
        lines.append(cur)
    return lines


class _Pdf:
    def __init__(self):
        self.pages: list[list[str]] = []
        self.new()

    def new(self) -> None:
        self.pages.append([])
        self.y = _PAGE_H - _TOP

    def need(self, h: float) -> None:
        if self.y - h < _LOW and self.y < _PAGE_H - _TOP:
            self.new()

    def text(self, x: float, y: float, line: bytes, font: str, size: float, color: str = "0.14 0.11 0.08") -> None:
        safe = line.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
        self.pages[-1].append(f"BT /{font} {size} Tf {color} rg {x:.2f} {y:.2f} Td ({safe.decode('latin-1')}) Tj ET")

    def box(self, x: float, y: float, w: float, h: float, fill: str) -> None:
        self.pages[-1].append(f"{fill} rg {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f")

    def rule(self, x1: float, y1: float, x2: float, y2: float) -> None:
        self.pages[-1].append(f"0.85 0.80 0.71 RG 0.5 w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S")


# kind -> font, size, line height, indent, space before, space after, color
_LOOK = {"title": ("F2", 22, 27, 0, 0, 12, "0.14 0.11 0.08"), "h1": ("F2", 15, 19, 0, 16, 5, "0.55 0.20 0.07"), "h2": ("F2", 12, 16, 0, 9, 3, "0.14 0.11 0.08"),
         "p": ("F1", 11, 15, 0, 0, 7, "0.14 0.11 0.08"), "li": ("F1", 11, 15, 16, 0, 3, "0.14 0.11 0.08"), "num": ("F1", 11, 15, 20, 0, 3, "0.14 0.11 0.08"), "sub": ("F1", 11, 15, 34, 0, 2, "0.14 0.11 0.08"),
         "code": ("F3", 9, 12, 8, 4, 9, "0.14 0.11 0.08"), "note": ("F1", 11, 15, 12, 5, 10, "0.14 0.11 0.08"), "small": ("F1", 9, 12, 0, 0, 5, "0.37 0.32 0.27")}


def _table(p: _Pdf, head: list, rows: list, widths) -> None:
    full = _PAGE_W - 2 * _SIDE
    head, rows = _whole(head, rows)
    cols = [s * full for s in _shares(len(head), widths)]
    size, lead, pad = 9.5, 12, 5

    def draw(cells, font: str) -> None:
        wrapped = [_wrap(c, font, size, w - 2 * pad) for c, w in zip(cells, cols)]
        left = max(len(w) for w in wrapped)
        at = 0
        while left > 0:                                        # a row longer than the page goes on, on the next one
            fits = int((p.y - _LOW - 2 * pad) // lead)
            if fits < min(left, 3):
                p.new()
                if font == "F1":
                    draw(head, "F2")
                fits = int((p.y - _LOW - 2 * pad) // lead)
            n = min(left, max(fits, 1))
            h = n * lead + 2 * pad
            if font == "F2":
                p.box(_SIDE, p.y - h, full, h, "0.94 0.90 0.83")
            x = _SIDE
            for w, room in zip(wrapped, cols):
                for i, line in enumerate(w[at:at + n]):
                    p.text(x + pad, p.y - pad - size - i * lead + 1, line, font, size)
                p.rule(x, p.y, x, p.y - h)
                x += room
            p.rule(x, p.y, x, p.y - h)
            p.rule(_SIDE, p.y, _SIDE + full, p.y)
            p.rule(_SIDE, p.y - h, _SIDE + full, p.y - h)
            p.y -= h
            at, left = at + n, left - n
    p.need(60)
    draw(head, "F2")
    for r in rows:
        draw(r, "F1")
    p.y -= 12


def to_pdf(blocks: list[tuple], title: str = "", banner: str = "", footer: str = "") -> bytes:
    p, prev = _Pdf(), ""
    for b, n in _numbered(blocks):
        kind, last = b[0], prev
        prev = kind
        if kind == "break":
            p.new()
            continue
        if kind == "table":
            _table(p, b[1], b[2], b[3] if len(b) > 3 else None)
            continue
        font, size, lead, indent, before, after, color = _LOOK.get(kind, _LOOK["p"])
        lines = _wrap(b[1], font, size, _PAGE_W - 2 * _SIDE - indent - (8 if kind in ("code", "note") else 0))
        if p.y < _PAGE_H - _TOP:
            p.y += 6 if kind == last == "code" else -before          # records under each other stand close
        p.need(lead * min(len(lines), 2) + (44 if kind in ("h1", "h2") else 0))      # a heading stays with what follows it
        for i, line in enumerate(lines):
            p.need(lead)
            if kind in ("code", "note"):
                p.box(_SIDE, p.y - lead + (2 if kind == "code" else 1), _PAGE_W - 2 * _SIDE, lead, "0.95 0.92 0.85" if kind == "code" else "0.97 0.92 0.89")
                if kind == "note":
                    p.box(_SIDE, p.y - lead + 1, 3, lead, "0.71 0.27 0.11")
            if i == 0 and kind in ("li", "num", "sub"):
                p.text(_SIDE + indent - (13 if kind == "li" else 14 if kind == "sub" else 17), p.y - size, b"\x95" if kind != "num" else f"{n}.".encode(), font, size, color)
            p.text(_SIDE + indent, p.y - size, line, font, size, color)
            p.y -= lead
        p.y -= after

    objs: list[bytes] = [b"", b""]                              # 1 catalog, 2 pages
    for name in ("Helvetica", "Helvetica-Bold", "Courier"):
        objs.append(f"<< /Type /Font /Subtype /Type1 /BaseFont /{name} /Encoding /WinAnsiEncoding >>".encode())
    lit = lambda s: b"(" + _western(s).replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)") + b")"
    objs.append(b"<< /Title " + lit(title) + b" /Producer (Air-Gapped Forensic Analyst) >>")
    kids = []
    for i, ops in enumerate(p.pages, 1):
        q = _Pdf()
        q.text(_SIDE, 36, (_wrap(footer, "F1", 8.5, 380) or [b""])[0], "F1", 8.5, "0.37 0.32 0.27")
        tail = f"Page {i} of {len(p.pages)}".encode()
        q.text(_PAGE_W - _SIDE - _width(tail, "F1", 8.5), 36, tail, "F1", 8.5, "0.37 0.32 0.27")
        if banner:
            q.text(_SIDE, _PAGE_H - 42, _wrap(banner, "F2", 9, _PAGE_W - 2 * _SIDE)[0], "F2", 9, "0.55 0.20 0.07")
        data = zlib.compress("\n".join(q.pages[0] + ops).encode("latin-1"), 9)
        objs.append(f"<< /Length {len(data)} /Filter /FlateDecode >>\nstream\n".encode() + data + b"\nendstream")
        objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {_PAGE_W} {_PAGE_H}] /Contents {len(objs)} 0 R /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> >>".encode())
        kids.append(len(objs))
    objs[0] = b"<< /Type /Catalog /Pages 2 0 R /Lang (en-US) >>"
    objs[1] = f"<< /Type /Pages /Count {len(kids)} /Kids [{' '.join(f'{k} 0 R' for k in kids)}] >>".encode()
    out, offs = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += f"{i} 0 obj\n".encode() + o + b"\nendobj\n"
    start = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode() + b"".join(f"{o:010d} 00000 n \n".encode() for o in offs)
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R /Info 6 0 R >>\nstartxref\n{start}\n%%EOF\n".encode()
    return bytes(out)


def write(path, blocks: list[tuple], title: str = "", banner: str = "", footer: str = "") -> None:
    """Write the document in the form its file name asks for."""
    from pathlib import Path
    p = Path(path)
    kind = p.suffix.lower()
    if kind == ".docx":
        data = to_docx(blocks, title, banner, footer)
    elif kind == ".pdf":
        data = to_pdf(blocks, title, banner, footer)
    elif kind in (".html", ".htm"):
        data = to_html(blocks, title, banner).encode("utf-8")
    elif kind in (".txt", ".md"):
        data = ((f"{clean(banner)}\n\n" if banner else "") + to_text(blocks)).encode("utf-8")
    else:
        raise ValueError(f"unknown kind of document: {p.name} (use .docx, .pdf, .html or .txt)")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
