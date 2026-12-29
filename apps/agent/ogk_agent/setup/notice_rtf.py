"""Turn the privacy notice (Markdown) into RTF for the agreement box of the setup wizard.

Only the Markdown that `PRIVACY.md` uses is supported: headings, paragraphs, quotes, one level of bullets, tables,
bold, italic and code. A table row becomes a short list, because the box is too narrow for five columns.

Owner: SV-Client · Task: T-116
"""

from __future__ import annotations

import re
import unicodedata

_BULLET = "\\pard\\fi-240\\li360\\tx360\\sa40\\u8226?\\tab "
_CELL = "\\pard\\li360\\sa40 "
# Code first: a "*" or "\" inside backticks is ordinary text.
_INLINE = re.compile(r"`(?P<code>[^`]+)`|\\(?P<escaped>[*_|`])|(?P<bold>\*\*)|(?P<italic>\*)")
_TABLE_RULE = re.compile(r"\|[\s:|-]+\|")


def rtf_escape(text: str) -> str:
    """Turn any text into pure-ASCII RTF, so no system code page can garble Vietnamese.

    RTF counts in signed 16-bit UTF-16 units, so a character above U+FFFF becomes a surrogate pair.

    Owner: SV-Client · Task: T-116
    """
    out: list[str] = []
    for char in unicodedata.normalize("NFC", text.replace("\r\n", "\n")):
        if char in "\\{}":
            out.append(f"\\{char}")
        elif char == "\n":
            out.append("\\par\n")
        elif " " <= char <= "~":
            out.append(char)
        else:
            raw = char.encode("utf-16-le")
            for start in range(0, len(raw), 2):
                out.append(f"\\u{int.from_bytes(raw[start : start + 2], 'little', signed=True)}?")
    return "".join(out)


def _inline(text: str) -> str:
    """Render bold, italic and code. The braces end every style with its paragraph, even an unclosed one."""
    out: list[str] = []
    styles = {"bold": False, "italic": False}
    position = 0
    for match in _INLINE.finditer(text):
        out.append(rtf_escape(text[position : match.start()]))
        position = match.end()
        kind = match.lastgroup or ""
        if kind in styles:
            styles[kind] = not styles[kind]
            out.append(f"\\{kind[0]}{'' if styles[kind] else '0'} ")
        else:
            out.append(rtf_escape(match[kind]))
    out.append(rtf_escape(text[position:]))
    return "{" + "".join(out) + "}"


def _cells(row: str) -> list[str]:
    """Split one table row into its trimmed cells."""
    return [cell.strip() for cell in row.strip().strip("|").split("|")]


def _table_row(header: list[str], row: str) -> str:
    """One bullet with the first cell, then one "column: value" line for each other cell.

    A row with fewer cells than the header does not match the columns, so its values are shown without names.
    """
    first, *others = _cells(row)
    names = header[1:] if len(others) == len(header) - 1 else [""] * len(others)
    parts = [f"{_BULLET}{_inline(first)}\\par\n"]
    parts += [
        f"{_CELL}{f'{{\\b {rtf_escape(name)}:}} ' if name else ''}{_inline(cell)}\\par\n"
        for name, cell in zip(names, others, strict=True)
        if cell
    ]
    return "".join(parts)


def _line(line: str) -> str:
    """Render one line that is not part of a table. In the notice every paragraph is a single line."""
    if line.startswith("#"):
        marks, title = line.split(" ", 1)
        size = 28 if marks == "#" else 20
        # The whole title is bold, so a bold part inside it must not switch bold off for the rest.
        return f"\\pard\\keepn\\sb160\\sa80{{\\b\\fs{size} {_inline(title.replace('**', ''))}}}\\par\n"
    if line.startswith("- "):
        return f"{_BULLET}{_inline(line[2:])}\\par\n"
    text = line.removeprefix(">").strip()
    return f"\\pard\\sa100 {_inline(text)}\\par\n" if text else ""


def notice_to_rtf(markdown: str) -> str:
    """Return RTF paragraphs with the whole notice, without the RTF header.

    Owner: SV-Client · Task: T-116
    """
    parts: list[str] = []
    header: list[str] = []  # the columns of the table we are in; empty outside a table
    for line in markdown.splitlines():
        if not line.startswith("|"):
            header = []
            if not line.startswith("<!--"):  # the mirror stamp is for the repository, not for the reader
                parts.append(_line(line))
        elif not header:
            header = _cells(line)
        elif not _TABLE_RULE.fullmatch(line.strip()):
            parts.append(_table_row(header, line))
    return "".join(parts)
