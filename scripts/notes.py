"""Print what CHANGELOG.md says about a version, for the page of its release: python scripts/notes.py 0.1.0"""

from __future__ import annotations

import re
import sys
from pathlib import Path

CHANGELOG = Path(__file__).parents[1] / "CHANGELOG.md"

_CODE = re.compile(r"(^```.*?^```$)", re.MULTILINE | re.DOTALL)
_WRAPPED = re.compile(r"(?<!\n)\n(?!\n|- |$) *")  # a line that only goes on, not a new paragraph or a new item


def notes_of(version: str, changelog: str) -> str:
    """The text below the heading of this version, "" if there is none.

    The page of a release shows every line break, so the lines of a paragraph are joined.
    """
    for section in re.split(r"^## ", changelog, flags=re.MULTILINE)[1:]:
        heading, _, text = section.partition("\n")
        if heading.split()[0] == version:
            parts = _CODE.split(text.strip())
            return "".join(part if part.startswith("```") else _WRAPPED.sub(" ", part) for part in parts)
    return ""


if __name__ == "__main__":
    if not (notes := notes_of(sys.argv[1], CHANGELOG.read_text("utf-8"))):
        sys.exit(f"CHANGELOG.md says nothing about {sys.argv[1]}")
    print(notes)
