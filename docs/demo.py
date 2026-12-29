"""Draw docs/demo.gif, the animation in the README, from real output. It needs Pillow and the font Cascadia Mono.

    python docs/demo.py ERROR.txt LOGS

ERROR.txt is what `python -c "import ssl"` printed when a DLL of OpenSSL was missing, and LOGS the folder with the
recordings of that failure (validation/logs/python). The report is made anew, so the animation shows what faildiff
prints today. It ends after one screen, and only the speed is not real: the reader gets more time than faildiff needs.
The last picture is the first one, too, because browsers that play no animations show nothing else.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import NamedTuple

from PIL import Image, ImageDraw, ImageFont

from faildiff.compare import compare
from faildiff.loading import load_runs
from faildiff.report.content import build_report
from faildiff.report.terminal import render_terminal
from faildiff.scope import Selection

COLUMNS, ROWS = 104, 31
SIZE, LINE, MARGIN = 24, 31, 26  # pixels; browsers show the image at about half its size
FONT = "CascadiaMono.ttf"
PROMPT = "PS C:\\logs> "
COMMANDS = 'python -c "import ssl"', "faildiff compare --good good*.pml --bad bad1.pml --process python.exe"

BACKGROUND, TEXT = "#0d1117", "#d1d7e0"
COLOURS = {
    "1": "#ffffff", "2": "#8b949e", "31": "#ff8078", "32": "#4fd268", "33": "#e8b73e", "36": "#5cc8ff",
    "1;31": "#ff8078", "1;32": "#4fd268",
}  # fmt: skip
SHADES = 6  # of each colour, for smooth edges
_CODE = re.compile(r"\x1b\[([\d;]*)m")


class Piece(NamedTuple):
    text: str
    code: str  # of the colour, "" for normal text


Row = list[Piece]


def rows_of(text: str) -> Iterator[Row]:
    """Split coloured text into rows of the screen. A long line goes on in the next row."""
    for line in text.splitlines():
        row, room, code = Row(), COLUMNS, ""
        for part, is_code in _parts(line):
            if is_code:
                code = "" if part in ("", "0") else part
                continue
            while part:
                row.append(Piece(part[:room], code))
                part, room = part[room:], room - len(part[:room])
                if not room and part:
                    yield row
                    row, room = Row(), COLUMNS
        yield row


def _parts(line: str) -> Iterator[tuple[str, bool]]:
    """Texts and colour codes in turn."""
    yield from ((part, bool(number % 2)) for number, part in enumerate(_CODE.split(line)))


class Screen:
    def __init__(self) -> None:
        self._regular, self._bold = (ImageFont.truetype(FONT, SIZE) for _ in range(2))
        self._bold.set_variation_by_axes([700])
        self._regular.set_variation_by_axes([400])
        self._advance = self._regular.getlength("M")
        self._size = round(COLUMNS * self._advance) + 2 * MARGIN, ROWS * LINE + 2 * MARGIN
        self._palette = _palette()

    def draw(self, rows: Sequence[Row], *, cursor: bool = False) -> Image.Image:
        image = Image.new("RGB", self._size, BACKGROUND)
        pen = ImageDraw.Draw(image)
        for number, row in enumerate(rows[:ROWS]):
            column = 0
            for text, code in row:
                place = MARGIN + column * self._advance, MARGIN + number * LINE
                pen.text(place, text, COLOURS.get(code, TEXT), self._bold if code.startswith("1") else self._regular)
                column += len(text)
            if cursor and number == len(rows) - 1:
                left, top = MARGIN + column * self._advance, MARGIN + number * LINE + 2
                pen.rectangle((left, top, left + self._advance, top + LINE - 6), TEXT)
        return image.quantize(palette=self._palette, dither=Image.Dither.NONE)


def _palette() -> Image.Image:
    """One for all pictures, so that each of them only has to store what has changed."""
    ground = _rgb(BACKGROUND)
    colours = [ground]
    for colour in dict.fromkeys([TEXT, *COLOURS.values()]):
        full = _rgb(colour)
        colours += [
            tuple(round(a + (b - a) * step / SHADES) for a, b in zip(ground, full)) for step in range(1, SHADES + 1)
        ]
    image = Image.new("P", (1, 1))
    image.putpalette([value for colour in colours for value in colour])
    return image


def _rgb(text: str) -> tuple[int, ...]:
    return tuple(bytes.fromhex(text.removeprefix("#")))


def frames(screen: Screen, outputs: Sequence[str]) -> Iterator[tuple[Image.Image, int]]:
    """Pictures and how long each of them stays, in milliseconds."""
    rows: list[Row] = []
    for command, output, reading in zip(COMMANDS, outputs, (4000, 12000)):
        for end in range(0, len(command) + 1, 3):
            yield screen.draw([*rows, *rows_of(PROMPT + command[:end])], cursor=True), 50 if end else 700
        rows += rows_of(PROMPT + command)
        yield screen.draw(rows), 900
        top = len(rows) - 1
        rows += [*rows_of(output), Row()]
        if len(rows) > ROWS:  # the command stays visible above its output
            rows = rows[top:]
        yield screen.draw(rows), reading


def report(logs: Path) -> str:
    runs = load_runs([*sorted(logs.glob("good*.pml")), logs / "bad1.pml"], Selection(("python.exe",)))
    return render_terminal(build_report(compare(runs[:3], runs[3:]), top=20), colour=True, width=COLUMNS)


def main(error: Path, logs: Path) -> None:
    pictures, times = zip(*frames(Screen(), [error.read_text("utf-8"), report(logs)]))
    pictures, times = (pictures[-1], *pictures), (3000, *times)
    target = Path(__file__).with_suffix(".gif")
    pictures[0].save(target, save_all=True, append_images=pictures[1:], duration=times, loop=0, optimize=False)
    print(f"{target}: {len(pictures)} pictures, {sum(times) / 1000:.0f} s, {target.stat().st_size / 1024:.0f} KB")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
