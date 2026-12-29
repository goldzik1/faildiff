"""A harmless stand-in for malware that notices a virtual machine.

It looks for traces that VMware, VirtualBox, Parallels and QEMU leave in a guest. If it finds one, it ends at
once with exit code 0 and says nothing, as such samples do. Otherwise it works, and its work is harmless as well:
it counts the words of the letters beside it.

Traces of Hyper-V are left out, because Windows Sandbox itself runs on it. No run could be a good one there.
"""

from __future__ import annotations

import os
import sys
import winreg
from collections.abc import Iterator
from pathlib import Path

KEYS = (
    r"SOFTWARE\VMware, Inc.\VMware Tools",
    r"SYSTEM\CurrentControlSet\Services\vmhgfs",
    r"SOFTWARE\Parallels\Parallels Tools",
    r"SOFTWARE\Oracle\VirtualBox Guest Additions",
    r"SYSTEM\CurrentControlSet\Services\VBoxGuest",
    r"HARDWARE\ACPI\DSDT\VBOX__",
    r"SYSTEM\CurrentControlSet\Services\QEMU-GA",
)
DRIVERS = ("vmmouse.sys", "vmhgfs.sys", "prl_fs.sys", "VBoxMouse.sys", "VBoxGuest.sys", "VBoxSF.sys")


def has_key(name: str) -> bool:
    try:
        winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, name).Close()
    except OSError:
        return False
    return True


def is_watched() -> bool:
    drivers = Path(os.environ["SYSTEMROOT"], "System32", "drivers")
    return any(map(has_key, KEYS)) or any((drivers / name).exists() for name in DRIVERS)


def count_words() -> Iterator[str]:
    for letter in sorted(Path("letters").iterdir()):
        yield f"{letter.name};{len(letter.read_text('utf-8').split())}\n"


def main() -> int:
    if is_watched():
        return 0
    with Path("words.csv").open("w", encoding="utf-8") as table:
        table.writelines(count_words())
    return 0


if __name__ == "__main__":
    sys.exit(main())
