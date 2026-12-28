"""Module+RVA of the caller, and what it may be used for. All addresses are made up."""

from __future__ import annotations

import pytest

from conftest import Lab
from faildiff.callsite import Module, ModuleMap, is_direct
from synth import KERNEL, SHARE, Capture, play, reads, runs, script

SYSTEM = r"C:\Windows\System32"
APP = r"C:\Acme\app.exe"


def resolve(*frames: tuple[str, int], base: int = 0x7FF6_0000_0000, size: int = 0x40000, image: str = APP):  # type: ignore[no-untyped-def]
    """A call path from (module path, RVA) pairs, innermost first. An empty path is an address outside all modules."""
    paths = dict.fromkeys(path for path, _ in frames if path)
    modules = [Module(path, base + number * 0x1000_0000, size, 0x66000000, "1.0") for number, path in enumerate(paths)]
    bases = {module.path: module.base for module in modules}
    stack = [KERNEL, *(bases[path] + rva if path else rva for path, rva in frames)]
    return ModuleMap(modules, image_path=image, system_root=r"C:\Windows").call_path(stack)


def test_system_dlls_and_kernel_frames_are_skipped() -> None:
    path = resolve((rf"{SYSTEM}\ntdll.dll", 0x10), (rf"{SYSTEM}\kernelbase.dll", 0x20), (APP, 0x1C40), (APP, 0x1010))
    assert [str(frame) for frame in path.frames] == ["app.exe+0x1c40", "app.exe+0x1010"]
    assert path.via == ("ntdll.dll", "kernelbase.dll")
    assert is_direct(path)


def test_address_layout_does_not_change_the_key() -> None:
    frames = [(rf"{SYSTEM}\ntdll.dll", 0x10), (APP, 0x1C40)]
    assert resolve(*frames, base=0x7FF6_0000_0000).key == resolve(*frames, base=0x7FF7_1234_0000).key


def test_another_build_has_another_key() -> None:
    """Version and time stamp are the same. Only the size tells the builds apart."""
    assert resolve((APP, 0x1C40), size=0x40000).key != resolve((APP, 0x1C40), size=0x41000).key


def test_build_of_the_program_is_not_that_of_a_dll() -> None:
    """An old DLL without ASLR lies at a lower address."""
    modules = [Module(r"C:\Acme\old.dll", 0x1000_0000, 0x5000), Module(APP, 0x7FF6_0000_0000, 0x40000)]
    build = ModuleMap(modules, image_path=APP, system_root=r"C:\Windows").image_build
    assert build and (build.name, build.size) == ("app.exe", 0x40000)


def test_runtime_library_next_to_the_program_is_not_the_caller() -> None:
    path = resolve((rf"{SYSTEM}\ntdll.dll", 0x10), (r"C:\Acme\ucrtbase.dll", 0x99), (APP, 0x1C40))
    assert str(path.frames[0]) == "app.exe+0x1c40"
    assert is_direct(path)


def test_windows_sandbox() -> None:
    """It reads the DLLs of Windows from the computer outside, and Procmon lists them under the name of that share."""
    system = rf"{SHARE}\Windows\System32"
    path = resolve((rf"{system}\ntdll.dll", 0x10), (rf"{system}\kernelbase.dll", 0x20), (APP, 0x1C40))
    assert [str(frame) for frame in path.frames] == ["app.exe+0x1c40"]
    assert is_direct(path)
    path = resolve((rf"{system}\ntdll.dll", 0x10), (rf"{system}\cmd.exe", 0x1C40), image=rf"{SYSTEM}\cmd.exe")
    assert [str(frame) for frame in path.frames] == ["cmd.exe+0x1c40"]


def test_request_that_a_windows_component_makes_for_the_program() -> None:
    path = resolve((rf"{SYSTEM}\ntdll.dll", 1), (rf"{SYSTEM}\wbemcomn.dll", 2), (APP, 0x1C40))
    assert not is_direct(path)
    assert "wbemcomn.dll" in path.via


def test_who_calls_the_program_does_not_ask() -> None:
    """Windows runs a callback of the program. What the callback opens is its own request."""
    path = resolve((rf"{SYSTEM}\ntdll.dll", 1), (APP, 0x1C40), (rf"{SYSTEM}\combase.dll", 2), (APP, 0x20))
    assert (path.via, is_direct(path)) == (("ntdll.dll",), True)


def test_program_that_belongs_to_windows() -> None:
    """rundll32.exe lies in System32, but it is the program under test here."""
    image = rf"{SYSTEM}\rundll32.exe"
    path = resolve((rf"{SYSTEM}\ntdll.dll", 1), (r"C:\Defender\MpOAV.dll", 0x10), (image, 0x20), image=image)
    assert [str(frame) for frame in path.frames] == ["MpOAV.dll+0x10", "rundll32.exe+0x20"]


@pytest.mark.parametrize(
    ("path", "is_named"),
    [
        (r"C:\Windows\Temp\evil.dll", True),
        (r"C:\Windows\Tasks\evil.dll", True),
        (r"C:\Windows\hook.dll", False),
        (r"C:\Windows\SysWOW64\wbem\fastprox.dll", False),
        (r"C:\Windows\WinSxS\amd64_common-controls\comctl32.dll", False),
    ],
)
def test_only_some_folders_of_windows_hold_its_dlls(path: str, is_named: bool) -> None:
    frames = resolve((rf"{SYSTEM}\ntdll.dll", 1), (path, 0x1C40), (APP, 0x20)).frames
    assert (path.rpartition("\\")[2] in {frame.module for frame in frames}) is is_named


def test_code_outside_every_module() -> None:
    """Unpacked or generated code. There is no module name to show and no key to compare."""
    path = resolve((rf"{SYSTEM}\ntdll.dll", 1), ("", 0x1F0_A000_1112))
    assert str(path.frames[0]) == "0x1f0a0001112 (outside every recorded module)"
    assert path.key == ""


def test_no_modules_no_answer() -> None:
    path = ModuleMap([], image_path=APP, system_root=r"C:\Windows").call_path([0x1000])
    assert path.frames == ()
    assert path.key == ""


def test_call_site_in_the_report(lab: Lab) -> None:
    def app(log: Capture, *, result: str = "SUCCESS") -> None:
        process = log.start()
        library = process.load(r"C:\Acme\core.dll")
        for operation, path in reads(10):
            process.main.do(operation, path)
        process.main.do("RegOpenKey", r"HKLM\X", result, at=[(library.path, 0x88), ("", 0x1C40)], via=["shell32.dll"])
        process.exit()

    main = lab.compare(runs(app), play(app, 9, result="ACCESS DENIED")).items[0]
    assert main.good and main.bad
    assert main.good.called_from == main.bad.called_from == ["core.dll+0x88", "app.exe+0x1c40"]
    assert "shell32.dll" in main.bad.through


def test_unpacked_code_in_every_run(lab: Lab) -> None:
    """The same work from another address each time is no difference, and its absence is one."""

    def sample(log: Capture, *, unpacks: bool = True) -> None:
        process = log.start()
        for operation, path in reads(10):
            process.main.do(operation, path)
        if unpacks:
            process.main.do("WriteFile", r"C:\Acme\loot.bin", at=[("?", 0x2B10), ("", 0x1040)])
        process.exit()

    assert lab.compare(runs(sample), play(sample, 9)).differences == 0
    report = lab.compare(runs(sample), play(sample, 9, unpacks=False))
    assert (report.items[0].kind, report.items[0].path) == ("MISSING", r"C:\Acme\loot.bin")


def test_code_that_invents_names_is_recognised_by_its_address(lab: Lab) -> None:
    """The names share no form, so no pattern can be learned. The same instruction makes a new one every time."""
    words = ("orange", "fig", "banana-split", "42", "pea_7", "x", "melon.x9", "kiwi", "plum tart")

    def app(log: Capture, *, stranger: bool = False) -> None:
        process = log.start()
        for operation, path in reads(10):
            process.main.do(operation, path)
        word = words[log.random.randrange(len(words))] if stranger else words[int(log.label[3])]
        process.main.do("CreateFile", rf"C:\Acme\cache\{word}.tmp", at=0x5000)
        if stranger:
            process.main.do("CreateFile", r"C:\Acme\cache\unexpected.tmp", at=0x6000)
        process.exit()

    report = lab.compare(runs(app), play(app, 8))
    assert report.differences == 0
    assert len(report.noise.hidden_new_names) == 1
    report = lab.compare(runs(app), play(app, 8, stranger=True))
    assert [item.path for item in report.items] == [r"C:\Acme\cache\unexpected.tmp"]


@pytest.mark.parametrize(
    ("always", "extra"),
    [
        ([], r"C:\Windows\System32\drivers\acme.sys"),
        ([], r"C:\Acme\cache\run.exe"),
        ([r"C:\Acme\cache\index.tmp"], r"C:\Acme\cache\new.tmp"),
    ],
    ids=["in another folder", "of another type", "from code that also opens fixed names"],
)
def test_new_name_that_no_invention_explains(lab: Lab, always: list[str], extra: str) -> None:
    """One function creates a new cache file in every run. That does not excuse whatever else goes through it."""

    def app(log: Capture, *, word: str, more: tuple[str, ...] = ()) -> None:
        paths = [rf"C:\Acme\cache\{word}.tmp", *always, *more]
        script(*reads(10), *(("CreateFile", path, {"at": 0x5000}) for path in paths))(log)

    good = [play(app, seed, word=word) for seed, word in enumerate(("fig", "banana-split", "pea_7"), 1)]
    report = lab.compare(good, play(app, 9, word="fig", more=(extra,)))
    assert [item.path for item in report.items] == [extra]
