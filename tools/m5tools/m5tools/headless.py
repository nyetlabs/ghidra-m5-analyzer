"""Import an M5.9.2 image and run one headless script.

The processor is the stock MCS-96 module (80C196). This does not use the
ME7 helper: that loads a C166 image at 0x800000.

The external flash is 128KB or 256KB. The CPU address space is 16 bits.
On these images the file offset equals the CPU address inside bank 0.
Bytes 0x000-0x1FF are the internal register file and are left out. Each
bank is its own program: file offset ``bank * 64KB + 0x200`` is CPU 0x200.

The GUI loader in the extension does the same slice. This command keeps
working before that extension is installed, by handing BinaryLoader a
staged bank.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from m5tools.layout import BANK, FLASH_BASE

KEEP = re.compile(r"M5Seed|M5 Layout|ERROR|Import succeeded|Analysis succeeded|reset:|vector |seeded ")


def die(message: str) -> None:
    raise SystemExit(f"m5ghidra: {message}")


def repo_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        scripts = parent / "ghidra-extension" / "ghidra_scripts"
        if scripts.is_dir():
            return parent
    die("run from a ghidra-m5-analyzer checkout")


def find_ghidra() -> Path:
    env = os.environ.get("GHIDRA_INSTALL_DIR")
    if env:
        path = Path(env)
        if (path / "support" / "analyzeHeadless").is_file():
            return path
        die(f"GHIDRA_INSTALL_DIR has no support/analyzeHeadless: {path}")
    for candidate in (Path("/usr/local/ghidra"), Path.home() / "ghidra"):
        if (candidate / "support" / "analyzeHeadless").is_file():
            return candidate
    found = sorted(Path("/usr/local").glob("ghidra_*"), reverse=True)
    for candidate in found:
        if (candidate / "support" / "analyzeHeadless").is_file():
            return candidate
    die("Ghidra not found. Set GHIDRA_INSTALL_DIR.")


def _windows_java() -> bool:
    # Cygwin Python is posix. The JDK on this machine is a Windows build, and
    # that JVM cannot open a /usr or /home classpath.
    return os.name == "nt" or sys.platform.startswith("cygwin")


def _win_path(path: Path) -> str:
    if not sys.platform.startswith("cygwin"):
        return str(path)
    return subprocess.check_output(["cygpath", "-w", str(path)], text=True).strip()


def _win_arg(arg: str) -> str:
    if sys.platform.startswith("cygwin") and arg and Path(arg).exists():
        return _win_path(Path(arg))
    return arg


def headless_argv(install: Path, args: list[str]) -> list[str]:
    bat = install / "support" / "analyzeHeadless.bat"
    shell = install / "support" / "analyzeHeadless"
    if bat.is_file() and _windows_java():
        return ["cmd", "/c", _win_path(bat), *[_win_arg(a) for a in args]]
    if shell.is_file():
        return [str(shell), *args]
    if bat.is_file():
        return [str(bat), *args]
    die(f"no analyzeHeadless in {install}")


def project_dir() -> Path:
    env = os.environ.get("M5_PROJECT")
    if env:
        path = Path(env)
        if not path.is_dir():
            die(f"M5_PROJECT is not a directory: {path}")
        return path
    return (repo_root().parent / "ghidra-projects" / "M592").resolve()


def cmd_init(image: Path, bank: int) -> int:
    data = image.read_bytes()
    start = bank * BANK + FLASH_BASE
    end = (bank + 1) * BANK
    if end > len(data) or start >= len(data):
        die(f"{image.name} has no bank {bank} ({len(data)} bytes)")
    install = find_ghidra()
    project = project_dir()
    headless = project / "headless"
    headless.mkdir(parents=True, exist_ok=True)
    stem = image.stem if bank == 0 else f"{image.stem}-bank{bank}"
    with tempfile.TemporaryDirectory() as tmp:
        staged = Path(tmp) / f"{stem}.bin"
        staged.write_bytes(data[start:end])
        log = headless / f"{stem}.log"
        print(f"importing {stem} at CPU 0x{FLASH_BASE:X} (log: {log})")
        args = [
            str(headless), "M592",
            "-import", str(staged), "-overwrite",
            "-loader", "BinaryLoader", "-loader-baseAddr", hex(FLASH_BASE),
            "-processor", "MCS96:LE:16:default", "-cspec", "default",
            "-scriptPath", str(repo_root() / "ghidra-extension" / "ghidra_scripts"),
        ]
        # After analysis. A pre-script disassembly of 0x2080 does not survive:
        # auto-analysis types those bytes as a pointer into the register file.
        if bank == 0:
            args += ["-postScript", "M5Seed.java"]
        completed = subprocess.run(headless_argv(install, args), check=False, capture_output=True, text=True)
    text = (completed.stdout or "") + (completed.stderr or "")
    log.write_text(text, encoding="utf-8", newline="\n")
    for line in text.splitlines():
        if KEEP.search(line):
            line = re.sub(r"^\s*INFO\s+", "  ", line)
            line = re.sub(r"\s+\((?:HeadlessAnalyzer|GhidraScript)\)\s*$", "", line)
            print(line)
    return completed.returncode


def resolve_script(script: Path) -> Path:
    if script.is_file():
        return script
    bundled = repo_root() / "ghidra-extension" / "ghidra_scripts" / script.name
    if bundled.is_file():
        return bundled
    die(f"missing {script}")


def cmd_run(program: str, script: Path, script_args: list[str], write: bool) -> int:
    script = resolve_script(script)
    install = find_ghidra()
    name = program if program.endswith(".bin") else program + ".bin"
    args = [
        str(project_dir() / "headless"), "M592",
        "-process", name, "-noanalysis",
    ]
    if not write:
        args.append("-readOnly")
    args += [
        "-scriptPath", str(script.parent),
        "-postScript", script.name, *script_args,
    ]
    argv = headless_argv(install, args)
    completed = subprocess.run(argv, check=False, capture_output=True, text=True)
    text = (completed.stdout or "") + (completed.stderr or "")
    marker = script.name + ">"
    for line in text.splitlines():
        if marker not in line and "ERROR" not in line:
            continue
        line = re.sub(r".*" + re.escape(marker) + r" ?", "", line)
        line = re.sub(r" \(GhidraScript\)\s*$", "", line)
        print(line)
    return completed.returncode


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Import an M5.9.2 image into Ghidra")
    sub = parser.add_subparsers(dest="cmd", required=True)
    init = sub.add_parser("init", help="import one 64KB bank at CPU 0x200")
    init.add_argument("image", type=Path)
    init.add_argument("--bank", type=int, default=0, help="64KB window; 0 seeds the interrupt vectors")
    run = sub.add_parser("run", help="run one script against an imported program")
    run.add_argument("--write", action="store_true",
                     help="allow disassembly and function creation; saved into the project")
    run.add_argument("program")
    run.add_argument("script", type=Path)
    run.add_argument("script_args", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.cmd == "init":
        if not args.image.is_file():
            die(f"missing {args.image}")
        code = cmd_init(args.image, args.bank)
    else:
        code = cmd_run(args.program, args.script, args.script_args, args.write)
    if code:
        raise SystemExit(code)


if __name__ == "__main__":
    main()
