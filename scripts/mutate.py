#!/usr/bin/env python3
"""Plant each known defect in tests/mutants.py and require the suite to fail.

Run from the repository root, in its environment:

    uv run --group test python scripts/mutate.py

Each mutant gets its own copy of src/, placed first on PYTHONPATH, so the
working tree is never modified and mutants run in parallel. A mutant is
caught only when the tests ran on it and some failed. Exit 0 when every
mutant is caught; 1 when

* the suite does not pass on an unmodified copy, which is checked first: no
  mutant is run, because a suite that cannot pass cannot catch anything;
* a mutant is MISSED: the suite still passes;
* a mutant's text is NOT FOUND exactly once;
* a mutant is BROKEN: a module of the package can no longer be imported;
* PYTEST FAILED on a mutant in any other way than by a failing test.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from mutants import MUTANTS  # noqa: E402

# It says itself how the imports went. The exit code cannot: a module that ends
# the process while it is imported can still exit 0. Nor can stderr, where a
# traceback may be coloured, or end in a note or in another line of the message.
IMPORT_EVERY_MODULE = r"""
import importlib, pkgutil
try:
    import supply_chain_guards as package
    for module in pkgutil.walk_packages(package.__path__, package.__name__ + "."):
        importlib.import_module(module.name)
    print("\nevery module imported")
except BaseException as error:
    print("\nimport failed:", *f"{type(error).__name__}: {error}".split())
"""

REPORT = "report.xml"


def python(src: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run this Python from the repository root, with the package imported from `src`."""
    env = dict(os.environ, PYTHONPATH=str(src), PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run(
        [sys.executable, *args], cwd=ROOT, env=env, capture_output=True, text=True,
    )


def pytest(src: Path) -> subprocess.CompletedProcess[str]:
    """Run the tests until one fails, with pytest's report written beside `src`."""
    return python(src, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
                  f"--junitxml={src.parent / REPORT}", "tests")


def a_test_failed(src: Path) -> bool:
    """Whether pytest's report names a failed test.

    Its exit 1 does not say so: a process that ends itself can exit 1 too, and
    so does -x when a test file cannot be collected and no test has run. An
    error in a fixture counts, since a test did run into the defect.
    """
    report = src.parent / REPORT
    if not report.exists():
        return False
    tests = ET.parse(report)
    return tests.find(".//failure") is not None or any(
        error.get("message") != "collection failure" for error in tests.iter("error"))


def import_problem(src: Path) -> str | None:
    """Why the package cannot be imported from `src`, or None when it can."""
    proc = python(src, "-c", IMPORT_EVERY_MODULE)
    for line in proc.stdout.splitlines():
        if line == "every module imported":
            return None
        if line.startswith("import failed: "):
            return line.removeprefix("import failed: ")
    return f"the import exited {proc.returncode}"


def unmodified_problem() -> str | None:
    """Why the suite does not pass on an unmodified copy, or None when it does."""
    with tempfile.TemporaryDirectory(prefix="unmodified-") as tmp:
        src = Path(tmp) / "src"
        shutil.copytree(ROOT / "src", src)
        proc = pytest(src)
    if proc.returncode == 0:
        return None
    output = (proc.stdout + proc.stderr).strip()
    return f"pytest exited {proc.returncode}:\n\n{output}"


def check(mutant: tuple[str, str, str, str]) -> tuple[str, str]:
    mid, filename, old, new = mutant
    with tempfile.TemporaryDirectory(prefix=f"mutant-{mid}-") as tmp:
        src = Path(tmp) / "src"
        shutil.copytree(ROOT / "src", src)
        target = src / "supply_chain_guards" / filename
        text = target.read_text()
        if text.count(old) != 1:
            return mid, f"NOT FOUND ({text.count(old)} matches in {filename})"
        target.write_text(text.replace(old, new))
        problem = import_problem(src)
        if problem:
            return mid, f"BROKEN (the package cannot be imported: {problem})"
        code = pytest(src).returncode
        if code == 0:
            return mid, "MISSED"
        if code != 1:
            return mid, f"PYTEST FAILED (exited {code})"
        if not a_test_failed(src):
            return mid, "PYTEST FAILED (exited 1, and no test failed)"
        return mid, "caught"


def main() -> int:
    problem = unmodified_problem()
    if problem:
        print(f"The suite does not pass on the unmodified code, so no mutant was run.\n{problem}")
        return 1
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        results = list(pool.map(check, MUTANTS))
    for mid, outcome in results:
        print(f"{outcome:8s} {mid}" if outcome in ("caught", "MISSED") else f"{mid}: {outcome}")
    failed = [mid for mid, outcome in results if outcome != "caught"]
    print(f"\n{len(results) - len(failed)} of {len(results)} mutants caught")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
