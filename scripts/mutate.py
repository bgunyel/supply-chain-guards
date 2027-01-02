#!/usr/bin/env python3
"""Plant each known defect in tests/mutants.py and require the suite to fail.

Run from the repository root, in its environment:

    uv run --group test python scripts/mutate.py [--share INDEX/TOTAL]

With no share it plants every row. With one it plants one of TOTAL shares: every
TOTAL-th row, starting at row INDEX, both counted from 0. The shares of one TOTAL
cover every row exactly once between them, so they can run side by side, as CI
runs them. A share takes every TOTAL-th row, not a block of rows, because a
module's rows stand together and a block would be uneven work. Its output names
the share first and again beside the count. A share checks the unmodified code
as a full run does, for every row and not only its own.

Each mutant gets its own copy of src/, placed first on PYTHONPATH, with a copy
of .github/workflows/ beside it, so the working tree is never modified and
mutants run in parallel. A row names its file from src/supply_chain_guards/, so
one for a workflow starts `../../.github/workflows/`. A mutant is
caught only when the tests ran on it and some failed. The test files named for
the mutated module run first, and the whole suite only when they do not catch
it, so that most mutants are settled without the rest. Exit 0 when every
mutant it planted is caught; 1 when

* the arguments are anything but a share of TOTAL at least 1 and INDEX from 0 to
  TOTAL - 1, or none;
* there are no rows at all, so there is nothing to plant: no test is run;
* the share has no rows, as when there are more shares than rows;
* the suite, or one of those sets of files run by itself, does not pass on an
  unmodified copy, which is checked first: no mutant is run, because tests that
  cannot pass cannot catch anything;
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

#: The whole suite, as pytest is given it.
ALL = ("tests",)
REPORT = "report.xml"


def own_tests(filename: str) -> tuple[str, ...]:
    """The test files named for a module: for cli.py, test_cli.py and test_cli_*.py."""
    stem = Path(filename).stem
    found = {path.relative_to(ROOT).as_posix()
             for pattern in (f"test_{stem}.py", f"test_{stem}_*.py", f"test_*_{stem}.py")
             for path in (ROOT / "tests").glob(pattern)}
    return tuple(sorted(found))


def python(src: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run this Python from the repository root, with the package imported from `src`."""
    env = dict(os.environ, PYTHONPATH=str(src), PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run(
        [sys.executable, *args], cwd=ROOT, env=env, capture_output=True, text=True,
    )


def copy_into(tmp: str) -> Path:
    """Copy what a row can name into `tmp`, and return the copy of src/.

    The workflows stand where they do from the repository's root, so that a test
    that looks for them beside the package finds the copy.
    """
    src = Path(tmp) / "src"
    shutil.copytree(ROOT / "src", src)
    workflows = ROOT / ".github" / "workflows"
    if workflows.is_dir():
        shutil.copytree(workflows, Path(tmp) / ".github" / "workflows")
    return src


def report_of(src: Path, tests: tuple[str, ...]) -> Path:
    """Where pytest reports on these tests. Each set has its own, so none reads another's."""
    return src.parent / (REPORT if tests == ALL else f"own-{REPORT}")


def pytest(src: Path, tests: tuple[str, ...] = ALL) -> subprocess.CompletedProcess[str]:
    """Run the tests until one fails, with pytest's report written beside `src`."""
    return python(src, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
                  f"--junitxml={report_of(src, tests)}", *tests)


def a_test_failed(src: Path, tests: tuple[str, ...] = ALL) -> bool:
    """Whether pytest's report names a failed test.

    Its exit 1 does not say so: a process that ends itself can exit 1 too, and
    so does -x when a test file cannot be collected and no test has run. An
    error in a fixture counts, since a test did run into the defect.
    """
    report = report_of(src, tests)
    if not report.exists():
        return False
    results = ET.parse(report)
    return results.find(".//failure") is not None or any(
        error.get("message") != "collection failure" for error in results.iter("error"))


def import_problem(src: Path) -> str | None:
    """Why the package cannot be imported from `src`, or None when it can."""
    proc = python(src, "-c", IMPORT_EVERY_MODULE)
    for line in proc.stdout.splitlines():
        if line == "every module imported":
            return None
        if line.startswith("import failed: "):
            return line.removeprefix("import failed: ")
    return f"the import exited {proc.returncode}"


def unmodified_run(tests: tuple[str, ...]) -> str | None:
    """Why these tests do not pass on an unmodified copy, or None when they do."""
    with tempfile.TemporaryDirectory(prefix="unmodified-") as tmp:
        src = copy_into(tmp)
        proc = pytest(src, tests)
    if proc.returncode == 0:
        return None
    output = (proc.stdout + proc.stderr).strip()
    return f"pytest exited {proc.returncode}:\n\n{output}"


def unmodified_problem() -> str | None:
    """The same for the suite, and for every set of files a mutant is first put to."""
    sets = sorted({own_tests(filename) for _, filename, _, _ in MUTANTS} - {()})
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        problems = [problem for problem in pool.map(unmodified_run, [ALL, *sets]) if problem]
    return problems[0] if problems else None


def check(mutant: tuple[str, str, str, str]) -> tuple[str, str]:
    mid, filename, old, new = mutant
    with tempfile.TemporaryDirectory(prefix=f"mutant-{mid}-") as tmp:
        src = copy_into(tmp)
        target = src / "supply_chain_guards" / filename
        text = target.read_text()
        if text.count(old) != 1:
            return mid, f"NOT FOUND ({text.count(old)} matches in {filename})"
        target.write_text(text.replace(old, new))
        problem = import_problem(src)
        if problem:
            return mid, f"BROKEN (the package cannot be imported: {problem})"
        own = own_tests(filename)
        if own and pytest(src, own).returncode == 1 and a_test_failed(src, own):
            return mid, "caught"
        code = pytest(src).returncode
        if code == 0:
            return mid, "MISSED"
        if code != 1:
            return mid, f"PYTEST FAILED (exited {code})"
        if not a_test_failed(src):
            return mid, "PYTEST FAILED (exited 1, and no test failed)"
        return mid, "caught"


def share_of(args: list[str]) -> tuple[int, int] | None:
    """The (index, total) the arguments name, or None for every row.

    Raises ValueError, saying what is wrong, for anything else: a mistyped share
    must not run every row, or none, and pass.
    """
    if not args:
        return None
    if len(args) != 2 or args[0] != "--share":
        raise ValueError("usage: mutate.py [--share INDEX/TOTAL]")
    try:
        index, total = (int(part) for part in args[1].split("/"))
    except ValueError:
        raise ValueError(f"--share {args[1]}: not two numbers, INDEX/TOTAL") from None
    if total < 1:
        raise ValueError(f"--share {args[1]}: TOTAL must be at least 1")
    if not 0 <= index < total:
        raise ValueError(f"--share {args[1]}: INDEX runs from 0 to {total - 1}")
    return index, total


def main(args: list[str]) -> int:
    try:
        share = share_of(args)
    except ValueError as error:
        print(error)
        return 1
    rows, of_share = MUTANTS, ""
    if share:
        index, total = share
        rows = MUTANTS[index::total]
        if not rows:
            print(f"share {index}/{total} has no rows: there are {len(MUTANTS)} in all")
            return 1
        # Said first, and again beside the count, which alone would read as the whole check.
        which = f"share {index}/{total}, {len(rows)} of the {len(MUTANTS)} rows"
        print(which, flush=True)
        of_share = f" in {which}"
    elif not rows:
        # "0 of 0 mutants caught" would pass with nothing planted.
        print("there are no mutants to plant: tests/mutants.py has no rows")
        return 1
    problem = unmodified_problem()
    if problem:
        print(f"The suite does not pass on the unmodified code, so no mutant was run.\n{problem}")
        return 1
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        results = list(pool.map(check, rows))
    for mid, outcome in results:
        print(f"{outcome:8s} {mid}" if outcome in ("caught", "MISSED") else f"{mid}: {outcome}")
    failed = [mid for mid, outcome in results if outcome != "caught"]
    print(f"\n{len(results) - len(failed)} of {len(results)} mutants caught{of_share}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
