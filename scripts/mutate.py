#!/usr/bin/env python3
"""Plant each known defect in tests/mutants.py and require the suite to fail.

Run from the repository root, in its environment:

    uv run --group test python scripts/mutate.py

Each mutant gets its own copy of src/, placed first on PYTHONPATH, so the
working tree is never modified and mutants run in parallel. Exit 0 when
every mutant is caught; 1 when one is missed or its text is not found
exactly once.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from mutants import MUTANTS  # noqa: E402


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
        env = dict(os.environ, PYTHONPATH=str(src), PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "tests"],
            cwd=ROOT, env=env, capture_output=True, text=True,
        )
        return mid, "caught" if proc.returncode != 0 else "MISSED"


def main() -> int:
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        results = list(pool.map(check, MUTANTS))
    for mid, outcome in results:
        print(f"{outcome:8s} {mid}" if outcome in ("caught", "MISSED") else f"{mid}: {outcome}")
    failed = [mid for mid, outcome in results if outcome != "caught"]
    print(f"\n{len(results) - len(failed)} of {len(results)} mutants caught")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
