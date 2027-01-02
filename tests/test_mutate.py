"""The mutation check: what counts as caught, and what must never count.

The rule under test: a mutant is caught only when the tests ran on it and some
failed. Each test runs the real script in a small repository of its own, with
one module, one test file and the rows the test plants.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import venv
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "mutate.py"

CAUGHT = ("wrong-sum", "calc.py", "a + b", "a - b")


@pytest.fixture
def mutate(tmp_path, monkeypatch):
    """Run the script on `rows`; `addopts` reaches every pytest it starts."""
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)
    root = tmp_path / "repo"
    package = root / "src" / "supply_chain_guards"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("")
    (package / "calc.py").write_text("def add(a, b):\n    return a + b\n")
    (root / "scripts").mkdir()
    shutil.copy(SCRIPT, root / "scripts")
    (root / "tests").mkdir()
    (root / "tests" / "test_calc.py").write_text(
        "from supply_chain_guards.calc import add\n\n"
        "def test_add():\n    assert add(2, 3) == 5\n")

    def run(*rows, args: tuple[str, ...] = (), addopts: str = "",
            python: str | Path = sys.executable):
        (root / "tests" / "mutants.py").write_text(f"MUTANTS = {list(rows)!r}\n")
        proc = subprocess.run(
            [python, "scripts/mutate.py", *args], cwd=root,
            env=dict(os.environ, PYTEST_ADDOPTS=addopts), capture_output=True, text=True,
        )
        return proc.returncode, proc.stdout + proc.stderr

    run.root = root
    return run


def assert_refused(code: int, out: str) -> None:
    assert code == 1
    assert "does not pass on the unmodified code" in out
    assert "caught" not in out


# --- the unmodified code comes first ----------------------------------------

# The ids are given because pytest would build them from the values, and -k
# selects by id: `-k matches_nothing_at_all` would then find this very test.
@pytest.mark.parametrize("addopts, why", [
    pytest.param("--no-such-option", "exited 4", id="usage-error"),
    pytest.param("-k matches_nothing_at_all", "exited 5", id="no-tests-run"),
])
def test_a_pytest_that_cannot_run_the_tests_catches_nothing(mutate, addopts, why):
    code, out = mutate(CAUGHT, addopts=addopts)
    assert_refused(code, out)
    assert why in out


def test_a_python_without_pytest_catches_nothing(mutate, tmp_path):
    # It exits 1, as a failing test does.
    venv.create(tmp_path / "bare")
    code, out = mutate(CAUGHT, python=tmp_path / "bare" / "bin" / "python")
    assert_refused(code, out)
    assert "No module named pytest" in out


def test_a_test_that_already_fails_catches_nothing(mutate):
    tests = mutate.root / "tests" / "test_calc.py"
    tests.write_text(tests.read_text() + "\ndef test_broken():\n    assert add(1, 1) == 3\n")
    code, out = mutate(CAUGHT)
    assert_refused(code, out)
    assert "test_broken" in out


# --- a row that breaks the package ------------------------------------------

@pytest.mark.parametrize("new, why", [
    ("a +", "SyntaxError"),
    ("a + b\n\nraise RuntimeError('planted')", "RuntimeError: planted"),
    # These two end the import as a success does.
    ("a + b\n\nraise SystemExit(0)", "SystemExit: 0"),
    ("a + b\n\n__import__('os')._exit(0)", "the import exited 0"),
])
@pytest.mark.parametrize("filename", ["calc.py", "untested.py"])
def test_a_row_that_breaks_an_import_is_broken_not_caught(mutate, filename, new, why):
    package = mutate.root / "src" / "supply_chain_guards"
    shutil.copy(package / "calc.py", package / "untested.py")
    code, out = mutate(CAUGHT, ("breaks-it", filename, "a + b", new))
    assert code == 1
    [line] = [line for line in out.splitlines() if "breaks-it" in line]
    assert "BROKEN" in line and why in line
    assert "1 of 2 mutants caught" in out


@pytest.mark.parametrize("variable", [None, "FORCE_COLOR", "PYTHON_COLORS", "PYTHONVERBOSE"])
def test_a_broken_row_shows_its_whole_error_and_nothing_else(mutate, monkeypatch, variable):
    # Each variable changes what Python writes to stderr, and so do the note and
    # the second line of the message.
    if variable:
        monkeypatch.setenv(variable, "1")
    code, out = mutate(CAUGHT, ("breaks-it", "calc.py", "a + b", (
        "a + b\n\nerror = RuntimeError('planted\\n  on two lines')\n"
        "error.add_note('a note')\nraise error")))
    assert code == 1
    assert ("breaks-it: BROKEN (the package cannot be imported: "
            "RuntimeError: planted on two lines)") in out.splitlines()


# --- a pytest that fails without a failing test ------------------------------

@pytest.mark.parametrize("old, new, why", [
    ("return a + b", "__import__('os')._exit(3)", "exited 3"),
    ("return a + b", "__import__('os').kill(__import__('os').getpid(), 9)", "exited -9"),
    # These exit 1, as a failing test does.
    ("return a + b", "__import__('os')._exit(1)", "exited 1, and no test failed"),
    ("return a + b", "__import__('pytest').exit('planted', returncode=1)",
     "exited 1, and no test failed"),
    # The package imports, but the test file does not find what it imports from it.
    ("def add", "def plus", "exited 1, and no test failed"),
])
def test_a_pytest_that_ends_without_a_failed_test_is_not_a_catch(mutate, old, new, why):
    # With another test file after the one that cannot be collected, pytest -x
    # exits 1 rather than 2, and still no test has run.
    (mutate.root / "tests" / "test_other.py").write_text("def test_other():\n    pass\n")
    code, out = mutate(CAUGHT, ("ends-pytest", "calc.py", old, new))
    assert code == 1
    assert f"ends-pytest: PYTEST FAILED ({why})" in out.splitlines()
    assert "1 of 2 mutants caught" in out


def test_a_defect_that_fails_a_fixture_is_caught(mutate):
    # pytest calls it an error and not a failure, but a test did run into it.
    (mutate.root / "tests" / "test_calc.py").write_text(
        "import pytest\nfrom supply_chain_guards.calc import add\n\n"
        "@pytest.fixture\ndef five():\n    assert add(2, 3) == 5\n\n"
        "def test_add(five):\n    pass\n")
    code, out = mutate(CAUGHT)
    assert code == 0
    assert "1 of 1 mutants caught" in out


# --- nothing to plant ---------------------------------------------------------

def test_a_check_with_no_rows_fails(mutate):
    """"0 of 0 mutants caught" would pass with nothing planted."""
    assert mutate() == (1, "there are no mutants to plant: tests/mutants.py has no rows\n")


def test_a_check_with_no_rows_runs_no_test(mutate, tmp_path):
    ran = tmp_path / "ran"
    another(mutate, f"def test_other():\n    open({str(ran)!r}, 'w').close()\n")
    mutate()
    assert not ran.exists()


# --- the outcomes that were there before ------------------------------------

def test_every_row_caught_is_the_only_pass(mutate):
    code, out = mutate(CAUGHT, ("wrong-product", "calc.py", "a + b", "a * b"))
    assert code == 0
    assert "2 of 2 mutants caught" in out


@pytest.mark.parametrize("row, line", [
    (("no-change", "calc.py", "a + b", "a + b"), "MISSED   no-change"),
    (("absent", "calc.py", "a / b", "a - b"), "absent: NOT FOUND (0 matches in calc.py)"),
    (("twice", "calc.py", "a", "c"), "twice: NOT FOUND (3 matches in calc.py)"),
])
def test_a_row_that_is_not_caught_fails_the_check(mutate, row, line):
    code, out = mutate(CAUGHT, row)
    assert code == 1
    assert line in out.splitlines()
    assert "1 of 2 mutants caught" in out


def test_the_working_tree_is_not_modified(mutate):
    def contents():
        # Without the rows, which `mutate` writes, and Python's cache of them.
        return {path: path.read_bytes() for path in mutate.root.rglob("*")
                if path.is_file() and path.stem.split(".")[0] != "mutants"}

    before = contents()
    mutate(CAUGHT, ("breaks-it", "calc.py", "a + b", "a +"))
    assert contents() == before


# --- the module's own tests run first ---------------------------------------

def another(mutate, body: str) -> None:
    """A test file that is not named for the module."""
    (mutate.root / "tests" / "test_other.py").write_text(body)


def test_what_the_modules_own_tests_catch_is_not_put_to_the_rest(mutate, tmp_path):
    ran = tmp_path / "ran"
    another(mutate, f"def test_other():\n    open({str(ran)!r}, 'a').write('x')\n")
    code, out = mutate(CAUGHT)
    assert (code, "1 of 1 mutants caught" in out) == (0, True), out
    # Once, on the unmodified code.
    assert ran.read_text() == "x"


def test_what_only_another_file_catches_is_caught(mutate):
    (mutate.root / "tests" / "test_calc.py").write_text("def test_nothing():\n    pass\n")
    another(mutate, "from supply_chain_guards.calc import add\n\n"
                    "def test_add():\n    assert add(2, 3) == 5\n")
    code, out = mutate(CAUGHT)
    assert (code, "1 of 1 mutants caught" in out) == (0, True), out


def test_own_tests_that_cannot_pass_by_themselves_catch_nothing(mutate):
    """They would pass among the others and fail alone, on any mutant and on none."""
    (mutate.root / "tests" / "test_calc.py").write_text(
        "import sys\n\ndef test_add():\n    assert 'test_other' in sys.modules\n")
    another(mutate, "def test_other():\n    pass\n")
    code, out = mutate(CAUGHT)
    assert_refused(code, out)


# --- a row for a workflow -----------------------------------------------------

def test_a_row_can_plant_a_defect_in_a_workflow(mutate):
    """A test reads it beside the package, so it sees the copy the defect is in."""
    workflow = mutate.root / ".github" / "workflows" / "w.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text("run: audit\n")
    another(mutate, "from pathlib import Path\nimport supply_chain_guards as package\n\n"
                    "def test_other():\n"
                    "    root = Path(package.__file__).parents[2]\n"
                    "    assert (root / '.github/workflows/w.yml').read_text() == 'run: audit\\n'\n")
    code, out = mutate(("workflow", "../../.github/workflows/w.yml", "audit", "nothing"))
    assert (code, "1 of 1 mutants caught" in out) == (0, True), out
    assert workflow.read_text() == "run: audit\n"


# --- one share of the rows ----------------------------------------------------

#: Five rows, which neither 2, 3 nor 4 shares divide evenly.
FIVE = [(f"row-{number}", "calc.py", "a + b", "a - b") for number in range(5)]


def rows_caught(out: str) -> list[str]:
    return [line.split()[1] for line in out.splitlines() if line.startswith("caught ")]


@pytest.mark.parametrize("total, shares", [
    (1, [["row-0", "row-1", "row-2", "row-3", "row-4"]]),
    (3, [["row-0", "row-3"], ["row-1", "row-4"], ["row-2"]]),
    (4, [["row-0", "row-4"], ["row-1"], ["row-2"], ["row-3"]]),
])
def test_the_shares_together_run_every_row_exactly_once(mutate, total, shares):
    ran = []
    for index in range(total):
        code, out = mutate(*FIVE, args=("--share", f"{index}/{total}"))
        assert code == 0, out
        ran.append(rows_caught(out))
    assert ran == shares


@pytest.mark.parametrize("rows, share", [
    pytest.param(2, "2/3", id="more-shares-than-rows"),
    pytest.param(1, "1/2", id="the-first-share-past-the-rows"),
    pytest.param(0, "0/1", id="no-rows-at-all"),
])
def test_a_share_with_no_rows_fails_the_check(mutate, rows, share):
    code, out = mutate(*FIVE[:rows], args=("--share", share))
    assert code == 1
    assert f"share {share} has no rows" in out
    assert "caught" not in out


@pytest.mark.parametrize("args, why", [
    pytest.param(("--share", "4/4"), "INDEX runs from 0 to 3", id="index-past-the-last"),
    pytest.param(("--share", "-1/4"), "INDEX runs from 0 to 3", id="index-below-zero"),
    pytest.param(("--share", "0/0"), "TOTAL must be at least 1", id="total-of-zero"),
    pytest.param(("--share", "0/-1"), "TOTAL must be at least 1", id="total-below-zero"),
    pytest.param(("--share", "one/4"), "not two numbers", id="index-not-a-number"),
    pytest.param(("--share", "0/four"), "not two numbers", id="total-not-a-number"),
    pytest.param(("--share", "/"), "not two numbers", id="both-left-out"),
    pytest.param(("--share", "1"), "not two numbers", id="no-total"),
    pytest.param(("--share", "0/4/2"), "not two numbers", id="three-parts"),
    pytest.param(("--share",), "usage:", id="no-share-after-the-option"),
    pytest.param(("--shard", "0/4"), "usage:", id="unknown-option"),
    pytest.param(("0/4",), "usage:", id="share-without-the-option"),
    pytest.param(("--share", "0/4", "extra"), "usage:", id="something-after-the-share"),
])
def test_an_invalid_share_fails_the_check(mutate, args, why):
    """A mistyped one must not run every row, or none, and pass."""
    code, out = mutate(*FIVE, args=args)
    assert code == 1
    assert why in out
    assert "Traceback" not in out
    assert "caught" not in out


def test_a_share_says_which_rows_its_count_is_of(mutate):
    """"2 of 2 mutants caught" alone would read as the whole check."""
    code, out = mutate(*FIVE, args=("--share", "0/3"))
    assert code == 0, out
    assert out.splitlines()[0] == "share 0/3, 2 of the 5 rows"
    assert out.splitlines()[-1] == "2 of 2 mutants caught in share 0/3, 2 of the 5 rows"


def test_without_a_share_the_output_names_none(mutate):
    code, out = mutate(CAUGHT)
    assert (code, out) == (0, "caught   wrong-sum\n\n1 of 1 mutants caught\n")


def test_a_missed_mutant_in_a_share_fails_that_share(mutate):
    rows = (CAUGHT, ("no-change", "calc.py", "a + b", "a + b"),
            ("wrong-product", "calc.py", "a + b", "a * b"))
    code, out = mutate(*rows, args=("--share", "1/2"))
    assert code == 1
    assert "MISSED   no-change" in out.splitlines()
    assert "0 of 1 mutants caught in share 1/2, 1 of the 3 rows" in out
    code, out = mutate(*rows, args=("--share", "0/2"))
    assert code == 0, out
    assert "2 of 2 mutants caught in share 0/2, 2 of the 3 rows" in out


def test_a_share_checks_the_unmodified_code_before_it_plants_anything(mutate):
    tests = mutate.root / "tests" / "test_calc.py"
    tests.write_text(tests.read_text() + "\ndef test_broken():\n    assert add(1, 1) == 3\n")
    code, out = mutate(CAUGHT, CAUGHT, args=("--share", "1/2"))
    assert_refused(code, out)


def test_a_share_checks_the_unmodified_code_as_a_full_run_does(mutate):
    """Also the test files that only another share's rows are first put to."""
    (mutate.root / "src" / "supply_chain_guards" / "other.py").write_text("TWO = 2\n")
    # It passes in the whole suite and fails by itself.
    another(mutate, "import sys\n\ndef test_other():\n    assert 'test_calc' in sys.modules\n")
    rows = (CAUGHT, ("others-row", "other.py", "2", "3"))
    code, out = mutate(*rows, args=("--share", "0/2"))
    assert_refused(code, out)
    assert "test_other" in out
