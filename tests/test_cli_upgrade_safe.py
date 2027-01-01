"""How `upgrade-safe` ends, and what it leaves in the repository.

uv.lock is written in one place, after both scans have passed and the repository
has been compared with what was copied. So every other ending, a kill
included, leaves it byte for byte the old one, with its permissions, and adds
nothing to the repository. uv and the scanners are the fakes.
"""
from __future__ import annotations

import errno
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import clean_report, risk, snapshot, within, write
from supply_chain_guards import cli, private_copy
from test_cli import candidate_lock, toml_lock, uv_exports

PROJECT = '[project]\nname = "the-project"\nversion = "1.0"\nrequires-python = ">=3.13"\n'
MEMBERS = PROJECT + '[tool.uv.workspace]\nmembers = ["members/*"]\n'
MEMBER = '[project]\nname = "one"\nversion = "1.0"\n'
OLD_LOCK = "# old\n" + toml_lock("a==1.0.1")
NEW_LOCK = candidate_lock("a==1.0.1")
MODE = 0o640


@pytest.fixture
def repo(tmp_path, monkeypatch, tools, guarddog, temporary) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    write(root, {"uv.lock": OLD_LOCK, "pyproject.toml": MEMBERS,
                 "members/one/pyproject.toml": MEMBER})
    (root / "uv.lock").chmod(MODE)
    tools.on("uv", "lock --upgrade", write_lock=NEW_LOCK)
    uv_exports(tools, "a==1.0.1")
    guarddog.answer("a", "1.0.1", clean_report("a"))
    monkeypatch.chdir(root)
    return root


def lock(repo: Path) -> tuple[bytes, int]:
    path = repo / "uv.lock"
    return path.read_bytes(), path.stat().st_mode & 0o777


OLD = (OLD_LOCK.encode(), MODE)
NEW = (NEW_LOCK.encode(), MODE)


def short_lived(repo: Path) -> list[str]:
    return sorted(path.name for path in repo.glob("uv.lock.*"))


# --- every ending but a pass -------------------------------------------------------

def failed_resolution(tools, guarddog):
    tools.on("uv", "lock --upgrade", write_lock="half", exit=1)


def osv_finding(tools, guarddog):
    tools.on("osv-scanner", "--lockfile", exit=1)


def failed_export(tools, guarddog):
    tools.on("uv", "export", exit=2)


def guarddog_finding(tools, guarddog):
    guarddog.answer("a", "1.0.1", clean_report("a", risks=[risk("high")]))


def incomplete_scan(tools, guarddog):
    guarddog.answer("a", "1.0.1", raw="no report", exit=1)


@pytest.mark.parametrize("ending, budget, status", [
    (failed_resolution, None, 1), (osv_finding, None, 1), (failed_export, None, 1),
    (guarddog_finding, None, 1), (incomplete_scan, None, 1), (None, "0", 75),
], ids=["failed-resolution", "osv-finding", "failed-export", "guarddog-finding",
        "incomplete-scan", "unfinished"])
def test_an_ending_but_a_pass_leaves_the_repository_as_it_was(
        repo, tools, guarddog, temporary, capsys, ending, budget, status):
    if ending:
        ending(tools, guarddog)
    before = snapshot(repo)
    argv = ["upgrade-safe", *(["--time-budget", budget] if budget else [])]
    assert cli.main(argv) == status
    assert snapshot(repo) == before and lock(repo) == OLD
    assert list(temporary.iterdir()) == []
    out = capsys.readouterr().out
    assert out.splitlines().count("uv.lock was not changed.") == 1
    assert "restored" not in out
    assert not any(c["args"][0] == "sync" for c in tools.calls("uv"))


@pytest.mark.parametrize("flag", ["--time-budget", "--scan-timeout"])
def test_the_limits_reach_the_sweep(repo, monkeypatch, flag):
    seen = []
    monkeypatch.setattr(cli.guarddog_cached, "main", lambda argv: seen.append(argv[2:]) or 0)
    assert cli.main(["upgrade-safe", flag, "5"]) == 0
    assert seen == [[flag, "5"]]


def running(repo: Path) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-m", "supply_chain_guards.cli", "upgrade-safe"], cwd=repo,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True,
        # A test run in the background inherits SIGINT ignored, and `nohup` SIGHUP.
        preexec_fn=lambda: [signal.signal(s, signal.SIG_DFL)
                            for s in (signal.SIGINT, signal.SIGHUP)])


def end(proc: subprocess.Popen) -> None:
    """Nothing a stopped run started is left running."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def test_a_log_that_is_being_written_is_read_to_its_last_whole_line(tools, guarddog):
    """The tests below poll these logs while a fake writes to them."""
    tools.log_path.write_text('{"tool": "uv", "args": []}\n{"tool": "uv", "ar')
    guarddog.log_path.write_text('["pypi", "scan", "a", "--version", "1"]\n["pypi", "sc')
    assert tools.calls() == [{"tool": "uv", "args": []}]
    assert guarddog.scans() == ["a==1"]


def scanning(phase: str, tools, guarddog):
    """Make one scan take long, and return how to tell that it is running."""
    if phase == "osv":
        tools.on("osv-scanner", "--lockfile", sleep=30)
        return lambda: bool(tools.calls("osv-scanner"))
    guarddog.answer("a", "1.0.1", clean_report("a"), sleep=30)
    return lambda: bool(guarddog.scans())


def wait_for(happened) -> None:
    with within(30):
        while not happened():
            time.sleep(0.01)


@pytest.mark.parametrize("phase", ["osv", "guarddog"])
@pytest.mark.parametrize("signum, to_the_group, status", [
    (signal.SIGINT, True, 130), (signal.SIGTERM, False, 143), (signal.SIGHUP, True, 129),
    (signal.SIGKILL, False, 137),
], ids=["interrupt", "terminate", "hang-up", "kill"])
def test_a_signal_during_a_scan_leaves_the_repository_as_it_was(
        repo, tools, guarddog, temporary, phase, signum, to_the_group, status):
    happened = scanning(phase, tools, guarddog)
    before = snapshot(repo)
    proc = running(repo)
    try:
        wait_for(happened)
        # While the scan runs, the lock is the old one and nothing has been added.
        assert snapshot(repo) == before
        assert [c["lockfile"] for c in tools.calls("osv-scanner")] == [NEW_LOCK]
        (os.killpg if to_the_group else os.kill)(proc.pid, signum)
        proc.wait(timeout=30)
    finally:
        # A scanner the command left behind holds its output open.
        end(proc)
    out = proc.communicate(timeout=30)[0]
    code = proc.returncode
    assert (128 - code if code < 0 else code) == status, out
    assert snapshot(repo) == before and lock(repo) == OLD
    if signum not in (signal.SIGKILL, signal.SIGHUP):
        assert list(temporary.iterdir()) == []


def test_a_uv_that_goes_on_after_the_run_was_stopped_does_not_reach_the_lock(
        repo, tools, temporary, tmp_path):
    marker = tmp_path / "written-late"
    tools.on("uv", "lock --upgrade", sleep=2, write_late=[str(marker), "written late\n"])
    before = snapshot(repo)
    proc = running(repo)
    try:
        wait_for(lambda: any(c["args"][0] == "lock" for c in tools.calls("uv")))
        proc.kill()  # the command alone: its uv goes on
        proc.wait(timeout=30)
        wait_for(marker.exists)
    finally:
        end(proc)
    assert snapshot(repo) == before
    [late] = temporary.glob("*/project/uv.lock")
    assert late.read_text() == "written late\n"


def test_a_copy_that_cannot_be_removed_changes_nothing_else(repo, temporary, monkeypatch):
    real = os.rmdir

    def busy(path, *args, **kwargs):
        if os.path.basename(path).startswith(("project", "supply-chain-guards-copy-")):
            raise OSError(errno.EBUSY, "busy")
        real(path, *args, **kwargs)

    monkeypatch.setattr(os, "rmdir", busy)
    assert cli.main(["upgrade-safe"]) == 0
    assert lock(repo) == NEW
    assert list(temporary.iterdir()) != []


# --- a pass ------------------------------------------------------------------------

def test_a_pass_adopts_the_scanned_bytes_and_keeps_the_permissions(repo, tools, temporary):
    before = snapshot(repo)
    assert cli.main(["upgrade-safe"]) == 0
    assert lock(repo) == NEW
    assert [c["lockfile"] for c in tools.calls("osv-scanner")] == [NEW_LOCK]
    after = snapshot(repo)
    assert after.pop("uv.lock") != before.pop("uv.lock") and after == before
    assert list(temporary.iterdir()) == []


@pytest.mark.parametrize("mode", [0o600, 0o444, 0o664, 0o755])
def test_the_lock_keeps_whatever_permissions_it_had(repo, mode):
    (repo / "uv.lock").chmod(mode)
    previous = os.umask(0o077)
    try:
        assert cli.main(["upgrade-safe"]) == 0
    finally:
        os.umask(previous)
    assert lock(repo) == (NEW_LOCK.encode(), mode)


def test_the_lock_is_replaced_and_never_written_in_place(repo):
    """Whoever has the old file open goes on reading the whole of it."""
    with open(repo / "uv.lock") as reader:
        assert cli.main(["upgrade-safe"]) == 0
        assert reader.read() == OLD_LOCK
    assert lock(repo) == NEW


# --- the comparison ----------------------------------------------------------------

def during_the_sweep(monkeypatch, change) -> None:
    """Make `change` to the repository while GuardDog scans the candidate."""
    real = cli.guarddog_sweep

    def sweep(*args, **kwargs):
        status = real(*args, **kwargs)
        change()
        return status

    monkeypatch.setattr(cli, "guarddog_sweep", sweep)


def changed_to(path: Path, text: str):
    return lambda: write(path.parent, {path.name: text})


def made_a_link(path: Path, target: Path):
    def change():
        target.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(target)
    return change


def now_a_folder(path: Path):
    def change():
        path.unlink()
        path.mkdir()
    return change


CHANGES = {
    "uv.lock changed": ("uv.lock", lambda r: changed_to(r / "uv.lock", "# mine\n")),
    "pyproject.toml changed":
        ("pyproject.toml", lambda r: changed_to(r / "pyproject.toml", MEMBERS + "# more\n")),
    "a member's changed": ("members/one/pyproject.toml", lambda r: changed_to(
        r / "members" / "one" / "pyproject.toml", MEMBER + "# more\n")),
    "uv.toml appeared": ("uv.toml", lambda r: changed_to(r / "uv.toml", "")),
    ".python-version appeared":
        (".python-version", lambda r: changed_to(r / ".python-version", "3.13\n")),
    "a member appeared": ("members/two/pyproject.toml", lambda r: lambda: write(
        r, {"members/two/pyproject.toml": MEMBER.replace("one", "two")})),
    "a folder members match appeared":
        ("members/half", lambda r: lambda: write(r, {"members/half/x": ""})),
    "the lock is gone": ("uv.lock", lambda r: (r / "uv.lock").unlink),
    "the project file is gone": ("pyproject.toml", lambda r: (r / "pyproject.toml").unlink),
    "a member is gone":
        ("members/one/pyproject.toml",
         lambda r: (r / "members" / "one" / "pyproject.toml").unlink),
    "the lock became a link":
        ("uv.lock", lambda r: made_a_link(r / "uv.lock", r / "kept")),
    "the project file became a link":
        ("pyproject.toml", lambda r: made_a_link(r / "pyproject.toml", r / "kept")),
    "the lock became a link out":
        ("uv.lock", lambda r: made_a_link(r / "uv.lock", r.parent / "kept")),
    "the lock became a folder": ("uv.lock", lambda r: now_a_folder(r / "uv.lock")),
    # One that only the reading of it refuses, the lock being as it was.
    "the project file became a link out":
        ("pyproject.toml", lambda r: made_a_link(r / "pyproject.toml", r.parent / "kept")),
}


def after_the_sweep(monkeypatch, when: str, change) -> None:
    """Make `change` to the repository at a point after GuardDog has scanned.

    "during-the-scans" is before anything is compared, "during-the-comparison"
    is while uv is asked about the repository, after every file was read, and
    "during-the-write" is while the new lock is written, after the comparison.
    """
    if when == "during-the-scans":
        return during_the_sweep(monkeypatch, change)
    due: list = []
    during_the_sweep(monkeypatch, lambda: due.append(change))

    def now() -> None:
        while due:
            due.pop()()

    if when == "during-the-comparison":
        real_uv_in = private_copy._uv_in

        def asked(*argv, **kwargs):
            now()
            return real_uv_in(*argv, **kwargs)

        monkeypatch.setattr(private_copy, "_uv_in", asked)
    else:
        real_fsync = os.fsync

        def fsync(descriptor):
            if ours(descriptor):
                now()
            real_fsync(descriptor)

        monkeypatch.setattr(os, "fsync", fsync)


def opened_beside_the_lock(monkeypatch, repo: Path) -> list[str]:
    """Each file made beside uv.lock, from now on."""
    made: list[str] = []
    real = os.open

    def opening(path, flags, *args, **kwargs):
        if str(path).startswith(str(repo / "uv.lock.")):
            made.append(str(path))
        return real(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", opening)
    return made


def without_short_lived(entries: dict) -> dict:
    return {name: entry for name, entry in entries.items()
            if not name.startswith("uv.lock.upgrade-safe-")}


@pytest.mark.parametrize("when", ["during-the-scans", "during-the-comparison",
                                  "during-the-write"])
@pytest.mark.parametrize("case", CHANGES)
def test_a_repository_that_changed_before_the_rename_adopts_nothing(
        repo, tools, capsys, monkeypatch, case, when):
    name, make = CHANGES[case]
    change = make(repo)
    changed: dict = {}

    def change_and_look():
        change()
        changed.update(without_short_lived(snapshot(repo)))

    after_the_sweep(monkeypatch, when, change_and_look)
    made = opened_beside_the_lock(monkeypatch, repo)
    assert cli.main(["upgrade-safe"]) == 1
    # The new file is made only where the first comparison found nothing: a change
    # during it comes after every file was read.
    assert len(made) == (0 if when == "during-the-scans" else 1)
    # The change is kept, and nothing is adopted or added.
    assert changed and snapshot(repo) == changed
    out = capsys.readouterr().out
    assert "The repository changed while the scans ran, so nothing is adopted:" in out
    assert name in out.split("nothing is adopted:")[1].split("Completed scans")[0]
    assert "Completed scans are cached, so another run is short." in out
    assert "uv.lock was not changed." in out
    assert not any(c["args"][0] == "sync" for c in tools.calls("uv"))


@pytest.mark.parametrize("how", ["edited", "a-link-out"])
def test_the_lock_is_read_last(repo, capsys, monkeypatch, how):
    """A change to it during the last look, after the look has read it."""
    change = (changed_to(repo / "uv.lock", "# mine\n") if how == "edited"
              else made_a_link(repo / "uv.lock", repo.parent / "kept"))
    due: list = []
    changed: dict = {}
    real_fsync, real_members = os.fsync, private_copy._Walk.members

    def fsync(descriptor):
        if ours(descriptor):
            due.append(change)
        real_fsync(descriptor)

    def members(walk, base, workspace):
        while due:
            due.pop()()
            changed.update(without_short_lived(snapshot(repo)))
        real_members(walk, base, workspace)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(private_copy._Walk, "members", members)
    assert cli.main(["upgrade-safe"]) == 1
    assert changed and snapshot(repo) == changed
    assert "uv.lock" in capsys.readouterr().out.split("nothing is adopted:")[1]


def test_nothing_is_started_between_the_writing_and_the_rename(repo, monkeypatch):
    seen: list[str] = []
    real_fsync, real_replace, real_run = os.fsync, os.replace, subprocess.run

    def fsync(descriptor):
        if ours(descriptor):
            seen.append("written")
        real_fsync(descriptor)

    def replace(source, target):
        if os.path.basename(target) == "uv.lock":
            seen.append("renamed")
        real_replace(source, target)

    def run(*args, **kwargs):
        seen.append("started")
        return real_run(*args, **kwargs)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    monkeypatch.setattr(subprocess, "run", run)
    assert cli.main(["upgrade-safe"]) == 0
    assert seen[seen.index("written"):seen.index("renamed") + 1] == ["written", "renamed"]


def test_the_config_file_uv_read_from_the_repository_is_compared(repo, capsys, monkeypatch):
    write(repo, {"ci/uv.toml": ""})
    monkeypatch.setenv("UV_CONFIG_FILE", str(repo / "ci" / "uv.toml"))
    during_the_sweep(monkeypatch, changed_to(repo / "ci" / "uv.toml", "offline = true\n"))
    assert cli.main(["upgrade-safe"]) == 1
    assert "    ci/uv.toml" in capsys.readouterr().out and lock(repo) == OLD


def test_a_file_uv_does_not_read_may_change(repo, monkeypatch):
    during_the_sweep(monkeypatch, changed_to(repo / "README.md", "words\n"))
    assert cli.main(["upgrade-safe"]) == 0
    assert lock(repo) == NEW


def test_the_short_lived_file_is_made_only_after_the_comparison(repo, monkeypatch):
    seen = []
    real_compare, real_open = private_copy.changes, os.open

    def compare(copied, *args, **kwargs):
        seen.append(("compared", len(short_lived(repo))))
        return real_compare(copied, *args, **kwargs)

    def opening(path, flags, *args, **kwargs):
        if str(path).startswith(str(repo / "uv.lock.")):
            seen.append(("opened", flags & os.O_EXCL and flags & os.O_CREAT and True))
        return real_open(path, flags, *args, **kwargs)

    during_the_sweep(monkeypatch, lambda: seen.append(("scanned", len(short_lived(repo)))))
    monkeypatch.setattr(private_copy, "changes", compare)
    monkeypatch.setattr(os, "open", opening)
    assert cli.main(["upgrade-safe"]) == 0
    assert seen == [("scanned", 0), ("compared", 0), ("opened", True), ("compared", 1)]


# --- replacing uv.lock -------------------------------------------------------------

NAME = f"uv.lock.upgrade-safe-{'0' * 16}"


@pytest.fixture
def foreseen(monkeypatch) -> str:
    """The short-lived file's name, made one that a test can take first."""
    monkeypatch.setattr(private_copy.secrets, "token_hex", lambda n: "0" * (2 * n))
    return NAME


def test_each_run_takes_a_name_of_its_own(repo, monkeypatch):
    names = []
    real = os.replace

    def replace(source, target):
        if os.path.basename(target) == "uv.lock":
            names.append(os.path.basename(source))
        real(source, target)

    monkeypatch.setattr(os, "replace", replace)
    for _ in range(2):
        assert cli.main(["upgrade-safe"]) == 0
    assert len(set(names)) == 2
    assert all(name.startswith("uv.lock.upgrade-safe-") and len(name) == len(NAME)
               for name in names)


@pytest.mark.parametrize("taken", ["a-file", "a-link-to-a-file", "a-link-to-nothing"])
def test_what_is_already_at_the_name_is_left_alone(repo, capsys, foreseen, taken):
    target = repo.parent / "target"
    if taken == "a-file":
        (repo / foreseen).write_text("someone's\n")
    else:
        if taken == "a-link-to-a-file":
            target.write_text("someone's\n")
        (repo / foreseen).symlink_to(target)
    before = snapshot(repo)
    assert cli.main(["upgrade-safe"]) == 1
    assert snapshot(repo) == before and lock(repo) == OLD
    assert target.exists() == (taken == "a-link-to-a-file")
    assert not target.exists() or target.read_text() == "someone's\n"
    assert "✗ uv.lock could not be replaced" in capsys.readouterr().out


def ours(descriptor: int) -> bool:
    return "uv.lock.upgrade-safe-" in os.readlink(f"/proc/self/fd/{descriptor}")


def full(real):
    def fsync(descriptor):
        if ours(descriptor):
            raise OSError(errno.ENOSPC, "No space left on device")
        real(descriptor)
    return fsync


def refusing(real):
    def replace(source, target):
        if os.path.basename(target) == "uv.lock":
            raise OSError(errno.EACCES, "Permission denied")
        real(source, target)
    return replace


@pytest.mark.parametrize("name, fail, said", [
    ("fsync", full, "No space left on device"),
    ("replace", refusing, "Permission denied"),
], ids=["writing", "renaming"])
def test_a_failure_to_replace_leaves_the_old_lock_and_no_file(repo, tools, capsys, monkeypatch,
                                                              name, fail, said):
    before = snapshot(repo)
    monkeypatch.setattr(os, name, fail(getattr(os, name)))
    assert cli.main(["upgrade-safe"]) == 1
    assert snapshot(repo) == before and lock(repo) == OLD
    out = capsys.readouterr().out
    assert f"✗ uv.lock could not be replaced ({said})." in out
    assert "uv.lock was not changed." in out
    assert not any(c["args"][0] == "sync" for c in tools.calls("uv"))


@pytest.mark.skipif(os.geteuid() == 0, reason="root writes anywhere")
def test_a_folder_that_cannot_be_written_leaves_the_old_lock(repo, capsys):
    before = snapshot(repo)
    repo.chmod(0o500)
    try:
        assert cli.main(["upgrade-safe"]) == 1
    finally:
        repo.chmod(0o755)
    assert snapshot(repo) == before
    assert "uv.lock could not be replaced (Permission denied)" in capsys.readouterr().out


def test_an_interrupt_while_replacing_leaves_no_file(repo, monkeypatch):
    def interrupted(descriptor):
        if ours(descriptor):
            raise KeyboardInterrupt
    before = snapshot(repo)
    monkeypatch.setattr(os, "fsync", interrupted)
    assert cli.main(["upgrade-safe"]) == 130
    assert snapshot(repo) == before


KILLED_BEFORE_THE_RENAME = """\
import os, signal, sys
from supply_chain_guards import cli
real = os.replace
def replace(source, target):
    if os.path.basename(target) == "uv.lock":
        os.kill(os.getpid(), signal.SIGKILL)
    real(source, target)
os.replace = replace
sys.exit(cli.main(["upgrade-safe"]))
"""


def test_what_a_kill_leaves_does_not_stop_or_mislead_the_next_run(repo, tools, capsys):
    proc = subprocess.run([sys.executable, "-c", KILLED_BEFORE_THE_RENAME], cwd=repo,
                          capture_output=True, text=True)
    assert proc.returncode == -signal.SIGKILL, proc.stdout + proc.stderr
    assert lock(repo) == OLD
    [left] = short_lived(repo)
    assert (repo / left).read_bytes() == NEW_LOCK.encode()
    (repo / left).write_text("not the candidate\n")

    assert cli.main(["upgrade-safe"]) == 0
    assert lock(repo) == NEW
    assert short_lived(repo) == [left]
    assert (repo / left).read_text() == "not the candidate\n"
    out = capsys.readouterr().out
    assert f"⚠ {left} is left over from a run that was stopped" in out
    assert "can be deleted" in out


# --- the sync ----------------------------------------------------------------------

def test_the_sync_is_locked_and_runs_in_the_repository_after_adoption(repo, tools):
    assert cli.main(["upgrade-safe"]) == 0
    sync = tools.calls("uv")[-1]
    assert sync["args"] == ["sync", "--all-groups", "--locked"]
    assert sync["cwd"] == str(repo) and sync["lock"] == NEW_LOCK


FAILED_SYNC = """\
✗ uv.lock is updated, and both scans passed it, but uv sync failed: the
  environment may not be in step with it. uv's own error is above. The adopted
  lock may not fit this repository. If uv advises uv lock there, know that it
  would write versions that no scan has read.
  Fix the error above and run uv sync --all-groups --locked, or, if the lock
  does not fit, run upgrade-safe again.
"""


@pytest.mark.parametrize("error", [
    "error: The lockfile at `uv.lock` needs to be updated, but `--locked` was provided.\n",
    "error: Failed to install: a-1.0.1-py3-none-any.whl\n"], ids=["does-not-fit", "another"])
def test_a_failed_sync_says_what_stands_and_names_no_cause(repo, tools, capfd, error):
    tools.on("uv", "sync", stderr=error, exit=2)
    assert cli.main(["upgrade-safe"]) == 1
    assert lock(repo) == NEW
    out, err = capfd.readouterr()
    assert error in err and FAILED_SYNC in out
    assert "uv.lock was not changed." not in out
    # Neither a plain `uv sync` nor `uv lock` is advised.
    assert out.count("uv sync --all-groups") == out.count("uv sync --all-groups --locked")
    assert out.count("uv lock") == 1


def test_the_copy_is_gone_before_the_sync(repo, tools, temporary):
    tools.on("uv", "sync", sleep=30)
    proc = running(repo)
    try:
        wait_for(lambda: any(c["args"][0] == "sync" for c in tools.calls("uv")))
        assert list(temporary.iterdir()) == []
    finally:
        end(proc)
        proc.wait(timeout=30)


def test_an_old_cache_file_in_the_repository_is_left_there(repo, capsys):
    """The sweep removes it from its working folder, for `scan` and `verify` only."""
    write(repo, {".guarddog-cache.json": "{}\n"})
    assert cli.main(["upgrade-safe"]) == 0
    assert (repo / ".guarddog-cache.json").read_text() == "{}\n"
    assert cli.main(["scan"]) == 0
    assert not (repo / ".guarddog-cache.json").exists()
