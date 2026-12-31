"""The five commands: what each runs, what it refuses, and what it leaves behind.

The rule under test for `upgrade-safe`: a candidate lock is adopted only when
both scans pass it, and every other ending — a failed scan, an unfinished
one, an interrupt, a termination — leaves uv.lock exactly as it was.
"""
from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import FAILURES, clean_report, pypi_wheels, risk, within
from supply_chain_guards import cli

def toml_lock(*pins: str) -> str:
    blocks = ['version = 1\n\n[[package]]\nname = "the-project"\nsource = { virtual = "." }\n']
    for pin in pins:
        name, version = pin.split("==")
        blocks.append(f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
                      'source = { registry = "https://pypi.org/simple" }\n'
                      f"{pypi_wheels(name, version)}\n")
    return "\n".join(blocks)


def candidate_lock(*pins: str) -> str:
    """The lock `uv lock --upgrade` leaves, told from the old one by its comment."""
    return "# candidate\n" + toml_lock(*pins)


#: What osv-scanner or uv can end with that is not a pass: also the codes that
#: mean something else coming from this command, and 128, which is osv-scanner's
#: "no packages found".
TOOL_FAILURES = (*FAILURES, 75, 128, 130, 143)

#: Said after a resolution fails, and only then. Whole: it may not come to say
#: that a refused build is why this one failed.
NO_BUILD_NOTE = """\
✗ uv did not resolve an upgrade. If it says that a package has no usable
  wheels, or that building is disabled, that is on purpose:
  a build runs the package's code before either scan has read it.
"""

OLD_LOCK = "# old\n" + toml_lock("a==1.0.1")
NEW_LOCK = candidate_lock("a==1.0.1")


@pytest.fixture
def repo(tmp_path, monkeypatch, tools):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "uv.lock").write_text(OLD_LOCK)
    monkeypatch.chdir(root)
    return root


def uv_exports(tools, *pins: str) -> None:
    tools.on("uv", "export", write_output="".join(f"{pin}\n" for pin in pins))


def export_gives(tools, *pins: str) -> None:
    """A uv.lock that pins these, and uv exporting them."""
    Path("uv.lock").write_text(toml_lock(*pins))
    uv_exports(tools, *pins)


def candidate(tools, *pins: str) -> None:
    tools.on("uv", "lock --upgrade", write_lock=candidate_lock(*pins))
    uv_exports(tools, *pins)


def lock(repo) -> str:
    return (repo / "uv.lock").read_text()


def commands(tools) -> list[str]:
    return [" ".join([c["tool"], *c["args"]]) for c in tools.calls()]


# --- refusing to run ----------------------------------------------------------

@pytest.mark.parametrize("command, tool", [
    ("audit", "osv-scanner"), ("scan", "guarddog"), ("verify", "osv-scanner"),
    ("verify", "guarddog"), ("upgrade-safe", "osv-scanner"), ("upgrade-safe", "guarddog"),
])
def test_a_missing_scanner_is_named_with_how_to_install_it(repo, guarddog, command, tool,
                                                          capsys):
    (guarddog.bin / tool).unlink()
    # Leave only the fakes and the interpreter's own directory on PATH, so a
    # real scanner installed on this machine cannot stand in for the fake.
    os.environ["PATH"] = os.pathsep.join([str(guarddog.bin), os.path.dirname(sys.executable)])
    assert cli.main([command]) == 1
    assert f"{tool} not installed. Install via" in capsys.readouterr().out
    assert lock(repo) == OLD_LOCK


@pytest.mark.parametrize("command", ["audit", "scan", "verify", "upgrade-safe"])
def test_without_a_uv_lock_nothing_runs(repo, tools, command, capsys):
    (repo / "uv.lock").unlink()
    assert cli.main([command]) == 2
    assert "No uv.lock in" in capsys.readouterr().out
    assert tools.calls() == []


def test_a_command_is_required(capsys):
    with pytest.raises(SystemExit) as exit_:
        cli.main([])
    assert exit_.value.code == 2


# --- audit, scan, verify --------------------------------------------------------

@pytest.mark.parametrize("exit, status", [(0, 0), *((exit, 1) for exit in TOOL_FAILURES)])
def test_audit_runs_osv_on_the_lock_and_exits_0_or_1(repo, tools, exit, status):
    tools.on("osv-scanner", "--lockfile", exit=exit)
    assert cli.main(["audit"]) == status
    assert commands(tools) == ["osv-scanner --lockfile=uv.lock --config=/dev/null"]


def test_scan_exports_the_frozen_lock_and_scans_every_pin(repo, tools, guarddog):
    export_gives(tools, "a==1.0.1", "b==2.0.1")
    guarddog.answer("a", "1.0.1", clean_report("a"))
    guarddog.answer("b", "2.0.1", clean_report("b"))
    assert cli.main(["scan"]) == 0
    [export] = tools.calls("uv")
    assert export["args"][:6] == ["export", "--frozen", "--no-hashes", "--all-groups",
                                  "--all-extras", "--all-packages"]
    assert guarddog.scans() == ["a==1.0.1", "b==2.0.1"]


def test_scan_leaves_nothing_in_the_repository(repo, tools, guarddog):
    export_gives(tools, "a==1.0.1")
    guarddog.answer("a", "1.0.1", clean_report("a"))
    cli.main(["scan"])
    assert sorted(p.name for p in repo.iterdir()) == ["uv.lock"]
    out = tools.calls("uv")[0]["args"]
    exported = out[out.index("-o") + 1]
    assert not os.path.exists(exported)
    assert not exported.startswith(str(repo))


@pytest.mark.parametrize("command", ["scan", "verify"])
def test_a_blocking_finding_fails(repo, tools, guarddog, command):
    export_gives(tools, "bad==1.0.1")
    guarddog.answer("bad", "1.0.1", clean_report("bad", risks=[risk("high")]))
    assert cli.main([command]) == 1


@pytest.mark.parametrize("exit", TOOL_FAILURES)
def test_scan_fails_when_the_export_fails(repo, tools, guarddog, capsys, exit):
    # Failing after it wrote something: what it wrote is not the whole lock.
    tools.on("uv", "export", write_output="a==1.0.1\n", exit=exit)
    assert cli.main(["scan"]) == 1
    assert "uv export failed" in capsys.readouterr().out
    assert guarddog.scans() == []


@pytest.mark.parametrize("command", ["scan", "verify"])
def test_the_budget_is_passed_on_and_unfinished_is_not_a_pass(repo, tools, guarddog, command,
                                                              capsys):
    export_gives(tools, "a==1.0.1")
    assert cli.main([command, "--time-budget", "0"]) == 75
    assert "UNFINISHED is not" in capsys.readouterr().out
    assert guarddog.scans() == []


def test_scan_passes_the_scan_timeout_on(repo, tools, guarddog):
    export_gives(tools, "slow==1.0.1")
    guarddog.answer("slow", "1.0.1", clean_report("slow"), sleep=10)
    assert cli.main(["scan", "--scan-timeout", "0.5"]) == 1


@pytest.mark.parametrize("command", ["scan", "verify", "upgrade-safe"])
def test_both_limits_reach_guarddog_even_at_zero(repo, tools, guarddog, monkeypatch, command):
    """0 is a value, not "not given": a spent budget, and a scan with no limit."""
    seen = []
    monkeypatch.setattr(cli.guarddog_cached, "main", lambda argv: seen.append(argv[2:]) or 1)
    candidate(tools, "a==1.0.1")
    assert cli.main([command, "--time-budget", "0", "--scan-timeout", "0"]) == 1
    assert seen == [["--time-budget", "0", "--scan-timeout", "0"]]


@pytest.mark.parametrize("command", ["scan", "verify"])
@pytest.mark.parametrize("status", [1, 2, 75, 130])
def test_however_the_sweep_ends_is_how_the_command_ends(repo, tools, guarddog, monkeypatch,
                                                        command, status):
    export_gives(tools, "a==1.0.1")
    monkeypatch.setattr(cli.guarddog_cached, "main", lambda argv: status)
    assert cli.main([command]) == status


@pytest.mark.parametrize("exit", TOOL_FAILURES)
def test_verify_stops_at_a_failed_audit(repo, tools, guarddog, exit):
    tools.on("osv-scanner", "--lockfile", exit=exit)
    export_gives(tools, "a==1.0.1")
    assert cli.main(["verify"]) == 1
    assert tools.calls("uv") == [] and guarddog.scans() == []


@pytest.mark.parametrize("command", ["audit", "verify", "upgrade-safe"])
@pytest.mark.parametrize("exit, ending", [
    (0, None), (1, None), (2, "exited 2"), (75, "exited 75"), (127, "exited 127"),
    (128, "exited 128"), (130, "exited 130"), (143, "exited 143"),
    (-9, "was ended by signal 9"),
])
def test_a_scan_that_did_not_finish_is_not_taken_for_a_finding(repo, tools, guarddog, capsys,
                                                              command, exit, ending):
    candidate(tools, "a==1.0.1")
    guarddog.answer("a", "1.0.1", clean_report("a"))
    tools.on("osv-scanner", "--lockfile", exit=exit)
    cli.main([command])
    out = capsys.readouterr().out
    if ending is None:
        assert "did not finish cleanly" not in out
    else:
        # The whole line: it names no cause, since the code gives none.
        assert f"✗ osv-scanner {ending}: the scan did not finish cleanly." in out.splitlines()


def test_verify_runs_both(repo, tools, guarddog):
    export_gives(tools, "a==1.0.1")
    guarddog.answer("a", "1.0.1", clean_report("a"))
    assert cli.main(["verify"]) == 0
    assert commands(tools)[0] == "osv-scanner --lockfile=uv.lock --config=/dev/null"
    assert guarddog.scans() == ["a==1.0.1"]


# --- a repository's osv-scanner.toml --------------------------------------------

#: The three commands that run osv-scanner.
OSV_COMMANDS = ["audit", "verify", "upgrade-safe"]

#: What osv-scanner is given. Compared whole, so that nothing can come or go.
OSV_ARGS = ["--lockfile=uv.lock", "--config=/dev/null"]

#: upgrade-safe's lock is the candidate, in a private copy with a name of its own.
CANDIDATE_LOCK = re.compile(r"^--lockfile=.*/supply-chain-guards-copy-[^/]+/project/uv\.lock$")


def osv_args(command: str, tools) -> list[list[str]]:
    """What osv-scanner was given each time, to compare with `OSV_ARGS`.

    Under upgrade-safe the candidate's path stands as `uv.lock`, and nothing
    else does: a run that was given another lock keeps what it was given.
    """
    said = [c["args"] for c in tools.calls("osv-scanner")]
    if command != "upgrade-safe":
        return said
    assert not any(args[0] == OSV_ARGS[0] for args in said), "it scanned the repository's lock"
    return [[CANDIDATE_LOCK.sub(OSV_ARGS[0], arg) for arg in args] for args in said]


def clean_candidate(tools, guarddog) -> None:
    """A lock and a candidate that GuardDog passes, whichever command reads it."""
    candidate(tools, "a==1.0.1")
    guarddog.answer("a", "1.0.1", clean_report("a"))


@pytest.mark.parametrize("command", OSV_COMMANDS)
def test_osv_is_given_a_configuration_of_our_own(repo, tools, guarddog, command):
    clean_candidate(tools, guarddog)
    assert cli.main([command]) == 0
    assert osv_args(command, tools) == [OSV_ARGS]


#: Said of a repository's own file. Whole: it quotes nothing from the file.
NOT_READ = "⚠ osv-scanner.toml is there and is not read."

def a_file(text: str, mode: int = 0o644):
    def make(path: Path) -> None:
        path.write_text(text)
        path.chmod(mode)
    return make


def a_link(target: str):
    return lambda path: path.symlink_to(target)


#: What can stand where a repository's osv-scanner.toml would. None of a file's
#: content may reach the output. "not-toml" is not TOML, and "cannot-be-opened"
#: cannot be opened by whoever runs this (except by root), so a read that does
#: not catch its error would end the command. A read that catches every error
#: passes here. Asking what the last link leads to raises on Python 3.13.
REPOSITORY_CONFIGS = {
    "ignores-everything": a_file(
        "[[PackageOverrides]]\nignore = true\nreason = 'SECRET-7f3a'\n"),
    "not-toml": a_file("[[IgnoredVulns\nSECRET-7f3a ===\n"),
    "cannot-be-opened": a_file("SECRET-7f3a\n", 0),
    "empty": a_file(""),
    "a-directory": Path.mkdir,
    "link-to-nothing": a_link("not-there"),
    "link-to-itself": a_link("osv-scanner.toml"),
    "link-to-a-name-too-long": a_link("x" * 300),
}


@pytest.mark.parametrize("command", OSV_COMMANDS)
@pytest.mark.parametrize("config", REPOSITORY_CONFIGS)
@pytest.mark.parametrize("exit, status", [(0, 0), (1, 1), (127, 1)])
def test_a_repositorys_config_is_said_not_to_be_read_and_changes_no_verdict(
        repo, tools, guarddog, capsys, command, config, exit, status):
    clean_candidate(tools, guarddog)
    tools.on("osv-scanner", "--lockfile", exit=exit)
    REPOSITORY_CONFIGS[config](repo / "osv-scanner.toml")
    assert cli.main([command]) == status
    assert osv_args(command, tools) == [OSV_ARGS]
    out = capsys.readouterr().out
    assert out.splitlines().count(NOT_READ) == 1
    assert "SECRET-7f3a" not in out


@pytest.mark.parametrize("command", OSV_COMMANDS)
@pytest.mark.parametrize("exit, status", [(0, 0), (1, 1)])
def test_without_a_repositorys_file_nothing_is_said_of_one(repo, tools, guarddog, capsys,
                                                           command, exit, status):
    clean_candidate(tools, guarddog)
    tools.on("osv-scanner", "--lockfile", exit=exit)
    assert cli.main([command]) == status
    assert "osv-scanner.toml" not in capsys.readouterr().out


# --- upgrade-safe ---------------------------------------------------------------

def test_a_clean_candidate_is_adopted_and_synced(repo, tools, guarddog, capsys):
    candidate(tools, "a==1.0.1")
    guarddog.answer("a", "1.0.1", clean_report("a"))
    assert cli.main(["upgrade-safe"]) == 0
    assert lock(repo) == NEW_LOCK
    assert not (repo / "uv.lock.preupgrade").exists()
    assert commands(tools)[0] == "uv lock --upgrade --no-build --binary"
    assert commands(tools)[-1] == "uv sync --all-groups --locked"
    # Both scanners read the candidate, not the lock from before: osv-scanner
    # the file it is pointed at, GuardDog what uv exports from the directory.
    assert [c["lockfile"] for c in tools.calls("osv-scanner")] == [NEW_LOCK]
    [export] = [c for c in tools.calls("uv") if c["args"][0] == "export"]
    assert export["lock"] == NEW_LOCK
    out = capsys.readouterr().out
    assert "✓ Clean across both tiers" in out and NO_BUILD_NOTE not in out


@pytest.mark.parametrize("exit", TOOL_FAILURES)
def test_a_candidate_osv_does_not_pass_is_not_adopted(repo, tools, guarddog, capsys, exit):
    candidate(tools, "a==1.0.1")
    tools.on("osv-scanner", "--lockfile", exit=exit)
    assert cli.main(["upgrade-safe"]) == 1
    assert lock(repo) == OLD_LOCK and not (repo / "uv.lock.preupgrade").exists()
    assert guarddog.scans() == []
    out = capsys.readouterr().out
    assert "Candidate fails OSV/GHSA scan" in out and "uv.lock was not changed." in out
    assert NO_BUILD_NOTE not in out


def test_a_candidate_guarddog_blocks_is_not_adopted(repo, tools, guarddog, capsys):
    candidate(tools, "bad==1.0.1")
    guarddog.answer("bad", "1.0.1", clean_report("bad", risks=[risk("high")]))
    assert cli.main(["upgrade-safe"]) == 1
    assert lock(repo) == OLD_LOCK
    assert not any(command.startswith("uv sync") for command in commands(tools))
    assert NO_BUILD_NOTE not in capsys.readouterr().out


def test_an_incompletely_scanned_candidate_is_not_adopted(repo, tools, guarddog, capsys):
    candidate(tools, "gone==1.0.1")
    assert cli.main(["upgrade-safe"]) == 1
    assert lock(repo) == OLD_LOCK
    assert NO_BUILD_NOTE not in capsys.readouterr().out


def test_an_unfinished_candidate_is_not_adopted(repo, tools, guarddog, capsys):
    candidate(tools, "a==1.0.1")
    assert cli.main(["upgrade-safe", "--time-budget", "0"]) == 75
    assert lock(repo) == OLD_LOCK
    out = capsys.readouterr().out
    assert "adopted only once a run gets all the way through" in out and NO_BUILD_NOTE not in out


@pytest.mark.parametrize("exit", TOOL_FAILURES)
def test_a_failed_resolution_leaves_the_lock(repo, tools, guarddog, capfd, exit):
    tools.on("uv", "lock --upgrade", write_lock="half-written\n", stdout="uv says why\n",
             exit=exit)
    assert cli.main(["upgrade-safe"]) == 1
    assert lock(repo) == OLD_LOCK
    assert tools.calls("osv-scanner") == [] and guarddog.scans() == []
    # The note sends the reader to uv's message, so it has to come after it.
    out = capfd.readouterr().out
    assert out.index("uv says why") < out.index(NO_BUILD_NOTE)


def test_a_failed_export_leaves_the_lock(repo, tools, guarddog, capsys):
    tools.on("uv", "lock --upgrade", write_lock=NEW_LOCK)
    tools.on("uv", "export", exit=2)
    assert cli.main(["upgrade-safe"]) == 1
    assert lock(repo) == OLD_LOCK
    assert NO_BUILD_NOTE not in capsys.readouterr().out


def test_an_interrupt_leaves_the_lock(repo, tools, guarddog, monkeypatch, capsys):
    candidate(tools, "a==1.0.1")

    def interrupted(*args):
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "osv_passes", interrupted)
    assert cli.main(["upgrade-safe"]) == 130
    assert lock(repo) == OLD_LOCK and not (repo / "uv.lock.preupgrade").exists()
    out = capsys.readouterr().out
    assert "Interrupted — nothing adopted" in out and NO_BUILD_NOTE not in out


@pytest.mark.parametrize("status, exit", [(1, 1), (2, 1), (75, 75), (130, 130)])
def test_however_a_guarddog_sweep_fails_the_lock_is_left(repo, tools, guarddog, monkeypatch,
                                                             status, exit, capsys):
    candidate(tools, "a==1.0.1")
    monkeypatch.setattr(cli.guarddog_cached, "main", lambda argv: status)
    assert cli.main(["upgrade-safe"]) == exit
    assert lock(repo) == OLD_LOCK
    assert NO_BUILD_NOTE not in capsys.readouterr().out


def test_a_terminated_upgrade_leaves_the_lock(repo, tools, guarddog):
    """SIGTERM to a real process: the lock is as it was and the exit is 143."""
    candidate(tools, "slow==1.0.1")
    guarddog.answer("slow", "1.0.1", clean_report("slow"), sleep=30)
    proc = subprocess.Popen([sys.executable, "-m", "supply_chain_guards.cli", "upgrade-safe"],
                            cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)
    for line in proc.stdout:
        if "[scanning] slow" in line:
            break
    proc.send_signal(signal.SIGTERM)
    out = proc.communicate(timeout=20)[0]
    assert proc.returncode == 143, out
    assert lock(repo) == OLD_LOCK and not (repo / "uv.lock.preupgrade").exists()


def test_a_leftover_backup_stops_it_and_is_kept(repo, tools, guarddog, capsys):
    (repo / "uv.lock.preupgrade").write_text("the lock a person chose\n")
    candidate(tools, "a==1.0.1")
    assert cli.main(["upgrade-safe"]) == 2
    assert (repo / "uv.lock.preupgrade").read_text() == "the lock a person chose\n"
    assert lock(repo) == OLD_LOCK
    assert tools.calls() == []
    assert "an earlier upgrade-safe did not finish" in capsys.readouterr().out


@pytest.mark.parametrize("exit", TOOL_FAILURES)
def test_a_failed_sync_keeps_the_adopted_lock_and_fails(repo, tools, guarddog, capsys, exit):
    candidate(tools, "a==1.0.1")
    tools.on("uv", "sync", exit=exit)
    guarddog.answer("a", "1.0.1", clean_report("a"))
    assert cli.main(["upgrade-safe"]) == 1
    assert lock(repo) == NEW_LOCK
    out = capsys.readouterr().out
    assert "uv sync failed" in out and NO_BUILD_NOTE not in out


# --- upgrade --------------------------------------------------------------------

def test_upgrade_takes_only_releases_older_than_a_week(repo, tools, capsys):
    assert cli.main(["upgrade"]) == 0
    [call] = tools.calls("uv")
    assert call["args"][:4] == ["sync", "--all-groups", "--upgrade", "--exclude-newer"]
    from datetime import datetime, timedelta, timezone
    cutoff = datetime.strptime(call["args"][4], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc)
    age = datetime.now(timezone.utc) - cutoff
    assert timedelta(days=7) <= age < timedelta(days=7, minutes=1)
    assert "bypasses both scans" in capsys.readouterr().out


@pytest.mark.parametrize("exit", TOOL_FAILURES)
def test_upgrade_exits_1_when_uv_fails(repo, tools, exit):
    tools.on("uv", "sync", exit=exit)
    assert cli.main(["upgrade"]) == 1


@pytest.mark.parametrize("command, tool, prefix", [
    ("audit", "osv-scanner", "--lockfile"),
    ("verify", "osv-scanner", "--lockfile"),
    ("upgrade", "uv", "sync"),
])
@pytest.mark.parametrize("signum, to_the_group, status", [
    # Ctrl-C reaches the tool as well as the command; a kill reaches only the command.
    (signal.SIGINT, True, 130),
    (signal.SIGTERM, False, 143),
])
def test_an_interrupted_or_terminated_command_keeps_its_own_exit(repo, tools, command, tool,
                                                                 prefix, signum, to_the_group,
                                                                 status):
    """A real process: what stops the command is not mistaken for a failed tool."""
    tools.on(tool, prefix, sleep=30)
    proc = subprocess.Popen(
        [sys.executable, "-m", "supply_chain_guards.cli", command], cwd=repo,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True,
        # A test run in the background inherits SIGINT ignored.
        preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
    try:
        with within(20):
            while not tools.calls(tool):
                time.sleep(0.01)
        if to_the_group:
            os.killpg(proc.pid, signum)
        else:
            proc.send_signal(signum)
        out = proc.communicate(timeout=20)[0]
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
    code = proc.returncode
    # A shell reports a process ended by signal n as 128 + n.
    assert (128 - code if code < 0 else code) == status, out


def test_the_command_exits_with_what_main_returns(repo, tools, guarddog):
    """As a process: a shell and CI see the exit status, not a return value."""
    export_gives(tools, "bad==1.0.1")
    guarddog.answer("bad", "1.0.1", clean_report("bad", risks=[risk("high")]))
    proc = subprocess.run([sys.executable, "-m", "supply_chain_guards.cli", "scan"],
                          cwd=repo, capture_output=True, text=True)
    assert proc.returncode == 1, proc.stderr


def test_the_command_is_installed_under_its_name():
    proc = subprocess.run([sys.executable, "-m", "supply_chain_guards.cli", "--help"],
                          capture_output=True, text=True)
    assert proc.returncode == 0
    for name in cli.COMMANDS:
        assert name in proc.stdout


# --- scan --changed-since -------------------------------------------------------

def git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=repo,
                   check=True, capture_output=True)


@pytest.fixture
def history(repo):
    """A git repository whose `base` commit locks a==1.0.1 and foo-bar==2.0.1.

    What is scanned against it comes from `pull_request`, so that the lock at
    `base` is not also the lock at HEAD and in the working directory.
    """
    git(repo, "init", "-q", "-b", "main")
    (repo / "uv.lock").write_text(toml_lock("a==1.0.1", "foo-bar==2.0.1"))
    git(repo, "add", "uv.lock")
    git(repo, "commit", "-q", "-m", "base")
    git(repo, "tag", "base")
    return repo


def pull_request(project, tools, *pins: str) -> None:
    """Commit a lock with these pins, and have uv export the same ones."""
    (project / "uv.lock").write_text(toml_lock(*pins))
    git(project, "add", "uv.lock")
    git(project, "commit", "-q", "--allow-empty", "-m", "pull request")
    export_gives(tools, *pins)


def test_changed_since_scans_only_what_the_base_did_not_pin(history, tools, guarddog, capsys):
    # a is unchanged, Foo_Bar is foo-bar spelled another way, and b is new.
    pull_request(history, tools, "a==1.0.1", "Foo_Bar==2.0.1", "b==3.0.1")
    guarddog.answer("b", "3.0.1", clean_report("b"))
    assert cli.main(["scan", "--changed-since", "base"]) == 0
    assert guarddog.scans() == ["b==3.0.1"]
    assert "1 of 3 packages are new or changed since base." in capsys.readouterr().out


def test_changed_since_scans_a_changed_version(history, tools, guarddog):
    pull_request(history, tools, "a==1.0.2", "foo-bar==2.0.1")
    guarddog.answer("a", "1.0.2", clean_report("a", risks=[risk("high")]))
    assert cli.main(["scan", "--changed-since", "base"]) == 1
    assert guarddog.scans() == ["a==1.0.2"]


def test_changed_since_scans_every_change_not_only_the_first(history, tools, guarddog):
    pull_request(history, tools, "a==1.0.2", "foo-bar==2.0.1", "bad==3.0.1")
    guarddog.answer("a", "1.0.2", clean_report("a"))
    guarddog.answer("bad", "3.0.1", clean_report("bad", risks=[risk("high")]))
    assert cli.main(["scan", "--changed-since", "base"]) == 1
    assert guarddog.scans() == ["a==1.0.2", "bad==3.0.1"]


def test_changed_since_reads_the_lock_beside_it_not_the_one_at_the_top(
        history, tools, guarddog, monkeypatch):
    """A project in a subdirectory, below another whose lock pins what it adds."""
    project = history / "sub"
    project.mkdir()
    (project / "uv.lock").write_text(toml_lock("b==3.0.1"))
    git(history, "add", "sub")
    git(history, "commit", "-q", "-m", "a second project")
    git(history, "tag", "two")
    monkeypatch.chdir(project)
    pull_request(project, tools, "b==3.0.1", "a==1.0.1")
    guarddog.answer("b", "3.0.1", clean_report("b"))
    guarddog.answer("a", "1.0.1", clean_report("a", risks=[risk("high")]))
    assert cli.main(["scan", "--changed-since", "two"]) == 1
    assert guarddog.scans() == ["a==1.0.1"]


def test_changed_since_with_nothing_new_scans_nothing(history, tools, guarddog, capsys):
    # Dropping a package changes the lock and leaves nothing to scan.
    pull_request(history, tools, "a==1.0.1")
    assert cli.main(["scan", "--changed-since", "base"]) == 0
    assert guarddog.scans() == []
    assert "Nothing to scan." in capsys.readouterr().out


def test_changed_since_a_ref_without_a_lock_scans_everything(history, tools, guarddog, capsys):
    git(history, "rm", "-q", "uv.lock")
    git(history, "commit", "-q", "-m", "no lock")
    git(history, "tag", "nolock")
    pull_request(history, tools, "a==1.0.1", "b==3.0.1")
    guarddog.answer("a", "1.0.1", clean_report("a"))
    guarddog.answer("b", "3.0.1", clean_report("b"))
    assert cli.main(["scan", "--changed-since", "nolock"]) == 0
    assert guarddog.scans() == ["a==1.0.1", "b==3.0.1"]
    assert "No uv.lock at nolock: scanning all 2 packages." in capsys.readouterr().out


@pytest.mark.parametrize("ref", ["no-such-ref", "base:uv.lock"])
def test_changed_since_an_unknown_ref_stops(history, tools, guarddog, ref, capsys):
    pull_request(history, tools, "a==1.0.1", "b==3.0.1")
    assert cli.main(["scan", "--changed-since", ref]) == 2
    assert f"{ref} is not a commit here" in capsys.readouterr().out
    assert guarddog.scans() == []


def test_changed_since_outside_a_git_repository_stops(repo, tools, guarddog, capsys):
    export_gives(tools, "a==1.0.1")
    assert cli.main(["scan", "--changed-since", "base"]) == 2
    assert "base is not a commit here" in capsys.readouterr().out
    assert guarddog.scans() == []


def test_changed_since_an_unreadable_base_lock_stops(history, tools, guarddog, capsys):
    (history / "uv.lock").write_text("this is [not toml")
    git(history, "commit", "-q", "-am", "broken lock")
    git(history, "tag", "broken")
    pull_request(history, tools, "a==1.0.1")
    assert cli.main(["scan", "--changed-since", "broken"]) == 2
    assert "uv.lock at broken cannot be read" in capsys.readouterr().out
    assert guarddog.scans() == []
