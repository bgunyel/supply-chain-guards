"""Fetching a git source: hostile input, and every way it can fail.

The URL and the repository can both come from a pull request. The rules under
test: nothing in a repository is run or followed out of it, nothing prompts or
hangs, no secret is repeated, and what was not read is never called clean.
"""
from __future__ import annotations

import http.server
import json
import os
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
from pathlib import Path

import pytest

from conftest import clean_report, git_in, risk, within
from supply_chain_guards import gitsource
from supply_chain_guards import guarddog_cached as gc

SHA = "1" * 40
POINTER = ("version https://git-lfs.github.com/spec/v1\n"
           f"oid sha256:{'4' * 64}\nsize 12345\n")


@pytest.fixture
def requirements(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def write(*lines: str):
        path = tmp_path / "req.txt"
        path.write_text("".join(f"{line}\n" for line in lines))
        return path
    return write


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    """Where temporary files go, so that a test can see what is left."""
    path = tmp_path / "tmp"
    path.mkdir()
    monkeypatch.setenv("TMPDIR", str(path))
    monkeypatch.setattr(tempfile, "tempdir", None)
    return path


def run(path, *flags):
    return gc.main(["guarddog-cached", *flags, str(path)])


def waive(cache_dir, key: str, *rules: str) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / "accepted.json").write_text(json.dumps(
        {"schema": 1, "accepted": {key: {"rules": list(rules)}}}))


def line(server, commit: str, name: str = "pkg") -> str:
    return f"{name} @ git+{server.url(name)}@{commit}"


def key(commit: str, name: str = "pkg") -> str:
    return f"{name} @ git+ssh://example.test/{name}.git@{commit}"


def refusal(text: str) -> dict:
    return {"stderr": f"{text}\nfatal: Could not read from remote repository.\n"}


# --- the verdict table ----------------------------------------------------------

#: What the server says, and the rule it becomes. The first four are measured,
#: the second with git 2.56. The rest are git's, GitHub's and GitLab's words as
#: remembered.
REFUSALS = [
    "fatal: could not read Username for 'https://github.com': terminal prompts disabled",
    "fatal: unable to get password from user",
    "git@example.test: Permission denied (publickey).",
    "fatal: repository 'https://codeberg.org/a/b.git/' not found",
    "fatal: Authentication failed for 'https://example.test/a.git/'",
    "ERROR: Repository not found.",
    "ERROR: The project you were looking for could not be found or you don't have "
    "permission to view it.",
    # As GitLab sends it over ssh: framed, and marked as the server's.
    "remote: \\nremote: ========================================================================\\nremote: \\nremote: ERROR: The project you were looking for could not be found or you don't have permission to view it.\\nremote: \\nremote: ========================================================================\\nremote: ",
]
FAILURES = [
    "ssh: Could not resolve hostname example.test: Name or service not known",
    "ssh: connect to host example.test port 22: Connection refused",
    "Host key verification failed.",
    "Load key \"/home/u/.ssh/id\": Permission denied",
    "fatal: something nobody has seen before",
    "remote: GitLab is under maintenance.",
]


@pytest.mark.parametrize("said, rule", [
    *((said, "git-access-refused") for said in REFUSALS),
    *((said, "git-fetch-failed") for said in FAILURES),
])
def test_a_failed_fetch_is_waivable_only_when_access_was_refused(
        server, guarddog, requirements, isolated_cache, capsys, said, rule):
    server.answer(**refusal(said))
    path = requirements(line(server, SHA))
    assert run(path) == 1
    assert f"INCOMPLETE {key(SHA)}  ({rule})" in capsys.readouterr().out
    # A waiver naming every rule there is for it, and GuardDog's own.
    waive(isolated_cache, key(SHA), rule, "guarddog-cached")
    waivable = rule == "git-access-refused"
    assert run(path) == (0 if waivable else 1)
    out = capsys.readouterr().out
    if waivable:
        assert f"ACCEPTED without being scanned — {key(SHA)}: git-access-refused" in out
        assert "clean 0 · advisory findings 0 · BLOCKED 0 · INCOMPLETE 0 · accepted unscanned 1" in out
    else:
        assert "cannot be waived" in out
    # Never cached, never reported on, and asked for again every time.
    assert gc.load_cache()["entries"] == {} and not gc.reports_dir().exists()
    assert len(server.fetches()) == 2 and guarddog.trees() == []


def test_a_commit_the_server_does_not_have_cannot_be_waived(
        server, guarddog, requirements, isolated_cache, capsys):
    server.commit("pkg", {"a.py": "a\n"})
    waive(isolated_cache, key(SHA), "git-fetch-failed", "guarddog-cached")
    assert run(requirements(line(server, SHA))) == 1
    out = capsys.readouterr().out
    assert "git-fetch-failed: the server does not have the locked commit" in out


def test_what_is_fetched_must_be_the_locked_commit(server, guarddog, requirements, capsys):
    server.commit("pkg", {"a.py": "a\n"})
    git_in(server.work / "pkg", "tag", "-a", "-m", "annotated", "v1")
    server.publish("pkg")
    tag = git_in(server.work / "pkg", "rev-parse", "v1")
    assert run(requirements(line(server, tag))) == 1
    out = capsys.readouterr().out
    assert "git-fetch-failed: what was fetched is " in out and "not the locked commit" in out
    assert guarddog.trees() == []


def test_an_access_waiver_is_for_one_commit(server, requirements, isolated_cache, guarddog):
    server.answer(**refusal(REFUSALS[1]))
    waive(isolated_cache, key(SHA), "git-access-refused")
    assert run(requirements(line(server, "2" * 40))) == 1


@pytest.mark.parametrize("url", [
    "file:///srv/x", "http://h/x", "ext::sh", "-oProxyCommand=x", "ssh://-oProxyCommand=x/r",
])
def test_a_refused_source_runs_nothing(requirements, guarddog, monkeypatch, capsys, url):
    real = subprocess.Popen

    def no_git_may_run(argv, *args, **kwargs):
        assert argv[0] != "git", f"ran {argv}"
        return real(argv, *args, **kwargs)
    monkeypatch.setattr(gitsource.subprocess, "Popen", no_git_may_run)
    assert run(requirements(f"pkg @ git+{url}@{SHA}")) == 1
    assert "(git-source-refused)" in capsys.readouterr().out


# --- what a checkout does not hold ------------------------------------------------

def scanned(guarddog, commit: str) -> dict[str, str]:
    [tree] = guarddog.trees()
    top = f"pkg-{commit[:12]}/"
    return {path.removeprefix(top): content for path, content in tree["files"].items()}


@pytest.fixture
def secret(tmp_path):
    path = tmp_path / "host" / "secret.py"
    path.parent.mkdir()
    path.write_text("this machine's\n")
    return path


@pytest.mark.parametrize("kind", [
    "submodule", "lfs", "file-link", "directory-link", "relative-link", "chain",
])
def test_content_that_is_not_in_the_checkout_is_not_clean(
        server, guarddog, requirements, isolated_cache, secret, capsys, kind):
    files, links, gitlinks = {"a.py": "a\n"}, {}, ()
    if kind == "submodule":
        rule, named, gitlinks = "git-submodule", "vendor/dep", ("vendor/dep",)
    elif kind == "lfs":
        rule, named, files["data/big.bin"] = "git-lfs", "data/big.bin", POINTER
    else:
        rule = "git-outward-link"
        links = {
            "file-link": {"leak.py": str(secret)},
            "directory-link": {"leak": str(secret.parent)},
            "relative-link": {"leak.py": "../../../../../../../../etc/hostname"},
            "chain": {"first.py": "leak.py", "leak.py": str(secret)},
        }[kind]
        named = "leak" if kind == "directory-link" else "leak.py"
    commit = server.commit("pkg", files, links=links, gitlinks=gitlinks)
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    path = requirements(line(server, commit))

    assert run(path) == 1
    out = capsys.readouterr().out
    assert f"INCOMPLETE {key(commit)}  ({rule})" in out and named in out
    # The rest was scanned, with no link out of it left to follow.
    files_scanned = scanned(guarddog, commit)
    assert files_scanned["a.py"] == "a\n"
    assert not set(links) & set(files_scanned)

    waive(isolated_cache, key(commit), rule)
    assert run(path) == 0
    out = capsys.readouterr().out
    assert f"ACCEPTED without being scanned — {key(commit)}: {rule}: " in out
    assert "clean 0 · advisory findings 0 · BLOCKED 0 · INCOMPLETE 0 · accepted unscanned 1" in out
    # A fact about the commit: the scan of the rest of it is kept.
    assert f"[cached] {key(commit)}" in out
    assert len(server.fetches()) == 1


def test_findings_in_what_was_scanned_still_block(
        server, guarddog, requirements, isolated_cache, capsys):
    commit = server.commit("pkg", {"a.py": "a\n"}, gitlinks=("dep",))
    guarddog.answer_tree("pkg", commit, clean_report("pkg", risks=[risk("high")]))
    waive(isolated_cache, key(commit), "git-submodule")
    assert run(requirements(line(server, commit))) == 1
    out = capsys.readouterr().out
    assert f"BLOCKED    {key(commit)}  (threat-network-exfiltration)" in out
    assert f"ACCEPTED without being scanned — {key(commit)}: git-submodule" in out
    assert gc.report_path(key(commit), None, "2.9.0").exists()


def test_links_that_stay_inside_or_lead_nowhere_are_clean(
        server, guarddog, requirements, capsys):
    """A dangling link fails every GuardDog rule that walks over it."""
    commit = server.commit("pkg", {"d/a.py": "a\n"}, links={
        "file.py": "d/a.py", "directory": "d", "nowhere.py": "no-such-file",
        "loop.py": "loop.py"})
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, commit))) == 0
    assert "clean 1 " in capsys.readouterr().out
    assert set(scanned(guarddog, commit)) == {"d/a.py", "file.py", "directory"}


def test_many_paths_are_counted_not_all_listed(server, guarddog, requirements, capsys):
    commit = server.commit("pkg", {}, gitlinks=tuple(f"dep{n}" for n in range(7)))
    run(requirements(line(server, commit)))
    assert "dep0, dep1, dep2, dep3, dep4 and 2 more" in capsys.readouterr().out


# --- nothing runs, nothing prompts, nothing hangs ----------------------------------

def test_ssh_cannot_prompt_and_only_https_and_ssh_are_allowed(server, guarddog, requirements):
    commit = server.commit("pkg", {"a.py": "a\n"})
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, commit))) == 0
    [fetch] = server.fetches()
    assert fetch["args"][:2] == ["-o", "BatchMode=yes"]
    env = fetch["env"]
    assert env["GIT_ALLOW_PROTOCOL"] == "https:ssh"
    assert (env["GIT_TERMINAL_PROMPT"], env["GIT_ASKPASS"], env["SSH_ASKPASS"]) == ("0", "", "")
    assert (env["SSH_ASKPASS_REQUIRE"], env["GCM_INTERACTIVE"], env["LC_ALL"]) == (
        "never", "never", "C")


def test_the_protocols_are_held_to_even_when_git_rewrites_the_url(
        server, guarddog, requirements, tmp_path, monkeypatch, capsys):
    commit = server.commit("pkg", {"a.py": "a\n"})
    config = tmp_path / "gitconfig"
    config.write_text(f'[url "file://{server.repositories}/"]\n'
                      f'\tinsteadOf = {server.host}/\n')
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, commit))) == 1
    assert "transport 'file' not allowed" in capsys.readouterr().out


@pytest.mark.parametrize("setting", ["core.sshCommand", "GIT_SSH"])
def test_the_machines_own_ssh_command_is_kept(
        server, guarddog, requirements, tmp_path, monkeypatch, setting):
    commit = server.commit("pkg", {"a.py": "a\n"})
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    monkeypatch.delenv("GIT_SSH_COMMAND")
    if setting == "GIT_SSH":
        monkeypatch.setenv("GIT_SSH", str(server.bin / "ssh"))
    else:
        config = tmp_path / "gitconfig"
        config.write_text(f"[core]\n\tsshCommand = {server.bin / 'ssh'}\n")
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    assert run(requirements(line(server, commit))) == 0
    assert server.fetches()[0]["args"][:2] == ["-o", "BatchMode=yes"]


def program(path: Path, marker: Path, then: str) -> None:
    """A script that notes in `marker` that it was started, and goes on as `then`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!/bin/sh\ntouch {marker}\n{then}\n")
    path.chmod(0o755)


def test_git_never_works_in_a_folder_that_holds_the_commit(server, guarddog, requirements,
                                                           monkeypatch):
    commit = server.commit("pkg", {"a.py": "a\n", "sub/b.py": "b\n"})
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    listed = requirements(line(server, commit))
    started: list[tuple[str, list[str]]] = []
    real = subprocess.Popen.__init__

    def init(process, args, *rest, **kwargs):
        if args[0] == "git":
            folder = kwargs["cwd"]
            started.append((args[-1] if "checkout-index" not in args else "checkout-index",
                            os.listdir(folder)))
        real(process, args, *rest, **kwargs)

    monkeypatch.setattr(subprocess.Popen, "__init__", init)
    assert run(listed) == 0
    assert "checkout-index" in [step for step, _ in started]
    assert {tuple(held) for _, held in started} == {()}


#: What is looked up by a relative path, as (variables, what the commit holds):
#: each file of the commit would act if git looked for it among them.
BY_A_RELATIVE_PATH = {
    "a-path-folder": ({"PATH": "bin"}, "bin/git"),
    "an-empty-path-entry": ({"PATH": ""}, "git"),
    "a-dot-path-entry": ({"PATH": "."}, "git"),
    "home": ({"HOME": "h"}, "h/.gitconfig"),
    "xdg-config-home": ({"XDG_CONFIG_HOME": "x"}, "x/git/config"),
    "git-config-global": ({"GIT_CONFIG_GLOBAL": "settings"}, "settings"),
    "git-config-system": ({"GIT_CONFIG_SYSTEM": "settings"}, "settings"),
}


@pytest.mark.parametrize("folder", ["here", "a:b"], ids=["a-plain-folder", "a-folder-with-a-colon"])
@pytest.mark.parametrize("case", BY_A_RELATIVE_PATH)
def test_nothing_is_looked_up_among_the_files_of_the_commit(
        server, guarddog, tmp_path, monkeypatch, case, folder):
    variables, name = BY_A_RELATIVE_PATH[case]
    marker = tmp_path / "taken-from-the-commit"
    server.commit("pkg", {".gitattributes": "z.py filter=mine\n", "z.py": "as committed\n"})
    held = server.work / "pkg" / name
    if name.endswith("git"):
        program(held, marker, f'exec {shutil.which("git")} "$@"')
    else:
        held.parent.mkdir(parents=True, exist_ok=True)
        # trace2 writes its file as soon as a git that read this has started.
        held.write_text(f'[trace2]\n\teventTarget = {marker}\n'
                        f'[filter "mine"]\n\tsmudge = "touch {marker}; cat"\n')
    commit = server.commit("pkg", {})
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    start = tmp_path / folder
    start.mkdir()
    (start / "req.txt").write_text(f"{line(server, commit)}\n")
    monkeypatch.chdir(start)
    monkeypatch.delenv("GIT_CONFIG_NOSYSTEM", raising=False)
    for variable in ("XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"):
        monkeypatch.delenv(variable, raising=False)
    for variable, value in variables.items():
        if variable == "PATH":
            value = f"{value}{os.pathsep}{os.environ['PATH']}"
        monkeypatch.setenv(variable, value)
    assert run("req.txt") == 0
    assert not marker.exists()
    assert scanned(guarddog, commit)["z.py"] == "as committed\n"


def filtered(server, tmp_path, monkeypatch, smudge: str) -> str:
    """A commit whose z.py a filter of the machine's configuration rewrites."""
    commit = server.commit("pkg", {".gitattributes": "z.py filter=mine\n",
                                   "z.py": "ENCODED\n"})
    config = tmp_path / "gitconfig"
    config.write_text(f'[filter "mine"]\n\tsmudge = "{smudge}"\n')
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    return commit


def test_the_machines_filters_are_applied_to_what_is_written(
        server, guarddog, requirements, tmp_path, monkeypatch):
    """As they are where uv checks a git source out."""
    commit = filtered(server, tmp_path, monkeypatch, "sed s/ENCODED/EXPANDED/")
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, commit))) == 0
    assert scanned(guarddog, commit)["z.py"] == "EXPANDED\n"


@pytest.mark.parametrize("smudge", ["false", "no-such-program-here"], ids=["fails", "not-there"])
def test_a_filter_that_is_not_required_and_cannot_run_changes_nothing(
        server, guarddog, requirements, tmp_path, monkeypatch, capsys, smudge):
    """git writes the file as committed and ends well, and nothing else is read of it."""
    commit = filtered(server, tmp_path, monkeypatch, smudge)
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, commit))) == 0
    assert scanned(guarddog, commit)["z.py"] == "ENCODED\n"
    assert smudge not in capsys.readouterr().out


@pytest.mark.parametrize("step", ["read-tree", "checkout-index"])
def test_a_git_that_ends_without_a_word_while_writing_is_a_failed_fetch(
        server, guarddog, requirements, tmp_path, monkeypatch, capsys, step):
    """As when it is killed: there is no line of error to go by."""
    commit = server.commit("pkg", {"a.py": "a\n"})
    shim = tmp_path / "shim" / "git"
    shim.parent.mkdir()
    shim.write_text(f'#!/bin/sh\ncase " $* " in *" {step} "*) kill -9 $$ ;; esac\n'
                    f'exec {shutil.which("git")} "$@"\n')
    shim.chmod(0o755)
    monkeypatch.setenv("PATH", f"{shim.parent}{os.pathsep}{os.environ['PATH']}")
    assert run(requirements(line(server, commit))) == 1
    assert f"git-fetch-failed: git {step} failed" in capsys.readouterr().out
    assert guarddog.trees() == []


def test_a_relative_path_entry_is_not_given_to_git(server, guarddog, requirements, tmp_path,
                                                   monkeypatch):
    """From the folder git runs in, ../.. is the temporary directory, which others share."""
    temporary = tmp_path / "temporary"
    temporary.mkdir()
    monkeypatch.setenv("TMPDIR", str(temporary))
    monkeypatch.setattr(tempfile, "tempdir", None)
    marker = tmp_path / "taken-from-there"
    program(temporary / "git", marker, f'exec {shutil.which("git")} "$@"')
    commit = server.commit("pkg", {"a.py": "a\n"})
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    monkeypatch.setenv("PATH", f"../..{os.pathsep}{os.environ['PATH']}")
    assert run(requirements(line(server, commit))) == 0
    assert not marker.exists()


@pytest.mark.parametrize("long_running", [False, True])
def test_no_hook_and_no_lfs_filter_runs(
        server, guarddog, requirements, tmp_path, monkeypatch, capsys, long_running):
    commit = server.commit("pkg", {"big.bin": POINTER, ".gitattributes": "*.bin filter=lfs\n"})
    ran = tmp_path / "ran"
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    for name in ("post-checkout", "reference-transaction", "post-index-change"):
        (hooks / name).write_text(f"#!/bin/sh\ntouch {ran}\n")
        (hooks / name).chmod(0o755)
    # git-lfs installs a long-running `process` filter beside `smudge`.
    process = f'\tprocess = "touch {ran}"\n' if long_running else ""
    config = tmp_path / "gitconfig"
    config.write_text(f"[core]\n\thooksPath = {hooks}\n"
                      f'[filter "lfs"]\n\tsmudge = "touch {ran}; echo real content"\n'
                      f"{process}\trequired = true\n")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, commit))) == 1
    assert not ran.exists()
    assert scanned(guarddog, commit)["big.bin"] == POINTER


def test_the_repository_a_git_hook_points_at_is_not_touched(
        server, guarddog, requirements, tmp_path, monkeypatch):
    """Run from inside a hook, git's variables name the repository being committed to."""
    commit = server.commit("pkg", {"a.py": "a\n"})
    theirs = tmp_path / "theirs"
    theirs.mkdir()
    git_in(theirs, "init", "-q")
    before = sorted(str(p) for p in theirs.rglob("*"))
    monkeypatch.setenv("GIT_DIR", str(theirs / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(theirs))
    monkeypatch.setenv("GIT_INDEX_FILE", str(theirs / ".git" / "another-index"))
    monkeypatch.setenv("GIT_OBJECT_DIRECTORY", str(theirs / ".git" / "objects"))
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, commit))) == 0
    assert sorted(str(p) for p in theirs.rglob("*")) == before


def ended(pid: int) -> bool:
    """Gone, or a zombie nobody has collected yet, within a few seconds."""
    for _ in range(100):
        try:
            if Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].startswith("Z"):
                return True
        except FileNotFoundError:
            return True
        time.sleep(0.05)
    return False


@pytest.mark.parametrize("flags", [
    ("--scan-timeout", "1"), ("--scan-timeout", "0"), ("--scan-timeout", "30")])
def test_a_fetch_that_hangs_is_killed_with_what_it_started(
        server, guarddog, requirements, monkeypatch, workspace, capsys, flags):
    if flags[1] != "1":  # no limit on a scan, or a longer one, still leaves one on git
        monkeypatch.setattr(gitsource, "GIT_TIMEOUT_SECONDS", 1.0)
    server.answer(sleep=8)
    started = time.monotonic()
    assert run(requirements(line(server, SHA)), *flags) == 1
    assert time.monotonic() - started < 6
    assert "git-fetch-failed: no result after " in capsys.readouterr().out
    assert ended(server.fetches()[0]["pid"])
    assert list(workspace.iterdir()) == []


def test_the_fetch_and_the_scan_are_each_given_the_scan_timeout(
        server, guarddog, requirements, monkeypatch):
    """The fetch never leaves the scan too little time to read anything."""
    commit = server.commit("pkg", {"a.py": "a\n"})
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    server.answer(sleep=1)
    limits = []
    real = subprocess.run

    def record(cmd, **kwargs):
        if cmd[1:3] == ["pypi", "scan"]:
            limits.append(kwargs["timeout"])
        return real(cmd, **kwargs)
    monkeypatch.setattr(gc.subprocess, "run", record)
    assert run(requirements(line(server, commit)), "--scan-timeout", "30") == 0
    assert limits == [30.0]


def test_the_scan_timeout_covers_the_scan_of_a_checkout(
        server, guarddog, requirements, capsys):
    commit = server.commit("pkg", {"a.py": "a\n"})
    guarddog.answer_tree("pkg", commit, clean_report("pkg"), sleep=8)
    started = time.monotonic()
    assert run(requirements(line(server, commit)), "--scan-timeout", "2") == 1
    assert time.monotonic() - started < 6
    assert "git-scan-incomplete: no result after " in capsys.readouterr().out
    assert gc.load_cache()["entries"] == {}


def test_a_spent_budget_fetches_nothing(server, guarddog, requirements, capsys):
    assert run(requirements(line(server, SHA)), "--time-budget", "0") == gc.EXIT_UNFINISHED
    assert f"[skipped] {key(SHA)}" in capsys.readouterr().out
    assert server.fetches() == []


@pytest.mark.parametrize("ending", ["scanned", "scan-failed", "fetch-failed"])
def test_the_checkout_is_removed_however_it_ends(
        server, guarddog, requirements, workspace, ending):
    commit = server.commit("pkg", {"a.py": "a\n"})
    if ending == "scanned":
        guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    elif ending == "fetch-failed":
        commit = SHA
    run(requirements(line(server, commit)))
    assert list(workspace.iterdir()) == []


@pytest.mark.parametrize("signum, status", [
    (signal.SIGINT, 130), (signal.SIGTERM, 143), (signal.SIGHUP, 129)])
def test_a_signal_ends_the_fetch_and_removes_the_checkout(
        server, guarddog, requirements, workspace, signum, status):
    server.answer(sleep=15)

    def as_a_terminal_would_leave_them():
        for each in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(each, signal.SIG_DFL)

    proc = subprocess.Popen(
        [sys.executable, "-m", "supply_chain_guards.guarddog_cached",
         str(requirements(line(server, SHA)))],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        preexec_fn=as_a_terminal_would_leave_them)
    for _ in range(200):
        if server.fetches():
            break
        time.sleep(0.05)
    proc.send_signal(signum)
    out = proc.communicate(timeout=10)[0]
    assert proc.returncode == status, out
    assert list(workspace.iterdir()) == []
    assert ended(server.fetches()[0]["pid"])


# --- over https, and what is never repeated ------------------------------------------

@pytest.fixture
def https(tmp_path, monkeypatch, request):
    """A server on this machine that asks everyone who they are.

    A test can give it another status to answer everyone with.
    """
    certificate, private = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        [shutil.which("openssl"), "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", private, "-out", certificate, "-days", "1", "-subj", "/CN=127.0.0.1",
         "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
    asked: list[tuple[str, str | None]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append((self.path, self.headers["Authorization"]))
            self.send_response(getattr(request, "param", 401))
            self.send_header("WWW-Authenticate", 'Basic realm="x"')
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, private)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    monkeypatch.setenv("GIT_SSL_CAINFO", str(certificate))
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    yield f"127.0.0.1:{server.server_address[1]}", asked
    server.shutdown()
    thread.join()
    server.server_close()


def test_a_url_that_needs_a_credential_fails_without_asking_for_one(
        https, guarddog, requirements, tmp_path, monkeypatch, isolated_cache, capsys):
    host, asked = https
    prompted = tmp_path / "prompted"
    askpass = tmp_path / "askpass"
    askpass.write_text(f"#!/bin/sh\ntouch {prompted}\necho x\n")
    askpass.chmod(0o755)
    for variable in ("GIT_ASKPASS", "SSH_ASKPASS"):
        monkeypatch.setenv(variable, str(askpass))
    url = f"https://us!3r:tok!3n@{host}/r?key=s3cr3t"
    assert run(requirements(f"pkg @ git+{url}@{SHA}")) == 1
    out = capsys.readouterr().out
    assert f"INCOMPLETE pkg @ git+https://{host}/r@{SHA}  (git-access-refused)" in out
    assert not prompted.exists()
    # The user, the token and the query never left this process.
    assert asked and all(credential is None for _, credential in asked)
    assert all("s3cr3t" not in path and "tok!3n" not in path for path, _ in asked)
    for secret in ("us!3r", "tok!3n", "s3cr3t"):
        assert secret not in out
        assert not any(secret in path.read_text() for path in isolated_cache.rglob("*")
                       if path.is_file())


def test_a_secret_that_git_repeats_is_taken_out(
        server, guarddog, requirements, isolated_cache, capsys):
    server.answer(stderr="fatal: deploy@example.test says hunter2 is wrong for "
                         "https://tok!3n@h/x?key=s3cr3t\n")
    assert run(requirements(f"pkg @ git+ssh://deploy:hunter2@example.test/pkg.git@{SHA}")) == 1
    out = capsys.readouterr().out
    assert "git-fetch-failed: git fetch failed: fatal: " in out
    for secret in ("deploy", "hunter2", "tok!3n", "s3cr3t"):
        assert secret not in out
    # The user name ssh needs did reach ssh.
    assert server.fetches()[0]["args"][-2] == "deploy@example.test"


@pytest.mark.parametrize("https", [403], indirect=True)
def test_access_forbidden_over_https_is_a_refusal(https, guarddog, requirements, capsys):
    host, _ = https
    assert run(requirements(f"pkg @ git+https://{host}/r@{SHA}")) == 1
    assert f"INCOMPLETE pkg @ git+https://{host}/r@{SHA}  (git-access-refused)" \
        in capsys.readouterr().out


def test_what_is_said_of_a_failure_is_not_a_servers_empty_line(
        server, guarddog, requirements, capsys):
    server.answer(**refusal("remote: \nremote: ====\nremote: GitLab is under maintenance."))
    run(requirements(line(server, SHA)))
    assert "git fetch failed: remote: GitLab is under maintenance." in capsys.readouterr().out


@pytest.mark.parametrize("pointer", [
    "\n" + POINTER,
    "   " + POINTER,
    "\n" * 600 + POINTER,
    "version https://hawser.github.com/spec/v1\noid sha256:" + "4" * 64 + "\nsize 5\n",
    "version http://git-media.io/v/2\noid sha256:" + "4" * 64 + "\nsize 5\n",
    POINTER.replace("\n", "\r\n"),
    "ext-0-a sha256:" + "5" * 64 + "\next-1-b sha256:" + "5" * 64 + "\n" + POINTER,
    POINTER + " " * 3000,
    POINTER + "\n" * 1024 + "import os\n",
])
def test_every_pointer_git_lfs_reads_is_one(server, guarddog, requirements, capsys, pointer):
    """git-lfs 3.7.0 calls each of these a pointer: it reads 1024 bytes and trims them."""
    commit = server.commit("pkg", {"a.py": "a\n", "big.bin": pointer, "z.py": "z\n"})
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, commit))) == 1
    out = capsys.readouterr().out
    assert "git-lfs: Git LFS content is not fetched, so not scanned: big.bin\n" in out


@pytest.mark.parametrize("content", [
    "# About LFS\n\n" + POINTER,
    "x" * 1100 + "\n" + POINTER,
    "version 2\n",
    "",
])
def test_a_file_that_only_mentions_a_pointer_is_not_one(server, guarddog, requirements, content):
    commit = server.commit("pkg", {"notes.md": content, "z.py": "z\n"})
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, commit))) == 0


def test_a_pointer_is_read_as_committed_and_not_as_checked_out(
        server, guarddog, requirements, capsys):
    """git-lfs works on the committed bytes, which a checkout can re-encode."""
    # In two commits, the attribute added alone: once it is there, `git add -A`
    # reads the file as UTF-16.
    server.commit("pkg", {"big.bin": POINTER})
    (server.work / "pkg" / ".gitattributes").write_text("*.bin working-tree-encoding=UTF-16\n")
    git_in(server.work / "pkg", "add", ".gitattributes")
    git_in(server.work / "pkg", "commit", "-q", "-m", "c")
    server.publish("pkg")
    commit = git_in(server.work / "pkg", "rev-parse", "HEAD")
    assert run(requirements(line(server, commit))) == 1
    assert "git-lfs: " in capsys.readouterr().out


def test_a_link_is_judged_even_where_the_machine_writes_links_as_files(
        server, guarddog, requirements, tmp_path, monkeypatch, secret, capsys):
    commit = server.commit("pkg", {"a.py": "a\n"}, links={"leak.py": str(secret)})
    config = tmp_path / "gitconfig"
    config.write_text("[core]\n\tsymlinks = false\n")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, commit))) == 1
    assert "git-outward-link" in capsys.readouterr().out


def test_a_folder_beside_the_checkout_with_its_name_and_more_is_outside(server, tmp_path):
    (tmp_path / "co-beside").mkdir()
    (tmp_path / "co-beside" / "x.py").write_text("this machine's\n")
    commit = server.commit("pkg", {"a.py": "a\n"}, links={"leak.py": "../co-beside/x.py"})
    source = gitsource.GitRef(server.url("pkg"), commit)
    assert list(gitsource.checkout(source, tmp_path / "co", None)) == [gitsource.OUTWARD_LINK]
    assert not (tmp_path / "co" / "leak.py").is_symlink()


def test_a_waived_finding_does_not_make_accepted_content_clean(
        server, guarddog, requirements, isolated_cache, capsys):
    commit = server.commit("pkg", {"a.py": "a\n"}, gitlinks=("dep",))
    guarddog.answer_tree("pkg", commit, clean_report("pkg", risks=[risk("high")]))
    waive(isolated_cache, key(commit), "git-submodule", "threat-network-exfiltration")
    assert run(requirements(line(server, commit))) == 0
    assert "clean 0 · advisory findings 0 · BLOCKED 0 · INCOMPLETE 0 · accepted unscanned 1" \
        in capsys.readouterr().out


def test_the_url_is_never_where_git_looks_for_an_option(server, monkeypatch, tmp_path):
    """`sources` refuses a URL that starts with '-', and `--` does not rely on it."""
    commit = server.commit("pkg", {"a.py": "a\n"})
    ran, real = [], subprocess.Popen
    monkeypatch.setattr(gitsource.subprocess, "Popen",
                        lambda argv, *a, **k: ran.append(argv) or real(argv, *a, **k))
    gitsource.checkout(gitsource.GitRef(server.url("pkg"), commit), tmp_path / "co", None)
    [fetch] = [argv for argv in ran if "fetch" in argv]
    assert fetch[-3:] == ["--", server.url("pkg"), commit]


def test_no_submodule_is_fetched_whatever_the_machine_asks_for(
        server, guarddog, requirements, tmp_path, monkeypatch, capsys):
    inner = server.commit("dep", {"d.py": "d\n"})
    server.commit("pkg", {".gitmodules": (
        f'[submodule "dep"]\n\tpath = dep\n\turl = {server.url("dep")}\n')})
    git_in(server.work / "pkg", "update-index", "--add", "--cacheinfo", f"160000,{inner},dep")
    git_in(server.work / "pkg", "commit", "-q", "-m", "submodule")
    server.publish("pkg")
    commit = git_in(server.work / "pkg", "rev-parse", "HEAD")
    config = tmp_path / "gitconfig"
    config.write_text("[submodule]\n\trecurse = true\n\tactive = .\n"
                      "[fetch]\n\trecurseSubmodules = true\n")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, commit))) == 1
    assert f"INCOMPLETE {key(commit)}  (git-submodule)" in capsys.readouterr().out
    assert len(server.fetches()) == 1


def test_every_variable_that_names_a_repository_is_taken_out():
    listed = subprocess.run(["git", "rev-parse", "--local-env-vars"], check=True,
                            capture_output=True, text=True).stdout.split()
    only_configuration = {"GIT_CONFIG", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
                          "GIT_NO_REPLACE_OBJECTS"}
    assert set(listed) - only_configuration <= set(gitsource._REPOSITORY_VARIABLES)


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGHUP])
def test_a_signal_set_to_be_ignored_stays_ignored(server, guarddog, requirements, signum):
    """As `nohup` sets SIGHUP."""
    server.answer(sleep=1)
    proc = subprocess.Popen(
        [sys.executable, "-m", "supply_chain_guards.guarddog_cached",
         str(requirements(line(server, SHA)))],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        preexec_fn=lambda: signal.signal(signum, signal.SIG_IGN))
    for _ in range(200):
        if server.fetches():
            break
        time.sleep(0.05)
    proc.send_signal(signum)
    out = proc.communicate(timeout=20)[0]
    assert proc.returncode == 1 and "git-fetch-failed" in out, out


def test_a_refused_source_is_not_answered_from_another_sources_cache(
        server, guarddog, requirements, capsys):
    """A refused URL can read, without its user, as one that is fetched."""
    commit = server.commit("pkg", {"a.py": "a\n"})
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, commit))) == 0
    refused = line(server, commit).replace("//git@", "//-oProxyCommand=x@")
    capsys.readouterr()
    assert run(requirements(refused)) == 1
    assert f"INCOMPLETE {key(commit)}  (git-source-refused)" in capsys.readouterr().out


def test_a_url_holding_a_control_character_is_refused(requirements, guarddog, capsys):
    assert run(requirements(f"pkg @ git+https://h/r\x1b[2K@{SHA}")) == 1
    out = capsys.readouterr().out
    assert "(git-source-refused)" in out and "\x1b" not in out


# --- a scan that did not finish -------------------------------------------------

FAILED_SCAN = json.dumps({"package": "x", "issues": 0, "errors": {"download-package": "x"}})

#: What GuardDog does, and what the gate then says.
UNFINISHED = {
    "out of time": ({"sleep": 8}, "no result after 2s"),
    "crashed": ({"raw": "boom", "exit": 1}, "unparseable output"),
    "exited non-zero": ({"report": clean_report("pkg"), "exit": 2}, "guarddog exited 2"),
    "no results": ({"raw": FAILED_SCAN}, "GuardDog reported no results"),
    "risks unreadable": ({"report": clean_report("pkg", risks="?")}, "'risks'"),
}


@pytest.mark.parametrize("case", UNFINISHED)
def test_a_git_scan_that_did_not_finish_cannot_be_waived(
        server, guarddog, requirements, isolated_cache, capsys, case):
    """Nobody can say how much of the checkout it read."""
    does, said = UNFINISHED[case]
    commit = server.commit("pkg", {"a.py": "a\n"})
    guarddog.answer_tree("pkg", commit, **does)
    waive(isolated_cache, key(commit), "guarddog-cached", "git-scan-incomplete",
          "download-package")
    path = requirements(line(server, commit))
    assert run(path, "--scan-timeout", "2") == 1
    out = capsys.readouterr().out
    assert "git-scan-incomplete: " in out and said in out and "cannot be waived" in out
    assert "clean 0 " in out and gc.load_cache()["entries"] == {}


def test_a_rule_that_failed_in_a_finished_scan_is_waived_by_its_name(
        server, guarddog, requirements, isolated_cache):
    commit = server.commit("pkg", {"a.py": "a\n"})
    guarddog.answer_tree("pkg", commit, clean_report(
        "pkg", errors={"threat-x": "failed to run rule: boom"}))
    path = requirements(line(server, commit))
    assert run(path) == 1
    waive(isolated_cache, key(commit), "threat-x")
    assert run(path) == 0


# --- no git ----------------------------------------------------------------------

def test_with_no_git_the_source_is_not_read_and_the_rest_still_is(
        guarddog, requirements, monkeypatch, capsys):
    monkeypatch.setenv("PATH", str(guarddog.bin))
    guarddog.answer("idna", "1.0", clean_report("idna"))
    assert run(requirements(f"pkg @ git+ssh://example.test/pkg.git@{SHA}", "idna==1.0")) == 1
    out = capsys.readouterr().out
    assert "git-fetch-failed: could not be fetched: " in out and "'git'" in out
    assert guarddog.scans() == ["idna==1.0"]


# --- a tool nobody faked ----------------------------------------------------------

def test_a_tool_no_test_faked_is_noticed(unfaked):
    assert subprocess.run(["guarddog", "--version"]).returncode == 97
    assert unfaked.read_text() == "guarddog\n"
    unfaked.unlink()


# --- what a server says, at any length -----------------------------------------------

@pytest.mark.parametrize("said", [
    pytest.param(" " * 400_000 + "x", id="spaces"),
    pytest.param("repository '" * 90_000, id="quoted"),
    pytest.param("remote: ERROR: Repository not found " + "a" * 400_000, id="long-word"),
    pytest.param("fatal: " + "://" * 130_000, id="schemes"),
    pytest.param("fatal: " + "a:" * 200_000, id="colons"),
])
def test_what_a_server_says_costs_no_more_than_its_length(said):
    with within(10):
        gitsource._fetch_error(said, ())


# --- what the scanner cannot reach ---------------------------------------------------

def commit_of(server, folders: list[str], leaf: str = "evil.py", mode: str = "100644") -> str:
    """A commit with one entry under `folders`, made from objects alone: a
    filesystem would not take the longest of these paths from a test."""
    server.commit("pkg", {"a.py": "a\n"})
    work = server.work / "pkg"
    entry = f"{mode} blob {git_in(work, 'hash-object', '-w', '--stdin', data='a.py')}\t{leaf}\n"
    for folder in reversed(folders):
        entry = f"040000 tree {git_in(work, 'mktree', data=entry)}\t{folder}\n"
    listing = git_in(work, "ls-tree", "HEAD") + "\n" + entry
    tree = git_in(work, "mktree", data=listing)
    git_in(work, "update-ref", "HEAD", git_in(work, "commit-tree", tree, "-m", "deep"))
    server.publish("pkg")
    return git_in(work, "rev-parse", "HEAD")


def room_in(into: Path) -> int:
    """The longest a path under `into` can be, and still be opened."""
    return os.pathconf(into.parent, "PC_PATH_MAX") - len(os.fsencode(into)) - 2


def parts_of(length: int) -> tuple[list[str], str]:
    """Folders and a name that together make a path of `length`."""
    folders = ["d" * 200] * ((length - 1) // 201)
    return folders, "f" * (length - 201 * len(folders))


def checked_out(server, commit: str, into: Path) -> dict:
    return gitsource.checkout(gitsource.GitRef(server.url("pkg"), commit), into, None)


def test_a_path_just_short_enough_to_open_is_checked_out(server, tmp_path):
    into = tmp_path / "co"
    folders, leaf = parts_of(room_in(into))
    assert checked_out(server, commit_of(server, folders, leaf), into) == {}
    assert os.path.exists(os.path.join(into, *folders, leaf))


@pytest.mark.parametrize("how", ["a path too long", "too many folders"])
def test_what_cannot_be_reached_is_never_written(server, tmp_path, how):
    into = tmp_path / "co"
    folders, leaf = parts_of(room_in(into) + 1) if how == "a path too long" else (["a"] * 201, "f")
    commit = commit_of(server, folders, leaf)
    with pytest.raises(gitsource.FetchError) as refused:
        checked_out(server, commit, into)
    assert refused.value.rule == gitsource.OUT_OF_REACH
    # The start of the path as a message shows it, and the numbers of all of it.
    path = "/".join([*folders, leaf])
    assert refused.value.message == (
        f"not scanned: the scanner cannot reach {path[:60]}… "
        f"(length {len(path)}, folders {len(folders)})")
    assert list(into.iterdir()) == []


def test_a_submodule_too_deep_is_never_written(server, tmp_path):
    tree = tree_of(server, ("160000", SHA, "dep"))
    for _ in range(201):
        tree = tree_of(server, ("040000", tree, "a"))
    into = tmp_path / "co"
    assert refused_as(server, commit_holding(server, tree), into).rule == gitsource.OUT_OF_REACH
    assert list(into.iterdir()) == []


def test_200_folders_are_not_too_many(server, tmp_path):
    assert checked_out(server, commit_of(server, ["a"] * 200), tmp_path / "co") == {}


@pytest.mark.parametrize("what", ["a folder's path", "a name's end", "a link"])
def test_what_git_cannot_write_is_a_failed_fetch(
        server, tmp_path, monkeypatch, what):
    """Without the check before it, which would have named the path first."""
    monkeypatch.setattr(gitsource, "_refuse_before_writing", lambda git, into: None)
    into = tmp_path / "co"
    folders, leaf = parts_of(room_in(into) + 20)
    mode = "120000" if what == "a link" else "100644"
    if what == "a name's end":  # the folder opens, and the file in it does not
        folders, _ = parts_of(room_in(into) - 100)
        folders, leaf = [*folders, "e" * 40], "f" * 200
    with pytest.raises(gitsource.FetchError) as refused:
        checked_out(server, commit_of(server, folders, leaf, mode), into)
    assert refused.value.rule == gitsource.FETCH_FAILED


def test_what_a_walk_passes_over_is_noticed_whatever_the_reason(server, tmp_path, monkeypatch):
    commit = server.commit("pkg", {"d/a.py": "a\n"})
    real = os.walk
    monkeypatch.setattr(gitsource.os, "walk",
                        lambda top: (step for step in real(top) if not step[0].endswith(b"/d")))
    with pytest.raises(gitsource.FetchError) as refused:
        checked_out(server, commit, tmp_path / "co")
    assert refused.value.rule == gitsource.OUT_OF_REACH


def test_a_name_the_walk_lists_and_is_not_there_is_noticed(server, tmp_path, monkeypatch):
    commit = server.commit("pkg", {"a.py": "a\n"})
    real = os.walk

    def listed_then_gone(top):
        for folder, folders, files in real(top):
            yield folder, folders, files
            for name in files:
                os.unlink(os.path.join(folder, name))

    monkeypatch.setattr(gitsource.os, "walk", listed_then_gone)
    with pytest.raises(gitsource.FetchError) as refused:
        checked_out(server, commit, tmp_path / "co")
    assert refused.value.rule == gitsource.OUT_OF_REACH


def test_every_git_call_carries_the_settings_that_hold_it_back(server, guarddog, requirements,
                                                              monkeypatch):
    """Some no command in use reads: they are held for the one that would."""
    commit = server.commit("pkg", {"a.py": "a\n"})
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    listed = requirements(line(server, commit))
    calls: list[list[str]] = []
    real = subprocess.Popen.__init__

    def init(process, args, *rest, **kwargs):
        if args[0] == "git":
            calls.append(args)
        real(process, args, *rest, **kwargs)

    monkeypatch.setattr(subprocess.Popen, "__init__", init)
    assert run(listed) == 0
    assert calls
    for setting in ("core.hooksPath=/dev/null", "core.fsmonitor=false",
                    "submodule.recurse=false"):
        assert all(setting in args for args in calls), setting


def test_a_long_listing_is_read_whole(server, guarddog, requirements):
    """More than one read's worth of names."""
    files = {f"folder/{n:04d}-{'x' * 60}.py": "a\n" for n in range(1500)}
    commit = server.commit("pkg", files)
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, commit))) == 0
    assert len(scanned(guarddog, commit)) == 1500


def test_a_source_the_scanner_cannot_reach_cannot_be_waived(
        server, guarddog, requirements, isolated_cache, capsys):
    commit = commit_of(server, *parts_of(4060))
    waive(isolated_cache, key(commit), "git-path-unreachable", "guarddog-cached")
    assert run(requirements(line(server, commit))) == 1
    out = capsys.readouterr().out
    assert "git-path-unreachable: not scanned: " in out and "cannot be waived" in out
    assert guarddog.trees() == [] and gc.load_cache()["entries"] == {}


def test_the_scanner_is_given_the_path_it_will_walk(
        server, guarddog, requirements, tmp_path, monkeypatch):
    """GuardDog resolves links, so a length is checked on the resolved path."""
    real, short = tmp_path / ("x" * 200), tmp_path / "t"
    real.mkdir()
    short.symlink_to(real)
    monkeypatch.setenv("TMPDIR", str(short))
    monkeypatch.setattr(tempfile, "tempdir", None)
    commit = server.commit("pkg", {"a.py": "a\n"})
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, commit))) == 0
    [tree] = guarddog.trees()
    assert "x" * 200 in tree["args"][2]


@pytest.mark.parametrize("error", [OSError(24, "Too many open files"), RecursionError("deep")])
def test_a_checkout_that_cannot_be_removed_is_incomplete_and_the_sweep_goes_on(
        server, guarddog, requirements, isolated_cache, monkeypatch, capsys, error):
    class Stuck(tempfile.TemporaryDirectory):
        def __exit__(self, *exc_info):
            super().__exit__(*exc_info)
            raise error
    monkeypatch.setattr(gc.tempfile, "TemporaryDirectory", Stuck)
    commit = server.commit("pkg", {"a.py": "a\n"})
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    guarddog.answer("idna", "1.0", clean_report("idna"))
    waive(isolated_cache, key(commit), "git-scan-incomplete", "guarddog-cached")
    assert run(requirements(line(server, commit), "idna==1.0")) == 1
    out = capsys.readouterr().out
    assert "git-scan-incomplete: the scan did not finish: " in out and "cannot be waived" in out
    assert guarddog.scans() == ["idna==1.0"]
    assert list(gc.load_cache()["entries"]) == ["idna==1.0@2.9.0"]


def test_a_machine_that_checks_out_sparsely_gets_nothing_passed_in_part(
        server, guarddog, requirements, tmp_path, monkeypatch):
    """A template can carry patterns and attributes that change what git writes."""
    commit = server.commit("pkg", {"a.py": "$Id$\n", "d/b.py": "b\n"})
    patterns = tmp_path / "template" / "info" / "sparse-checkout"
    patterns.parent.mkdir(parents=True)
    patterns.write_text("/a.py\n")
    config = tmp_path / "gitconfig"
    # And attributes, which would rewrite what is written.
    (patterns.parent / "attributes").write_text("*.py ident\n")
    config.write_text(f"[init]\n\ttemplateDir = {tmp_path / 'template'}\n"
                      "[core]\n\tsparseCheckout = true\n")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, commit))) == 0
    assert scanned(guarddog, commit) == {"a.py": "$Id$\n", "d/b.py": "b\n"}


# --- what a commit may hold -------------------------------------------------------

def tree_of(server, *entries: tuple[str, str, str]) -> str:
    """A tree of (mode, object, name), made in the repository of `pkg`."""
    work = server.work / "pkg"
    if not work.exists():
        server.commit("pkg", {})
    kinds = {"040000": "tree", "160000": "commit"}
    return git_in(work, "mktree", "--missing", data="".join(
        f"{mode} {kinds.get(mode, 'blob')} {oid}\t{name}\n" for mode, oid, name in entries))


def blob_of(server, content: str) -> str:
    server.commit("pkg", {})
    return git_in(server.work / "pkg", "hash-object", "-w", "--stdin", data=content)


def commit_holding(server, tree: str) -> str:
    work = server.work / "pkg"
    git_in(work, "update-ref", "HEAD", git_in(work, "commit-tree", tree, "-m", "c"))
    server.publish("pkg")
    return git_in(work, "rev-parse", "HEAD")


def ten_of(server, mode: str, oid: str) -> str:
    return tree_of(server, *((mode, oid, f"n{n}") for n in range(10)))


def expanding(server, levels: int) -> str:
    """A commit of `levels` trees and one blob, which holds 10**levels files."""
    tree = ten_of(server, "100644", blob_of(server, "a\n"))
    for _ in range(levels - 1):
        tree = ten_of(server, "040000", tree)
    return commit_holding(server, tree)


def refused_as(server, commit: str, into: Path) -> gitsource.FetchError:
    with pytest.raises(gitsource.FetchError) as refused:
        checked_out(server, commit, into)
    return refused.value


def test_a_few_objects_that_name_too_many_files_are_refused(server, tmp_path, monkeypatch):
    monkeypatch.setattr(gitsource, "_MAX_ENTRIES", 50)
    into = tmp_path / "co"
    refused = refused_as(server, expanding(server, 3), into)
    assert refused.rule == "git-too-large"
    assert refused.message == "not scanned: the commit holds more than 50 files and folders"
    assert list(into.iterdir()) == []


def started_gits(monkeypatch) -> list[subprocess.Popen]:
    """Every git started from here on."""
    started: list[subprocess.Popen] = []
    real = subprocess.Popen.__init__

    def init(process, args, *rest, **kwargs):
        if args[0] == "git":
            started.append(process)
        real(process, args, *rest, **kwargs)

    monkeypatch.setattr(subprocess.Popen, "__init__", init)
    return started


@pytest.fixture
def endless(monkeypatch):
    """For a commit whose listing would not end: nothing here waits for it to."""
    monkeypatch.setattr(gitsource, "_MAX_ENTRIES", 50)
    # Should the limit not hold, git is still killed before it writes for long.
    monkeypatch.setattr(gitsource, "GIT_TIMEOUT_SECONDS", 15.0)


def test_the_listing_is_stopped_early(server, tmp_path, monkeypatch, endless):
    commit = expanding(server, 9)  # a billion files
    filed = []
    real = tempfile.TemporaryFile
    monkeypatch.setattr(tempfile, "TemporaryFile", lambda *a, **k: filed.append(1) or real(*a, **k))
    started = started_gits(monkeypatch)
    with within(10):
        refused = refused_as(server, commit, tmp_path / "co")
    assert refused.rule == "git-too-large" and "files and folders" in refused.message
    [listing] = [proc for proc in started if "ls-tree" in proc.args]
    # git writes it to a pipe, and no temporary file is made to hold it.
    assert listing.stdout is not None and filed == []
    assert all(ended(proc.pid) for proc in started)


def empty_folders(server, levels: int) -> str:
    """A commit of `levels` trees, which holds 10**levels folders and no file."""
    tree = tree_of(server)
    for _ in range(levels):
        tree = ten_of(server, "040000", tree)
    return commit_holding(server, tree)


def test_nested_empty_folders_are_counted(server, tmp_path, endless):
    commit = empty_folders(server, 9)
    with within(30):
        refused = refused_as(server, commit, tmp_path / "co")
    # Not by the listing's limit, which a listing this long would pass too.
    assert refused.rule == "git-too-large" and "files and folders" in refused.message


def test_a_folder_is_only_counted_and_not_judged_by_its_path(server, tmp_path):
    """Nothing is written for an empty one, however deep it lies."""
    tree = tree_of(server)
    for _ in range(gitsource._MAX_DEPTH + 10):
        tree = tree_of(server, ("040000", tree, "a"))
    commit = commit_holding(server, tree_of(
        server, ("040000", tree, "deep"), ("100644", blob_of(server, "a\n"), "a.py")))
    into = tmp_path / "co"
    assert checked_out(server, commit, into) == {}
    assert os.listdir(into) == ["a.py"]


def test_one_large_blob_named_many_times_is_refused_by_its_listed_size(
        server, tmp_path, monkeypatch):
    monkeypatch.setattr(gitsource, "_MAX_BYTES", 10_000)
    commit = commit_holding(server, ten_of(
        server, "040000", ten_of(server, "100644", blob_of(server, "x" * 1000))))
    into = tmp_path / "co"
    refused = refused_as(server, commit, into)
    assert refused.rule == "git-too-large"
    assert refused.message == (
        "not scanned: the commit's files add up to more than 10,000 bytes as listed")
    assert list(into.iterdir()) == []


#: Seven entries (four files, the folders `d` and `d/e`, and a link) and 24
#: bytes: 11, 2, 3 and 4 in the files, and the 4 of what the link names.
NORMAL = {".gitattributes": "*.txt text\n", "a.py": "a\n", "d/b.py": "bb\n",
          "d/e/c.txt": "ccc\n"}


@pytest.mark.parametrize("entries, size, over", [
    (7, 24, None), (6, 24, "files and folders"), (7, 23, "bytes as listed")],
    ids=["exactly-both", "one-entry-more", "one-byte-more"])
def test_exactly_a_limit_is_accepted_and_one_more_is_not(
        server, tmp_path, monkeypatch, entries, size, over):
    monkeypatch.setattr(gitsource, "_MAX_ENTRIES", entries)
    monkeypatch.setattr(gitsource, "_MAX_BYTES", size)
    commit = server.commit("pkg", NORMAL, links={"l": "a.py"})
    into = tmp_path / "co"
    if over:
        refused = refused_as(server, commit, into)
        assert refused.rule == "git-too-large" and over in refused.message
        assert list(into.iterdir()) == []
    else:
        assert checked_out(server, commit, into) == {}
        assert (into / "d" / "e" / "c.txt").read_text() == "ccc\n"
        assert os.readlink(into / "l") == "a.py"


def test_a_submodule_is_one_entry_of_no_bytes(server, tmp_path, monkeypatch):
    monkeypatch.setattr(gitsource, "_MAX_ENTRIES", 2)
    monkeypatch.setattr(gitsource, "_MAX_BYTES", 2)
    commit = server.commit("pkg", {"a.py": "a\n"}, gitlinks=("dep",))
    assert list(checked_out(server, commit, tmp_path / "co")) == [gitsource.SUBMODULE]
    monkeypatch.setattr(gitsource, "_MAX_ENTRIES", 1)
    assert refused_as(server, commit, tmp_path / "again").rule == "git-too-large"


def test_the_limits_are_guarddogs_own_for_an_archive():
    assert (gitsource._MAX_ENTRIES, gitsource._MAX_BYTES) == (100_000, 2_147_483_648)


def test_the_listing_may_be_far_longer_than_one_of_paths_that_can_be_opened():
    longest = os.pathconf("/", "PC_PATH_MAX") + gitsource._KEPT
    assert gitsource._MAX_LISTING_BYTES == 1_073_741_824
    assert gitsource._MAX_LISTING_BYTES > 2 * gitsource._MAX_ENTRIES * longest


def listed(server, commit: str) -> bytes:
    """What git prints for the first listing of `commit`."""
    return subprocess.run(
        ["git", "ls-tree", "-r", "-t", "-l", "-z", commit], cwd=server.work / "pkg",
        capture_output=True, check=True).stdout


@pytest.mark.parametrize("short", [0, 1], ids=["exactly", "one-byte-more"])
def test_a_listing_at_its_limit_is_accepted_and_one_byte_more_is_not(
        server, tmp_path, monkeypatch, short):
    commit = server.commit("pkg", NORMAL)
    limit = len(listed(server, commit)) - short
    monkeypatch.setattr(gitsource, "_MAX_LISTING_BYTES", limit)
    into = tmp_path / "co"
    if not short:
        assert checked_out(server, commit, into) == {}
        return
    refused = refused_as(server, commit, into)
    assert (refused.rule, refused.message) == (
        "git-too-large", f"not scanned: git's listing of the commit is more than {limit:,} bytes")
    assert list(into.iterdir()) == []


def test_a_long_name_over_many_folders_is_stopped_early(
        server, tmp_path, monkeypatch, endless):
    """A handful of objects, and a listing of 10**9 folders under one long name."""
    monkeypatch.setattr(gitsource, "_MAX_ENTRIES", 10**12)
    monkeypatch.setattr(gitsource, "_MAX_LISTING_BYTES", 5_000_000)
    tree = tree_of(server)
    for _ in range(9):
        tree = ten_of(server, "040000", tree)
    commit = commit_holding(server, tree_of(server, ("040000", tree, "a" * 100_000)))
    with within(10):
        refused = refused_as(server, commit, tmp_path / "co")
    assert refused.rule == "git-too-large" and "listing" in refused.message


#: A record as `ls-tree -l -z` prints it.
def record(path: bytes) -> bytes:
    return b"100644 blob " + b"1" * 40 + b"       2\t" + path + b"\0"


@pytest.mark.parametrize("size", [1, 7, 64, 100_000])
def test_records_are_the_same_however_the_listing_is_cut(size):
    long, short = b"d/" * 300 + b"f", b"a/b\t.py"  # a name may hold a tab
    listing = record(long) + record(short)
    chunks = [listing[at:at + size] for at in range(0, len(listing), size)]
    about = [b"100644", b"blob", b"1" * 40, b"2"]
    head = record(long).index(b"\t") + 1
    assert list(gitsource._parsed(chunks)) == [
        (about, long[:gitsource._KEPT - head], len(long), 300), (about, short, len(short), 1)]


def test_a_long_record_is_not_held():
    """Held whole, it would be joined up again with every read of it."""
    piece = b"d/" * (1 << 15)
    chunks = (chunk for part in ([record(b"")[:-1]], [piece] * 1000, [b"\0"]) for chunk in part)
    tracemalloc.start()
    try:
        [(_, _, length, folders)] = list(gitsource._parsed(chunks))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert (length, folders) == (65_536_000, 32_768_000)
    assert peak < 1_000_000


def git_that(tmp_path, monkeypatch, command: str, does: str) -> None:
    """Put ahead of git one that runs `does` for `command`, and is git otherwise."""
    shim = tmp_path / "shim" / "git"
    shim.parent.mkdir()
    shim.write_text(f'#!/bin/sh\ncase " $* " in *{command}*)\n{does}\n;; esac\n'
                    f'exec {shutil.which("git")} "$@"\n')
    shim.chmod(0o755)
    monkeypatch.setenv("PATH", f"{shim.parent}{os.pathsep}{os.environ['PATH']}")


#: The first listing, as the arguments of git name it: the only one with sizes.
FIRST_LISTING = '" ls-tree "*" -l "'


def test_a_size_git_does_not_give_is_a_failed_fetch_and_the_sweep_goes_on(
        server, guarddog, requirements, tmp_path, monkeypatch, capsys):
    """git prints BAD for an object it does not have, and ends well."""
    commit = server.commit("pkg", {"a.py": "a\n"})
    git_that(tmp_path, monkeypatch, FIRST_LISTING,
             f"printf '100644 blob {'0' * 40}     BAD\\ta.py\\000'; exit 0")
    guarddog.answer("idna", "1.0", clean_report("idna"))
    assert run(requirements(line(server, commit), "idna==1.0")) == 1
    out = capsys.readouterr().out
    assert f"INCOMPLETE {key(commit)}  (git-fetch-failed)" in out
    assert "git gives no size for an object the commit names: a.py" in out
    assert "Traceback" not in out and guarddog.scans() == ["idna==1.0"]


def test_a_commit_too_large_cannot_be_waived_and_the_sweep_goes_on(
        server, guarddog, requirements, isolated_cache, monkeypatch, workspace, capsys):
    monkeypatch.setattr(gitsource, "_MAX_ENTRIES", 1)
    commit = server.commit("pkg", {"a.py": "a\n", "b.py": "b\n"})
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    guarddog.answer("idna", "1.0", clean_report("idna"))
    waive(isolated_cache, key(commit), "git-too-large", "guarddog-cached")
    assert run(requirements(line(server, commit), "idna==1.0")) == 1
    out = capsys.readouterr().out
    assert f"INCOMPLETE {key(commit)}  (git-too-large)" in out
    assert "the commit holds more than 1 files and folders" in out and "cannot be waived" in out
    assert "un it again" not in out
    assert guarddog.trees() == [] and guarddog.scans() == ["idna==1.0"]
    assert list(gc.load_cache()["entries"]) == ["idna==1.0@2.9.0"]
    assert list(workspace.iterdir()) == []


def hang_in_the_first_listing(tmp_path, monkeypatch) -> Path:
    """git prints nothing there, and has started another process. Both are named."""
    pids = tmp_path / "pids"
    git_that(tmp_path, monkeypatch, FIRST_LISTING,
             f"sleep 30 & echo $$ $! > {pids}.part; mv {pids}.part {pids}; wait")
    return pids


@pytest.mark.parametrize("limit", ["of the scan", "of every git call"])
def test_the_time_limit_ends_a_first_listing_and_what_it_started(
        server, guarddog, requirements, tmp_path, monkeypatch, workspace, capsys, limit):
    commit = server.commit("pkg", {"a.py": "a\n"})
    pids = hang_in_the_first_listing(tmp_path, monkeypatch)
    flags = ("--scan-timeout", "3") if limit == "of the scan" else ()
    if not flags:
        monkeypatch.setattr(gitsource, "GIT_TIMEOUT_SECONDS", 3.0)
    started = time.monotonic()
    assert run(requirements(line(server, commit)), *flags) == 1
    assert time.monotonic() - started < 10
    assert "git-fetch-failed: no result after " in capsys.readouterr().out
    assert all(ended(int(pid)) for pid in pids.read_text().split())
    assert guarddog.trees() == [] and list(workspace.iterdir()) == []


@pytest.mark.parametrize("signum, status", [
    (signal.SIGINT, 130), (signal.SIGTERM, 143), (signal.SIGHUP, 129)])
def test_a_signal_ends_a_first_listing_and_what_it_started(
        server, guarddog, requirements, tmp_path, monkeypatch, workspace, signum, status):
    commit = server.commit("pkg", {"a.py": "a\n"})
    pids = hang_in_the_first_listing(tmp_path, monkeypatch)

    def as_a_terminal_would_leave_them():
        for each in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(each, signal.SIG_DFL)

    proc = subprocess.Popen(
        [sys.executable, "-m", "supply_chain_guards.guarddog_cached",
         str(requirements(line(server, commit)))],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        preexec_fn=as_a_terminal_would_leave_them)
    for _ in range(200):
        if pids.exists():
            break
        time.sleep(0.05)
    proc.send_signal(signum)
    out = proc.communicate(timeout=10)[0]
    assert proc.returncode == status, out
    assert all(ended(int(pid)) for pid in pids.read_text().split())
    assert list(workspace.iterdir()) == []


def test_the_time_limit_holds_for_a_git_that_closes_its_output_and_goes_on(
        server, tmp_path, monkeypatch):
    monkeypatch.setattr(gitsource, "GIT_TIMEOUT_SECONDS", 3.0)
    commit = server.commit("pkg", {"a.py": "a\n"})
    pid = tmp_path / "pid"
    git_that(tmp_path, monkeypatch, FIRST_LISTING,
             f"echo $$ > {pid}; exec >&- 2>&-; exec sleep 20")
    with within(10):
        refused = refused_as(server, commit, tmp_path / "co")
    assert refused.rule == "git-fetch-failed"
    assert refused.message.startswith("no result after ")
    assert ended(int(pid.read_text()))


def test_what_git_says_while_listing_does_not_stop_it(server, tmp_path, monkeypatch):
    """More than a pipe holds, which git would wait on if it were not read."""
    monkeypatch.setattr(gitsource, "GIT_TIMEOUT_SECONDS", 10.0)
    commit = server.commit("pkg", {"a.py": "a\n"})
    git_that(tmp_path, monkeypatch, FIRST_LISTING, "head -c 1000000 /dev/zero >&2")
    assert checked_out(server, commit, tmp_path / "co") == {}


def test_all_that_git_says_while_listing_is_heard(server, tmp_path, monkeypatch):
    """In two reads, and what failed is named in the first."""
    commit = server.commit("pkg", {"a.py": "a\n"})
    git_that(tmp_path, monkeypatch, FIRST_LISTING,
             "echo 'fatal: boom' >&2; sleep 0.5; echo 'and more' >&2; exit 128")
    assert refused_as(server, commit, tmp_path / "co").message == (
        "git ls-tree failed: fatal: boom")


@pytest.mark.parametrize("does, said", [
    ("exec >&-; sleep 0.5; echo 'fatal: boom' >&2; exit 128", "fatal: boom"),
    ("printf 'fatal: \\377\\n' >&2; exit 128", "fatal: \ufffd"),
    ("exit 1", "(no output)"),
    ("echo 'fatal: boom' >&2; kill -9 $$", "fatal: boom"),
], ids=["said-after-its-output-ended", "not-utf-8", "without-a-word", "killed"])
def test_however_the_first_listing_ends_badly_it_is_a_failed_fetch(
        server, tmp_path, monkeypatch, does, said):
    commit = server.commit("pkg", {"a.py": "a\n"})
    git_that(tmp_path, monkeypatch, FIRST_LISTING, does)
    refused = refused_as(server, commit, tmp_path / "co")
    assert (refused.rule, refused.message) == ("git-fetch-failed", f"git ls-tree failed: {said}")
    assert list((tmp_path / "co").iterdir()) == []


def test_a_first_listing_that_fails_is_a_failed_fetch(server, tmp_path, monkeypatch):
    commit = server.commit("pkg", {"a.py": "a\n"})
    git_that(tmp_path, monkeypatch, FIRST_LISTING, "echo 'fatal: boom' >&2; exit 128")
    refused = refused_as(server, commit, tmp_path / "co")
    assert (refused.rule, refused.message) == (
        "git-fetch-failed", "git ls-tree failed: fatal: boom")
    assert list((tmp_path / "co").iterdir()) == []
