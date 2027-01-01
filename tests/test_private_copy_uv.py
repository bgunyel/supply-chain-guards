"""The private copy under the real `uv`: the same candidate, and nothing planted.

What is at stake is what uv reads, so uv is not faked. It runs with no network
beyond this machine, on a cache and settings of the test's own, and the
scanners are the fakes.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from conftest import REAL_UV, own_environment_only, snapshot, wheel, write
from supply_chain_guards import cli, private_copy

LOCK_BEFORE = 'version = 1\nrequires-python = ">=3.8"\n'
LOCK = ["uv", "lock", "--upgrade", "--no-build", "--binary"]


def project(name: str, more: str = "", requires: str = 'requires-python = ">=3.13"\n') -> str:
    return f'[project]\nname = "{name}"\nversion = "1.0"\n{requires}{more}'


@pytest.fixture
def repo(tmp_path, monkeypatch, real_uv, guarddog, temporary) -> Path:
    root = tmp_path / "up" / "repo"
    root.mkdir(parents=True)
    write(root, {"uv.lock": LOCK_BEFORE, "pyproject.toml": project("the-project")})
    monkeypatch.chdir(root)
    return root


def as_in_the_repository(repo: Path) -> str:
    """The candidate today's command would make: uv run in the repository."""
    before = (repo / "uv.lock").read_bytes()
    subprocess.run(LOCK, cwd=repo, check=True, capture_output=True)
    made = (repo / "uv.lock").read_text()
    (repo / "uv.lock").write_bytes(before)
    return made


def scanned(tools) -> str:
    [osv] = tools.calls("osv-scanner")
    return osv["lockfile"]


def test_a_member_an_editable_path_and_a_wheel_give_the_same_candidate(
        repo, tools, monkeypatch, capsys):
    monkeypatch.setenv("UV_OFFLINE", "1")
    wheel(repo / "dist", "wheeled", "1.0")
    write(repo, {
        "pyproject.toml": project("the-project", """
dependencies = ["one", "two", "wheeled", "rooted"]
[tool.uv]
no-index = true
[tool.uv.sources]
one = { workspace = true }
two = { path = "libs/two", editable = true }
wheeled = { path = "dist/wheeled-1.0-py3-none-any.whl" }
[tool.uv.workspace]
members = ["members/*"]
""").replace('"rooted"', '"rooted @ file:///${PROJECT_ROOT}/libs/rooted"'),
        "members/one/pyproject.toml": project("one"),
        "libs/two/pyproject.toml": project("two"),
        "libs/rooted/pyproject.toml": project("rooted")})
    expected = as_in_the_repository(repo)
    assert 'editable = "libs/two"' in expected and "wheeled" in expected
    # Neither path source is scanned, so this candidate is not adopted.
    assert cli.main(["upgrade-safe"]) == 1
    assert scanned(tools) == expected
    assert "INCOMPLETE" in capsys.readouterr().out
    assert (repo / "uv.lock").read_text() == LOCK_BEFORE


def member_of(repo: Path, monkeypatch) -> str:
    """A project whose candidate needs nothing from outside: one workspace member."""
    monkeypatch.setenv("UV_OFFLINE", "1")
    write(repo, {"pyproject.toml": project("the-project", '[tool.uv.workspace]\n'
                                                          'members = ["members/*"]\n'),
                 "members/one/pyproject.toml": project("one")})
    return as_in_the_repository(repo)


def while_scanning(monkeypatch, repo: Path) -> list[str]:
    """The repository's own lock at the moment the advisory scan runs."""
    seen: list[str] = []
    real = cli.osv_passes

    def look(*args):
        seen.append((repo / "uv.lock").read_text())
        return real(*args)

    monkeypatch.setattr(cli, "osv_passes", look)
    return seen


@pytest.mark.parametrize("name", ["UV_PROJECT", "UV_WORKING_DIR"])
def test_uv_sent_to_the_repository_still_locks_in_the_copy(repo, tools, monkeypatch, name):
    expected = member_of(repo, monkeypatch)
    monkeypatch.setenv(name, str(repo))
    seen = while_scanning(monkeypatch, repo)
    assert cli.main(["upgrade-safe"]) == 0
    assert seen == [LOCK_BEFORE]
    assert scanned(tools) == expected == (repo / "uv.lock").read_text()


def test_a_workspace_above_the_copy_is_not_read(repo, tools, monkeypatch, temporary):
    expected = member_of(repo, monkeypatch)
    above = '[project]\nname = "planted"\nversion = "1"\n[tool.uv.workspace]\nmembers = ["*/*"]\n'
    write(temporary, {"pyproject.toml": above})
    # What uv does with it where nothing stands between: it locks up there.
    write(temporary, {"open/project/pyproject.toml": project("control")})
    subprocess.run(LOCK, cwd=temporary / "open" / "project", check=True, capture_output=True)
    assert (temporary / "uv.lock").exists()
    assert not (temporary / "open" / "project" / "uv.lock").exists()
    (temporary / "uv.lock").unlink()

    assert cli.main(["upgrade-safe"]) == 0
    assert scanned(tools) == expected
    assert not (temporary / "uv.lock").exists()
    assert (temporary / "pyproject.toml").read_text() == above


def test_settings_above_the_copy_are_not_read(repo, tools, temporary, local_index):
    """A project with no uv settings of its own, the user's naming its index."""
    local_index("aaa", "1.0")
    index = local_index("aaa", "2.0")
    write(Path(os.environ["XDG_CONFIG_HOME"]),
          {"uv/uv.toml": f'[[index]]\nurl = "{index}"\ndefault = true\n'})
    write(repo, {"pyproject.toml": project("the-project", 'dependencies = ["aaa"]\n')})
    expected = as_in_the_repository(repo)
    assert "aaa-2.0" in expected
    planted = '[[index]]\nurl = "http://127.0.0.1:9/planted"\ndefault = true\n'
    write(temporary, {"uv.toml": planted})
    # Read where nothing stands between.
    write(temporary, {"open/pyproject.toml": project("control", 'dependencies = ["aaa"]\n')})
    control = subprocess.run(LOCK, cwd=temporary / "open", capture_output=True, text=True,
                             env=dict(os.environ, UV_HTTP_RETRIES="0"))
    assert control.returncode != 0 and "127.0.0.1:9" in control.stderr

    assert cli.main(["upgrade-safe"]) == 1  # the index is not PyPI, so it is not scanned
    assert scanned(tools) == expected


# --- what members match ----------------------------------------------------------

def workspace_with(repo: Path, monkeypatch) -> None:
    monkeypatch.setenv("UV_OFFLINE", "1")
    write(repo, {"pyproject.toml": project("the-project", '[tool.uv.workspace]\n'
                                                          'members = ["m/*"]\n'),
                 "m/one/pyproject.toml": project("one")})


@pytest.mark.parametrize("left", ["a-source-file", "a-file-deep-down"])
def test_a_member_that_lost_its_project_file_is_not_dropped(repo, tools, monkeypatch, capsys,
                                                           left):
    """uv fails on the folder here; a copy without it would lock without it."""
    workspace_with(repo, monkeypatch)
    write(repo, {"m/two/pyproject.toml": project("two")})
    subprocess.run(LOCK, cwd=repo, check=True, capture_output=True)
    before = (repo / "uv.lock").read_bytes()
    (repo / "m" / "two" / "pyproject.toml").unlink()
    write(repo, {"m/two/src/two/__init__.py" if left == "a-file-deep-down"
                 else "m/two/two.py": ""})
    failed = subprocess.run(LOCK, cwd=repo, capture_output=True, text=True)
    assert failed.returncode != 0 and "is missing a `pyproject.toml`" in failed.stderr

    assert cli.main(["upgrade-safe"]) == 2
    assert "m/two is matched by `members`" in capsys.readouterr().out
    assert (repo / "uv.lock").read_bytes() == before
    assert not (tmp_log := Path(os.environ["FAKE_TOOL_LOG"])).exists() or not tmp_log.read_text()


@pytest.mark.parametrize("passed_over", ["ignored-by-git", "ignored-by-a-file", "empty-folders"])
def test_a_folder_uv_passes_over_changes_nothing(repo, tools, monkeypatch, passed_over):
    workspace_with(repo, monkeypatch)
    if passed_over == "empty-folders":
        (repo / "m" / "old" / "x" / "y").mkdir(parents=True)
    else:
        write(repo, {"m/old/logs/build.log": "x\n"})
        if passed_over == "ignored-by-git":
            write(repo, {".gitignore": "*.log\n"})
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        else:
            write(repo, {".ignore": "*.log\n"})
    expected = as_in_the_repository(repo)
    assert cli.main(["upgrade-safe"]) == 0
    assert scanned(tools) == expected


# --- the Python -----------------------------------------------------------------

def found(*argv: str) -> str:
    done = subprocess.run([REAL_UV, "python", "find", "--system", *argv], cwd="/",
                          capture_output=True, text=True,
                          env=dict(os.environ, UV_PYTHON_DOWNLOADS="never"))
    return done.stdout.strip()


def minor(python: str) -> str:
    return subprocess.run(
        [python, "-c", "import sys; print('%d.%d' % sys.version_info[:2])"],
        capture_output=True, text=True, check=True).stdout.strip()


def two_pythons() -> tuple[str, str]:
    """The minor version uv takes by itself here, and another this machine has."""
    default = minor(found())
    for other in ("3.14", "3.13", "3.12", "3.11", "3.10", "3.9", "3.8"):
        if other != default and found(other):
            return default, other
    pytest.skip(f"this machine has no Python but {default}, so which one uv takes "
                f"cannot be told: the case is not tested here")


def shim(tmp_path: Path, above: Path, otherwise: str, pinned: str, monkeypatch) -> None:
    """A `python3` on PATH that picks as a version manager does: by a file in the
    folder it runs in, or in one above it."""
    shims = tmp_path / "shims"
    text = ("#!/bin/sh\n"
            'folder="$PWD"\n'
            'while [ "$folder" != / ]; do\n'
            '  [ -f "$folder/.shim-python" ] && exec "$(cat "$folder/.shim-python")" "$@"\n'
            '  folder=$(dirname "$folder")\n'
            "done\n"
            f'exec "{otherwise}" "$@"\n')
    write(shims, {"python": text, "python3": text})  # uv looks for `python` first
    for script in shims.iterdir():
        script.chmod(0o755)
    write(above, {".shim-python": pinned})
    monkeypatch.setenv("PATH", f"{shims}{os.pathsep}{os.environ['PATH']}")
    # With none of uv's own Pythons where uv looks for them, it takes PATH's.
    monkeypatch.setenv("UV_PYTHON_INSTALL_DIR", str(tmp_path / "no-pythons"))


def venv(where: Path, version: str) -> None:
    subprocess.run(["uv", "venv", "-q", "-p", version, str(where)], check=True,
                   capture_output=True)


PYTHON_CASES = ["a-venv", "a-pin", "a-pin-over-a-venv", "VIRTUAL_ENV", "a-venv-further-up",
                "UV_PROJECT_ENVIRONMENT", "UV_PROJECT_ENVIRONMENT-relative",
                "UV_PROJECT_ENVIRONMENT-not-there", "UV_PYTHON-over-a-venv",
                "UV_PROJECT_ENVIRONMENT-empty", "a-venv-without-pyvenv.cfg", "conda-base",
                "conda-named",
                # Each read against the folder uv runs in.
                "pin-a-folder", "pin-a-path", "pin-the-venvs-python", "pin-beside-the-repository",
                "pins-file", "pin-a-path-with-requires-python", "the-users-pin",
                "a-relative-home", "a-shim-on-PATH"]


@pytest.mark.parametrize("case", PYTHON_CASES)
def test_the_python_is_the_one_uv_lock_takes_in_the_repository(repo, tools, monkeypatch,
                                                               tmp_path, case):
    """With no requires-python, the interpreter decides it."""
    # The lock is what is asked about. A sync of some of these would reach past
    # the test: see `own_environment_only`.
    monkeypatch.setattr(cli, "_sync_adopted", lambda: 0)
    default, other = two_pythons()
    monkeypatch.setenv("UV_OFFLINE", "1")
    requires = f'requires-python = ">={other}"\n' if "requires-python" in case else ""
    write(repo, {"pyproject.toml": project("the-project", requires=requires)})
    takes = other
    if case == "a-venv":
        venv(repo / ".venv", other)
    elif case == "a-pin":
        write(repo, {".python-version": f"{other}\n"})
    elif case == "a-pin-over-a-venv":
        venv(repo / ".venv", default)
        write(repo, {".python-version": f"{other}\n"})
    elif case == "VIRTUAL_ENV":
        venv(tmp_path / "active", other)
        monkeypatch.setenv("VIRTUAL_ENV", str(tmp_path / "active"))
        takes = default
    elif case == "a-venv-further-up":
        venv(repo.parent / ".venv", other)
        takes = default
    elif case == "UV_PROJECT_ENVIRONMENT":
        venv(tmp_path / "environment", other)
        monkeypatch.setenv("UV_PROJECT_ENVIRONMENT", str(tmp_path / "environment"))
    elif case == "UV_PROJECT_ENVIRONMENT-relative":
        venv(repo / "environment", other)
        monkeypatch.setenv("UV_PROJECT_ENVIRONMENT", "environment")
    elif case == "UV_PROJECT_ENVIRONMENT-not-there":
        venv(repo / ".venv", other)
        monkeypatch.setenv("UV_PROJECT_ENVIRONMENT", str(tmp_path / "not-there"))
        takes = default
    elif case == "UV_PROJECT_ENVIRONMENT-empty":
        venv(repo / ".venv", other)
        monkeypatch.setenv("UV_PROJECT_ENVIRONMENT", "")
    elif case == "a-venv-without-pyvenv.cfg":
        venv(repo / ".venv", other)
        (repo / ".venv" / "pyvenv.cfg").unlink()
    elif case.startswith("conda-"):
        venv(tmp_path / "conda", other)
        (tmp_path / "conda" / "pyvenv.cfg").unlink()
        (tmp_path / "conda" / "conda-meta").mkdir()
        monkeypatch.setenv("CONDA_PREFIX", str(tmp_path / "conda"))
        monkeypatch.setenv("CONDA_DEFAULT_ENV", "base" if case == "conda-base" else "work")
    elif case.startswith(("pin", "the-users-pin")):
        folder, pinned, name = {
            "pin-a-folder": (repo / "ve", "ve", ".python-version"),
            "pin-a-path": (repo / "ve", "ve/bin/python", ".python-version"),
            "pin-the-venvs-python": (repo / ".venv", ".venv/bin/python", ".python-version"),
            "pin-beside-the-repository": (repo.parent / "ve", "../ve/bin/python", ".python-version"),
            "pins-file": (repo / "ve", "ve/bin/python", ".python-versions"),
            "pin-a-path-with-requires-python": (repo / "ve", "ve/bin/python", ".python-version"),
            "the-users-pin": (repo / "ve", "ve", ".python-version"),
        }[case]
        venv(folder, other)
        where = Path(os.environ["XDG_CONFIG_HOME"]) / "uv" if case == "the-users-pin" else repo
        write(where, {name: f"{pinned}\n"})
    elif case == "a-relative-home":
        venv(repo / ".venv", other)
        settings = repo / ".venv" / "pyvenv.cfg"
        home = os.path.relpath(os.path.dirname(os.path.realpath(repo / ".venv/bin/python")), repo)
        settings.write_text("".join(
            f"home = {home}\n" if line.startswith("home =") else line
            for line in settings.read_text().splitlines(keepends=True)))
    elif case == "a-shim-on-PATH":
        shim(tmp_path, repo.parent, found(default), found(other), monkeypatch)
    else:
        venv(repo / ".venv", default)
        monkeypatch.setenv("UV_PYTHON", other)
    expected = as_in_the_repository(repo)
    assert f'requires-python = ">={takes}"' in expected
    assert cli.main(["upgrade-safe"]) == 0
    assert scanned(tools) == expected == (repo / "uv.lock").read_text()


@pytest.mark.parametrize("set_by", ["UV_MANAGED_PYTHON", "UV_PYTHON_PREFERENCE",
                                    "the-project", "the-project's-uv-toml", "the-user"])
def test_an_environment_uv_lock_passes_over_is_passed_over(repo, tools, monkeypatch, set_by):
    """One made from a system Python, where only uv's own Pythons are wanted."""
    managed = subprocess.run([REAL_UV, "python", "dir"], capture_output=True,
                             text=True).stdout.strip()
    default, _ = two_pythons()
    system = next((path for path in ("/usr/bin/python3", "/usr/local/bin/python3")
                   if os.path.exists(path) and minor(path) != default
                   and not os.path.realpath(path).startswith(managed)), None)
    if system is None or not os.path.realpath(found()).startswith(os.path.realpath(managed)):
        pytest.skip("this machine has no system Python beside one of uv's own, of another "
                    "version: the case is not tested here")
    monkeypatch.setenv("UV_OFFLINE", "1")
    write(repo, {"pyproject.toml": project("the-project", requires="")})
    venv(repo / ".venv", system)
    setting = 'python-preference = "only-managed"\n'
    if set_by == "the-project":
        write(repo, {"pyproject.toml": project("the-project", "[tool.uv]\n" + setting,
                                               requires="")})
    elif set_by == "the-project's-uv-toml":
        write(repo, {"uv.toml": setting})
    elif set_by == "the-user":
        write(Path(os.environ["XDG_CONFIG_HOME"]), {"uv/uv.toml": setting})
    else:
        monkeypatch.setenv(set_by, "1" if set_by == "UV_MANAGED_PYTHON" else "only-managed")
    expected = as_in_the_repository(repo)
    assert f'requires-python = ">={minor(system)}"' not in expected
    # The sync makes a new environment, the old one being passed over by it too.
    assert cli.main(["upgrade-safe"]) == 0
    assert scanned(tools) == expected


def test_an_environment_uv_cannot_take_stops_both(repo, tools, monkeypatch, capsys):
    """`.venv` is a file: `uv lock` fails in the repository, and so it does here."""
    monkeypatch.setenv("UV_OFFLINE", "1")
    write(repo, {"pyproject.toml": project("the-project", requires=""), ".venv": "x\n"})
    assert subprocess.run(LOCK, cwd=repo, capture_output=True).returncode != 0
    assert cli.main(["upgrade-safe"]) == 1
    assert "uv did not resolve an upgrade" in capsys.readouterr().out
    assert tools.calls("osv-scanner") == []


def test_the_repositorys_environment_is_read_and_not_written(repo, tools, monkeypatch):
    member_of(repo, monkeypatch)
    venv(repo / ".venv", "3.13")
    before = snapshot(repo)
    at_the_scan: list = []
    real = cli.guarddog_sweep

    def sweep(*args, **kwargs):
        at_the_scan.append(snapshot(repo))
        return real(*args, **kwargs)

    monkeypatch.setattr(cli, "guarddog_sweep", sweep)
    assert cli.main(["upgrade-safe"]) == 0
    assert at_the_scan == [before]


# --- links inside the repository -------------------------------------------------

def link(repo: Path, name: str, target: str) -> None:
    (repo / name).parent.mkdir(parents=True, exist_ok=True)
    (repo / name).symlink_to(target)


@pytest.mark.parametrize("how", ["a-member", "a-member-by-an-absolute-link",
                                 "the-folder-of-members", "a-member-and-dot-dot"])
def test_a_member_reached_through_a_link_gives_the_same_candidate(repo, tools, monkeypatch,
                                                                  how):
    monkeypatch.setenv("UV_OFFLINE", "1")
    pattern = "p/l/../*" if how == "a-member-and-dot-dot" else "p/*"
    write(repo, {"pyproject.toml": project("the-project", '[tool.uv.workspace]\n'
                                                          f'members = ["{pattern}"]\n'),
                 "real/a/pyproject.toml": project("a")})
    if how == "the-folder-of-members":
        link(repo, "p", "real")
    elif how == "a-member-by-an-absolute-link":
        link(repo, "p/l", str(repo / "real" / "a"))
    else:
        link(repo, "p/l", "../real/a")
    expected = as_in_the_repository(repo)
    assert f'"{"p/a" if how == "the-folder-of-members" else "p/l"}"' in expected
    assert cli.main(["upgrade-safe"]) == 0
    assert scanned(tools) == expected == (repo / "uv.lock").read_text()


def refused_by_uv_file(repo: Path, tools, capsys) -> str:
    before = (repo / "uv.lock").read_bytes()
    assert cli.main(["upgrade-safe"]) == 2
    assert (repo / "uv.lock").read_bytes() == before and tools.calls("osv-scanner") == []
    return capsys.readouterr().out


def test_a_link_uv_counts_as_nothing_is_refused(repo, tools, monkeypatch, capsys):
    """uv takes a folder with only a link in it for empty; in the copy it is not."""
    monkeypatch.setenv("UV_OFFLINE", "1")
    write(repo, {"pyproject.toml": project("the-project", '[tool.uv.workspace]\n'
                                                          'members = ["m/**"]\n'),
                 "real/a/pyproject.toml": project("a")})
    link(repo, "m/x/l", "../../real/a")
    assert '"m/x/l"' in as_in_the_repository(repo)
    assert "would hold files in it" in refused_by_uv_file(repo, tools, capsys)


# --- patterns as uv reads them ----------------------------------------------------

def test_an_absolute_member_pattern_above_takes_the_repository(repo, tools, capsys):
    write(repo, {"pyproject.toml": project("the-project", "[tool.uv]\n")})
    write(repo.parent, {"pyproject.toml": f'[tool.uv.workspace]\nmembers = ["{repo}"]\n'})
    said = subprocess.run([REAL_UV, "workspace", "dir"], cwd=repo, capture_output=True, text=True)
    assert said.stdout.strip() == str(repo.parent)
    assert "as the workspace root" in refused_by_uv_file(repo, tools, capsys)


def test_an_absolute_exclude_is_one_uv_honors_only_here(repo, tools, monkeypatch, capsys):
    monkeypatch.setenv("UV_OFFLINE", "1")
    write(repo, {"pyproject.toml": project("the-project", '[tool.uv.workspace]\n'
                 f'members = ["m/*"]\nexclude = ["{repo}/m/b"]\n'),
                 "m/a/pyproject.toml": project("a"), "m/b/pyproject.toml": project("b")})
    expected = as_in_the_repository(repo)
    assert '"m/a"' in expected and '"m/b"' not in expected
    assert "an absolute path back into the repository" in refused_by_uv_file(repo, tools, capsys)


# --- the sync -----------------------------------------------------------------------

def test_a_lock_that_does_not_fit_is_not_rewritten_by_the_sync(repo, tools, monkeypatch,
                                                              capsys):
    expected = member_of(repo, monkeypatch)
    real = cli.private_copy.adopt

    def adopt_then_change(lock: Path, content: bytes, changed_since) -> list[str]:
        changed = real(lock, content, changed_since)
        write(repo, {"pyproject.toml": project("the-project", 'dependencies = ["one"]\n'
                                               "[tool.uv.sources]\none = { workspace = true }\n"
                                               '[tool.uv.workspace]\nmembers = ["members/*"]\n')})
        return changed

    monkeypatch.setattr(cli.private_copy, "adopt", adopt_then_change)
    assert cli.main(["upgrade-safe"]) == 1
    assert (repo / "uv.lock").read_text() == expected
    assert "uv sync failed" in capsys.readouterr().out


@pytest.mark.parametrize("shape", ["no-pyvenv.cfg", "outside"])
def test_no_test_here_can_sync_what_is_not_its_own(tmp_path, monkeypatch, shape):
    """The guard the tests above stand behind, with nothing behind it to run."""
    ran: list = []
    guarded = own_environment_only(lambda *argv: ran.append(argv), tmp_path / "own")
    chosen = tmp_path / ("own/.venv" if shape == "no-pyvenv.cfg" else "beside/.venv")
    chosen.mkdir(parents=True)
    if shape == "outside":
        (chosen / "pyvenv.cfg").write_text("")
    monkeypatch.setenv("UV_PROJECT_ENVIRONMENT", str(chosen))
    with pytest.raises(AssertionError, match="may not be its own"):
        guarded("uv", "sync", "--all-groups", "--locked")
    assert ran == []
    guarded("uv", "lock")
    assert ran == [("uv", "lock")]


# --- uv runs in the repository ----------------------------------------------------

COPY_STATES = ["whole", "gone", "all-of-it-gone", "no-project-file", "empty", "a-file",
               "no-project-file-and-no-barrier"]


@pytest.mark.parametrize("state", COPY_STATES)
def test_uv_run_in_the_repository_writes_nothing_there(repo, tmp_path, monkeypatch, state):
    """Whatever has become of the copy: this is what keeps the real uv.lock."""
    monkeypatch.setenv("UV_OFFLINE", "1")
    private = tmp_path / "private"
    copy = private / "project"
    write(private, {"pyproject.toml": "", "uv.toml": "",
                    "project/pyproject.toml": project("the-project"),
                    "project/uv.lock": LOCK_BEFORE})
    if state == "gone":
        shutil.rmtree(copy)
    elif state == "all-of-it-gone":
        shutil.rmtree(private)
    elif state == "no-project-file":
        (copy / "pyproject.toml").unlink()
    elif state == "no-project-file-and-no-barrier":
        (copy / "pyproject.toml").unlink()
        (private / "pyproject.toml").unlink()
    elif state == "empty":
        shutil.rmtree(copy)
        copy.mkdir()
    elif state == "a-file":
        shutil.rmtree(copy)
        copy.write_text("x")
    before = snapshot(repo)
    command = private_copy.Copy(str(repo), copy, {}).uv(*LOCK[1:])
    done = subprocess.run(command, cwd=repo, capture_output=True)
    assert snapshot(repo) == before
    assert done.returncode == 0 or state != "whole"


ROOTED = 'x @ file:///${PROJECT_ROOT}/libs/x'


def test_project_root_set_to_the_repository_means_the_copy(repo, tools, monkeypatch):
    monkeypatch.setenv("UV_OFFLINE", "1")
    monkeypatch.setenv("PROJECT_ROOT", str(repo))
    write(repo, {"pyproject.toml": project("the-project", f'dependencies = ["{ROOTED}"]\n'),
                 "libs/x/pyproject.toml": project("x")})
    expected = as_in_the_repository(repo)
    assert 'directory = "libs/x"' in expected
    assert cli.main(["upgrade-safe"]) == 1  # a path source is not scanned
    assert scanned(tools) == expected


@pytest.mark.parametrize("name, members", [
    (b"repo ", '"members/*"'), (b"repo ", None), (b"re\xffpo", None), (b"re\xffpo", ""),
], ids=["ends-in-a-space-with-a-member", "ends-in-a-space", "not-utf-8",
        "not-utf-8-with-a-workspace-of-its-own-only"])
def test_a_folder_name_that_is_hard_to_compare(tmp_path, monkeypatch, real_uv, guarddog, tools,
                                               temporary, name, members):
    """uv prints it with the space, and with the byte replaced."""
    monkeypatch.setenv("UV_OFFLINE", "1")
    monkeypatch.setattr(cli, "_sync_adopted", lambda: 0)  # uv sync fails on such a byte
    root = tmp_path / os.fsdecode(name)
    workspace = "" if members is None else f"[tool.uv.workspace]\nmembers = [{members}]\n"
    write(root, {"uv.lock": LOCK_BEFORE, "pyproject.toml": project("the-project", workspace),
                 **({"members/one/pyproject.toml": project("one")} if members else {})})
    monkeypatch.chdir(root)
    expected = as_in_the_repository(root)
    assert cli.main(["upgrade-safe"]) == 0
    assert (root / "uv.lock").read_text() == expected


def test_a_temporary_directory_that_is_hard_to_compare(repo, tools, monkeypatch, tmp_path):
    monkeypatch.setenv("UV_OFFLINE", "1")
    expected = as_in_the_repository(repo)
    folder = tmp_path / os.fsdecode(b"te\xffmp")
    folder.mkdir()
    monkeypatch.setenv("TMPDIR", str(folder))
    monkeypatch.setattr(tempfile, "tempdir", None)
    assert cli.main(["upgrade-safe"]) == 0
    assert scanned(tools) == expected


@pytest.mark.parametrize("name", ["FORCE_COLOR", "CLICOLOR_FORCE"])
def test_uv_told_to_colour_a_pipe_is_still_understood(repo, tools, monkeypatch, name):
    expected = member_of(repo, monkeypatch)
    monkeypatch.setenv(name, "1")
    coloured = subprocess.run([REAL_UV, "workspace", "dir"], capture_output=True).stdout
    assert b"\x1b" in coloured, "uv no longer colours a pipe: this case tests nothing"
    assert cli.main(["upgrade-safe"]) == 0
    assert scanned(tools) == expected


@pytest.mark.parametrize("case", ["the-projects-absolute-comes-first", "UV_NO_CACHE",
                                  "no-cache", "the-users-no-cache"])
def test_a_relative_cache_that_uv_does_not_go_by_is_not_refused(repo, tools, monkeypatch,
                                                               tmp_path, case):
    """And uv does write nothing for it in the repository."""
    monkeypatch.setenv("UV_OFFLINE", "1")
    monkeypatch.delenv("UV_CACHE_DIR")  # the default is under the test's XDG_CACHE_HOME
    relative = 'cache-dir = "a-cache"\n'
    if case == "the-projects-absolute-comes-first":
        write(Path(os.environ["XDG_CONFIG_HOME"]), {"uv/uv.toml": relative})
        write(repo, {"uv.toml": f'cache-dir = "{tmp_path / "absolute"}"\n'})
    elif case == "UV_NO_CACHE":
        monkeypatch.setenv("UV_NO_CACHE", "1")
        write(repo, {"uv.toml": relative})
    elif case == "no-cache":
        write(repo, {"uv.toml": "no-cache = true\n" + relative})
    else:
        write(Path(os.environ["XDG_CONFIG_HOME"]), {"uv/uv.toml": "no-cache = true\n"})
        write(repo, {"uv.toml": relative})
    assert cli.main(["upgrade-safe"]) == 0
    assert not (repo / "a-cache").exists()


def test_a_cache_that_the_users_no_cache_does_not_reach_is_refused(repo, monkeypatch, capsys):
    """The project says no-cache = false first, so uv does write the folder."""
    monkeypatch.setenv("UV_OFFLINE", "1")
    monkeypatch.delenv("UV_CACHE_DIR")
    write(Path(os.environ["XDG_CONFIG_HOME"]),
          {"uv/uv.toml": 'no-cache = true\ncache-dir = "a-cache"\n'})
    write(repo, {"uv.toml": "no-cache = false\n"})
    assert cli.main(["upgrade-safe"]) == 2
    assert "sets cache-dir to the relative path a-cache" in capsys.readouterr().out
    assert not (repo / "a-cache").exists()
    subprocess.run(LOCK, cwd=repo, check=True, capture_output=True)
    assert (repo / "a-cache").exists(), "uv no longer writes it: this case tests nothing"


def test_the_first_of_two_system_files_decides_the_cache(repo, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("UV_OFFLINE", "1")
    monkeypatch.delenv("UV_CACHE_DIR")
    monkeypatch.delenv("UV_NO_SYSTEM_CONFIG")
    write(tmp_path, {"one/uv/uv.toml": 'cache-dir = "a-cache"\n',
                     "two/uv/uv.toml": "no-cache = true\n"})
    monkeypatch.setenv("XDG_CONFIG_DIRS", f"{tmp_path / 'one'}:{tmp_path / 'two'}")
    assert cli.main(["upgrade-safe"]) == 2
    assert "sets cache-dir to the relative path a-cache" in capsys.readouterr().out
    assert not (repo / "a-cache").exists()
    subprocess.run(LOCK, cwd=repo, check=True, capture_output=True)
    assert (repo / "a-cache").exists(), "uv no longer writes it: this case tests nothing"
