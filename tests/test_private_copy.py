"""The private copy: what goes into it, what is refused, and what comes out.

`upgrade-safe` resolves in a copy, so whatever the copy cannot give uv as the
repository gives it is refused before anything is resolved: exit 2, nothing
locked or scanned, and the repository exactly as it was. uv and the scanners are
the fakes here; test_private_copy_uv.py holds what depends on the real one.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import tomllib
from pathlib import Path

import pytest

from conftest import clean_report, snapshot, within, write
from supply_chain_guards import cli, private_copy
from test_cli import candidate_lock, toml_lock, uv_exports

PROJECT = '[project]\nname = "the-project"\nversion = "1.0"\nrequires-python = ">=3.13"\n'
OLD_LOCK = "# old\n" + toml_lock("a==1.0.1")
NEW_LOCK = candidate_lock("a==1.0.1")

PATH_VARIABLES = ("UV_PROJECT", "UV_WORKING_DIR", "UV_CONFIG_FILE", "UV_PYTHON", "UV_FIND_LINKS",
                  "UV_INDEX", "UV_INDEX_URL", "UV_DEFAULT_INDEX", "UV_EXTRA_INDEX_URL",
                  "UV_CACHE_DIR", "UV_PYTHON_INSTALL_DIR", "UV_PYTHON_CACHE_DIR",
                  "UV_PYTHON_BIN_DIR", "UV_CREDENTIALS_DIR", "UV_PYTHON_SEARCH_PATH",
                  "UV_PYTHON_DOWNLOADS_JSON_URL", "UV_PROJECT_ENVIRONMENT", "UV_NO_CONFIG",
                  "UV_NO_SYSTEM_CONFIG", "UV_PYTHON_PREFERENCE", "UV_MANAGED_PYTHON",
                  "UV_NO_MANAGED_PYTHON", "SSL_CERT_FILE", "SSL_CERT_DIR", "SSL_CLIENT_CERT",
                  "NETRC", "VIRTUAL_ENV", "CONDA_PREFIX", "PROJECT_ROOT")


@pytest.fixture(autouse=True)
def environment(monkeypatch):
    """Nothing of this machine's settings decides what is refused."""
    for name in PATH_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("UV_NO_SYSTEM_CONFIG", "1")


@pytest.fixture
def repo(tmp_path, monkeypatch, tools, guarddog, temporary) -> Path:
    """A project two folders down, so that there is room above it and beside it."""
    root = tmp_path / "up" / "repo"
    root.mkdir(parents=True)
    write(root, {"uv.lock": OLD_LOCK, "pyproject.toml": PROJECT})
    tools.on("uv", "lock --upgrade", write_lock=NEW_LOCK)
    uv_exports(tools, "a==1.0.1")
    guarddog.answer("a", "1.0.1", clean_report("a"))
    monkeypatch.chdir(root)
    return root


def declare(repo: Path, more: str, files: dict[str, str] | None = None) -> None:
    write(repo, {"pyproject.toml": PROJECT + more, **(files or {})})


def package(name: str, version: str = 'version = "1.0"\n', more: str = "") -> str:
    return f'[project]\nname = "{name}"\n{version}{more}'


def refused(repo: Path, tools, capsys) -> str:
    """Run upgrade-safe, require that it refuses and leaves all alone, and say why."""
    top = repo.parent.parent
    before = snapshot(repo), snapshot(top / "up")
    assert cli.main(["upgrade-safe"]) == 2
    assert (snapshot(repo), snapshot(top / "up")) == before
    assert tools.calls() == []
    return capsys.readouterr().out


def resolved(repo: Path, tools) -> None:
    """Run upgrade-safe and require that it got as far as adopting the candidate."""
    assert cli.main(["upgrade-safe"]) == 0, [c["args"] for c in tools.calls()]
    assert (repo / "uv.lock").read_text() == NEW_LOCK


# --- what the copy holds -----------------------------------------------------------

def copy_of(monkeypatch) -> dict[str, str]:
    """What stood in the private copy while uv locked in it, once a run has been made."""
    seen: dict[str, str] = {}
    real = private_copy.candidate

    def look(copy: private_copy.Copy, members) -> bytes:
        project = copy.project
        for path in sorted(project.rglob("*")):
            name = path.relative_to(project).as_posix()
            seen[name] = "folder" if path.is_dir() else path.read_text(errors="replace")
        seen[".."] = " ".join(sorted(p.name for p in project.parent.iterdir()))
        seen["mode"] = oct(project.parent.stat().st_mode & 0o777)
        seen["root"] = str(project)
        return real(copy, members)

    monkeypatch.setattr(private_copy, "candidate", look)
    return seen


def test_the_copy_holds_what_uv_reads_and_no_more(repo, tools, temporary, monkeypatch):
    declare(repo, """
dependencies = ["one", "two", "three"]
[dependency-groups]
dev = ["four @ file:///${PROJECT_ROOT}/libs/four"]
[tool.uv.sources]
one = { workspace = true }
two = { path = "libs/two", editable = true }
three = [{ path = "dist/three-1.0-py3-none-any.whl" }]
[tool.uv.workspace]
members = ["members/*"]
""", {"members/one/pyproject.toml": package("one"),
      "members/one/one.py": "not copied\n",
      "members/one/uv.lock": "not copied\n",
      "libs/pyproject.toml": "[tool.ruff]\n",
      "libs/two/pyproject.toml": package("two", more='[tool.uv.sources]\nfive = { path = "../five" }\n'),
      "libs/five/pyproject.toml": package("five"),
      "libs/four/pyproject.toml": package("four"),
      "dist/three-1.0-py3-none-any.whl": "a wheel\n",
      "dist/other-1.0-py3-none-any.whl": "not copied\n",
      "uv.toml": "", ".python-version": "3.13\n", ".python-versions": "3.13\n",
      "README.md": "not copied\n", ".venv/pyvenv.cfg": "not copied\n"})
    seen = copy_of(monkeypatch)
    resolved(repo, tools)
    copied = {name for name, content in seen.items()
              if content != "folder" and name not in ("..", "mode", "root")}
    assert copied == {
        "pyproject.toml", "uv.lock", "uv.toml", ".python-version", ".python-versions",
        "members/one/pyproject.toml", "libs/pyproject.toml", "libs/two/pyproject.toml",
        "libs/five/pyproject.toml", "libs/four/pyproject.toml",
        "dist/three-1.0-py3-none-any.whl"}
    assert seen[".."] == "project pyproject.toml uv.toml" and seen["mode"] == "0o700"
    assert Path(seen["root"]).is_relative_to(temporary)
    assert list(temporary.iterdir()) == []


def test_a_path_dependency_brings_its_own_workspace(repo, tools, monkeypatch):
    declare(repo, 'dependencies = ["x"]\n[tool.uv.sources]\nx = { path = "libs/x" }\n', {
        "libs/x/pyproject.toml": package(
            "x", more='[tool.uv.workspace]\nmembers = ["sub/*"]\n'),
        "libs/x/sub/y/pyproject.toml": package("y")})
    seen = copy_of(monkeypatch)
    resolved(repo, tools)
    assert "libs/x/sub/y/pyproject.toml" in seen


WORKSPACE = '[tool.uv.workspace]\nmembers = ["m/*"]\nexclude = ["m/gone*"]\n'


def uv_lists_the_members(tools) -> None:
    """A `uv workspace list` that lists each workspace's own folder, wherever asked."""
    tools.on("uv", "workspace list", stdout="{project}\n")


def test_a_folder_that_members_match_and_is_no_package_is_not_copied(repo, tools, monkeypatch):
    """uv here says that it passes over it, so the copy does without it."""
    declare(repo, WORKSPACE, {
        "m/one/pyproject.toml": package("one"), "m/half/inner/deep.txt": "words\n",
        "m/.hidden/x": "x\n", "m/plain-file": "x\n", "m/gone/by/x": "x\n"})
    (repo / "m" / "empty" / "nested").mkdir(parents=True)
    uv_lists_the_members(tools)
    seen = copy_of(monkeypatch)
    resolved(repo, tools)
    assert sorted(name for name in seen if name.startswith("m") and name != "mode") == [
        "m", "m/one", "m/one/pyproject.toml"]


@pytest.mark.parametrize("holds", ["a-file", "a-deep-file", "a-hidden-file", "a-link"])
@pytest.mark.parametrize("says", [{"exit": 2, "stdout": ".\n"}, {}],
                         ids=["uv-fails", "uv-cannot-say"])
def test_a_folder_uv_does_not_say_it_passes_over_is_refused(repo, tools, capsys, holds, says):
    declare(repo, WORKSPACE, {"m/one/pyproject.toml": package("one")})
    folder = repo / "m" / "half"
    folder.mkdir()
    name = {"a-file": "x", "a-deep-file": "a/b/x", "a-hidden-file": ".x"}.get(holds)
    if name:
        write(folder, {name: "x\n"})
    else:
        (folder / "link").symlink_to(repo / "m")
    tools.on("uv", "workspace list", **says)
    before = snapshot(repo)
    assert cli.main(["upgrade-safe"]) == 2
    assert snapshot(repo) == before
    assert {c["args"][0] for c in tools.calls()} == {"workspace"}
    out = capsys.readouterr().out
    assert "m/half is matched by `members` and has no pyproject.toml" in out


def test_a_hidden_folder_needs_no_word_from_uv(repo, tools):
    """uv passes over it by its name."""
    declare(repo, WORKSPACE, {"m/one/pyproject.toml": package("one"), "m/.hidden/x": "x\n"})
    resolved(repo, tools)


@pytest.mark.parametrize("empty", ["m/half", "m/half/a/b"])
def test_a_folder_with_no_file_in_it_needs_no_word_from_uv(repo, tools, empty):
    declare(repo, WORKSPACE, {"m/one/pyproject.toml": package("one")})
    (repo / empty).mkdir(parents=True)
    resolved(repo, tools)


def test_uv_is_asked_in_the_folder_whose_members_they_are(repo, tools):
    """A path dependency's own workspace."""
    declare(repo, 'dependencies = ["x"]\n[tool.uv.sources]\nx = { path = "libs/x" }\n', {
        "libs/x/pyproject.toml": package("x", more='[tool.uv.workspace]\nmembers = ["s/*"]\n'),
        "libs/x/s/half/x": "x\n"})
    uv_lists_the_members(tools)
    resolved(repo, tools)
    asked = [(c["cwd"], c["project"]) for c in tools.calls("uv")
             if c["args"][:2] == ["workspace", "list"]]
    # Once when the repository is read, and again when it is compared.
    assert asked == [(str(repo), str(repo / "libs" / "x"))] * 2


def test_other_members_in_the_copy_than_in_the_repository_stop_the_run(
        repo, tools, guarddog, capsys):
    declare(repo, "[tool.uv.workspace]\nmembers = []\n")
    # An absolute path: one place from the repository, another from the copy.
    tools.on("uv", "workspace list", stdout=f"{repo}\n")
    assert "other workspace members" in stopped(repo, tools, guarddog, capsys)


def test_a_link_inside_the_repository_is_copied_as_what_it_leads_to(repo, tools, monkeypatch):
    declare(repo, 'dependencies = ["x"]\n[tool.uv.sources]\nx = { path = "libs/x" }\n',
            {"vendor/x/pyproject.toml": package("x")})
    (repo / "libs").mkdir()
    (repo / "libs" / "x").symlink_to(repo / "vendor" / "x")
    seen = copy_of(monkeypatch)
    resolved(repo, tools)
    assert seen["libs/x/pyproject.toml"] == package("x")


def test_nothing_of_the_copy_is_written_through_a_link(repo, tools, capsys, monkeypatch):
    """Every file of the copy is created anew: a link where one goes stops it."""
    real = private_copy._write_new

    def link_first(path: Path, content: bytes) -> None:
        if path.name == "uv.lock":
            path.symlink_to(repo / "uv.lock")
        real(path, content)

    monkeypatch.setattr(private_copy, "_write_new", link_first)
    assert cli.main(["upgrade-safe"]) == 1
    assert "The private copy could not be written (File exists)" in capsys.readouterr().out
    assert (repo / "uv.lock").read_text() == OLD_LOCK
    assert not any(c["args"][0] == "lock" for c in tools.calls("uv"))


def test_what_a_refusal_quotes_is_scrubbed(repo, tools, capsys):
    """A token in a URL, and what a terminal would act on, do not reach the output."""
    declare(repo, 'dependencies = ["?? https://user:pw!9@h.test/x?token=s3cr3t \\u001b[2J"]\n')
    out = refused(repo, tools, capsys)
    assert "h.test/x" in out
    assert "pw!9" not in out and "s3cr3t" not in out and "\x1b" not in out


def test_a_path_that_cannot_be_looked_at_is_refused(repo, tools, capsys):
    declare(repo, 'dependencies = ["x"]\n[tool.uv.sources]\nx = { path = "a\\u0000b" }\n')
    assert "could not be read" in refused(repo, tools, capsys)


@pytest.mark.parametrize("missing", ["uv.lock", "pyproject.toml", "uv.toml",
                                     ".python-version", "members/one/pyproject.toml"])
def test_a_file_missing_from_the_copy_stops_the_run(repo, tools, guarddog, capsys, monkeypatch,
                                                    missing):
    declare(repo, '[tool.uv.workspace]\nmembers = ["members/*"]\n', {
        "members/one/pyproject.toml": package("one"), "uv.toml": "",
        ".python-version": "3.13\n"})
    real = private_copy._write_new

    def leave_out(path: Path, content: bytes) -> None:
        if not path.as_posix().endswith(f"project/{missing}"):
            real(path, content)

    monkeypatch.setattr(private_copy, "_write_new", leave_out)
    assert cli.main(["upgrade-safe"]) == 1
    assert f"The private copy is missing {missing}" in capsys.readouterr().out
    assert tools.calls("osv-scanner") == [] and guarddog.scans() == []
    assert not any(c["args"][0] == "lock" for c in tools.calls("uv"))
    assert (repo / "uv.lock").read_text() == OLD_LOCK


def test_a_folder_missing_from_the_copy_stops_the_run(repo, tools, capsys, monkeypatch):
    declare(repo, 'dependencies = ["x"]\n[tool.uv.sources]\nx = { path = "libs/x" }\n')
    (repo / "libs" / "x").mkdir(parents=True)
    real = Path.mkdir

    def leave_out(path: Path, *args, **kwargs) -> None:
        if not path.as_posix().endswith("project/libs/x"):
            real(path, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", leave_out)
    assert cli.main(["upgrade-safe"]) == 1
    assert "The private copy is missing libs/x" in capsys.readouterr().out
    assert not any(c["args"][0] == "lock" for c in tools.calls("uv"))


# --- the environment of the copy's uv ----------------------------------------------

@pytest.mark.parametrize("chosen", [None, "", "an-env", "/somewhere/else"],
                         ids=["unset", "empty", "relative", "absolute"])
def test_uv_is_run_in_the_copy_without_what_would_send_it_elsewhere(repo, tools, monkeypatch,
                                                                    tmp_path, chosen):
    """Pointed at the copy, and at the repository's environment."""
    monkeypatch.setenv("UV_PROJECT", str(repo))
    monkeypatch.setenv("UV_WORKING_DIR", str(repo))
    monkeypatch.setenv("VIRTUAL_ENV", str(tmp_path / "elsewhere"))
    if chosen is not None:
        monkeypatch.setenv("UV_PROJECT_ENVIRONMENT", chosen)
    before = dict(os.environ)
    resolved(repo, tools)
    calls = {c["args"][0]: c for c in tools.calls("uv")}
    copy = calls["export"]["project"]
    assert copy != str(repo)
    for step in ("lock", "export"):
        assert calls[step]["project"] == copy
        assert [calls[step]["env"][name] for name in
                ("UV_PROJECT", "UV_WORKING_DIR", "UV_PYTHON")] == [None] * 3
        assert calls[step]["env"]["VIRTUAL_ENV"] == str(tmp_path / "elsewhere")
        assert calls[step]["env"]["UV_PROJECT_ENVIRONMENT"] == os.path.join(
            str(repo), chosen or ".venv")
        assert calls[step]["env"]["PROJECT_ROOT"] == copy
    # The sync works on the repository, with the environment as it was.
    assert "project" not in calls["sync"]
    assert calls["sync"]["env"]["UV_PROJECT"] == str(repo)
    assert calls["sync"]["env"]["UV_PROJECT_ENVIRONMENT"] == chosen
    assert calls["sync"]["env"]["PROJECT_ROOT"] is None
    assert dict(os.environ) == before


def test_a_relative_path_entry_still_means_the_repositorys(repo, tools, monkeypatch, guarddog):
    relative = os.path.relpath(guarddog.bin, repo)
    monkeypatch.setenv("PATH", f"{relative}{os.pathsep}{os.environ['PATH'].replace(str(guarddog.bin), '')}")
    resolved(repo, tools)


def started(monkeypatch) -> list[tuple[str, str]]:
    """Every process started from here on: its program, and the folder it starts in."""
    seen: list[tuple[str, str]] = []
    real = subprocess.Popen.__init__

    def init(process, args, *rest, **kwargs):
        seen.append((os.path.basename(str(args[0])),
                     os.path.realpath(kwargs.get("cwd") or os.getcwd())))
        real(process, args, *rest, **kwargs)

    monkeypatch.setattr(subprocess.Popen, "__init__", init)
    return seen


@pytest.mark.parametrize("accepted", [False, True], ids=["no-accepted", "accepted"])
def test_every_process_is_started_in_the_repository(repo, tools, monkeypatch, accepted):
    """As today's command starts them: a version manager's shim picks by that folder."""
    uv_lists_the_members(tools)
    declare(repo, "[tool.uv.workspace]\nmembers = []\n")
    if accepted:
        write(repo, {"supply-chain/accepted-advisories.toml": "schema = 1\n"})
    seen = started(monkeypatch)
    resolved(repo, tools)
    assert {"uv", "osv-scanner", "guarddog"} <= {program for program, _ in seen}
    assert {folder for _, folder in seen} == {str(repo)}
    # Only the sync works on the repository: every other uv is told what to work on.
    assert [c["args"][0] for c in tools.calls("uv") if "project" not in c] == ["sync"]
    assert {c.get("color") for c in tools.calls("uv") if c["args"][0] == "workspace"} == {"never"}
    assert Path.cwd() == repo


def test_no_python_is_chosen_for_the_copys_uv(repo, tools, monkeypatch):
    """uv's own choice is what the repository's uv would make."""
    monkeypatch.setenv("UV_PYTHON", "3.13")
    resolved(repo, tools)
    assert [c["env"]["UV_PYTHON"] for c in tools.calls("uv")
            if c["args"][0] in ("lock", "export")] == ["3.13", "3.13"]
    assert not any(c["args"][0] == "python" for c in tools.calls("uv"))


# --- the lock uv left in the copy --------------------------------------------------

def stopped(repo: Path, tools, guarddog, capsys) -> str:
    assert cli.main(["upgrade-safe"]) == 1
    assert tools.calls("osv-scanner") == [] and guarddog.scans() == []
    assert not any(c["args"][0] == "export" for c in tools.calls("uv"))
    assert (repo / "uv.lock").read_text() == OLD_LOCK
    out = capsys.readouterr().out
    assert "uv.lock was not changed." in out
    return out


def test_a_lock_written_above_the_copy_stops_it(repo, tools, guarddog, capsys, monkeypatch):
    """As a workspace above would have it: the copy keeps the old lock."""
    tools.on("uv", "lock --upgrade")
    real = private_copy.candidate

    def above(copy: private_copy.Copy, members) -> bytes:
        (copy.project.parent / "uv.lock").write_text(NEW_LOCK)
        return real(copy, members)

    monkeypatch.setattr(private_copy, "candidate", above)
    assert "above the private copy" in stopped(repo, tools, guarddog, capsys)


def test_another_workspace_root_stops_it(repo, tools, guarddog, capsys, tmp_path, monkeypatch):
    """Said of the copy: what uv says of the repository is another test."""
    real = private_copy.candidate

    def elsewhere(copy: private_copy.Copy, members) -> bytes:
        tools.on("uv", "workspace dir", stdout=f"{tmp_path}\n")
        return real(copy, members)

    monkeypatch.setattr(private_copy, "candidate", elsewhere)
    assert "as the workspace root" in stopped(repo, tools, guarddog, capsys)


@pytest.mark.parametrize("says", [{"exit": 2, "stdout": "/elsewhere\n"}, {}],
                         ids=["an-older-uv", "nothing"])
def test_a_uv_that_cannot_say_its_root_is_done_without(repo, tools, says):
    tools.on("uv", "workspace dir", **says)
    resolved(repo, tools)


@pytest.mark.parametrize("remove", [True, False], ids=["gone", "a-link"])
def test_a_copy_with_no_lock_of_its_own_stops_it(repo, tools, guarddog, capsys, monkeypatch,
                                                 remove):
    real = private_copy.candidate

    def spoil(copy: private_copy.Copy, members) -> bytes:
        copy.lock.unlink()
        if not remove:
            copy.lock.symlink_to(repo / "uv.lock")
        return real(copy, members)

    monkeypatch.setattr(private_copy, "candidate", spoil)
    assert "no uv.lock of its own" in stopped(repo, tools, guarddog, capsys)


#: A `source` in a candidate that names a place the copy does not vouch for.
OUTSIDE_SOURCES = {
    "path": '{ path = "../x.whl" }',
    "directory": '{ directory = "../x" }',
    "editable": '{ editable = "libs/../../x" }',
    "virtual": '{ virtual = "/x" }',
    "absolute-inside": '{ directory = "{repo}/libs" }',
    "a-local-index": '{ registry = "../packages" }',
    "a-file-url": '{ url = "file:///srv/x.tar.gz" }',
    "a-git-folder": '{ git = "git+file:///srv/x#abc" }',
    "nothing-there": '{ directory = "libs/not-copied" }',
}


@pytest.mark.parametrize("source", OUTSIDE_SOURCES)
def test_a_candidate_naming_a_place_outside_the_project_stops_it(repo, tools, guarddog, capsys,
                                                                 source):
    written = OUTSIDE_SOURCES[source].replace("{repo}", str(repo))
    tools.on("uv", "lock --upgrade", write_lock=(
        NEW_LOCK + f'\n[[package]]\nname = "x"\nversion = "1"\nsource = {written}\n'))
    assert "is not a relative path to something in the project" in stopped(
        repo, tools, guarddog, capsys)


@pytest.mark.parametrize("group", ["path", "directory", "editable", "virtual", "registry"])
def test_a_group_named_like_a_key_of_a_source_names_no_place(repo, tools, group):
    """In a lock such a group is a key with a list, not a path."""
    lock = NEW_LOCK + (f'\n[[package]]\nname = "the-project"\nsource = {{ virtual = "." }}\n'
                       f'[package.optional-dependencies]\n{group} = [{{ name = "a" }}]\n')
    tools.on("uv", "lock --upgrade", write_lock=lock)
    assert cli.main(["upgrade-safe"]) == 0
    assert (repo / "uv.lock").read_text() == lock


def test_a_candidate_that_cannot_be_read_stops_it(repo, tools, guarddog, capsys):
    tools.on("uv", "lock --upgrade", write_lock="not [ toml\n")
    assert "cannot be read" in stopped(repo, tools, guarddog, capsys)


def test_a_candidate_that_changes_while_it_is_scanned_is_not_adopted(repo, tools, capsys,
                                                                     monkeypatch):
    real = cli.guarddog_sweep

    def rewrite(*args, **kwargs):
        status = real(*args, **kwargs)
        kwargs["copy"].lock.write_text(NEW_LOCK + "\n# rewritten\n")
        return status

    monkeypatch.setattr(cli, "guarddog_sweep", rewrite)
    assert cli.main(["upgrade-safe"]) == 1
    assert "changed while it was scanned" in capsys.readouterr().out
    assert (repo / "uv.lock").read_text() == OLD_LOCK


# --- refusals: the lock and the backup ---------------------------------------------

LINKS = {"to-a-file": "../target", "to-nothing": "not-there", "to-itself": None,
         "to-a-name-too-long": "x" * 300}


@pytest.mark.parametrize("kind", LINKS)
def test_a_lock_that_is_a_link_is_refused_without_saying_where(repo, tools, capsys, kind):
    (repo.parent / "target").write_text(OLD_LOCK)
    (repo / "uv.lock").unlink()
    (repo / "uv.lock").symlink_to(LINKS[kind] or "uv.lock")
    out = refused(repo, tools, capsys)
    assert "✗ uv.lock is a link." in out
    assert "target" not in out and "not-there" not in out and "xxx" not in out


@pytest.mark.parametrize("kind", ["to-a-file", "to-nothing", "to-itself"])
def test_a_backup_that_is_a_link_is_reported_without_advice_to_move_it(repo, tools, capsys, kind):
    (repo.parent / "target").write_text(OLD_LOCK)
    (repo / "uv.lock.preupgrade").symlink_to(LINKS[kind] or "uv.lock.preupgrade")
    out = refused(repo, tools, capsys)
    assert "uv.lock.preupgrade exists and is a link" in out
    assert "mv " not in out and "restore" not in out
    assert (repo / "uv.lock.preupgrade").is_symlink()


def test_a_backup_that_is_a_file_is_reported_as_before(repo, tools, capsys):
    (repo / "uv.lock.preupgrade").write_text("the lock a person chose\n")
    assert refused(repo, tools, capsys) == (
        "✗ uv.lock.preupgrade exists: an earlier upgrade-safe did not finish, and that file\n"
        "  is the lock from before it. Compare it with uv.lock, then restore it\n"
        "  (mv uv.lock.preupgrade uv.lock) or delete it, and run again.\n")


def test_a_backup_that_is_a_folder_is_refused(repo, tools, capsys):
    (repo / "uv.lock.preupgrade").mkdir()
    assert "uv.lock.preupgrade exists" in refused(repo, tools, capsys)


# --- refusals: paths ---------------------------------------------------------------

#: Each way a path can be declared: what pyproject.toml says to name `{path}`.
DECLARATIONS = {
    "a-path-dependency": 'dependencies = ["x"]\n[tool.uv.sources]\nx = { path = "{path}" }\n',
    "one-of-several-sources":
        'dependencies = ["x"]\n[tool.uv.sources]\nx = [{ path = "{path}" }]\n',
    "a-member": '[tool.uv.workspace]\nmembers = ["{path}"]\n',
}
#: The same as a `file://` URL, wherever a direct reference or a URL may stand.
URLS = {
    "a-dependency": 'dependencies = ["x @ {url}"]\n',
    "an-optional-dependency": '[project.optional-dependencies]\ny = ["x @ {url}"]\n',
    "a-group": '[dependency-groups]\ny = ["x @ {url}"]\n',
    "dev-dependencies": '[tool.uv]\ndev-dependencies = ["x @ {url}"]\n',
    "constraints": '[tool.uv]\nconstraint-dependencies = ["x @ {url}"]\n',
    "overrides": '[tool.uv]\noverride-dependencies = ["x @ {url}"]\n',
    "build-constraints": '[tool.uv]\nbuild-constraint-dependencies = ["x @ {url}"]\n',
    "stated-metadata": ('[[tool.uv.dependency-metadata]]\nname = "z"\nversion = "1"\n'
                        'requires-dist = ["x @ {url}"]\n'),
    "a-url-source": 'dependencies = ["x"]\n[tool.uv.sources]\nx = { url = "{url}" }\n',
    "a-git-source": 'dependencies = ["x"]\n[tool.uv.sources]\nx = { git = "{url}" }\n',
    "a-git-reference": 'dependencies = ["x @ git+{url}"]\n',
}


def outside_package(repo: Path) -> Path:
    write(repo.parent, {"outside/pyproject.toml": package("x")})
    return repo.parent / "outside"


@pytest.mark.parametrize("written", ["relative", "absolute"])
@pytest.mark.parametrize("how", DECLARATIONS)
def test_a_path_outside_the_repository_is_refused_and_named(repo, tools, capsys, how, written):
    path = "../outside" if written == "relative" else str(outside_package(repo))
    outside_package(repo)
    declare(repo, DECLARATIONS[how].replace("{path}", path))
    out = refused(repo, tools, capsys)
    assert f"pyproject.toml" in out and f"declares {path}, which leads outside" in out


@pytest.mark.parametrize("how", DECLARATIONS)
def test_a_path_through_a_link_out_of_the_repository_is_refused(repo, tools, capsys, how):
    outside_package(repo)
    (repo / "libs").mkdir()
    (repo / "libs" / "x").symlink_to(repo.parent / "outside")
    declare(repo, DECLARATIONS[how].replace("{path}", "libs/x"))
    assert "declares libs/x, which leads outside the repository through a link" in refused(
        repo, tools, capsys)


@pytest.mark.parametrize("how", DECLARATIONS)
def test_an_absolute_path_back_into_the_repository_is_refused(repo, tools, capsys, how):
    write(repo, {"libs/x/pyproject.toml": package("x")})
    declare(repo, DECLARATIONS[how].replace("{path}", str(repo / "libs" / "x")))
    out = refused(repo, tools, capsys)
    assert "an absolute path back into the repository" in out and "relative path" in out
    assert str(repo / "libs" / "x") in out


@pytest.mark.parametrize("where", ["outside", "inside"])
@pytest.mark.parametrize("how", URLS)
def test_a_file_url_is_refused_wherever_it_stands(repo, tools, capsys, how, where):
    outside_package(repo)
    write(repo, {"libs/x/pyproject.toml": package("x")})
    target = repo.parent / "outside" if where == "outside" else repo / "libs" / "x"
    declare(repo, URLS[how].replace("{url}", target.as_uri()))
    out = refused(repo, tools, capsys)
    assert target.as_uri() in out and "pyproject.toml" in out
    assert ("leads outside the repository" if where == "outside"
            else "back into the repository") in out


@pytest.mark.parametrize("url", ["file:///${HOME}/x", "${HOME}/x", "${INDEX}/x.tar.gz"])
def test_a_reference_with_a_variable_is_refused(repo, tools, capsys, url):
    declare(repo, f'[dependency-groups]\ny = ["x @ {url}"]\n')
    assert "with a variable in it" in refused(repo, tools, capsys)


@pytest.mark.parametrize("where", ["outside", "inside"])
@pytest.mark.parametrize("how", [how for how, text in URLS.items() if "source" not in how
                                 and "git" not in how])
def test_a_bare_absolute_path_is_refused_wherever_it_stands(repo, tools, capsys, how, where):
    """uv takes one without `file:` too."""
    outside_package(repo)
    write(repo, {"libs/x/pyproject.toml": package("x")})
    target = repo.parent / "outside" if where == "outside" else repo / "libs" / "x"
    declare(repo, URLS[how].replace("{url}", str(target)))
    out = refused(repo, tools, capsys)
    assert f"declares {target}," in out
    assert ("leads outside the repository" if where == "outside"
            else "back into the repository") in out


@pytest.mark.parametrize("key", ["dependencies", "a-group", "constraints"])
def test_a_project_root_path_with_no_file_scheme_is_copied(repo, tools, monkeypatch, key):
    declare(repo, {"dependencies": 'dependencies = ["x @ ${PROJECT_ROOT}/libs/x"]\n',
                   "a-group": '[dependency-groups]\ny = ["x @ ${PROJECT_ROOT}/libs/x"]\n',
                   "constraints": '[tool.uv]\nconstraint-dependencies = '
                                  '["x @ ${PROJECT_ROOT}/libs/x"]\n'}[key],
            {"libs/x/pyproject.toml": package("x")})
    seen = copy_of(monkeypatch)
    resolved(repo, tools)
    assert "libs/x/pyproject.toml" in seen


@pytest.mark.parametrize("url", ["https://files.test/x.tar.gz", "http://files.test/x.whl",
                                 "git+https://h.test/x", "git+ssh://git@h.test/x",
                                 "git+git://h.test/x", "https://${TOKEN}@h.test/x.tar.gz"])
def test_a_reference_to_another_machine_is_not_refused(repo, tools, url):
    declare(repo, f'dependencies = ["x @ {url}"]\n')
    resolved(repo, tools)


@pytest.mark.parametrize("key, value", [("git", "ssh://git@h.test/x"), ("git", "git://h.test/x"),
                                        ("url", "https://files.test/x.tar.gz")])
def test_a_source_on_another_machine_is_not_refused(repo, tools, key, value):
    declare(repo, f'dependencies = ["x"]\n[tool.uv.sources]\nx = {{ {key} = "{value}" }}\n')
    resolved(repo, tools)


def test_a_project_root_path_out_of_the_repository_is_refused(repo, tools, capsys):
    declare(repo, 'dependencies = ["x @ file:///${PROJECT_ROOT}/../outside"]\n')
    assert "leads outside the repository" in refused(repo, tools, capsys)


@pytest.mark.parametrize("path", ["../repo/libs/x", "libs/../../repo/libs/x"])
@pytest.mark.parametrize("how", DECLARATIONS)
def test_a_path_that_leaves_and_comes_back_is_refused(repo, tools, capsys, how, path):
    """From the copy it would lead somewhere else."""
    write(repo, {"libs/x/pyproject.toml": package("x")})
    declare(repo, DECLARATIONS[how].replace("{path}", path))
    assert f"declares {path}, which leads outside the repository." in refused(repo, tools, capsys)


@pytest.mark.parametrize("pattern", ["../*", "libs/../../outside"])
def test_members_that_reach_out_of_the_repository_are_refused(repo, tools, capsys, pattern):
    declare(repo, f'[tool.uv.workspace]\nmembers = ["{pattern}"]\n')
    assert "leads outside the repository" in refused(repo, tools, capsys)


@pytest.mark.parametrize("name", ["uv.toml", ".python-version", "pyproject.toml", "members/one/pyproject.toml"])
def test_a_file_that_is_a_link_out_of_the_repository_is_refused(repo, tools, capsys, name):
    declare(repo, '[tool.uv.workspace]\nmembers = ["members/*"]\n')
    (repo / name).parent.mkdir(parents=True, exist_ok=True)
    (repo.parent / "elsewhere").write_text((repo / "pyproject.toml").read_text())
    (repo / name).unlink(missing_ok=True)
    (repo / name).symlink_to(repo.parent / "elsewhere")
    out = refused(repo, tools, capsys)
    assert name in out and "outside the repository" in out


def test_a_member_with_no_project_file_that_links_out_is_refused(repo, tools, capsys):
    declare(repo, '[tool.uv.workspace]\nmembers = ["m/*"]\n')
    (repo.parent / "outside").mkdir()
    (repo / "m").mkdir()
    (repo / "m" / "out").symlink_to(repo.parent / "outside")
    assert "through a link" in refused(repo, tools, capsys)


@pytest.mark.parametrize("kind", ["unreadable", "a-folder", "not-toml", "not-utf-8"])
def test_a_file_that_cannot_be_copied_faithfully_is_refused(repo, tools, capsys, kind):
    if kind == "unreadable" and os.geteuid() == 0:
        pytest.skip("root opens anything")
    write(repo, {"members/one/pyproject.toml": package("one")})
    declare(repo, '[tool.uv.workspace]\nmembers = ["members/*"]\n')
    member = repo / "members" / "one" / "pyproject.toml"
    if kind == "unreadable":
        member.chmod(0)
    elif kind == "a-folder":
        member.unlink()
        member.mkdir()
    else:
        member.write_bytes(b"[project\n" if kind == "not-toml" else b"\xff\n")
    assert "members/one/pyproject.toml" in refused(repo, tools, capsys)


def test_a_path_outside_is_not_taken_for_one_beside_the_copy(repo, tools, capsys, temporary):
    """uv would lock the other `outside`, which is what stands there from the copy."""
    write(repo.parent.parent, {"outside/pyproject.toml": package("x")})
    write(temporary, {"outside/pyproject.toml": package("x", version='version = "2.0"\n')})
    declare(repo, 'dependencies = ["x"]\n[tool.uv.sources]\nx = { path = "../../outside" }\n')
    assert "declares ../../outside, which leads outside" in refused(repo, tools, capsys)


# --- refusals: local package folders and local indexes -----------------------------

#: Settings that name a place, in a `uv.toml`; in pyproject.toml under [tool.uv].
SETTINGS = {
    "find-links": 'find-links = ["{place}"]\n',
    "index-url": 'index-url = "{place}"\n',
    "extra-index-url": 'extra-index-url = ["{place}"]\n',
    "an-index": '[[{table}index]]\nname = "local"\nurl = "{place}"\n',
}


def place_of(repo: Path, where: str, written: str) -> str:
    folder = (repo if where == "inside" else repo.parent) / "packages"
    folder.mkdir(exist_ok=True)
    if written == "url":
        return folder.as_uri()
    return "./packages" if where == "inside" else "../packages"


@pytest.mark.parametrize("written", ["path", "url"])
@pytest.mark.parametrize("where", ["inside", "outside"])
@pytest.mark.parametrize("declared", ["pyproject.toml", "uv.toml", "a-member", "the-users"])
@pytest.mark.parametrize("setting", SETTINGS)
def test_a_local_folder_or_index_is_refused_wherever_it_is_declared(
        repo, tools, capsys, monkeypatch, setting, declared, where, written):
    place = place_of(repo, where, written)
    text = SETTINGS[setting].replace("{place}", place)
    if declared == "pyproject.toml":
        declare(repo, "[tool.uv]\n" + text.replace("{table}", "tool.uv."))
        named = "pyproject.toml"
    elif declared == "uv.toml":
        write(repo, {"uv.toml": text.replace("{table}", "")})
        named = "uv.toml"
    elif declared == "a-member":
        declare(repo, '[tool.uv.workspace]\nmembers = ["m"]\n',
                {"m/pyproject.toml": package("m", more="[tool.uv]\n"
                                             + text.replace("{table}", "tool.uv."))})
        named = "m/pyproject.toml"
    else:
        home = Path(os.environ["XDG_CONFIG_HOME"])
        write(home, {"uv/uv.toml": text.replace("{table}", "")})
        named = str(home / "uv" / "uv.toml")
    out = refused(repo, tools, capsys)
    assert f"{named} declares {place}, a local package folder or local index" in out


@pytest.mark.parametrize("where", ["inside", "outside"])
@pytest.mark.parametrize("name, value", [
    ("UV_FIND_LINKS", "{place}"),
    ("UV_FIND_LINKS", "https://files.test/simple,{place}"),
    ("UV_INDEX", "{place}"),
    ("UV_INDEX", "https://files.test/simple local={place}"),
    ("UV_INDEX_URL", "{place}"),
    ("UV_DEFAULT_INDEX", "local={place}"),
    ("UV_EXTRA_INDEX_URL", "https://files.test/simple {place}"),
])
def test_a_local_folder_or_index_of_the_environment_is_refused(repo, tools, capsys, monkeypatch,
                                                               name, value, where):
    place = place_of(repo, where, "path")
    monkeypatch.setenv(name, value.replace("{place}", place))
    assert f"{name} declares {place}, a local package folder or local index" in refused(
        repo, tools, capsys)


@pytest.mark.parametrize("name, value", [
    ("UV_INDEX", "one=https://files.test/simple two=HTTP://files.test/?q=1"),
    ("UV_FIND_LINKS", "https://files.test/a,http://files.test/b"),
    ("UV_DEFAULT_INDEX", "https://files.test/simple"),
])
def test_an_index_on_another_machine_is_not_refused(repo, tools, monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    declare(repo, '[tool.uv]\nindex-url = "https://files.test/simple"\n'
                  '[[tool.uv.index]]\nurl = "http://files.test/other"\n')
    resolved(repo, tools)


def test_the_users_settings_are_not_read_where_uv_reads_none(repo, tools, monkeypatch):
    write(Path(os.environ["XDG_CONFIG_HOME"]), {"uv/uv.toml": 'find-links = ["/srv"]\n'})
    monkeypatch.setenv("UV_NO_CONFIG", "1")
    resolved(repo, tools)


def test_the_users_settings_are_found_in_home_without_xdg(repo, tools, capsys, monkeypatch,
                                                          tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative")
    write(tmp_path / "home", {".config/uv/uv.toml": 'find-links = ["/srv"]\n'})
    assert "declares /srv, a local package folder" in refused(repo, tools, capsys)


def test_the_systems_settings_are_read(repo, tools, capsys, monkeypatch, tmp_path):
    monkeypatch.delenv("UV_NO_SYSTEM_CONFIG")
    monkeypatch.setenv("XDG_CONFIG_DIRS", str(tmp_path / "system"))
    write(tmp_path / "system", {"uv/uv.toml": 'find-links = ["/srv"]\n'})
    assert "declares /srv, a local package folder" in refused(repo, tools, capsys)


def test_a_config_file_is_read_instead_of_the_users(repo, tools, capsys, monkeypatch, tmp_path):
    write(tmp_path, {"config.toml": 'find-links = ["/srv/packages"]\n'})
    monkeypatch.setenv("UV_CONFIG_FILE", str(tmp_path / "config.toml"))
    out = refused(repo, tools, capsys)
    assert "UV_CONFIG_FILE" in out and "/srv/packages" in out


# --- refusals: variables that hold a relative path ---------------------------------

@pytest.mark.parametrize("name, value", [
    ("UV_CONFIG_FILE", "uv.toml"), ("UV_CONFIG_FILE", "../config.toml"),
    ("UV_PYTHON", "./.venv/bin/python"), ("UV_PYTHON", "envs/python"),
    ("UV_PYTHON", "~/python"), ("UV_PYTHON", "a-folder"), ("UV_PYTHON", "~python"),
    ("UV_CACHE_DIR", ".uv-cache"), ("UV_PYTHON_INSTALL_DIR", "pythons"),
    ("UV_PYTHON_CACHE_DIR", "cache"), ("UV_PYTHON_BIN_DIR", "bin"),
    ("UV_CREDENTIALS_DIR", "credentials"), ("NETRC", "netrc"), ("SSL_CERT_FILE", "ca.pem"),
    ("SSL_CLIENT_CERT", "client.pem"), ("SSL_CERT_DIR", "/etc/ssl/certs:certs"),
    ("UV_PYTHON_SEARCH_PATH", "/usr/bin:bin"), ("UV_PYTHON_DOWNLOADS_JSON_URL", "downloads.json"),
    ("HOME", "home"), ("CONDA_PREFIX", "envs/conda"), ("XDG_CONFIG_DIRS", "/etc/xdg:config"),
])
def test_a_relative_path_in_a_variable_is_refused(repo, tools, capsys, monkeypatch, name, value):
    (repo / "a-folder").mkdir()
    monkeypatch.setenv(name, value)
    out = refused(repo, tools, capsys)
    assert f"{name} holds the relative path" in out and value.rpartition(":")[2] in out


@pytest.mark.parametrize("name, value", [
    ("UV_PYTHON", "3.13"), ("UV_PYTHON", "python3.13"), ("UV_PYTHON", "/usr/bin/python3"),
    ("UV_CACHE_DIR", "/var/cache/uv"), ("SSL_CERT_DIR", "/etc/ssl/certs:/usr/certs"),
    ("UV_PYTHON_DOWNLOADS_JSON_URL", "https://files.test/downloads.json"),
    ("UV_PROJECT_ENVIRONMENT", "envs/project"),
])
def test_what_is_no_relative_path_is_not_refused(repo, tools, monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    resolved(repo, tools)


# --- refusals: settings and workspaces above ---------------------------------------

ABOVE = {
    "a-uv-toml": ("uv.toml", "offline = true\n"),
    "an-empty-uv-toml": ("uv.toml", ""),
    "a-tool-uv-table": ("pyproject.toml", "[tool.uv]\noffline = true\n"),
}


@pytest.mark.parametrize("far", [False, True], ids=["next", "further"])
@pytest.mark.parametrize("kind", ABOVE)
def test_settings_above_the_repository_are_refused(repo, tools, capsys, kind, far):
    name, content = ABOVE[kind]
    folder = repo.parent.parent if far else repo.parent
    write(folder, {name: content})
    out = refused(repo, tools, capsys)
    assert str(folder / name) in out and "[tool.uv] table" in out and "even an empty one" in out


@pytest.mark.parametrize("own", ["[tool.uv]\n", "uv.toml"], ids=["a-table", "a-file"])
def test_settings_of_its_own_stop_uv_reading_those_above(repo, tools, own):
    write(repo.parent, {"uv.toml": "offline = true\n"})
    if own == "uv.toml":
        write(repo, {"uv.toml": ""})
    else:
        declare(repo, own)
    resolved(repo, tools)


@pytest.mark.parametrize("name", ["UV_CONFIG_FILE", "UV_NO_CONFIG"])
def test_settings_above_are_not_read_where_uv_discovers_none(repo, tools, monkeypatch, tmp_path,
                                                             name):
    write(repo.parent, {"uv.toml": "offline = true\n"})
    write(tmp_path, {"config.toml": ""})
    monkeypatch.setenv(name, str(tmp_path / "config.toml") if name == "UV_CONFIG_FILE" else "1")
    resolved(repo, tools)


@pytest.mark.parametrize("content", ["[tool.ruff]\n", "not [ toml\n"])
def test_a_project_file_above_that_says_nothing_of_uv_is_not_refused(repo, tools, content):
    write(repo.parent, {"pyproject.toml": content})
    resolved(repo, tools)


@pytest.mark.parametrize("members", ['["repo"]', '["*"]', '["../up/*"]', '["**"]'])
def test_a_workspace_above_that_lists_the_repository_is_refused(repo, tools, capsys, members):
    top, members = ((repo.parent.parent, members.replace("../up", "up")
                     .replace('"repo"', '"up/repo"').replace('["*"]', '["*/*"]'))
                    if "up" in members else (repo.parent, members))
    write(top, {"pyproject.toml": f"[tool.uv.workspace]\nmembers = {members}\n"})
    assert f"uv would take {top}, above the repository, as the workspace root" in refused(
        repo, tools, capsys)


@pytest.mark.parametrize("above", [
    {"pyproject.toml": '[tool.uv.workspace]\nmembers = ["other"]\n'},
    {"pyproject.toml": '[tool.uv.workspace]\nmembers = ["*"]\nexclude = ["re*"]\n'},
    # The nearest project file above decides.
    {"pyproject.toml": "[tool.ruff]\n",
     "../pyproject.toml": '[tool.uv.workspace]\nmembers = ["up/repo"]\n'},
], ids=["not-listed", "excluded", "a-nearer-project-file"])
def test_a_workspace_above_that_does_not_take_the_repository_is_not_refused(repo, tools, above):
    """With settings of its own, since a workspace's [tool.uv] is settings too."""
    write(repo.parent, above)
    declare(repo, "[tool.uv]\n")
    resolved(repo, tools)


def test_a_workspace_above_is_settings_above_as_well(repo, tools, capsys):
    write(repo.parent, {"pyproject.toml": '[tool.uv.workspace]\nmembers = ["other"]\n'})
    assert "uv would read its settings from" in refused(repo, tools, capsys)


def test_a_project_that_is_a_workspace_is_its_own_root(repo, tools):
    write(repo.parent, {"pyproject.toml": '[tool.uv.workspace]\nmembers = ["repo"]\n'})
    declare(repo, "[tool.uv.workspace]\nmembers = []\n")
    resolved(repo, tools)


def test_no_project_file_and_one_above_is_refused(repo, tools, capsys):
    (repo / "pyproject.toml").unlink()
    write(repo.parent, {"pyproject.toml": "[tool.ruff]\n"})
    assert f"There is no pyproject.toml here, so uv would take {repo.parent}" in refused(
        repo, tools, capsys)


@pytest.mark.parametrize("name, value", [
    ("UV_PROJECT", "{up}/other"), ("UV_WORKING_DIR", "{up}/other"),
    ("UV_PROJECT", "../other"), ("UV_WORKING_DIR", "..")])
def test_uv_sent_to_another_folder_is_refused(repo, tools, capsys, monkeypatch, name, value):
    write(repo.parent, {"other/pyproject.toml": PROJECT})
    monkeypatch.setenv(name, value.replace("{up}", str(repo.parent)))
    assert f"{name} leads to another folder than the repository's root" in refused(
        repo, tools, capsys)


def test_a_project_named_from_another_working_directory_is_refused(repo, tools, capsys,
                                                                   monkeypatch):
    monkeypatch.setenv("UV_PROJECT", str(repo))
    monkeypatch.setenv("UV_WORKING_DIR", str(repo.parent))
    assert "UV_WORKING_DIR leads to another folder" in refused(repo, tools, capsys)


@pytest.mark.parametrize("project, working", [
    (".", None), (None, "."), ("../repo", "../repo"), ("{repo}", "{repo}")])
def test_uv_sent_to_the_repository_is_not_refused(repo, tools, monkeypatch, project, working):
    for name, value in (("UV_PROJECT", project), ("UV_WORKING_DIR", working)):
        if value:
            monkeypatch.setenv(name, value.replace("{repo}", str(repo)))
    resolved(repo, tools)


# --- refusals: the temporary directory ---------------------------------------------

@pytest.mark.parametrize("name", ["TMPDIR", "TEMP", "TMP"])
@pytest.mark.parametrize("value", ["{repo}/tmp", "tmp", "{repo}"])
def test_a_temporary_directory_inside_the_repository_is_refused(repo, tools, capsys, monkeypatch,
                                                                name, value):
    (repo / "tmp").mkdir()
    monkeypatch.delenv("TMPDIR")
    monkeypatch.setenv(name, value.replace("{repo}", str(repo)))
    # Told from the variable: asking `tempfile` would write a probe in the repository.
    monkeypatch.setattr(tempfile, "gettempdir", lambda: pytest.fail("tempfile was asked"))
    assert f"{name} puts the temporary directory inside the repository" in refused(
        repo, tools, capsys)


@pytest.mark.parametrize("name", ["TEMP", "TMP"])
def test_a_variable_that_tmpdir_overrides_is_not_refused(repo, tools, monkeypatch, name):
    monkeypatch.setenv(name, str(repo))
    resolved(repo, tools)


def test_a_temporary_directory_chosen_inside_the_repository_is_refused(repo, tools, capsys,
                                                                       monkeypatch):
    """As `tempfile` does when it can write nowhere else."""
    (repo / "tmp").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(repo / "tmp"))
    assert "lies inside the repository" in refused(repo, tools, capsys)


# --- refusals: what would have to be built -----------------------------------------

FIELDS = ("version", "dependencies", "optional-dependencies", "requires-python")
BUILD_SYSTEM = '[build-system]\nrequires = ["hatchling"]\nbuild-backend = "hatchling.build"\n'
#: Where a package may be, and how the project comes to depend on it.
PLACES = {
    "the-project": ("pyproject.toml", ""),
    "a-member": ("m/pyproject.toml", '[tool.uv.workspace]\nmembers = ["m"]\n'),
    "a-path-dependency": ("m/pyproject.toml",
                          'dependencies = ["built"]\n[tool.uv.sources]\nbuilt = { path = "m" }\n'),
}


def built(repo: Path, place: str, body: str) -> None:
    """Put `body`, a pyproject.toml of the package `built`, at `place`."""
    name, project = PLACES[place]
    if place != "the-project":
        declare(repo, project)
    write(repo, {name: body})


def dynamic(field: str, more: str = "") -> str:
    version = "" if field == "version" else 'version = "1.0"\n'
    return f'[project]\nname = "built"\n{version}dynamic = ["{field}"]\n{more}'


@pytest.mark.parametrize("system", ["", BUILD_SYSTEM], ids=["no-build-system", "a-build-system"])
@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("place", PLACES)
def test_a_dynamic_field_that_uv_builds_for_is_refused(repo, tools, capsys, place, field, system):
    built(repo, place, dynamic(field, system))
    out = refused(repo, tools, capsys)
    assert f"{PLACES[place][0]}: uv would build built for its metadata" in out
    assert f"`dynamic` names {field}" in out


@pytest.mark.parametrize("source", ["hatch-version-file", "git-tags"])
def test_a_version_read_from_elsewhere_is_refused(repo, tools, capsys, source):
    table = ('[tool.hatch.version]\npath = "src/built/__init__.py"\n'
             if source == "hatch-version-file" else '[tool.hatch.version]\nsource = "vcs"\n')
    built(repo, "the-project", dynamic("version", BUILD_SYSTEM + table))
    assert "`dynamic` names version" in refused(repo, tools, capsys)


@pytest.mark.parametrize("requirement", ["x @ ./libs/x", "x @ libs/x", "x @ file:libs/x", "?? x",
                                         "x @ local/x"])
@pytest.mark.parametrize("key", ["dependencies", "optional-dependencies"])
def test_a_requirement_uv_reads_only_by_building_is_refused(repo, tools, capsys, key,
                                                            requirement):
    text = (f'dependencies = ["{requirement}"]\n' if key == "dependencies"
            else f'[project.optional-dependencies]\ny = ["{requirement}"]\n')
    declare(repo, text)
    out = refused(repo, tools, capsys)
    assert f"uv cannot read '{requirement}' in {key} without a build" in out


def test_dependencies_only_for_poetry_are_refused(repo, tools, capsys):
    declare(repo, '[tool.poetry.dependencies]\npython = "^3.13"\n')
    assert "its dependencies are only in [tool.poetry]" in refused(repo, tools, capsys)


@pytest.mark.parametrize("files", [{"m/setup.py": "x\n"}, {"m/setup.cfg": "x\n"}],
                         ids=["setup-py", "setup-cfg"])
def test_a_path_dependency_with_no_static_metadata_is_refused(repo, tools, capsys, files):
    declare(repo, PLACES["a-path-dependency"][1], files)
    assert "m: built has no static metadata" in refused(repo, tools, capsys)


@pytest.mark.parametrize("content", ["[tool.ruff]\n", BUILD_SYSTEM], ids=["ruff", "a-backend"])
def test_a_path_dependency_with_no_project_table_is_refused(repo, tools, capsys, content):
    built(repo, "a-path-dependency", content)
    assert "m/pyproject.toml: built has no static metadata" in refused(repo, tools, capsys)


def stating(*entries: str) -> str:
    return "".join(f"[[tool.uv.dependency-metadata]]\n{entry}\n" for entry in entries)


NAMED = 'name = "Built"\nversion = "1.0"'


@pytest.mark.parametrize("system", ["", BUILD_SYSTEM], ids=["no-build-system", "a-build-system"])
@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("place", PLACES)
def test_stated_metadata_means_no_build(repo, tools, place, field, system):
    """The entry has the package's name, spelled any way, and a version."""
    body = dynamic(field, system)
    name, project = PLACES[place]
    if place == "the-project":
        write(repo, {name: body + stating(NAMED)})
    else:
        declare(repo, project + stating(NAMED), {name: body})
    resolved(repo, tools)


@pytest.mark.parametrize("where", ["uv.toml", "UV_CONFIG_FILE"])
def test_stated_metadata_is_read_from_where_uv_takes_it(repo, tools, monkeypatch, tmp_path,
                                                        where):
    write(repo, {"pyproject.toml": dynamic("dependencies")})
    entry = f"[[dependency-metadata]]\n{NAMED}\n"
    if where == "uv.toml":
        write(repo, {"uv.toml": entry})
    else:
        write(tmp_path, {"config.toml": entry})
        monkeypatch.setenv("UV_CONFIG_FILE", str(tmp_path / "config.toml"))
    resolved(repo, tools)


@pytest.mark.parametrize("case", ["a-uv-toml-hides-the-table", "UV_NO_CONFIG", "another-name",
                                  "another-version", "no-version", "two-entries-for-a-dynamic-one",
                                  "a-version-nobody-can-read"])
def test_metadata_that_may_not_be_enough_is_refused(repo, tools, capsys, monkeypatch, case):
    field = "version" if case in ("no-version", "two-entries-for-a-dynamic-one") else "dependencies"
    entries = {
        "another-name": ['name = "other"\nversion = "1.0"'],
        "another-version": ['name = "built"\nversion = "2.0"'],
        "no-version": ['name = "built"'],
        "two-entries-for-a-dynamic-one": [NAMED, 'name = "built"\nversion = "2.0"'],
        "a-version-nobody-can-read": ['name = "built"\nversion = "one"'],
    }.get(case, [NAMED])
    write(repo, {"pyproject.toml": dynamic(field) + stating(*entries)})
    if case == "a-uv-toml-hides-the-table":
        write(repo, {"uv.toml": ""})
    if case == "UV_NO_CONFIG":
        monkeypatch.setenv("UV_NO_CONFIG", "true")
    assert "uv would build built for its metadata" in refused(repo, tools, capsys)


def test_the_version_stated_has_to_be_the_packages_own(repo, tools):
    """PEP 440, so 1.0.0 is 1.0."""
    write(repo, {"pyproject.toml": dynamic("dependencies")
                 + stating('name = "built"\nversion = "1.0.0"')})
    resolved(repo, tools)


@pytest.mark.parametrize("body", [
    'dynamic = ["readme", "scripts", "classifiers"]\n',
    'dependencies = ["x", "y[z] >= 1 ; python_version > \'3\'"]\n',
    'dependencies = ["x @ https://files.test/x.tar.gz", "y @ git+ssh://git@h.test/y"]\n',
    'dependencies = []\n[tool.poetry.dependencies]\npython = "^3.13"\n',
    'dynamic = ["dependencies-of-another-kind"]\n',
])
def test_what_uv_reads_without_building_is_not_refused(repo, tools, body):
    declare(repo, body)
    resolved(repo, tools)


def test_a_member_left_out_by_exclude_is_not_judged(repo, tools):
    declare(repo, '[tool.uv.workspace]\nmembers = ["m/*"]\nexclude = ["m/b*"]\n',
            {"m/built/pyproject.toml": dynamic("version")})
    resolved(repo, tools)


def test_a_project_file_on_the_way_to_a_member_is_not_judged(repo, tools):
    """uv takes nothing from it but whether it declares a workspace."""
    declare(repo, '[tool.uv.workspace]\nmembers = ["m/one"]\n', {
        "m/one/pyproject.toml": package("one"),
        "m/pyproject.toml": dynamic("version", '[tool.uv]\nfind-links = ["/srv"]\n')})
    resolved(repo, tools)


def test_a_workspace_on_the_way_to_a_package_brings_its_members(repo, tools, capsys):
    declare(repo, 'dependencies = ["x"]\n[tool.uv.sources]\nx = { path = "libs/x" }\n', {
        "libs/x/pyproject.toml": package("x"),
        "libs/pyproject.toml": '[tool.uv.workspace]\nmembers = ["x", "built"]\n',
        "libs/built/pyproject.toml": dynamic("version")})
    assert "libs/built/pyproject.toml: uv would build built" in refused(repo, tools, capsys)


def test_a_refusal_comes_before_anything_is_resolved_for_a_malformed_file_too(repo, tools, capsys):
    """A malformed file of accepted advisories stops it first, as before."""
    declare(repo, 'dependencies = ["x @ file:///srv/x"]\n')
    write(repo, {"supply-chain/accepted-advisories.toml": "schema = 9\n"})
    assert cli.main(["upgrade-safe"]) == 1
    assert "is malformed" in capsys.readouterr().out and tools.calls() == []


def test_a_value_of_the_wrong_kind_is_left_to_uv(repo, tools):
    """uv fails on it; reading it must not fail here."""
    write(repo, {"pyproject.toml": (
        'dependency-groups = 3\n[project]\nname = "built"\nversion = "1.0"\n'
        'dependencies = "x"\n[tool.uv]\nsources = 4\nindex = [5]\nfind-links = 6\n'
        'workspace = 7\n')})
    tools.on("uv", "lock --upgrade", exit=2)
    assert cli.main(["upgrade-safe"]) == 1
    assert [c["args"][0] for c in tools.calls("uv") if c["args"][0] != "workspace"] == ["lock"]


def test_the_candidate_is_told_from_the_old_lock():
    """So that a test that finds the old one cannot be finding the new."""
    assert tomllib.loads(OLD_LOCK) == tomllib.loads(NEW_LOCK) and OLD_LOCK != NEW_LOCK


@pytest.mark.parametrize("value", ["1", "true", "YES"])
def test_a_frozen_lock_is_refused(repo, tools, capsys, monkeypatch, value):
    """`uv lock --upgrade` then resolves nothing and exits 0."""
    monkeypatch.setenv("UV_FROZEN", value)
    assert "UV_FROZEN is set" in refused(repo, tools, capsys)


def test_a_frozen_that_is_off_is_not_refused(repo, tools, monkeypatch):
    monkeypatch.setenv("UV_FROZEN", "0")
    resolved(repo, tools)


@pytest.mark.parametrize("dirs, read", [
    (None, ["/etc/xdg", "/etc"]), ("", ["/etc/xdg", "/etc"]),
    ("/one::/two", ["/one", "/two", "/etc"]),
], ids=["unset", "empty", "set"])
def test_each_system_settings_file_uv_may_read_is_looked_at(repo, tools, capsys, monkeypatch,
                                                            dirs, read):
    monkeypatch.delenv("UV_NO_SYSTEM_CONFIG")
    if dirs is None:
        monkeypatch.delenv("XDG_CONFIG_DIRS", raising=False)
    else:
        monkeypatch.setenv("XDG_CONFIG_DIRS", dirs)
    looked: list[str] = []
    real = private_copy._readable_toml

    def look(path: Path) -> dict | None:
        if path.name == "uv.toml" and path.parent.name == "uv":
            looked.append(str(path.parent.parent))
            if str(path) == f"{read[0]}/uv/uv.toml":
                return {"find-links": "/srv/packages"}
        return real(path)

    monkeypatch.setattr(private_copy, "_readable_toml", look)
    assert f"{read[0]}/uv/uv.toml declares /srv/packages" in refused(repo, tools, capsys)
    monkeypatch.setattr(private_copy, "_readable_toml",
                        lambda path: looked.append(str(path.parent.parent))
                        if path.parent.name == "uv" else real(path))
    looked.clear()
    resolved(repo, tools)
    assert looked[1:1 + len(read)] == read


@pytest.mark.parametrize("pattern", ["{repo}/m/b", "{repo}/m/*", "{repo}/gone", "/*/b",
                                     "{beside}"])
def test_an_absolute_exclude_is_refused(repo, tools, capsys, pattern):
    """It names the repository's folders, so in the copy it would exclude nothing."""
    pattern = pattern.format(repo=repo, beside=repo.parent / "other")
    declare(repo, f'[tool.uv.workspace]\nmembers = ["m/*"]\nexclude = ["{pattern}"]\n',
            {"m/b/pyproject.toml": package("b")})
    assert f"pyproject.toml declares {os.path.normpath(pattern)}" in refused(repo, tools, capsys)


def test_a_folder_uv_passes_over_that_would_hold_files_is_refused(repo, tools, capsys):
    """uv takes a folder with nothing but links for empty, and the copy has no links."""
    declare(repo, '[tool.uv.workspace]\nmembers = ["m/**"]\n',
            {"real/a/pyproject.toml": package("a")})
    (repo / "m" / "x").mkdir(parents=True)
    (repo / "m" / "x" / "l").symlink_to("../../real/a")
    assert "and the private copy would hold files in it" in refused(repo, tools, capsys)


def test_a_folder_beside_one_that_holds_copied_files_is_not_taken_for_it(repo, tools):
    uv_lists_the_members(tools)
    declare(repo, '[tool.uv.workspace]\nmembers = ["m*"]\n',
            {"m/x": "", "mm/pyproject.toml": package("mm")})
    resolved(repo, tools)


@pytest.mark.parametrize("members, exclude", [
    ('["{repo}"]', "[]"), ('["{up}/re*"]', "[]"), ('["repo"]', '["../up/repo"]'),
], ids=["absolute", "an-absolute-glob", "an-exclude-uv-does-not-match"])
def test_a_workspace_above_is_matched_as_uv_matches_it(repo, tools, capsys, members, exclude):
    text = f"[tool.uv.workspace]\nmembers = {members}\nexclude = {exclude}\n"
    write(repo.parent, {"pyproject.toml": text.format(repo=repo, up=repo.parent)})
    declare(repo, "[tool.uv]\n")
    assert "above the repository, as the workspace root" in refused(repo, tools, capsys)


@pytest.mark.parametrize("members, exclude", [
    ('["{repo}"]', '["{repo}"]'), ('["repo"]', '["{up}/r*"]'), ('["../up/repo"]', "[]"),
], ids=["absolute-excluded", "an-absolute-glob-excludes", "a-member-uv-does-not-match"])
def test_a_workspace_above_that_uv_does_not_take_it_into(repo, tools, members, exclude):
    text = f"[tool.uv.workspace]\nmembers = {members}\nexclude = {exclude}\n"
    write(repo.parent, {"pyproject.toml": text.format(repo=repo, up=repo.parent)})
    declare(repo, "[tool.uv]\n")
    resolved(repo, tools)


def test_a_folder_above_with_a_bracket_in_its_name_is_not_a_pattern(tmp_path, monkeypatch, repo,
                                                                    tools, capsys):
    root = tmp_path / "up[1]" / "repo"
    write(root, {"uv.lock": OLD_LOCK, "pyproject.toml": PROJECT + "[tool.uv]\n"})
    write(root.parent, {"pyproject.toml": '[tool.uv.workspace]\nmembers = ["repo"]\n'})
    monkeypatch.chdir(root)
    assert cli.main(["upgrade-safe"]) == 2
    assert "as the workspace root" in capsys.readouterr().out and tools.calls() == []


def test_the_root_uv_names_for_the_repository_is_believed(repo, tools, capsys, tmp_path):
    """uv knows its own patterns best: it is asked, beside what is read here."""
    tools.on("uv", "workspace dir", stdout=f"{tmp_path}\n")
    before = snapshot(repo)
    assert cli.main(["upgrade-safe"]) == 2
    assert snapshot(repo) == before
    assert f"uv takes {tmp_path} as the workspace root" in capsys.readouterr().out
    [asked] = tools.calls("uv")
    assert asked["args"] == ["workspace", "dir"] and asked["cwd"] == str(repo)
    assert asked["project"] == str(repo)


@pytest.mark.parametrize("name", ["UV_PROJECT", "UV_WORKING_DIR"])
def test_uv_is_asked_about_the_folder_and_not_where_it_was_sent(repo, tools, monkeypatch, name):
    uv_lists_the_members(tools)
    declare(repo, "[tool.uv.workspace]\nmembers = []\n")
    monkeypatch.setenv(name, str(repo))
    assert cli.main(["upgrade-safe"]) == 0
    asked = [c for c in tools.calls("uv")
             if c["args"][0] == "workspace" and c["project"] == str(repo)]
    assert {c["args"][1] for c in asked} == {"list", "dir"}
    assert {c["env"][name] for c in asked} == {None}


def test_a_path_dependency_with_no_project_table_that_is_stated(repo, tools):
    declare(repo, 'dependencies = ["x"]\n[tool.uv.sources]\nx = { path = "libs/x" }\n'
                  '[[tool.uv.dependency-metadata]]\nname = "x"\nversion = "1.0"\n',
            {"libs/x/pyproject.toml": "[tool.ruff]\n"})
    resolved(repo, tools)


def test_a_version_that_dynamic_also_names_is_not_the_static_one(repo, tools, capsys):
    """uv builds for it, so only the sole entry for the name is certain to be taken."""
    write(repo, {"pyproject.toml": package("built", more='dynamic = ["version"]\n') +
                 '[[tool.uv.dependency-metadata]]\nname = "built"\nversion = "1.0"\n'
                 '[[tool.uv.dependency-metadata]]\nname = "built"\nversion = "2.0"\n'})
    assert "uv would build built" in refused(repo, tools, capsys)


@pytest.mark.parametrize("name", ["uv.toml", ".python-version", "m/pyproject.toml"])
def test_a_pipe_in_place_of_a_file_is_not_opened(repo, tools, capsys, name):
    """Opening it would wait for a writer for ever."""
    declare(repo, '[tool.uv.workspace]\nmembers = ["m"]\n')
    (repo / "m").mkdir()
    os.mkfifo(repo / name)
    with within(10):
        assert cli.main(["upgrade-safe"]) == 2
    assert f"{name} is not a file" in capsys.readouterr().out and tools.calls() == []


def test_a_path_dependency_that_is_no_python_project_is_left_to_uv(repo, tools):
    """uv says what it makes of a folder with no project file of any kind."""
    declare(repo, 'dependencies = ["x"]\n[tool.uv.sources]\nx = { path = "libs/x" }\n',
            {"libs/x/README.md": "words\n"})
    resolved(repo, tools)


@pytest.mark.parametrize("more", [
    '[tool.uv.sources]\nx = 5\ny = [6]\n', '[tool.uv.workspace]\nmembers = [7]\nexclude = [8]\n',
    'dependencies = [9]\n[tool.uv]\ndev-dependencies = [10]\n',
], ids=["a-source", "a-pattern", "a-requirement"])
def test_an_item_of_the_wrong_kind_is_left_to_uv(repo, tools, more):
    declare(repo, more)
    tools.on("uv", "lock --upgrade", exit=2)
    assert cli.main(["upgrade-safe"]) == 1


@pytest.mark.parametrize("requirement, builds", [
    ("x", False), ("x @ https://files.test/x.whl", False), ("x @ /srv/x", False),
    ("x @ file:///srv/x", False), ("x @ file:/srv/x", False), ("x @ file:srv/x", True),
    ("x @ srv/x", True), ("x @ file:///${PROJECT_ROOT}/x", False),
])
def test_which_requirements_uv_reads_only_by_building(requirement, builds):
    assert private_copy._needs_a_build(requirement) is builds


def test_a_path_dependency_with_only_a_setup_file_that_is_stated(repo, tools, monkeypatch):
    declare(repo, 'dependencies = ["x"]\n[tool.uv.sources]\nx = { path = "libs/x" }\n'
                  '[[tool.uv.dependency-metadata]]\nname = "x"\nversion = "1.0"\n',
            {"libs/x/setup.py": "words\n"})
    seen = copy_of(monkeypatch)
    resolved(repo, tools)
    assert seen["libs/x/setup.py"] == "words\n"


def test_no_settings_of_the_system_are_read_where_uv_reads_none(repo, tools, monkeypatch):
    real = private_copy._readable_toml
    monkeypatch.setattr(private_copy, "_readable_toml", lambda path: {"find-links": "/srv/x"}
                        if str(path) == "/etc/uv/uv.toml" else real(path))
    resolved(repo, tools)  # UV_NO_SYSTEM_CONFIG is set for every test here


@pytest.mark.parametrize("declared", ['path = ".."', "members"])
def test_the_folder_above_itself_is_named_as_outside(repo, tools, capsys, declared):
    declare(repo, f'[tool.uv.sources]\nx = {{ {declared} }}\n' if declared != "members"
            else '[tool.uv.workspace]\nmembers = [".."]\n')
    assert "declares .., which leads outside the repository. The private copy" in refused(
        repo, tools, capsys)


def test_a_path_dependency_with_no_name_is_asked_for_by_the_name_it_has(repo, tools, capsys):
    declare(repo, 'dependencies = ["x"]\n[tool.uv.sources]\nx = { path = "libs/x" }\n',
            {"libs/x/pyproject.toml": '[project]\ndynamic = ["version"]\n'})
    assert "uv would build x for its metadata" in refused(repo, tools, capsys)


def test_a_root_with_no_project_file_is_left_to_uv(tmp_path):
    write(tmp_path, {"uv.lock": OLD_LOCK, "setup.py": "x\n"})
    assert list(private_copy.survey(tmp_path).files) == ["uv.lock"]


@pytest.mark.parametrize("where", ["beside", "inside"])
def test_a_config_file_that_is_not_there_is_left_to_uv(repo, tools, monkeypatch, where):
    root = repo if where == "inside" else repo.parent
    monkeypatch.setenv("UV_CONFIG_FILE", str(root / "none.toml"))
    resolved(repo, tools)


def test_a_folder_read_on_the_way_is_read_again_as_a_dependency(repo, tools, monkeypatch):
    """What it declares counts only then, and its own path dependencies with it."""
    def on(name: str, path: str) -> str:
        return f'dependencies = ["{name}"]\n[tool.uv.sources]\n{name} = {{ path = "{path}" }}\n'

    declare(repo, on("y", "libs/x/y"), {
        "libs/x/y/pyproject.toml": package("y", more=on("z", "../../z")),
        "libs/z/pyproject.toml": package("z", more=on("x", "../x")),
        "libs/x/pyproject.toml": package("x", more=on("w", "../w")),
        "libs/w/pyproject.toml": package("w")})
    seen = copy_of(monkeypatch)
    resolved(repo, tools)
    assert "libs/w/pyproject.toml" in seen


def test_a_metadata_entry_with_no_name_states_nothing(repo, tools, capsys):
    write(repo, {"pyproject.toml": package("built", more='dynamic = ["version"]\n') +
                 '[[tool.uv.dependency-metadata]]\nversion = "1.0"\n'})
    assert "uv would build built" in refused(repo, tools, capsys)


@pytest.mark.parametrize("version, entry", [
    ('version = "1.0"\n', ""), ("version = 5\n", 'version = "5"\n'),
    ('version = "1.0"\n', "version = 1\n"),
], ids=["an-entry-without-one", "a-number-in-the-project", "a-number-in-the-entry"])
def test_a_version_that_cannot_be_compared_states_nothing(repo, tools, capsys, version, entry):
    write(repo, {"pyproject.toml": package("built", version, 'dynamic = ["dependencies"]\n') +
                 f'[[tool.uv.dependency-metadata]]\nname = "built"\n{entry}'
                 f'[[tool.uv.dependency-metadata]]\nname = "built"\nversion = "2.0"\n'})
    assert "uv would build built" in refused(repo, tools, capsys)


def test_path_dependencies_that_go_round_are_each_read_once(repo, tools):
    def on(name: str, path: str) -> str:
        return f'dependencies = ["{name}"]\n[tool.uv.sources]\n{name} = {{ path = "{path}" }}\n'

    declare(repo, on("a", "libs/a"), {
        "libs/a/pyproject.toml": package("a", more=on("b", "../b")),
        "libs/b/pyproject.toml": package("b", more=on("a", "../a"))})
    with within(20):
        resolved(repo, tools)


def test_an_entry_with_no_version_does_not_hide_one_that_matches(repo, tools):
    write(repo, {"pyproject.toml": package("built", more='dynamic = ["dependencies"]\n') +
                 '[[tool.uv.dependency-metadata]]\nname = "built"\n'
                 '[[tool.uv.dependency-metadata]]\nname = "built"\nversion = "1.0"\n'})
    resolved(repo, tools)


CACHE_SETTINGS = {
    "the-project": lambda repo, folder: declare(repo, f'[tool.uv]\ncache-dir = "{folder}"\n'),
    "its-uv-toml": lambda repo, folder: write(repo, {"uv.toml": f'cache-dir = "{folder}"\n'}),
    "the-users": lambda repo, folder: write(
        Path(os.environ["XDG_CONFIG_HOME"]), {"uv/uv.toml": f'cache-dir = "{folder}"\n'}),
}


@pytest.mark.parametrize("folder", ["cache", "~/cache", "$HOME/cache"])
@pytest.mark.parametrize("where", CACHE_SETTINGS)
def test_a_cache_that_uv_would_write_in_the_repository_is_refused(repo, tools, capsys, where,
                                                                 folder):
    """uv expands neither `~` nor a variable there."""
    CACHE_SETTINGS[where](repo, folder)
    named = {"the-project": "pyproject.toml", "its-uv-toml": "uv.toml",
             "the-users": f"{os.environ['XDG_CONFIG_HOME']}/uv/uv.toml"}[where]
    assert f"{named} sets cache-dir to the relative path {folder}" in refused(repo, tools, capsys)


def test_a_relative_cache_of_a_config_file_is_refused(repo, tools, capsys, monkeypatch, tmp_path):
    write(tmp_path, {"c.toml": 'cache-dir = "cache"\n'})
    monkeypatch.setenv("UV_CONFIG_FILE", str(tmp_path / "c.toml"))
    assert "UV_CONFIG_FILE" in (out := refused(repo, tools, capsys))
    assert "sets cache-dir to the relative path cache" in out


@pytest.mark.parametrize("where", CACHE_SETTINGS)
def test_a_cache_setting_that_uv_does_not_follow_is_not_refused(repo, tools, monkeypatch, where,
                                                               tmp_path):
    CACHE_SETTINGS[where](repo, "cache")
    monkeypatch.setenv("UV_CACHE_DIR", str(tmp_path / "cache"))
    resolved(repo, tools)


@pytest.mark.parametrize("where", CACHE_SETTINGS)
def test_a_cache_given_by_an_absolute_path_is_not_refused(repo, tools, where, tmp_path):
    CACHE_SETTINGS[where](repo, str(tmp_path / "cache"))
    resolved(repo, tools)


ROOTED = '[tool.uv]\nconstraint-dependencies = ["x @ file:///${PROJECT_ROOT}/libs/x"]\n'


@pytest.mark.parametrize("value", ["/elsewhere", ".", "", "relative"])
def test_project_root_set_to_somewhere_else_is_refused(repo, tools, capsys, monkeypatch, value):
    """uv expands the reference to it, and not to the repository."""
    declare(repo, ROOTED, {"libs/x/pyproject.toml": package("x")})
    monkeypatch.setenv("PROJECT_ROOT", value)
    assert f"PROJECT_ROOT is set to {value!r}" in refused(repo, tools, capsys)


def test_project_root_is_no_matter_where_nothing_refers_to_it(repo, tools, monkeypatch):
    monkeypatch.setenv("PROJECT_ROOT", "/elsewhere")
    resolved(repo, tools)


@pytest.mark.parametrize("first, then, refuses", [
    ('cache-dir = "/absolute"\n', 'cache-dir = "cache"\n', False),
    ("no-cache = true\n", 'cache-dir = "cache"\n', False),
    ('no-cache = false\n', 'cache-dir = "cache"\n', True),
    ('offline = false\n', 'cache-dir = "cache"\n', True),
    ('cache-dir = "cache"\n', 'cache-dir = "/absolute"\n', True),
    ('cache-dir = "cache"\n', "no-cache = true\n", False),
    ("no-cache = false\n", 'no-cache = true\ncache-dir = "cache"\n', True),
], ids=["absolute-first", "off-first", "not-off", "silent-first", "relative-first",
        "off-later", "on-first-though-off-later"])
def test_the_first_settings_that_decide_the_cache_are_the_ones_judged(repo, tools, capsys, first,
                                                                     then, refuses):
    write(repo, {"uv.toml": first})
    write(Path(os.environ["XDG_CONFIG_HOME"]), {"uv/uv.toml": then})
    if refuses:
        assert "sets cache-dir to the relative path cache" in refused(repo, tools, capsys)
    else:
        resolved(repo, tools)


def test_a_cache_turned_off_by_the_variable_is_not_judged(repo, tools, monkeypatch):
    write(repo, {"uv.toml": 'cache-dir = "cache"\n'})
    monkeypatch.setenv("UV_NO_CACHE", "1")
    resolved(repo, tools)


def test_project_root_through_a_link_is_another_place_to_uv(repo, tools, capsys, monkeypatch,
                                                            tmp_path):
    """uv keeps the spelling, and would lock the path by way of the link."""
    declare(repo, ROOTED, {"libs/x/pyproject.toml": package("x")})
    (tmp_path / "link").symlink_to(repo)
    monkeypatch.setenv("PROJECT_ROOT", str(tmp_path / "link"))
    assert f"PROJECT_ROOT is set to '{tmp_path / 'link'}'" in refused(repo, tools, capsys)


def test_project_root_with_a_slash_at_its_end_is_the_root(repo, tools, monkeypatch):
    declare(repo, ROOTED, {"libs/x/pyproject.toml": package("x")})
    monkeypatch.setenv("PROJECT_ROOT", f"{repo}/")
    resolved(repo, tools)


def test_a_candidate_in_a_folder_with_a_colon_is_still_named_to_osv_scanner(
        repo, tools, monkeypatch, tmp_path):
    """osv-scanner reads A:B as a parser and a path."""
    folder = tmp_path / "t:mp"
    folder.mkdir()
    monkeypatch.setenv("TMPDIR", str(folder))
    monkeypatch.setattr(tempfile, "tempdir", None)
    resolved(repo, tools)
    [[given, _]] = [c["args"] for c in tools.calls("osv-scanner")]
    assert given.startswith(f"--lockfile=:{folder}/") and given.endswith("/project/uv.lock")


@pytest.mark.parametrize("dirs, first, then, refuses", [
    ("{one}:{two}", 'cache-dir = "cache"\n', "no-cache = true\n", True),
    ("{one}:{two}", "no-cache = true\n", 'cache-dir = "cache"\n', False),
    ("{one}:{two}", "offline = false\n", 'cache-dir = "cache"\n', False),
    (":{two}", "", 'cache-dir = "cache"\n', False),
    ("{one}/none:{two}", "", 'cache-dir = "cache"\n', True),
], ids=["the-first-is-taken", "the-first-turns-it-off", "the-second-is-not-read",
        "nothing-after-an-empty-entry", "the-first-that-is-there"])
def test_only_the_system_file_uv_reads_decides_the_cache(repo, tools, capsys, monkeypatch,
                                                         tmp_path, dirs, first, then, refuses):
    monkeypatch.delenv("UV_NO_SYSTEM_CONFIG")
    write(tmp_path, {"one/uv/uv.toml": first, "two/uv/uv.toml": then})
    monkeypatch.setenv("XDG_CONFIG_DIRS", dirs.format(one=tmp_path / "one", two=tmp_path / "two"))
    if refuses:
        assert "sets cache-dir to the relative path cache" in refused(repo, tools, capsys)
    else:
        resolved(repo, tools)


@pytest.mark.skipif(os.geteuid() == 0, reason="root searches any folder")
def test_a_system_folder_that_may_not_be_searched_holds_no_file(repo, tools, monkeypatch,
                                                                tmp_path):
    monkeypatch.delenv("UV_NO_SYSTEM_CONFIG")
    closed = tmp_path / "closed"
    closed.mkdir()
    monkeypatch.setenv("XDG_CONFIG_DIRS", str(closed))
    closed.chmod(0)
    try:
        resolved(repo, tools)
    finally:
        closed.chmod(0o755)
