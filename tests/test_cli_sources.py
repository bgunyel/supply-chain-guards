"""`scan`, and `scan --changed-since`, over a lock that holds more than PyPI.

The rule under test: every kind of line an export writes reaches a stated
result, both ways, and only the repository's own packages are quiet.
"""
from __future__ import annotations

import re
import signal
import subprocess
import sys
import time

import pytest

from conftest import clean_report, git_in, pypi_wheels, risk
from supply_chain_guards import cli, sources

HASH = "3" * 64
SHA = "1" * 40
ARCHIVE = "https://user:pw!9@files.test/p/pysocks-1.7.1.tar.gz?token=s3cr3t"
KEY = {
    "url": f"pysocks @ https://files.test/p/pysocks-1.7.1.tar.gz#sha256={HASH}",
    "whl": f"whldep @ path:dist/whldep-1.0-py3-none-any.whl#sha256={HASH}",
    "directory": "pathdep @ path:pathdep",
    "outside": "eddep @ path:../eddep",
}
#: (export line, lock `source`, lock lines after it) for each kind of source.
SOURCES = {
    "url": (f"pysocks @ {ARCHIVE}", f'{{ url = "{ARCHIVE}" }}',
            f'sdist = {{ hash = "sha256:{HASH}" }}'),
    "whl": ("./dist/whldep-1.0-py3-none-any.whl",
            '{ path = "dist/whldep-1.0-py3-none-any.whl" }',
            f'wheels = [{{ hash = "sha256:{HASH}" }}]'),
    "directory": ("./pathdep", '{ directory = "pathdep" }', ""),
    "outside": ("-e ../eddep", '{ editable = "../eddep" }', ""),
}
OWN = {"proj": ("-e .", '{ editable = "." }'),
       "mem": ("-e ./members/mem", '{ editable = "members/mem" }')}
NAMES = {"url": "pysocks", "whl": "whldep", "directory": "pathdep", "outside": "eddep"}


def lock_of(*sources: tuple[str, str, str], pins: tuple[str, ...] = ()) -> str:
    """A lock with the project, one workspace member, and these (name, source, more)."""
    blocks = ['version = 1\n\n[manifest]\nmembers = ["mem", "proj"]\n']
    own = [(name, source, "") for name, (_, source) in OWN.items()]
    registry = [(p.split("==")[0], '{ registry = "https://pypi.org/simple" }',
                 pypi_wheels(*p.split("=="))) for p in pins]
    versions = dict(p.split("==") for p in pins)
    for name, source, more in (*own, *registry, *sources):
        blocks.append(f'[[package]]\nname = "{name}"\nversion = "{versions.get(name, "1.0")}"\n'
                      f"source = {source}\n{more}\n")
    return "\n".join(blocks)


@pytest.fixture
def repo(tmp_path, monkeypatch, tools):
    root = tmp_path / "repo"
    root.mkdir()
    git_in(root, "init", "-q")
    monkeypatch.chdir(root)
    return root


def commit(repo, lock: str) -> None:
    (repo / "uv.lock").write_text(lock)
    git_in(repo, "add", "uv.lock")
    git_in(repo, "commit", "-q", "--allow-empty", "-m", "c")


def export_gives(tools, *lines: str) -> None:
    every = [line for line, _ in OWN.values()] + list(lines)
    tools.on("uv", "export", write_output="".join(f"{line}\n    # via proj\n" for line in every))


def locked(*kinds: str) -> str:
    return lock_of(*((NAMES[kind], *SOURCES[kind][1:]) for kind in kinds))


FLAGS = {"scan": (), "changed": ("--changed-since", "base")}


@pytest.fixture(params=FLAGS)
def scan(request, repo, tools, guarddog):
    """Run the scan each way, the base's lock holding only the repository."""
    commit(repo, lock_of())
    git_in(repo, "tag", "base")

    def run(lock: str, *lines: str) -> int:
        commit(repo, lock)
        export_gives(tools, *lines)
        return cli.main(["scan", *FLAGS[request.param]])
    return run


def test_the_repositorys_own_packages_are_quiet(scan, guarddog, capsys):
    scan(lock_of())
    out = capsys.readouterr().out
    assert "INCOMPLETE" not in out.replace("INCOMPLETE 0", "")
    assert guarddog.scans() == []


@pytest.mark.parametrize("kind", SOURCES)
def test_a_source_that_cannot_be_read_is_incomplete_and_named(scan, capsys, kind):
    assert scan(locked(kind), SOURCES[kind][0]) == 1
    out = capsys.readouterr().out
    assert f"INCOMPLETE {KEY[kind]}  (source-unreadable)" in out
    for secret in ("pw!9", "s3cr3t", "user:"):
        assert secret not in out
    reach = ("a waiver for this covers the path, not what is in it: the same path in every "
             "repository on this machine")
    assert (reach in out) is (kind in ("directory", "outside"))


def test_a_git_source_is_scanned(scan, server, guarddog, capsys):
    commit_ = server.commit("pkg", {"a.py": "a\n"})
    guarddog.answer_tree("pkg", commit_, clean_report("pkg", risks=[risk("high")]))
    line = f"pkg @ git+{server.url('pkg')}@{commit_}"
    source = f'{{ git = "{server.url("pkg")}?tag=v1#{commit_}" }}'
    assert scan(lock_of(("pkg", source, "")), line) == 1
    assert f"BLOCKED    pkg @ git+ssh://example.test/pkg.git@{commit_}" in capsys.readouterr().out


@pytest.mark.parametrize("line, rule", [
    ("unpinned>=1.0", "line-not-understood"),
    (f"pkg @ git+file:///srv/pkg@{SHA}", "git-source-refused"),
    ("./nobody-locked-this", "source-unidentified"),
    ("-e ../nobody-locked-this", "source-unidentified"),
])
def test_what_cannot_be_named_is_incomplete_and_cannot_be_waived(scan, capsys, line, rule):
    assert scan(lock_of(), line) == 1
    out = capsys.readouterr().out
    assert f"({rule})" in out and "cannot be waived" in out


def test_a_member_outside_the_repository_is_not_quiet(scan, capsys):
    lock = lock_of(("out", '{ editable = "../out" }', "")).replace('"proj"]', '"proj", "out"]')
    assert scan(lock, "-e ../out") == 1
    assert "out @ path:../out  (source-unreadable)" in capsys.readouterr().out


# --- what the base already had ------------------------------------------------

@pytest.fixture
def pull_request(repo, tools, guarddog):
    """Scan `head` against a `base`, each given as a lock."""
    def run(base: str, head: str, *lines: str) -> int:
        commit(repo, base)
        git_in(repo, "tag", "-f", "base")
        commit(repo, head)
        export_gives(tools, *lines)
        return cli.main(["scan", "--changed-since", "base"])
    return run


def test_what_the_base_already_locked_is_not_looked_at_again(pull_request, guarddog, capsys):
    lock = locked(*SOURCES)
    assert pull_request(lock, lock, *(line for line, _, _ in SOURCES.values())) == 0
    assert "0 of 4 packages are new or changed since base." in capsys.readouterr().out


@pytest.mark.parametrize("kind, old, new", [
    ("url", HASH, "4" * 64),
    ("whl", HASH, "4" * 64),
    ("url", "p/pysocks-1.7.1", "q/pysocks-1.7.1"),
])
def test_another_hash_or_place_is_new(pull_request, capsys, kind, old, new):
    line, source, more = SOURCES[kind]
    base = lock_of((NAMES[kind], source, more))
    head = base.replace(old, new)
    assert pull_request(base, head, line.replace(old, new)) == 1
    assert "1 of 1 packages are new or changed since base." in capsys.readouterr().out


def test_an_unrecognised_line_and_an_archive_without_a_hash_are_always_kept(
        pull_request, capsys):
    lock = lock_of(("nohash", '{ url = "https://files.test/nohash.tar.gz" }', ""))
    lines = ("unpinned>=1.0", "nohash @ https://files.test/nohash.tar.gz")
    assert pull_request(lock, lock, *lines) == 1
    assert "2 of 2 packages are new or changed since base." in capsys.readouterr().out


@pytest.mark.parametrize("change", ["commit", "subdirectory"])
def test_a_git_source_that_moved_at_the_same_version_is_new(
        pull_request, server, guarddog, change):
    first = server.commit("pkg", {"a.py": "1\n"})
    second = server.commit("pkg", {"a.py": "2\n"})
    url = server.url("pkg")

    def lock(commit_: str, query: str = "") -> str:
        return lock_of(("pkg", f'{{ git = "{url}{query}#{commit_}" }}', ""))

    if change == "commit":
        head, line, scanned = lock(second), f"pkg @ git+{url}@{second}", second
    else:
        head, line, scanned = (lock(first, "?subdirectory=a"),
                               f"pkg @ git+{url}@{first}#subdirectory=a", first)
    guarddog.answer_tree("pkg", scanned, clean_report("pkg", risks=[risk("high")]))
    assert pull_request(lock(first), head, line) == 1
    assert len(guarddog.trees()) == 1


def test_a_git_source_locked_under_another_tag_is_the_same_source(pull_request, guarddog):
    url = "ssh://git@example.test/pkg.git"
    base = lock_of(("pkg", f'{{ git = "{url}?tag=v1#{SHA}" }}', ""))
    head = base.replace("tag=v1", "rev=" + SHA)
    assert pull_request(base, head, f"pkg @ git+{url}@{SHA}") == 0
    assert guarddog.trees() == []


def test_a_release_that_was_a_git_source_at_the_base_is_new(pull_request, guarddog, capsys):
    base = lock_of(("idna", f'{{ git = "https://h.test/idna#{SHA}" }}', ""))
    head = lock_of(pins=("idna==1.0",))
    guarddog.answer("idna", "1.0", clean_report("idna"))
    assert pull_request(base, head, "idna==1.0") == 0
    assert guarddog.scans() == ["idna==1.0"]


def test_a_termination_between_the_scans_leaves_the_lock(repo, tools, guarddog):
    """The sweep handles its own; outside it only the command's handler does."""
    (repo / "uv.lock").write_text("# old\n")
    tools.on("uv", "lock --upgrade", write_lock="# new\n")
    tools.on("osv-scanner", "--lockfile", sleep=20)
    proc = subprocess.Popen([sys.executable, "-m", "supply_chain_guards.cli", "upgrade-safe"],
                            cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)
    for _ in range(200):
        if tools.calls("osv-scanner"):
            break
        time.sleep(0.05)
    proc.send_signal(signal.SIGTERM)
    out = proc.communicate(timeout=15)[0]
    assert proc.returncode == 143, out
    assert (repo / "uv.lock").read_text() == "# old\n"
    assert not (repo / "uv.lock.preupgrade").exists()


@pytest.mark.parametrize("before, now", [
    ('{ editable = "members/mem" }', '{ directory = "members/mem" }'),
    ('{ virtual = "vend" }', '{ directory = "vend" }'),
])
def test_what_the_base_left_out_is_new_when_it_is_no_longer_left_out(
        pull_request, capsys, before, now):
    """A member that stops being one, and a package the export did not write."""
    path = now.split('"')[1]
    base = lock_of().replace('{ editable = "members/mem" }', before) if "mem" in before \
        else lock_of(("vend", before, ""))
    head = base.replace(before, now).replace('members = ["mem", "proj"]', 'members = ["proj"]')
    assert pull_request(base, head, f"./{path}") == 1
    out = capsys.readouterr().out
    name = "mem" if "mem" in path else "vend"
    assert f"INCOMPLETE {name} @ path:{path}  (source-unreadable)" in out


def test_a_path_the_export_cannot_carry_is_reported_each_way(scan, capsys):
    """Read from the lock: its line, `./members/mem `, reads as the member's."""
    lock = lock_of(("evil", '{ directory = "members/mem " }', ""))
    assert scan(lock, "./members/mem ") == 1
    out = capsys.readouterr().out
    assert "INCOMPLETE evil @ path:members/mem   (source-unidentified)" in out
    assert "cannot be waived" in out and "a waiver for this" not in out


# --- what the export leaves out -----------------------------------------------

LOCKED = ("kept==1.0", "extra==2.0", "member==3.0+cpu")
GAP = "uv export left out packages"
#: Everything said of a gap: both causes, and what to do about each.
GAP_OF_TWO = """\
✗ uv export left out packages that uv.lock pins, so nothing was scanned:
    extra==2.0
    member==3.0+cpu
  Known causes:
  - UV_NO_DEV or UV_NO_GROUP is set, which leaves groups out even with
    --all-groups. Unset it and run again.
  - Nothing in uv.lock depends on the package, after a bad merge or a hand
    edit. Delete the [[package]] entry with that name and version from
    uv.lock. Plain uv lock keeps it, and uv lock --upgrade-package can
    upgrade a version of that name you use.
"""


@pytest.mark.parametrize("command", ["scan", "verify", "upgrade-safe"])
def test_a_locked_package_the_export_left_out_fails_and_nothing_is_scanned(
        repo, tools, guarddog, capsys, command):
    old, candidate = lock_of(), lock_of(pins=LOCKED)
    (repo / "uv.lock").write_text(old if command == "upgrade-safe" else candidate)
    tools.on("uv", "lock --upgrade", write_lock=candidate)
    export_gives(tools, "kept==1.0")
    assert cli.main([command]) == 1
    out = capsys.readouterr().out
    assert GAP_OF_TWO in out
    assert "kept==1.0" not in out
    assert guarddog.scans() == []
    if command == "upgrade-safe":
        assert (repo / "uv.lock").read_text() == old
        assert [c["args"][0] for c in tools.calls("uv")] == ["lock", "export"]



def test_of_two_locked_versions_the_one_not_exported_is_named(repo, tools, guarddog, capsys):
    (repo / "uv.lock").write_text(lock_of() + "".join(
        f'[[package]]\nname = "forked"\nversion = "{version}"\n'
        'source = { registry = "https://pypi.org/simple" }\n\n'
        for version in ("1.0", "2.0")))
    export_gives(tools, "forked==1.0 ; sys_platform == 'linux'")
    assert cli.main(["scan"]) == 1
    out = capsys.readouterr().out
    assert "    forked==2.0\n" in out and "forked==1.0" not in out
    assert guarddog.scans() == []


#: `foo-bar` spelled every way that names the same package.
SPELLINGS = ("Foo_Bar", "foo.bar", "FOO-BAR", "foo_-.bar")


@pytest.mark.parametrize("in_lock, exported",
                         [*((other, "foo-bar") for other in SPELLINGS),
                          *(("foo-bar", other) for other in SPELLINGS)])
def test_one_name_spelled_two_ways_is_not_a_gap(repo, tools, guarddog, capsys, in_lock, exported):
    (repo / "uv.lock").write_text(lock_of(pins=(f"{in_lock}==1.0",)))
    export_gives(tools, f"{exported}==1.0")
    guarddog.answer(exported.lower(), "1.0", clean_report("foo-bar"))
    assert cli.main(["scan"]) == 0
    out = capsys.readouterr().out
    assert "1 packages to evaluate" in out and GAP not in out


@pytest.mark.parametrize("new", [("new==1.0",), ()], ids=["something new", "nothing new"])
def test_changed_since_fails_on_a_gap_the_base_already_pinned(pull_request, guarddog, capsys, new):
    base = lock_of(pins=("kept==1.0", "extra==2.0"))
    head = lock_of(pins=("kept==1.0", "extra==2.0", *new))
    assert pull_request(base, head, "kept==1.0", *new) == 1
    out = capsys.readouterr().out
    assert "    extra==2.0\n" in out and "Nothing to scan." not in out
    assert guarddog.scans() == []


#: A `source` of each kind that is not a release from a registry.
OTHER_KINDS = {
    "git": f'git = "https://h.test/p#{SHA}"',
    "url": 'url = "https://h.test/p.tar.gz"',
    "path": 'path = "p.tar.gz"',
    "directory": 'directory = "p"',
    "editable": 'editable = "p"',
    "virtual": 'virtual = "p"',
}


def test_every_kind_the_check_passes_over_is_tried():
    assert sorted(OTHER_KINDS) == sorted(sources._NOT_REGISTRY_KINDS)


@pytest.mark.parametrize("kind", OTHER_KINDS)
def test_a_source_that_is_not_from_a_registry_is_not_a_gap(repo, tools, guarddog, capsys, kind):
    (repo / "uv.lock").write_text(lock_of(("elsewhere", f"{{ {OTHER_KINDS[kind]} }}", "")))
    export_gives(tools)
    assert cli.main(["scan"]) == 0
    assert GAP not in capsys.readouterr().out


@pytest.mark.parametrize("kind", OTHER_KINDS)
def test_a_registry_key_counts_beside_any_other_kind(repo, tools, guarddog, capsys, kind):
    """uv reads such an entry as a registry package."""
    both = f'{{ registry = "https://pypi.org/simple", {OTHER_KINDS[kind]} }}'
    (repo / "uv.lock").write_text(lock_of(("odd", both, "")))
    export_gives(tools)
    assert cli.main(["scan"]) == 1
    assert "    odd==1.0\n" in capsys.readouterr().out


@pytest.mark.parametrize("source", [
    'source = { registry = "https://pypi.org/simple" }\n', "",
    'source = { warehouse = "somewhere" }\n', 'source = "path"\n', "source = 1\n",
], ids=["registry", "none", "unknown kind", "a string", "a number"])
def test_any_other_entry_counts_as_a_registry_package(repo, tools, guarddog, capsys, source):
    (repo / "uv.lock").write_text(
        lock_of() + f'[[package]]\nname = "odd"\nversion = "1.0"\n{source}')
    export_gives(tools)
    assert cli.main(["scan"]) == 1
    assert "    odd==1.0\n" in capsys.readouterr().out


NO_LIST = "it has no package list"
NOT_A_TABLE = "an entry in its package list is not a table"
NAMELESS = "a registry package in it has no name or no version"


@pytest.mark.parametrize("lock, reason", [
    (b"this is [not toml", "at line 1"),
    (b'version = "\xff"\n', "can't decode byte 0xff"),
    (b"a = " + b"[" * 100_000, "recursion"),
    (b"version = 1\n", NO_LIST),
    (b'package = "idna"\n', NO_LIST),
    (b'package = ["idna"]\n', NOT_A_TABLE),
    (b'[[package]]\nversion = "1.0"\n', NAMELESS),
    (b'[[package]]\nname = ""\nversion = "1.0"\n', NAMELESS),
    (b'[[package]]\nname = 1\nversion = "1.0"\n', NAMELESS),
    (b'[[package]]\nname = "idna"\n', NAMELESS),
    (b'[[package]]\nname = "idna"\nversion = ""\n', NAMELESS),
    (b'[[package]]\nname = "idna"\nversion = 1\n', NAMELESS),
], ids=["not toml", "not utf-8", "nested too deep", "no package list", "packages not a list",
        "an entry not a table", "no name", "empty name", "name not text", "no version",
        "empty version", "version not text"])
def test_a_lock_the_check_cannot_read_fails(repo, tools, guarddog, capsys, lock, reason):
    (repo / "uv.lock").write_bytes(lock)
    export_gives(tools, "idna==1.0")
    assert cli.main(["scan"]) == 1
    said = re.search(r"uv\.lock cannot be read \((.+)\), so what uv export left out is unknown\.",
                     capsys.readouterr().out)
    assert said and reason in said[1]
    assert guarddog.scans() == []


def test_a_lock_that_is_gone_after_the_export_fails(repo, capsys):
    requirements = repo / "requirements.txt"
    requirements.write_text("idna==1.0\n")
    assert cli.all_exported(requirements) is False
    assert "uv.lock cannot be read (" in capsys.readouterr().out


@pytest.mark.parametrize("line", ["-e ./members/mem", "./members/mem"],
                         ids=["editable", "UV_NO_EDITABLE"])
def test_a_workspace_members_line_is_neither_scanned_nor_a_gap(repo, tools, guarddog, capsys,
                                                               line):
    (repo / "uv.lock").write_text(lock_of(pins=("idna==1.0",)))
    tools.on("uv", "export", write_output=f"-e .\n{line}\nidna==1.0\n")
    guarddog.answer("idna", "1.0", clean_report("idna"))
    assert cli.main(["scan"]) == 0
    out = capsys.readouterr().out
    assert "1 packages to evaluate" in out and GAP not in out
    assert guarddog.scans() == ["idna==1.0"]


def test_a_line_that_cannot_be_read_as_a_pin_leaves_a_gap(repo, tools, guarddog, capsys):
    (repo / "uv.lock").write_text(lock_of(pins=("idna==1.0",)))
    export_gives(tools, "idna==1.0 and more")
    assert cli.main(["scan"]) == 1
    assert "    idna==1.0\n" in capsys.readouterr().out
    assert guarddog.scans() == []


def test_a_missing_name_cannot_drive_the_terminal(repo, tools, guarddog, capsys):
    (repo / "uv.lock").write_text(
        lock_of() + '[[package]]\nname = "a\\u001b[2J"\nversion = "1\\u0007"\n')
    export_gives(tools)
    assert cli.main(["scan"]) == 1
    out = capsys.readouterr().out
    assert "    a?[2j==1?\n" in out and "\x1b" not in out and "\x07" not in out
