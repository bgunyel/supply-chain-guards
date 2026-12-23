"""`scan`, and `scan --changed-since`, over a lock that holds more than PyPI.

The rule under test: every kind of line an export writes reaches a stated
result, both ways, and only the repository's own packages are quiet.
"""
from __future__ import annotations

import signal
import subprocess
import sys
import time

import pytest

from conftest import clean_report, git_in, risk
from supply_chain_guards import cli

HASH = "3" * 64
SHA = "1" * 40
ARCHIVE = "https://user:pw9@files.test/p/pysocks-1.7.1.tar.gz?token=s3cr3t"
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
    registry = [(p.split("==")[0], '{ registry = "https://pypi.org/simple" }', "")
                for p in pins]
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
    for secret in ("pw9", "s3cr3t", "user:"):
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


def test_a_termination_between_the_scans_restores_the_lock(repo, tools, guarddog):
    """The sweep handles its own; outside it only the command's handler does."""
    (repo / "uv.lock").write_text("old\n")
    tools.on("uv", "lock --upgrade", write_lock="new\n")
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
    assert (repo / "uv.lock").read_text() == "old\n"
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
