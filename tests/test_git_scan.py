"""A git source: fetched at its locked commit, scanned, and judged.

The rule under test: the code a lock names is the code that is read, and what
is not read is never reported as clean.

`git` is the real one, fetching from bare repositories behind a fake `ssh`.
GuardDog is the fake one, which notes what it was given to scan.
"""
from __future__ import annotations

import json

import pytest

from conftest import clean_report, risk
from supply_chain_guards import guarddog_cached as gc
from supply_chain_guards import guarddog_review as gr

NOTE = "PyPI's metadata rules (typosquatting, metadata_mismatch and the others) did not run"
FILES = {"setup.py": "root\n", "sub/mod.py": "below\n", ".hidden/h.py": "hidden\n"}


@pytest.fixture
def requirements(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def write(*lines: str):
        path = tmp_path / "req.txt"
        path.write_text("".join(f"{line}\n" for line in lines))
        return path
    return write


def run(path, *flags):
    return gc.main(["guarddog-cached", *flags, str(path)])


def waive(cache_dir, waivers: dict[str, list[str]]) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / "accepted.json").write_text(json.dumps(
        {"schema": 1, "accepted": {key: {"rules": rules} for key, rules in waivers.items()}}))


def line(server, commit: str, name: str = "pkg", fragment: str = "") -> str:
    return f"{name} @ git+{server.url(name)}@{commit}{fragment}"


def key(commit: str, name: str = "pkg", fragment: str = "") -> str:
    return f"{name} @ git+ssh://example.test/{name}.git@{commit}{fragment}"


# --- fetched at the locked commit, and cached --------------------------------------

def test_a_requirements_file_holding_only_a_git_line_is_scanned(
        server, guarddog, requirements, capsys):
    commit = server.commit("pkg", FILES)
    guarddog.answer_tree("pkg", commit, clean_report("pkg", risks=[risk("high")]))
    assert run(requirements(line(server, commit))) == 1
    out = capsys.readouterr().out
    assert "1 packages to evaluate" in out
    assert f"BLOCKED    {key(commit)}  (threat-network-exfiltration)" in out


def test_a_git_source_is_scanned_once_and_then_read_from_the_cache(
        server, guarddog, requirements, capsys):
    commit = server.commit("pkg", FILES)
    guarddog.answer_tree("pkg", commit, clean_report("pkg", risks=[risk("low")]))
    path = requirements(line(server, commit))
    for source in ("[scanning]", "[cached]"):
        assert run(path) == 0
        out = capsys.readouterr().out
        assert f"{source} {key(commit)}" in out
        assert "threat-network-exfiltration [low]" in out
        assert NOTE in out
    assert len(server.fetches()) == 1 and len(guarddog.trees()) == 1
    assert list(gc.load_cache()["entries"]) == [f"{key(commit)}@2.9.0"]


def test_the_locked_commit_is_read_and_not_what_the_branch_has_moved_to(
        server, guarddog, requirements):
    locked = server.commit("pkg", {"a.py": "locked\n"})
    server.commit("pkg", {"a.py": "moved on\n"})
    guarddog.answer_tree("pkg", locked, clean_report("pkg"))
    assert run(requirements(line(server, locked))) == 0
    [tree] = guarddog.trees()
    assert tree["files"][f"pkg-{locked[:12]}/a.py"] == "locked\n"


def test_the_whole_checkout_is_scanned_and_nothing_of_git_or_around_it(
        server, guarddog, requirements):
    """A subdirectory too: a build can use what lies outside it."""
    commit = server.commit("pkg", FILES)
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, commit, fragment="#subdirectory=sub"))) == 0
    [tree] = guarddog.trees()
    top = f"pkg-{commit[:12]}"
    # One folder down, as an sdist is, so that a rule for `*/setup.py` sees it.
    assert tree["top"] == top
    assert tree["files"] == {f"{top}/{path}": text for path, text in FILES.items()}
    # GuardDog's own sandbox stays on.
    assert tree["args"][3:] == ["--output-format=json"]


def test_another_commit_or_subdirectory_is_scanned_again(server, guarddog, requirements):
    first = server.commit("pkg", {"a.py": "1\n"})
    second = server.commit("pkg", {"a.py": "2\n"})
    for commit in (first, second):
        guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    assert run(requirements(line(server, first))) == 0
    assert run(requirements(line(server, second))) == 0
    assert run(requirements(line(server, second, fragment="#subdirectory=a"))) == 0
    assert set(gc.load_cache()["entries"]) == {
        f"{key(first)}@2.9.0", f"{key(second)}@2.9.0",
        f"{key(second, fragment='#subdirectory=a')}@2.9.0"}
    assert len(server.fetches()) == 3


def test_the_report_of_a_git_source_is_kept_and_reviewable(
        server, guarddog, requirements, capsys):
    commit = server.commit("pkg", FILES)
    # GuardDog calls a directory by its path, which is gone when this is read.
    guarddog.answer_tree("pkg", commit, clean_report("/tmp/gone/tree", risks=[risk("high")]))
    run(requirements(line(server, commit)))
    report = gc.report_path(key(commit), None, "2.9.0")
    assert f"matched code: {report}" in capsys.readouterr().out
    stored = json.loads(report.read_text())
    assert stored["package"] == "pkg"
    assert stored[gc.REPORT_PROVENANCE_KEY]["package"] == "pkg"
    assert stored[gc.REPORT_PROVENANCE_KEY]["cache_key"] == f"{key(commit)}@2.9.0"

    assert gr.main(["guarddog-review"]) == 0
    out = capsys.readouterr().out
    assert f"  {key(commit)}@2.9.0  ← fails the gate" in out
    assert f"waive under: {key(commit)}" in out
    assert gr.main(["guarddog-review", "--record", f"{key(commit)}@2.9.0",
                    "--outcome", "waived", "--note", "read it"]) == 0
    assert f"waive under: {key(commit)}" in capsys.readouterr().out


def test_a_waiver_is_for_one_commit_and_subdirectory(
        server, guarddog, requirements, isolated_cache):
    first = server.commit("pkg", {"a.py": "1\n"})
    second = server.commit("pkg", {"a.py": "2\n"})
    for commit in (first, second):
        guarddog.answer_tree("pkg", commit, clean_report("pkg", risks=[risk("high")]))
    waive(isolated_cache, {key(first): ["threat-network-exfiltration"]})
    assert run(requirements(line(server, first))) == 0
    assert run(requirements(line(server, second))) == 1
    assert run(requirements(line(server, first, fragment="#subdirectory=a"))) == 1


UNREAD = {
    "URL archive": ("pysocks @ https://h/p.tar.gz", '{ url = "https://h/p.tar.gz" }',
                    'sdist = { hash = "sha256:abc" }', "pysocks @ https://h/p.tar.gz#sha256=abc"),
    "local archive": ("./dist/w.whl", '{ path = "dist/w.whl" }',
                      'wheels = [{ hash = "sha256:abc" }]', "w @ path:dist/w.whl#sha256=abc"),
    "outside": ("-e ../dep", '{ editable = "../dep" }', "", "dep @ path:../dep"),
    "not a member": ("./dep", '{ directory = "dep" }', "", "dep @ path:dep"),
}


@pytest.mark.parametrize("case", UNREAD)
def test_a_source_that_cannot_be_read_can_be_accepted_and_is_not_clean(
        guarddog, requirements, isolated_cache, tmp_path, capsys, case):
    written, source, more, identity = UNREAD[case]
    lock = tmp_path / "uv.lock"
    name = identity.split()[0]
    lock.write_text(f'[[package]]\nname = "{name}"\nversion = "1.0"\nsource = {source}\n{more}\n')
    path = requirements(written)
    flags = ("--lock", str(lock))
    assert run(path, *flags) == 1
    assert f"INCOMPLETE {identity}  (source-unreadable)" in capsys.readouterr().out
    waive(isolated_cache, {identity: ["guarddog-cached"]})
    assert run(path, *flags) == 1
    capsys.readouterr()
    waive(isolated_cache, {identity: ["source-unreadable"]})
    assert run(path, *flags) == 0
    out = capsys.readouterr().out
    assert f"ACCEPTED without being scanned — {identity}: source-unreadable: " in out
    assert "clean 0 · advisory findings 0 · BLOCKED 0 · INCOMPLETE 0 · accepted unscanned 1" in out


def test_a_very_long_key_still_has_a_report(isolated_cache):
    long = "p @ git+https://h/" + "x" * 400 + "@" + "1" * 40
    path = gc.save_report(long, None, "2.9.0", clean_report("p"), "2026-12-22T09:00:00+00:00")
    assert path == gc.report_path(long, None, "2.9.0") and path.exists()
    assert gc.report_path(long + "y", None, "2.9.0") != path
