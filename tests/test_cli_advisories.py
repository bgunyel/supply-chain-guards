"""supply-chain/accepted-advisories.toml: what an entry lets through, and what not.

The rule under test: the gate passes an advisory only when osv-scanner finished,
its report can be read, and an entry that a person wrote for that advisory, that
package and that version has not expired.

The reports here have the shape of osv-scanner 2.3.8's `--format json`, taken
from real runs.
"""
from __future__ import annotations

import json
import os
import subprocess
import textwrap
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from conftest import clean_report, risk, within
from supply_chain_guards import cli
from test_cli import OSV_ARGS, candidate, git, repo, toml_lock  # noqa: F401  (repo is a fixture)

TODAY = datetime.now(timezone.utc).date()
DAY = timedelta(days=1)

PILLOW = "GHSA-rr9w-vmjp-9cg9"
PILLOW_CVE = "CVE-2026-137940"
REASON = "Nothing in this lock uses ImageMath."


def advisory(*ids: str, aliases: tuple[str, ...] = (), severity: str = "5.7",
             fixed: tuple[str, ...] = (), also_fixed: tuple[tuple[str, str], ...] = ()) -> dict:
    """One advisory of one package: a report's group, and its records.

    `fixed` are versions of the package it is listed under, `also_fixed` the
    (package, version) pairs the same advisory lists for others.
    """
    return {"ids": list(ids or (PILLOW,)), "aliases": sorted({*ids, *aliases} or {PILLOW}),
            "severity": severity, "fixed": fixed, "also_fixed": also_fixed}


def affected(name: str, version: str | None) -> dict:
    events = [{"introduced": "0"}]
    events.append({"fixed": version} if version else {"last_affected": "13.0.0"})
    return {"package": {"ecosystem": "PyPI", "name": name, "purl": f"pkg:pypi/{name}"},
            "ranges": [{"type": "ECOSYSTEM", "events": events}]}


def package(name: str, version: str, *advisories: dict) -> dict:
    records = []
    for found in advisories:
        listed = [affected(name, fix) for fix in found["fixed"] or (None,)]
        listed += [affected(other, fix) for other, fix in found["also_fixed"]]
        records += [{"id": i, "aliases": found["aliases"], "affected": listed}
                    for i in found["ids"]]
    return {"package": {"name": name, "version": version, "ecosystem": "PyPI"},
            "groups": [{"ids": a["ids"], "aliases": a["aliases"], "max_severity": a["severity"]}
                       for a in advisories],
            "vulnerabilities": records}


def report(*packages: dict) -> str:
    return json.dumps({"results": [{"source": {"path": "uv.lock", "type": "lockfile"},
                                    "packages": list(packages)}]})


def pillow(*advisories: dict, version: str = "13.0.0") -> dict:
    return package("pillow", version, *(advisories or (advisory(PILLOW, aliases=(PILLOW_CVE,)),)))


class Toml(str):
    """A value to write as it stands."""


def entry(**fields) -> str:
    """An [[accepted]] block for the pillow advisory; None leaves a field out."""
    values = {"id": PILLOW, "package": "pillow", "version": "13.0.0", "reason": REASON,
              "accepted": TODAY, "expires": TODAY + 30 * DAY} | fields
    lines = ["[[accepted]]"]
    for key, value in values.items():
        if value is None:
            continue
        if not isinstance(value, Toml):
            value = json.dumps(value) if isinstance(value, str) else value.isoformat()
        lines.append(f"{key} = {value}")
    return "\n".join(lines) + "\n"


def accept(repo, *entries: str, head: str = "schema = 1\n") -> None:
    path = repo / "supply-chain" / "accepted-advisories.toml"
    path.parent.mkdir(exist_ok=True)
    path.write_text("\n".join([head, *entries]))


def finds(tools, *packages: dict, exit: int = 1) -> None:
    tools.on("osv-scanner", "--lockfile", stdout=report(*packages), exit=exit)


def clean_candidate(tools, guarddog) -> None:
    candidate(tools, "a==1.0.1")
    guarddog.answer("a", "1.0.1", clean_report("a"))


def output(capsys) -> list[str]:
    return capsys.readouterr().out.splitlines()


def line_about(lines: list[str], start: str) -> str:
    [line] = [line for line in lines if line.startswith(start)]
    return line


#: The three commands that run osv-scanner.
OSV_COMMANDS = ["audit", "verify", "upgrade-safe"]


# --- a matching entry -------------------------------------------------------------

@pytest.mark.parametrize("command", OSV_COMMANDS)
def test_a_matching_entry_lets_the_command_pass_and_is_named(repo, tools, guarddog, capsys,
                                                             command):
    clean_candidate(tools, guarddog)
    finds(tools, pillow())
    accept(repo, entry())
    assert cli.main([command]) == 0
    line = line_about(output(capsys), "⚠ Accepted")
    for part in (PILLOW, "pillow 13.0.0", REASON, (TODAY + 30 * DAY).isoformat()):
        assert part in line


def test_what_a_run_says_of_each_entry(repo, tools, capsys):
    """Whole lines: the README says what a person reads in each of them."""
    finds(tools, pillow(advisory(PILLOW, aliases=(PILLOW_CVE,), fixed=("13.1.0",))))
    past, last = TODAY - DAY, TODAY + 30 * DAY
    accept(repo, entry(), entry(id=OTHER),
           entry(id=THIRD, accepted=TODAY - 9 * DAY, expires=past))
    assert cli.main(["audit"]) == 0
    assert output(capsys) == [
        f"⚠ Accepted until {last}: {PILLOW} (also {PILLOW_CVE}) in pillow 13.0.0. Fixed in "
        f"13.1.0, so remove this entry once you can take a fixed version. Reason: {REASON}",
        f"⚠ Unused until {last}, it matches nothing osv-scanner found: {OTHER} in pillow "
        f"13.0.0. Remove it from supply-chain/accepted-advisories.toml. Reason: {REASON}",
        f"⚠ Expired, its last day was {past}: {THIRD} in pillow 13.0.0 accepts nothing. "
        f"Renew it in a new pull request, or remove it. Reason: {REASON}",
        "✓ Every advisory osv-scanner found is accepted in supply-chain/accepted-advisories.toml.",
    ]


def test_an_entry_for_two_advisories_names_each_id_and_fix_once(repo, tools, capsys):
    shared = ("CVE-2026-1", "CVE-2026-2")
    finds(tools, pillow(advisory(PILLOW, aliases=shared, fixed=("13.1.0",)),
                        advisory(OTHER, aliases=shared, fixed=("13.1.0",))))
    accept(repo, entry(id=shared[0]))
    assert cli.main(["audit"]) == 0
    line = line_about(output(capsys), "⚠ Accepted")
    assert [line.count(part) for part in (PILLOW, OTHER, shared[1], "13.1.0")] == [1, 1, 1, 1]


# --- what an entry covers ---------------------------------------------------------

@pytest.mark.parametrize("other", [
    {"version": "13.0.1"}, {"id": "GHSA-aaaa-bbbb-cccc"}, {"package": "pillow-heif"},
], ids=["another-version", "another-advisory", "another-package"])
def test_an_entry_for_something_else_accepts_nothing(repo, tools, other):
    finds(tools, pillow())
    accept(repo, entry(**other))
    assert cli.main(["audit"]) == 1


def test_one_accepted_advisory_beside_one_that_is_not(repo, tools, capsys):
    finds(tools, pillow(), package("jinja2", "3.1.2", advisory("GHSA-cpwx-vrp4-4pq7")))
    accept(repo, entry())
    assert cli.main(["audit"]) == 1
    assert any(PILLOW in line for line in output(capsys))


def test_every_finding_has_to_be_covered_not_only_one(repo, tools):
    finds(tools, pillow(advisory(PILLOW), advisory("GHSA-aaaa-bbbb-cccc")))
    accept(repo, entry())
    assert cli.main(["audit"]) == 1


#: One advisory of jinja2 as osv-scanner reports it.
JINJA_IDS = ("PYSEC-2026-1471", "GHSA-cpwx-vrp4-4pq7")
JINJA_CVE = "CVE-2025-27516"


def jinja(*more: dict) -> dict:
    return package("jinja2", "3.1.2", advisory(*JINJA_IDS, aliases=(JINJA_CVE,)), *more)


@pytest.mark.parametrize("by", [*JINJA_IDS, JINJA_CVE], ids=["pysec", "ghsa", "cve"])
def test_an_entry_matches_by_any_id_of_the_advisory_and_both_are_named(repo, tools, capsys, by):
    finds(tools, jinja())
    accept(repo, entry(id=by, package="jinja2", version="3.1.2"))
    assert cli.main(["audit"]) == 0
    line = line_about(output(capsys), "⚠ Accepted")
    assert all(line.count(other) == 1 for other in (*JINJA_IDS, JINJA_CVE))


def test_the_id_of_the_entry_is_not_named_twice(repo, tools, capsys):
    finds(tools, package("pillow", "13.0.0", advisory(PILLOW)))
    accept(repo, entry())
    assert cli.main(["audit"]) == 0
    assert "also" not in line_about(output(capsys), "⚠ Accepted")


def test_an_entry_does_not_cover_a_second_advisory_of_the_package(repo, tools):
    finds(tools, jinja(advisory("PYSEC-2026-1472", "GHSA-gmj6-6f8f-6699")))
    accept(repo, entry(id=JINJA_CVE, package="jinja2", version="3.1.2"))
    assert cli.main(["audit"]) == 1


@pytest.mark.parametrize("in_the_report, in_the_entry", [
    ("foo-bar", "Foo_Bar"), ("Foo.Bar", "foo-bar"),
])
def test_a_package_name_spelled_differently_still_matches(repo, tools, in_the_report,
                                                          in_the_entry):
    finds(tools, package(in_the_report, "1.0", advisory(PILLOW)))
    accept(repo, entry(package=in_the_entry, version="1.0"))
    assert cli.main(["audit"]) == 0


def test_the_version_is_compared_as_it_is_written(repo, tools):
    finds(tools, pillow(version="13.0"))
    accept(repo, entry(version="13.0.0"))
    assert cli.main(["audit"]) == 1


# --- one run of osv-scanner, and what it has to have done -------------------------

@pytest.mark.parametrize("command", OSV_COMMANDS)
def test_with_the_file_osv_runs_once_for_a_report(repo, tools, guarddog, command):
    clean_candidate(tools, guarddog)
    finds(tools, pillow())
    accept(repo, entry())
    assert cli.main([command]) == 0
    assert [c["args"] for c in tools.calls("osv-scanner")] == [[*OSV_ARGS, "--format=json"]]


@pytest.mark.parametrize("command", OSV_COMMANDS)
@pytest.mark.parametrize("exit", [2, 127, 128, 130, -9])
def test_a_run_that_did_not_finish_never_passes(repo, tools, guarddog, capsys, command, exit):
    clean_candidate(tools, guarddog)
    finds(tools, pillow(), exit=exit)
    accept(repo, entry())
    assert cli.main([command]) == 1
    out = output(capsys)
    assert any("did not finish cleanly" in line for line in out)
    assert not any("Accepted" in line for line in out)


ONE = json.loads(report(pillow()))["results"][0]["packages"][0]
UNREADABLE = {
    "empty": "",
    "not-json": "{",
    "not-a-report": "[]",
    "no-results": "{}",
    "results-is-not-a-list": '{"results": 1}',
    "no-package": '{"results": [{"packages": [{"groups": []}]}]}',
    "nothing-found": '{"results": []}',
    "no-advisory": report(),
    # Beside one that is accepted, and with no record of its own to give it away.
    "a-group-with-no-id": report(ONE | {"groups": [*ONE["groups"],
                                                   {"ids": [], "aliases": ["CVE-2026-1"]}]}),
    "a-group-with-no-aliases": report(ONE | {"groups": [{"ids": [PILLOW]}]}),
    "an-id-that-is-no-string": report(ONE | {"groups": [{"ids": [1], "aliases": [PILLOW]}]}),
    # A record in no group is an advisory that would otherwise go unseen.
    "a-record-in-no-group": report(ONE | {"vulnerabilities": [{"id": "GHSA-aaaa-bbbb-cccc"}]}),
}


@pytest.mark.parametrize("command", OSV_COMMANDS)
@pytest.mark.parametrize("text", UNREADABLE)
def test_findings_whose_report_cannot_be_read_are_not_accepted(repo, tools, guarddog, capsys,
                                                               command, text):
    clean_candidate(tools, guarddog)
    tools.on("osv-scanner", "--lockfile", stdout=UNREADABLE[text], exit=1)
    accept(repo, entry())
    assert cli.main([command]) == 1
    out = output(capsys)
    line_about(out, "✗ osv-scanner found something, and its report cannot be read")
    assert not any("Accepted" in line for line in out)


def without(found: dict, part: str) -> dict:
    """The pillow package with one thing fewer said of it."""
    record = found["vulnerabilities"][0]
    listed = record["affected"][0]
    holder, key = {"max_severity": (found["groups"][0], "max_severity"),
                   "affected": (record, "affected"), "package": (listed, "package"),
                   "ranges": (listed, "ranges"), "events": (listed["ranges"][0], "events")}[part]
    del holder[key]
    return found


@pytest.mark.parametrize("part", ["max_severity", "affected", "package", "ranges", "events"])
def test_a_report_that_says_less_of_an_advisory_is_still_read(repo, tools, part):
    finds(tools, without(pillow(advisory(PILLOW)), part))
    accept(repo, entry())
    assert cli.main(["audit"]) == 0


def test_what_osv_says_of_a_failed_scan_is_not_hidden(repo, tools, capfd):
    tools.on("osv-scanner", "--lockfile", stderr="could not read the lock\n", exit=127)
    accept(repo, entry())
    assert cli.main(["audit"]) == 1
    assert "could not read the lock" in capfd.readouterr().err


@pytest.mark.parametrize("command", OSV_COMMANDS)
def test_no_finding_passes_with_the_file_there(repo, tools, guarddog, capsys, command):
    clean_candidate(tools, guarddog)
    finds(tools, exit=0)
    accept(repo, entry())
    assert cli.main([command]) == 0
    said = [line for line in output(capsys) if line.startswith("✓ ") and "advisory" in line]
    assert said == ["✓ osv-scanner found no advisory."]


def test_verify_still_runs_guarddog_after_an_advisory_was_accepted(repo, tools, guarddog):
    clean_candidate(tools, guarddog)
    finds(tools, pillow())
    accept(repo, entry())
    assert cli.main(["verify"]) == 0
    assert guarddog.scans() == ["a==1.0.1"]


@pytest.mark.parametrize("command", ["verify", "upgrade-safe"])
def test_guarddog_still_blocks_when_the_advisory_is_accepted(repo, tools, guarddog, command):
    candidate(tools, "bad==1.0.1")
    guarddog.answer("bad", "1.0.1", clean_report("bad", risks=[risk("high")]))
    finds(tools, pillow())
    accept(repo, entry())
    before = (repo / "uv.lock").read_text()
    assert cli.main([command]) == 1
    assert (repo / "uv.lock").read_text() == before


# --- a file that is malformed -----------------------------------------------------

#: Said of a malformed file, before why.
MALFORMED = "✗ supply-chain/accepted-advisories.toml is malformed"


def written(data: bytes):
    return lambda path: path.write_bytes(data)


def holding(*entries: str, head: str = "schema = 1\n"):
    return written("\n".join([head, *entries]).encode())


def unopenable(path) -> None:
    path.write_text("schema = 1\n")
    path.chmod(0)


#: What can stand where the file would, and what is said of it. Each is
#: malformed even though the lock has no advisory.
MALFORMED_FILES = {
    "not-utf8": (written(b"schema = 1\n# \xff\n"), "it is not UTF-8"),
    "cannot-be-opened": (unopenable, "it cannot be read"),
    "a-directory": (lambda path: path.mkdir(), "it cannot be read"),
    "a-fifo": (os.mkfifo, "it cannot be read"),
    "link-to-nothing": (lambda path: path.symlink_to("not-there"), "it cannot be read"),
    "link-to-itself": (lambda path: path.symlink_to(path.name), "it cannot be read"),
    "link-to-a-name-too-long": (lambda path: path.symlink_to("x" * 300), "it cannot be read"),
    "not-toml": (written(b"[[accepted\n"), "it is not TOML"),
    "nested-too-deep": (written(b"a = " + b"[" * 100_000), "it is not TOML"),
    "no-schema": (written(b""), "schema is missing"),
    "schema-2": (holding(head="schema = 2\n"), "schema is not 1"),
    "schema-text": (holding(head='schema = "1"\n'), "schema is not 1"),
    "schema-true": (holding(head="schema = true\n"), "schema is not 1"),
    "schema-float": (holding(head="schema = 1.0\n"), "schema is not 1"),
    "an-unknown-key-beside-the-entries": (holding(head="schema = 1\naccept = []\n"),
                                          "unknown key 'accept'"),
    "accepted-is-no-array": (holding(head="schema = 1\n[accepted]\n"),
                             "accepted is not an array of tables"),
    "accepted-holds-no-table": (holding(head="schema = 1\naccepted = [1]\n"),
                                "accepted is not an array of tables"),
    **{f"no-{key}": (holding(entry(**{key: None})), f"entry 1: {key} is missing")
       for key in ("id", "package", "version", "reason", "accepted", "expires")},
    "an-unknown-field": (holding(entry(severity="high")), "entry 1: unknown field 'severity'"),
    **{f"{key}-is-no-string": (holding(entry(**{key: Toml("1")})),
                               f"entry 1: {key} is not a string")
       for key in ("id", "package", "version", "reason")},
    **{f"{key}-is-empty": (holding(entry(**{key: ""})), f"entry 1: {key} is empty")
       for key in ("id", "package", "version", "reason")},
    "reason-is-blank": (holding(entry(reason="  ")), "entry 1: reason is empty"),
    "reason-of-two-lines": (holding(entry(reason="one\ntwo")),
                            "entry 1: reason is longer than one line"),
    "reason-ending-a-line": (holding(entry(reason="one\n")),
                             "entry 1: reason is longer than one line"),
    "reason-of-two-unicode-lines": (holding(entry(reason="one\u2028two")),
                                    "entry 1: reason is longer than one line"),
    **{f"{key}-is-a-string": (holding(entry(**{key: TODAY.isoformat()})),
                              f"entry 1: {key} is not a date")
       for key in ("accepted", "expires")},
    **{f"{key}-is-a-date-time": (holding(entry(**{key: Toml(f"{TODAY}T00:00:00Z")})),
                                 f"entry 1: {key} is not a date")
       for key in ("accepted", "expires")},
    "accepted-in-the-future": (holding(entry(accepted=TODAY + DAY)),
                               "entry 1: accepted is in the future"),
    "expires-before-accepted": (holding(entry(accepted=TODAY, expires=TODAY - DAY)),
                                "entry 1: expires is before accepted"),
    "91-days": (holding(entry(accepted=TODAY, expires=TODAY + 91 * DAY)),
                "entry 1: expires is more than 90 days after accepted"),
    # 90 days from accepted, not from today: this one is not yet 90 days ahead.
    "91-days-ending-sooner": (
        holding(entry(accepted=TODAY - 31 * DAY, expires=TODAY + 60 * DAY)),
        "entry 1: expires is more than 90 days after accepted"),
    "a-duplicate": (holding(entry(), entry()), "entry 2: the same id, package and version"),
    "a-duplicate-spelled-otherwise": (
        holding(entry(), entry(package="Pillow", reason="Again.")),
        "entry 2: the same id, package and version"),
    "the-second-of-two": (holding(entry(), entry(id="GHSA-aaaa-bbbb-cccc", reason="")),
                          "entry 2: reason is empty"),
}


def place(repo, kind: str) -> None:
    path = repo / "supply-chain" / "accepted-advisories.toml"
    path.parent.mkdir(exist_ok=True)
    MALFORMED_FILES[kind][0](path)


@pytest.mark.parametrize("command", OSV_COMMANDS)
@pytest.mark.parametrize("kind", MALFORMED_FILES)
def test_a_malformed_file_fails_and_says_why(repo, tools, guarddog, capsys, command, kind):
    if kind == "cannot-be-opened" and os.geteuid() == 0:
        pytest.skip("root opens anything")
    clean_candidate(tools, guarddog)
    finds(tools, exit=0)
    place(repo, kind)
    before = (repo / "uv.lock").read_text()
    with within(20):
        assert cli.main([command]) == 1
    assert MALFORMED_FILES[kind][1] in line_about(output(capsys), MALFORMED)
    # Before osv-scanner, and in upgrade-safe before the candidate is resolved.
    assert tools.calls() == []
    assert (repo / "uv.lock").read_text() == before
    assert not (repo / "uv.lock.preupgrade").exists()


@pytest.mark.parametrize("command", OSV_COMMANDS)
def test_one_malformed_entry_fails_the_whole_file(repo, tools, guarddog, capsys, command):
    clean_candidate(tools, guarddog)
    finds(tools, pillow())
    accept(repo, entry(), entry(id="GHSA-aaaa-bbbb-cccc", reason=""))
    assert cli.main([command]) == 1
    assert not any("Accepted" in line for line in output(capsys))


@pytest.mark.parametrize("command", ["scan", "upgrade"])
def test_the_other_commands_do_not_read_the_file(repo, tools, guarddog, command):
    clean_candidate(tools, guarddog)
    accept(repo, head="not TOML at all [")
    (repo / "uv.lock").write_text(toml_lock("a==1.0.1"))
    assert cli.main([command]) == 0


@pytest.mark.parametrize("head", ["schema = 1\n", "schema = 1\naccepted = []\n"])
def test_a_file_with_no_entry_is_well_formed(repo, tools, head):
    finds(tools, exit=0)
    accept(repo, head=head)
    assert cli.main(["audit"]) == 0


def test_a_date_that_no_calendar_has_is_not_toml(repo, tools, capsys):
    finds(tools, exit=0)
    accept(repo, entry(expires=Toml("2027-02-30")))
    assert cli.main(["audit"]) == 1
    assert "it is not TOML" in line_about(output(capsys), MALFORMED)


# --- dates ------------------------------------------------------------------------

@pytest.mark.parametrize("accepted, expires", [
    (TODAY, TODAY + 90 * DAY), (TODAY, TODAY), (TODAY - 10 * DAY, TODAY),
], ids=["90-days", "one-day", "the-last-day"])
def test_an_entry_works_through_its_last_day(repo, tools, accepted, expires):
    finds(tools, pillow())
    accept(repo, entry(accepted=accepted, expires=expires))
    assert cli.main(["audit"]) == 0


@pytest.mark.parametrize("command", OSV_COMMANDS)
def test_an_expired_entry_of_an_advisory_still_there_fails(repo, tools, guarddog, capsys,
                                                           command):
    clean_candidate(tools, guarddog)
    finds(tools, pillow())
    accept(repo, entry(accepted=TODAY - 10 * DAY, expires=TODAY - DAY))
    assert cli.main([command]) == 1
    out = output(capsys)
    line = line_about(out, "⚠ Expired")
    assert PILLOW in line and "pillow 13.0.0" in line and (TODAY - DAY).isoformat() in line
    assert not any("Accepted until" in line or "Unused" in line for line in out)


@pytest.mark.parametrize("exit", [0, 1])
def test_an_expired_entry_of_an_advisory_that_is_gone_does_not_fail(repo, tools, capsys, exit):
    finds(tools, *([jinja()] if exit else []), exit=exit)
    accept(repo, entry(accepted=TODAY - 10 * DAY, expires=TODAY - DAY),
           *([entry(id=JINJA_CVE, package="jinja2", version="3.1.2")] if exit else []))
    assert cli.main(["audit"]) == 0
    assert PILLOW in line_about(output(capsys), "⚠ Expired")


def test_today_is_the_date_in_utc(repo, tools, monkeypatch):
    # A zone whose date is not UTC's: ahead of it in the second half of the
    # day, and behind it in the first. Either would break this entry.
    zone = "Etc/GMT-14" if datetime.now(timezone.utc).hour >= 10 else "Etc/GMT+12"
    monkeypatch.setenv("TZ", zone)
    time.tzset()
    try:
        assert datetime.now().date() != TODAY
        finds(tools, pillow())
        accept(repo, entry(accepted=TODAY, expires=TODAY))
        assert cli.main(["audit"]) == 0
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()


# --- an unused entry --------------------------------------------------------------

@pytest.mark.parametrize("command", OSV_COMMANDS)
@pytest.mark.parametrize("exit", [0, 1])
def test_an_unused_entry_is_reported_and_passes(repo, tools, guarddog, capsys, command, exit):
    clean_candidate(tools, guarddog)
    finds(tools, *([jinja()] if exit else []), exit=exit)
    accept(repo, entry(), *([entry(id=JINJA_CVE, package="jinja2", version="3.1.2")]
                            if exit else []))
    assert cli.main([command]) == 0
    line = line_about(output(capsys), "⚠ Unused")
    assert PILLOW in line and "pillow 13.0.0" in line


# --- a fixed version --------------------------------------------------------------

def test_an_accepted_advisory_with_a_fix_passes_and_gives_the_version(repo, tools, capsys):
    finds(tools, pillow(advisory(PILLOW, fixed=("13.1.0",))))
    accept(repo, entry())
    assert cli.main(["audit"]) == 0
    assert "Fixed in 13.1.0" in line_about(output(capsys), "⚠ Accepted")


def test_every_fixed_version_of_the_package_is_given_in_order(repo, tools, capsys):
    finds(tools, pillow(advisory(PILLOW, fixed=("13.10.0", "13.2.0"))))
    accept(repo, entry())
    assert cli.main(["audit"]) == 0
    assert "Fixed in 13.2.0, 13.10.0" in line_about(output(capsys), "⚠ Accepted")


def test_with_no_fixed_version_none_is_given(repo, tools, capsys):
    finds(tools, pillow())
    accept(repo, entry())
    assert cli.main(["audit"]) == 0
    assert "Fixed" not in line_about(output(capsys), "⚠ Accepted")


def test_a_version_that_fixes_another_package_is_not_shown(repo, tools, capsys):
    finds(tools, pillow(advisory(PILLOW, also_fixed=(("libwebp", "1.3.2"),
                                                     ("pillow-simd", "9.9.9")))))
    accept(repo, entry())
    assert cli.main(["audit"]) == 0
    out = output(capsys)
    assert not any("1.3.2" in line or "9.9.9" in line for line in out)


def test_the_fix_of_another_advisory_of_the_package_is_not_shown(repo, tools, capsys):
    finds(tools, pillow(advisory(PILLOW), advisory("GHSA-aaaa-bbbb-cccc", fixed=("14.0",))))
    accept(repo, entry(), entry(id="GHSA-aaaa-bbbb-cccc"))
    assert cli.main(["audit"]) == 0
    [first, second] = [line for line in output(capsys) if line.startswith("⚠ Accepted")]
    assert "14.0" not in first and "Fixed in 14.0" in second


def test_a_git_commit_is_not_a_fixed_version(repo, tools, capsys):
    found = pillow(advisory(PILLOW))
    found["vulnerabilities"][0]["affected"][0]["ranges"].append(
        {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "c0ffee" * 6}]})
    finds(tools, found)
    accept(repo, entry())
    assert cli.main(["audit"]) == 0
    assert not any("c0ffee" in line for line in output(capsys))


def test_a_package_of_the_same_name_elsewhere_does_not_give_the_fix(repo, tools, capsys):
    found = pillow(advisory(PILLOW))
    elsewhere = affected("pillow", "9.9.9")
    elsewhere["package"]["ecosystem"] = "npm"
    found["vulnerabilities"][0]["affected"].append(elsewhere)
    finds(tools, found)
    accept(repo, entry())
    assert cli.main(["audit"]) == 0
    assert not any("9.9.9" in line for line in output(capsys))


def test_a_fix_listed_under_another_spelling_of_the_name_is_given(repo, tools, capsys):
    found = package("foo-bar", "1.0", advisory(PILLOW))
    found["vulnerabilities"][0]["affected"] = [affected("Foo_Bar", "1.1")]
    finds(tools, found)
    accept(repo, entry(package="foo-bar", version="1.0"))
    assert cli.main(["audit"]) == 0
    assert "Fixed in 1.1," in line_about(output(capsys), "⚠ Accepted")


# --- what nothing covers ----------------------------------------------------------

def pasted_entries(lines: list[str]) -> list[str]:
    """The blocks an output offers to paste, each as one text."""
    blocks, block = [], None
    for line in lines:
        if line == "[[accepted]]":
            block = [line]
        elif block is not None and " = " in line:
            block.append(line)
        elif block is not None:
            blocks.append("\n".join(block) + "\n")
            block = None
    return blocks + (["\n".join(block) + "\n"] if block else [])


def test_what_nothing_covers_is_listed(repo, tools, capsys):
    finds(tools, pillow(),
          package("jinja2", "3.1.2", advisory(*JINJA_IDS, aliases=(JINJA_CVE,), severity="8.8",
                                              fixed=("3.1.6",))),
          package("pyyaml", "5.1", advisory("PYSEC-2020-96", severity="")))
    accept(repo)
    assert cli.main(["audit"]) == 1
    out = output(capsys)
    listed = [line for line in out if line.startswith("✗ Not accepted: ")]
    assert listed == [
        f"✗ Not accepted: {PILLOW} (also {PILLOW_CVE}) in pillow 13.0.0, severity 5.7, "
        "no fixed version",
        f"✗ Not accepted: {JINJA_IDS[0]} (also {JINJA_IDS[1]}, {JINJA_CVE}) in jinja2 3.1.2, "
        "severity 8.8, fixed in 3.1.6",
        "✗ Not accepted: PYSEC-2020-96 in pyyaml 5.1, severity unknown, no fixed version",
    ]
    advice = out.index("To accept one, a person puts its entry in "
                       "supply-chain/accepted-advisories.toml, in place of an")
    assert out[advice + 1] == "expired one for it, writes the reason, and has the change reviewed:"
    assert not any(line.startswith("✓") for line in out)


def test_a_finding_reported_twice_is_listed_once(repo, tools, capsys):
    finds(tools, pillow(), pillow())
    accept(repo)
    assert cli.main(["audit"]) == 1
    out = output(capsys)
    assert len([line for line in out if line.startswith("✗ Not accepted")]) == 1
    # Twice the same entry would be a malformed file once pasted.
    assert len(pasted_entries(out)) == 1


def test_what_is_covered_is_not_listed_beside_what_is_not(repo, tools, capsys):
    finds(tools, pillow(), jinja())
    accept(repo, entry())
    assert cli.main(["audit"]) == 1
    out = output(capsys)
    [listed] = [line for line in out if line.startswith("✗ Not accepted")]
    assert "jinja2" in listed
    [block] = pasted_entries(out)
    assert "jinja2" in block


@pytest.mark.parametrize("command", OSV_COMMANDS)
def test_a_pasted_entry_is_malformed_until_it_has_a_reason(repo, tools, guarddog, capsys,
                                                           command):
    clean_candidate(tools, guarddog)
    finds(tools, jinja(), pillow())
    accept(repo)
    assert cli.main([command]) == 1
    blocks = pasted_entries(output(capsys))
    assert blocks == [
        entry(id=JINJA_IDS[1], package="jinja2", version="3.1.2", reason="",
              expires=TODAY + 90 * DAY),
        entry(reason="", expires=TODAY + 90 * DAY),
    ]
    accept(repo, *blocks)
    assert cli.main([command]) == 1
    assert "reason is empty" in line_about(output(capsys), MALFORMED)
    accept(repo, *(block.replace('reason = ""', 'reason = "Read it."') for block in blocks))
    clean_candidate(tools, guarddog)
    assert cli.main([command]) == 0


@pytest.mark.parametrize("ids, offered", [
    (("PYSEC-1", "CVE-2026-1"), "PYSEC-1"), (("PYSEC-1", "GHSA-x"), "GHSA-x"),
], ids=["no-ghsa", "a-ghsa"])
def test_the_pasted_entry_names_the_ghsa_id_where_there_is_one(repo, tools, capsys, ids,
                                                               offered):
    finds(tools, pillow(advisory(*ids)))
    accept(repo)
    assert cli.main(["audit"]) == 1
    [block] = pasted_entries(output(capsys))
    assert f'id = "{offered}"' in block.splitlines()


def contents(repo) -> tuple[bytes, int]:
    path = repo / "supply-chain" / "accepted-advisories.toml"
    return path.read_bytes(), path.stat().st_mtime_ns


@pytest.mark.parametrize("command", OSV_COMMANDS)
def test_the_file_is_never_written(repo, tools, guarddog, command):
    clean_candidate(tools, guarddog)
    finds(tools, pillow(), jinja())
    accept(repo, entry(), entry(id="GHSA-aaaa-bbbb-cccc"))
    before = contents(repo)
    assert cli.main([command]) == 1
    assert contents(repo) == before
    assert [p.name for p in (repo / "supply-chain").iterdir()] == ["accepted-advisories.toml"]


# --- text from the file -----------------------------------------------------------

#: What a CI log takes for a command: `::` at the start of a line, leading
#: space or not, and `##[` anywhere in one.
def assert_no_command(lines: list[str]) -> None:
    assert not any(line.lstrip().startswith("::") or "##[" in line for line in lines)


@pytest.mark.parametrize("field", ["id", "package", "version", "reason"])
@pytest.mark.parametrize("state", ["used-or-unused", "expired"])
def test_text_from_the_file_cannot_give_the_log_a_command(repo, tools, capsys, field, state):
    hostile = "::error::x ##[error]y"
    finds(tools, pillow(advisory(PILLOW, aliases=(PILLOW_CVE,))))
    dates = {} if state != "expired" else {"accepted": TODAY - 9 * DAY, "expires": TODAY - DAY}
    accept(repo, entry(**{field: hostile}, **dates))
    cli.main(["audit"])
    out = output(capsys)
    assert any("error::x" in line for line in out)
    assert_no_command(out)


@pytest.mark.parametrize("field", ["id", "package", "version"])
def test_a_line_break_in_a_field_does_not_start_a_line(repo, tools, capsys, field):
    finds(tools, pillow())
    accept(repo, entry(), entry(**{field: "x\n::error::y\r::error::z"}))
    assert cli.main(["audit"]) == 0
    assert_no_command(output(capsys))


@pytest.mark.parametrize("entries, head", [
    ((entry(**{"version": "1"}).replace("version", '"\\n::error::x"'),), "schema = 1\n"),
    ((), 'schema = 1\n"\\n::error::x##[y]" = 1\n'),
], ids=["a-field", "a-key"])
def test_text_from_a_malformed_file_cannot_give_the_log_a_command(repo, tools, capsys, entries,
                                                                 head):
    accept(repo, *entries, head=head)
    assert cli.main(["audit"]) == 1
    out = output(capsys)
    line_about(out, MALFORMED)
    assert_no_command(out)


@pytest.mark.parametrize("where", ["covered", "not-covered"])
def test_text_from_the_report_cannot_give_the_log_a_command(repo, tools, capsys, where):
    hostile = "\n::error::x##[y]"
    found = package("pillow" + hostile, "1" + hostile,
                    advisory(PILLOW, hostile, severity=hostile, fixed=(hostile,)))
    finds(tools, found)
    accept(repo, *([entry(package="pillow" + hostile, version="1" + hostile)]
                   if where == "covered" else []))
    cli.main(["audit"])
    assert_no_command(output(capsys))


def test_text_from_an_unreadable_report_cannot_give_the_log_a_command(repo, tools, capsys):
    found = package("x\n::error::y##[z]", "1")
    found["groups"] = [{"ids": [], "aliases": []}]
    finds(tools, found)
    accept(repo)
    assert cli.main(["audit"]) == 1
    out = output(capsys)
    assert "error::y" in line_about(out, "✗ osv-scanner found something")
    assert_no_command(out)


# --- upgrade-safe's advice ----------------------------------------------------------

@pytest.mark.parametrize("file", [False, True], ids=["no-file", "a-file"])
def test_a_candidate_that_fails_the_advisory_scan_is_told_of_the_file(repo, tools, guarddog,
                                                                      capsys, file):
    clean_candidate(tools, guarddog)
    finds(tools, pillow())
    if file:
        accept(repo)
    assert cli.main(["upgrade-safe"]) == 1
    assert any("supply-chain/accepted-advisories.toml" in line and "person" in line
               for line in output(capsys))


# --- with no file -----------------------------------------------------------------

@pytest.mark.parametrize("command", OSV_COMMANDS)
def test_with_no_file_osv_reports_for_itself(repo, tools, guarddog, capsys, command):
    clean_candidate(tools, guarddog)
    (repo / "supply-chain").write_text("not a folder\n")
    assert cli.main([command]) == 0
    assert [c["args"] for c in tools.calls("osv-scanner")] == [OSV_ARGS]
    assert not any("accept" in line.lower() for line in output(capsys))


# --- marked against the base branch -------------------------------------------------

def commit_base(repo, content: bytes | None) -> None:
    """A repository whose `base` commit holds this as the file, or no file."""
    git(repo, "init", "-q", "-b", "main")
    path = repo / "supply-chain" / "accepted-advisories.toml"
    if content is not None:
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(content)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", "base")
    git(repo, "tag", "base")


def marked(lines: list[str]) -> dict[str, str]:
    """The mark of each entry in use, by its ID."""
    return {line.split(": ", 1)[1].split()[0]: line.split(", ", 1)[1].split(": ")[0]
            for line in lines if line.startswith("⚠ Accepted")}


def as_toml(*entries: str) -> bytes:
    return "\n".join(["schema = 1\n", *entries]).encode()


OTHER, THIRD = "GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"


def three() -> dict:
    return pillow(advisory(PILLOW), advisory(OTHER), advisory(THIRD))


def test_each_entry_is_marked_against_the_base(repo, tools, capsys):
    commit_base(repo, as_toml(entry(), entry(id=OTHER, reason="An older reason.")))
    finds(tools, three())
    accept(repo, entry(), entry(id=OTHER), entry(id=THIRD))
    assert cli.main(["audit", "--changed-since", "base"]) == 0
    assert marked(output(capsys)) == {
        PILLOW: "unchanged since base", OTHER: "changed since base", THIRD: "added since base"}


@pytest.mark.parametrize("before", [
    {"accepted": TODAY - DAY}, {"expires": TODAY + 29 * DAY},
], ids=["accepted", "expires"])
def test_a_renewed_entry_is_marked_changed(repo, tools, capsys, before):
    commit_base(repo, as_toml(entry(**before)))
    finds(tools, pillow())
    accept(repo, entry())
    assert cli.main(["audit", "--changed-since", "base"]) == 0
    assert marked(output(capsys)) == {PILLOW: "changed since base"}


def test_a_package_spelled_otherwise_is_the_same_entry(repo, tools, capsys):
    commit_base(repo, as_toml(entry(package="Pillow")))
    finds(tools, pillow())
    accept(repo, entry())
    assert cli.main(["audit", "--changed-since", "base"]) == 0
    assert marked(output(capsys)) == {PILLOW: "unchanged since base"}


def test_an_entry_for_another_version_is_added(repo, tools, capsys):
    commit_base(repo, as_toml(entry(version="12.0.0")))
    finds(tools, pillow())
    accept(repo, entry())
    assert cli.main(["audit", "--changed-since", "base"]) == 0
    assert marked(output(capsys)) == {PILLOW: "added since base"}


def test_an_expired_entry_of_the_base_can_be_compared(repo, tools, capsys):
    commit_base(repo, as_toml(entry(accepted=TODAY - 9 * DAY, expires=TODAY - DAY)))
    finds(tools, pillow())
    accept(repo, entry())
    assert cli.main(["audit", "--changed-since", "base"]) == 0
    assert marked(output(capsys)) == {PILLOW: "changed since base"}


def test_with_no_file_on_the_base_every_entry_is_added(repo, tools, capsys):
    commit_base(repo, None)
    finds(tools, three())
    accept(repo, entry(), entry(id=OTHER), entry(id=THIRD))
    assert cli.main(["audit", "--changed-since", "base"]) == 0
    assert set(marked(output(capsys)).values()) == {"added since base"}


@pytest.mark.parametrize("content", [b"not TOML [", b"schema = 2\n", b"# \xff\n",
                                     as_toml(entry(reason="")),
                                     # Malformed today, as it would be for a run on the base.
                                     as_toml(entry(accepted=TODAY + DAY))],
                         ids=["not-toml", "schema-2", "not-utf8", "an-entry", "a-future-date"])
def test_a_malformed_base_file_cannot_be_compared_with(repo, tools, capsys, content):
    commit_base(repo, content)
    finds(tools, pillow())
    accept(repo, entry())
    assert cli.main(["audit", "--changed-since", "base"]) == 0
    out = output(capsys)
    assert "cannot be compared" in line_about(out, "⚠ supply-chain/accepted-advisories.toml at")
    assert "since" not in line_about(out, "⚠ Accepted")


def test_text_from_the_base_file_cannot_give_the_log_a_command(repo, tools, capsys):
    commit_base(repo, b'schema = 1\n"##[z]" = 1\n')
    finds(tools, pillow())
    accept(repo, entry())
    assert cli.main(["audit", "--changed-since", "base"]) == 0
    out = output(capsys)
    assert "z]" in line_about(out, "⚠ supply-chain/accepted-advisories.toml at")
    assert_no_command(out)


@pytest.mark.parametrize("lost", ["base:supply-chain", "base:supply-chain/accepted-advisories.toml"],
                         ids=["its-folder", "the-file"])
def test_a_base_file_git_cannot_read_is_not_taken_for_none(repo, tools, capsys, lost):
    commit_base(repo, as_toml(entry()))
    held = subprocess.run(["git", "rev-parse", lost], cwd=repo, check=True,
                          capture_output=True, text=True).stdout.strip()
    (repo / ".git" / "objects" / held[:2] / held[2:]).unlink()
    finds(tools, pillow())
    accept(repo, entry())
    assert cli.main(["audit", "--changed-since", "base"]) == 0
    out = output(capsys)
    assert line_about(out, "⚠ supply-chain/accepted-advisories.toml at").endswith(
        "cannot be compared with it: it cannot be read")
    assert "since" not in line_about(out, "⚠ Accepted")


def test_the_mark_does_not_change_the_verdict(repo, tools, capsys):
    commit_base(repo, as_toml(entry()))
    finds(tools, pillow(), jinja())
    accept(repo, entry())
    assert cli.main(["audit", "--changed-since", "base"]) == 1
    assert marked(output(capsys)) == {PILLOW: "unchanged since base"}


def test_without_a_base_nothing_is_marked(repo, tools, capsys):
    finds(tools, pillow())
    accept(repo, entry())
    assert cli.main(["audit"]) == 0
    assert "since" not in line_about(output(capsys), "⚠ Accepted")


@pytest.mark.parametrize("own_file, mark", [
    (False, "added since base"), (True, "unchanged since base"),
], ids=["no-file-of-its-own", "a-file-of-its-own"])
def test_the_base_is_read_beside_the_lock(repo, tools, capsys, monkeypatch, own_file, mark):
    """A project in a subdirectory, below another whose file has another entry."""
    project = repo / "sub"
    project.mkdir()
    (project / "uv.lock").write_text(toml_lock("a==1.0.1"))
    if own_file:
        accept(project, entry())
    commit_base(repo, as_toml(entry(reason="The one at the top.")))
    monkeypatch.chdir(project)
    finds(tools, pillow())
    accept(project, entry())
    assert cli.main(["audit", "--changed-since", "base"]) == 0
    assert marked(output(capsys)) == {PILLOW: mark}


@pytest.mark.parametrize("ref", ["no-such-ref", "base:uv.lock"])
@pytest.mark.parametrize("file", [False, True], ids=["no-file", "a-file"])
def test_an_unknown_base_ref_stops(repo, tools, capsys, ref, file):
    commit_base(repo, None)
    finds(tools, pillow())
    if file:
        accept(repo, entry())
    assert cli.main(["audit", "--changed-since", ref]) == 2
    assert any(f"{ref} is not a commit here" in line for line in output(capsys))
    assert tools.calls() == []


def test_a_base_ref_with_no_file_in_the_working_tree_changes_nothing(repo, tools):
    commit_base(repo, as_toml(entry()))
    (repo / "supply-chain" / "accepted-advisories.toml").unlink()
    assert cli.main(["audit", "--changed-since", "base"]) == 0
    assert [c["args"] for c in tools.calls("osv-scanner")] == [OSV_ARGS]


# --- the workflow -------------------------------------------------------------------

def audit_step() -> str:
    """The reusable workflow's audit step, from the copy beside the package."""
    workflow = Path(cli.__file__).parents[2] / ".github" / "workflows" / "supply-chain.yml"
    return workflow.read_text().split("\n        id: audit\n")[1].split("\n      - name:")[0]


@pytest.mark.parametrize("event, args", [
    ("pull_request", "audit --changed-since origin/dev-05"),
    ("push", "audit"), ("schedule", "audit"), ("workflow_dispatch", "audit"),
    ("merge_group", "audit"), ("pull_request_target", "audit"),
])
def test_the_workflow_passes_the_base_ref_on_pull_requests_only(tmp_path, event, args):
    step = audit_step()
    assert "          EVENT: ${{ github.event_name }}\n" in step
    assert "          BASE_REF: ${{ github.base_ref }}\n" in step
    tool = tmp_path / "supply-chain-guards"
    tool.write_text(f'#!/bin/sh\necho "$@" > "{tmp_path}/args"\nexit 1\n')
    tool.chmod(0o755)
    script = textwrap.dedent(step.split("\n        run: |\n")[1])
    done = subprocess.run(
        ["bash", "-e", "-c", script], capture_output=True, text=True,
        env={"PATH": f"{tmp_path}:{os.environ['PATH']}", "EVENT": event,
             "BASE_REF": "dev-05" if event.startswith("pull_request") else "",
             "RUNNER_TEMP": str(tmp_path), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary")})
    assert (tmp_path / "args").read_text() == args + "\n"
    # The step still ends as the command did, after copying what it said.
    assert done.returncode == 1, done.stderr
    assert "### OSV advisories" in (tmp_path / "summary").read_text()


# --- what is not "no file" ----------------------------------------------------------

def test_a_folder_that_cannot_be_entered_is_not_taken_for_no_file(repo, tools, capsys):
    if os.geteuid() == 0:
        pytest.skip("root enters anything")
    finds(tools, exit=0)
    accept(repo, entry())
    (repo / "supply-chain").chmod(0)
    try:
        assert cli.main(["audit"]) == 1
    finally:
        (repo / "supply-chain").chmod(0o755)
    assert "it cannot be read" in line_about(output(capsys), MALFORMED)
    assert tools.calls() == []


def test_a_link_to_a_file_is_followed(repo, tools):
    (repo / "elsewhere.toml").write_text("schema = 1\n\n" + entry())
    (repo / "supply-chain").mkdir()
    (repo / "supply-chain" / "accepted-advisories.toml").symlink_to("../elsewhere.toml")
    finds(tools, pillow())
    assert cli.main(["audit"]) == 0


def test_an_expired_entry_beside_one_that_covers_the_advisory_does_not_fail(repo, tools):
    finds(tools, pillow())
    accept(repo, entry(id=PILLOW_CVE, accepted=TODAY - 9 * DAY, expires=TODAY - DAY), entry())
    assert cli.main(["audit"]) == 0
