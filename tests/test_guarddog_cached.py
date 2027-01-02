"""The GuardDog wrapper: its verdict, its cache, its reports, its exit codes.

The rule under test throughout is the one the module's docstring states:
anything the wrapper does not understand blocks rather than passes, and
"not checked" is never reported as "no problems found".
"""
from __future__ import annotations

import errno
import fcntl
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from itertools import count
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import FAILURES, NOT_RISKS, clean_report, risk
from supply_chain_guards import guarddog_cached as gc
from supply_chain_guards import guarddog_review as gr
from supply_chain_guards import sources


# --- the verdict ------------------------------------------------------------

@pytest.mark.parametrize("severity, blocks", [
    ("low", False), ("medium", False), ("high", True),
    # Unknown severities block: a vocabulary change must make the gate noisy,
    # never silent.
    ("critical", True), ("HIGH", True), (None, True), ("", True), ({"level": "high"}, True),
])
def test_severity_blocks(severity, blocks):
    assert gc.severity_blocks(severity) is blocks


def test_unrun_rules_make_the_verdict_incomplete():
    entry = {"errors": {"repository_integrity_mismatch": "clone failed"}, "risks": []}
    assert gc.verdict_for(entry, set()) == (gc.INCOMPLETE, ["repository_integrity_mismatch"])


def test_incomplete_outranks_a_blocking_risk():
    entry = {"errors": {"fetch": "timeout"}, "risks": [risk("high")]}
    assert gc.verdict_for(entry, set())[0] == gc.INCOMPLETE


def test_a_waived_error_no_longer_makes_it_incomplete():
    entry = {"errors": {"repository_integrity_mismatch": "no repo"}, "risks": []}
    assert gc.verdict_for(entry, {"repository_integrity_mismatch"}) == (gc.CLEAN, [])


def test_a_high_risk_blocks_and_is_named_by_its_threat_rule():
    entry = {"errors": {}, "risks": [risk("high", rule="threat-runtime-obfuscation")]}
    assert gc.verdict_for(entry, set()) == (gc.BLOCKED, ["threat-runtime-obfuscation"])


def test_a_risk_without_a_threat_rule_is_named_by_its_risk_name():
    bare = {"name": "risk.install.hook", "severity": "high"}
    assert gc.verdict_for({"errors": {}, "risks": [bare]}, set()) == (
        gc.BLOCKED, ["risk.install.hook"])


@pytest.mark.parametrize("waiver", ["threat-network-exfiltration", "risk.network.outbound"])
def test_a_waiver_names_the_threat_rule_or_the_risk(waiver):
    entry = {"errors": {}, "risks": [risk("high")]}
    assert gc.verdict_for(entry, {waiver}) == (gc.CLEAN, [])


def test_a_waiver_for_another_rule_does_not_clear_this_one():
    entry = {"errors": {}, "risks": [risk("high")]}
    assert gc.verdict_for(entry, {"threat-something-else"})[0] == gc.BLOCKED


def test_a_risk_with_no_severity_at_all_blocks():
    entry = {"errors": {}, "risks": [{"threat_rule": "threat-x"}]}
    assert gc.verdict_for(entry, set()) == (gc.BLOCKED, ["threat-x"])


def test_a_waiver_for_one_finding_does_not_clear_another():
    two_risks = {"errors": {}, "risks": [risk("high", rule="a"), risk("high", rule="b")]}
    assert gc.verdict_for(two_risks, {"a"}) == (gc.BLOCKED, ["b"])
    two_errors = {"errors": {"a": "boom", "b": "boom"}, "risks": []}
    assert gc.verdict_for(two_errors, {"a"}) == (gc.INCOMPLETE, ["b"])


def test_every_reason_is_named():
    """A reviewer deciding a waiver has to hear about all of them."""
    risks = [risk("high", rule="b"), risk("low", rule="c"), risk("high", rule="a")]
    assert gc.verdict_for({"errors": {}, "risks": risks}, set()) == (gc.BLOCKED, ["a", "b"])
    errors = {"y": "boom", "x": "boom"}
    assert gc.verdict_for({"errors": errors, "risks": []}, set()) == (gc.INCOMPLETE, ["x", "y"])


def test_low_and_medium_risks_are_advisory():
    entry = {"errors": {}, "risks": [risk("low", rule="a"), risk("medium", rule="b")]}
    assert gc.verdict_for(entry, set()) == (gc.ADVISORY, ["a", "b"])


def test_no_errors_and_no_risks_is_clean():
    assert gc.verdict_for({"errors": {}, "risks": []}, set()) == (gc.CLEAN, [])


#: Entries the wrapper never writes, so a damaged or hand-edited cache.
DAMAGED = [
    "an entry", ["an entry"], 1, {},
    {"risks": []}, *({"errors": bad, "risks": []} for bad in (None, [], ["a"], "a")),
    {"errors": {}}, *({"errors": {}, "risks": bad} for bad in (None, {}, "threat-x")),
    *({"errors": {}, "risks": [item]} for item in NOT_RISKS),
    {"errors": {}, "risks": [risk("low"), "threat-x"]},
    {"errors": {"a": "boom"}, "risks": ["threat-x"]},
]


@pytest.mark.parametrize("waived", [
    set(), {"a"}, {"a", "guarddog-cached", "threat-x", "threat-network-exfiltration"}])
@pytest.mark.parametrize("entry", [None, *DAMAGED])
def test_a_damaged_entry_is_incomplete_whatever_is_waived(entry, waived):
    verdict, rules = gc.verdict_for(entry, waived)
    assert verdict == gc.INCOMPLETE
    assert "guarddog-cached" in rules
    shown = gc.render("pkg==1.0", entry, verdict, rules)
    assert "INCOMPLETE — pkg==1.0 was not fully checked" in shown
    assert "guarddog-cached: unusable cache entry" in shown


def test_a_damaged_entry_still_names_the_rules_that_did_not_run():
    entry = {"errors": {"a": "boom", "b": "bang"}, "risks": None}
    verdict, rules = gc.verdict_for(entry, {"b"})
    assert (verdict, rules) == (gc.INCOMPLETE, ["a", "guarddog-cached"])
    assert "a: boom" in gc.render("pkg==1.0", entry, verdict, rules)


def test_an_incomplete_verdict_is_shown_when_its_rule_has_no_message():
    shown = gc.render("pkg==1.0", {"errors": {}, "risks": []}, gc.INCOMPLETE, ["a"])
    assert "a: no message recorded" in shown


# --- reading the requirements file -----------------------------------------

def test_parse_requirements(tmp_path):
    path = tmp_path / "req.txt"
    path.write_text(
        "# exported by uv\n"
        "Requests==2.32.3 \\\n"
        "    --hash=sha256:abc\n"
        "-e .\n"
        "--index-url https://example.org\n"
        "colorama==0.4.6 ; sys_platform == 'win32'\n"
        "unpinned>=1.0\n"
        "Some_Pkg.name==1.0.0rc1  # trailing comment\n"
        "\n"
        # One package locked at two versions, for different Pythons: both count.
        "numpy==2.2.6 ; python_full_version < '3.11'\n"
        "numpy==2.3.1 ; python_full_version >= '3.11'\n"
    )
    found = gc.parse_requirements(path)
    assert [(s.name, s.version) for s in found if s.kind == "registry"] == [
        ("requests", "2.32.3"), ("colorama", "0.4.6"), ("some_pkg.name", "1.0.0rc1"),
        ("numpy", "2.2.6"), ("numpy", "2.3.1"),
    ]
    # Nothing else is dropped: without a lock not even `-e .` is known to be ours.
    assert [s.key for s in found if s.kind != "registry"] == [
        "-e .", "--index-url https://example.org", "unpinned>=1.0"]


# --- where things are kept ----------------------------------------------------

def test_locations_follow_xdg_cache_home(isolated_cache):
    assert gc.cache_path() == isolated_cache / "cache.json"
    assert gc.accepted_path() == isolated_cache / "accepted.json"
    assert gc.reports_dir() == isolated_cache / "reports"


def test_without_xdg_cache_home_they_are_in_the_home_directory(tmp_path, monkeypatch):
    """Never in the repository being scanned, which could then waive its own findings."""
    monkeypatch.delenv("XDG_CACHE_HOME")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    assert gc.accepted_path() == tmp_path / "home/.cache/guarddog-cached/accepted.json"


#: Values of XDG_CACHE_HOME that would each name a directory in the working one.
#: Neither `~` nor `$HOME` is expanded: the two `elsewhere` values show it, since
#: `~/.cache` expanded would be the default location anyway.
RELATIVE = [".cache", "./.cache", "cache", "~/.cache", "~/elsewhere", "$HOME/elsewhere"]


@pytest.mark.parametrize("value", RELATIVE)
def test_a_relative_xdg_cache_home_is_ignored(tmp_path, monkeypatch, value):
    monkeypatch.setenv("XDG_CACHE_HOME", value)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    kept = tmp_path / "home/.cache/guarddog-cached"
    assert gc.cache_path() == kept / "cache.json"
    assert gc.accepted_path() == kept / "accepted.json"
    assert gc.reports_dir() == kept / "reports"
    assert gr.reviewed_path() == kept / "reviewed.json"


def test_an_empty_xdg_cache_home_is_ignored(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", "")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    assert gc.accepted_path() == tmp_path / "home/.cache/guarddog-cached/accepted.json"


def test_an_ordinary_key_is_its_own_report_filename(isolated_cache):
    assert gc.report_path("requests", "2.32.3", "2.9.0") == (
        isolated_cache / "reports" / "requests==2.32.3@2.9.0.json")


def test_a_version_cannot_choose_the_report_path(isolated_cache):
    path = gc.report_path("evil", "../../../etc/passwd", "2.9.0")
    assert path.parent == isolated_cache / "reports"
    assert "/" not in path.name and ".." not in path.name.split(".")


def test_keys_that_sanitise_alike_get_different_filenames():
    assert gc.report_path("p", "1/0", "g") != gc.report_path("p", "1:0", "g")


# --- the cache ----------------------------------------------------------------

def test_a_missing_cache_is_empty():
    assert gc.load_cache() == {"schema": gc.CACHE_SCHEMA, "entries": {}}


@pytest.mark.parametrize("content", [
    "not json",
    json.dumps([1, 2]),
    json.dumps({"schema": gc.CACHE_SCHEMA - 1, "entries": {"a": {}}}),
    json.dumps({"schema": gc.CACHE_SCHEMA, "entries": []}),
    # Spelled out, not derived: schema 3 has no `risks`, so reading it as
    # current would make every package in it clean.
    json.dumps({"schema": 3, "entries": {"k": {"errors": {}, "findings": {"x": [{}]}}}}),
])
def test_an_unusable_cache_is_discarded(isolated_cache, content):
    isolated_cache.mkdir(parents=True)
    (isolated_cache / "cache.json").write_text(content)
    assert gc.load_cache() == {"schema": gc.CACHE_SCHEMA, "entries": {}}


def test_save_merges_what_another_project_wrote(isolated_cache):
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {
        "theirs": {"errors": {}}, "theirs too": {"errors": {}}}})
    ours = {"schema": gc.CACHE_SCHEMA, "entries": {"ours": {"errors": {}}}}
    entries = ours["entries"]
    gc.save_cache(ours)
    on_disk = json.loads((isolated_cache / "cache.json").read_text())
    assert set(on_disk["entries"]) == {"theirs", "theirs too", "ours"}
    # Merged into the caller's dict in place, not rebound.
    assert set(entries) == {"theirs", "theirs too", "ours"}


def test_on_conflict_this_run_wins(isolated_cache):
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"k": {"v": "old"}}})
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"k": {"v": "new"}}})
    assert gc.load_cache()["entries"]["k"] == {"v": "new"}


@pytest.mark.parametrize("entry", [None, *DAMAGED])
def test_a_damaged_entry_does_not_overwrite_another_projects_good_one(entry):
    """Not even for a package this run never looks at."""
    key, good = "x==1.0@2.9.0", {"errors": {}, "risks": []}
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {key: entry}})
    this_run = gc.load_cache()
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {key: good}})
    gc.save_cache(this_run)
    assert gc.load_cache()["entries"] == {key: good}


def test_the_cache_is_replaced_whole_and_leaves_no_temp_file(isolated_cache):
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"k": {}}})
    assert sorted(p.name for p in isolated_cache.iterdir()) == ["cache.json", "cache.json.lock"]


def test_the_cache_is_replaced_by_rename_not_rewritten_in_place():
    """A reader in another project must never see a half-written file."""
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"a": {}}})
    before = gc.cache_path().stat().st_ino
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"b": {}}})
    assert gc.cache_path().stat().st_ino != before


@pytest.mark.parametrize("ending", [OSError, KeyboardInterrupt])
def test_a_failed_write_leaves_the_previous_cache_and_no_temp_file(
        isolated_cache, monkeypatch, ending):
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"good": {}}})

    def fail(*args):
        raise ending
    monkeypatch.setattr(gc.os, "replace", fail)
    with pytest.raises(ending):
        gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"new": {}}})
    assert set(gc.load_cache()["entries"]) == {"good"}
    assert sorted(p.name for p in isolated_cache.iterdir()) == ["cache.json", "cache.json.lock"]


def test_a_save_holds_the_exclusive_lock_from_its_read_to_its_replace(isolated_cache, monkeypatch):
    """Asked from inside the save, so nothing here depends on timing.

    While the save reads the cache, and again while it replaces it, another
    project's attempt on the lock is made and must be refused. The attempt is
    for a *shared* lock, which only an exclusive holder refuses. Refused both
    times, with the lock taken once, means it was never let go in between.
    """
    isolated_cache.mkdir(parents=True)
    refused = {}
    taken = []
    real_flock, real_load, real_replace = fcntl.flock, gc.load_cache, os.replace

    def try_the_lock(during):
        with open(isolated_cache / "cache.json.lock", "w") as handle:
            try:
                real_flock(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
                refused[during] = False
            except BlockingIOError:
                refused[during] = True

    def flock(handle, operation):
        if operation != fcntl.LOCK_UN:
            taken.append(operation)
        return real_flock(handle, operation)

    def load():
        try_the_lock("read")
        return real_load()

    def replace(*args):
        try_the_lock("replace")
        return real_replace(*args)
    monkeypatch.setattr(gc.fcntl, "flock", flock)
    monkeypatch.setattr(gc, "load_cache", load)
    monkeypatch.setattr(gc.os, "replace", replace)
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"k": {}}})
    assert refused == {"read": True, "replace": True}
    assert len(taken) == 1


def test_a_file_is_replaced_from_its_own_directory(monkeypatch):
    """The temporary directory can be another filesystem, where a rename fails."""
    real_replace = os.replace

    def replace(source, target):
        # As if every directory were a filesystem of its own.
        if Path(source).parent != Path(target).parent:
            raise OSError(errno.EXDEV, "Invalid cross-device link")
        real_replace(source, target)
    monkeypatch.setattr(gc.os, "replace", replace)
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"k": {}}})
    assert gc.load_cache()["entries"] == {"k": {}}
    # A report that cannot be stored is only warned about, so look for the file.
    stored = gc.save_report("p", "1.0", "2.9.0", clean_report("p"), "2026-12-22T09:00:00+00:00")
    assert stored.exists()
    gr.save_reviewed({"schema": gr.REVIEW_SCHEMA, "reviewed": {"k": {}}})
    assert gr.load_reviewed()["reviewed"] == {"k": {}}


def test_a_save_waits_for_another_project_to_let_go_of_the_lock(isolated_cache, monkeypatch):
    """Nothing here depends on timing, and nothing can be left waiting.

    The lock is held here, as another project would hold it, and is let go only
    once the save has asked for it in a way that waits. A save that will not
    wait is refused, and raises.
    """
    isolated_cache.mkdir(parents=True)
    real_flock = fcntl.flock
    waited = []
    with open(isolated_cache / "cache.json.lock", "w") as theirs:
        real_flock(theirs, fcntl.LOCK_EX)

        def flock(handle, operation):
            if operation != fcntl.LOCK_UN and not operation & fcntl.LOCK_NB:
                with pytest.raises(BlockingIOError):  # it really is held
                    real_flock(handle, operation | fcntl.LOCK_NB)
                real_flock(theirs, fcntl.LOCK_UN)
                waited.append(True)
            return real_flock(handle, operation)
        monkeypatch.setattr(gc.fcntl, "flock", flock)
        gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"k": {}}})
    assert waited == [True]
    assert gc.load_cache()["entries"] == {"k": {}}


def test_a_legacy_cache_in_the_working_directory_is_removed(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert gc.discard_legacy_cache() is False
    (tmp_path / gc.LEGACY_CACHE_NAME).write_text("{}")
    assert gc.discard_legacy_cache() is True
    assert not (tmp_path / gc.LEGACY_CACHE_NAME).exists()


# --- waivers ------------------------------------------------------------------

def test_waivers_are_per_exact_version(isolated_cache):
    isolated_cache.mkdir(parents=True)
    (isolated_cache / "accepted.json").write_text(json.dumps({"schema": 1, "accepted": {
        "pkg==1.0": {"rules": ["threat-x"], "note": "reviewed"},
        "bad==1.0": {"rules": "threat-x"},
    }}))
    accepted = gc.load_accepted()
    assert gc.waived_rules(accepted, "pkg", "1.0") == {"threat-x"}
    assert gc.waived_rules(accepted, "pkg", "1.1") == set()
    assert gc.waived_rules(accepted, "bad", "1.0") == set()


@pytest.mark.parametrize("content", ["nope", json.dumps({"accepted": []})])
def test_an_unreadable_waiver_file_waives_nothing(isolated_cache, content):
    isolated_cache.mkdir(parents=True)
    (isolated_cache / "accepted.json").write_text(content)
    assert gc.load_accepted()["accepted"] == {}


# --- one scan -----------------------------------------------------------------

def test_a_clean_scan_is_trimmed_and_its_full_report_kept(guarddog):
    full = clean_report("pkg", risks=[risk("low")], path="/tmp/gone",
                        results={"threat-network-exfiltration": [{"match": "post("}]})
    guarddog.answer("pkg", "1.0", full)
    entry = gc.scan_package("pkg", "1.0", "2.9.0")
    assert entry["errors"] == {}
    assert "results" not in entry and "path" not in entry
    assert "threat_code" not in entry["risks"][0]
    assert entry["risks"][0]["threat_rule"] == "threat-network-exfiltration"
    stored = json.loads(gc.report_path("pkg", "1.0", "2.9.0").read_text())
    assert stored["results"] == full["results"]
    assert stored["risks"][0]["threat_code"] == "requests.post(url, data)"
    assert stored[gc.REPORT_PROVENANCE_KEY]["cache_key"] == "pkg==1.0@2.9.0"
    assert stored[gc.REPORT_PROVENANCE_KEY]["scanned_at"] == entry["scanned_at"]


def test_a_stored_report_is_replaced_by_rename_not_rewritten_in_place():
    def save():
        return gc.save_report("p", "1.0", "2.9.0", clean_report("p"), "2026-12-18T09:00:00+00:00")
    before = save().stat().st_ino
    assert save().stat().st_ino != before


def test_the_cache_entry_keeps_what_the_verdict_and_the_output_need(guarddog):
    guarddog.answer("pkg", "1.0", clean_report("pkg", risks=[risk("high")]))
    assert gc.scan_package("pkg", "1.0")["risks"] == [{
        "name": "risk.network.outbound", "category": "network", "severity": "high",
        "mitre_tactics": ["exfiltration"], "threat_rule": "threat-network-exfiltration",
        "threat_description": "sends data out", "threat_location": "pkg/net.py:12",
        "file_path": "pkg/net.py",
    }]


def test_a_report_says_what_was_asked_for_and_agrees_with_its_entry(guarddog, monkeypatch):
    # A clock that never gives the same time twice: with the real one, two
    # readings in the same second would look like one.
    ticks = count()

    class Clock:
        @staticmethod
        def now(tz=None):
            return datetime(2026, 12, 18, tzinfo=timezone.utc) + timedelta(hours=next(ticks))
    monkeypatch.setattr(gc, "datetime", Clock)
    guarddog.answer("cuda-toolkit", "13.0.3", clean_report("cuda-toolkit"))
    entry = gc.scan_package("cuda-toolkit", "13.0.3.0", "2.9.0")
    stored = json.loads(gc.report_path("cuda-toolkit", "13.0.3.0", "2.9.0").read_text())
    assert stored[gc.REPORT_PROVENANCE_KEY] == {
        "package": "cuda-toolkit", "version": "13.0.3.0", "guarddog_version": "2.9.0",
        "cache_key": "cuda-toolkit==13.0.3.0@2.9.0", "scanned_version": "13.0.3",
        "scanned_at": entry["scanned_at"],
    }


def test_without_a_guarddog_version_no_report_is_stored(guarddog):
    guarddog.answer("pkg", "1.0", clean_report("pkg"))
    gc.scan_package("pkg", "1.0")
    assert not gc.reports_dir().exists()


def test_a_scan_that_reports_errors_keeps_guarddogs_message_and_stores_nothing(guarddog):
    guarddog.answer("pkg", "1.0", {"package": "pkg", "issues": 0,
                                   "errors": {"fetch": "HTTP 503"}})
    entry = gc.scan_package("pkg", "1.0", "2.9.0")
    assert entry["errors"] == {"fetch": "HTTP 503; retried as 1: no release 1"}
    assert not gc.reports_dir().exists()


@pytest.mark.parametrize("raw, fragment", [
    ("Traceback: boom\n", "unparseable output"),
    ("", "(no output)"),
    ("[1, 2]", "not an object"),
    (json.dumps({"issues": 0, "results": {}, "risks": []}), "'errors' is missing"),
    (json.dumps({"issues": 0, "errors": [], "results": {}, "risks": []}), "'errors' is missing"),
    (json.dumps({"issues": 0, "errors": {}, "risks": []}), "'results' is missing"),
    (json.dumps({"issues": 0, "errors": {}, "results": {}}), "'risks' is missing"),
    (json.dumps({"issues": 0, "errors": {}, "results": {}, "risks": {}}), "'risks' is missing"),
])
def test_output_the_wrapper_cannot_read_is_a_failed_scan(guarddog, raw, fragment):
    guarddog.answer("pkg", "1.0", raw=raw)
    entry = gc.scan_package("pkg", "1.0", "2.9.0")
    assert fragment in entry["errors"]["guarddog-cached"]
    assert gc.verdict_for(entry, set())[0] == gc.INCOMPLETE
    assert not gc.reports_dir().exists()


TRACEBACK = "Traceback (most recent call last):\nOSError: disk full\n"


@pytest.mark.parametrize("raw, stderr", [("no report\n", TRACEBACK), (TRACEBACK, "")])
def test_output_that_is_not_json_keeps_the_last_thing_guarddog_said(guarddog, raw, stderr):
    """The end of a traceback names the error. stderr has it, when there is any."""
    guarddog.answer("pkg", "1.0.1", raw=raw, stderr=stderr, exit=1)
    entry = gc.scan_package("pkg", "1.0.1", "2.9.0")
    assert entry["errors"] == {"guarddog-cached": "exit 1, unparseable output: OSError: disk full"}


#: Every shape of `risks` that is there and cannot be judged.
BAD_RISKS = [None, {}, "threat-x", *([item] for item in NOT_RISKS),
             [risk("low"), "threat-x"], ["threat-x", risk("low")],
             [risk("low"), "threat-x", risk("low")]]


def without(key: str, report: dict) -> dict:
    return {k: v for k, v in report.items() if k != key}


@pytest.mark.parametrize("errors", [{}, {"a": "boom", "b": "bang"}])
@pytest.mark.parametrize("bad", BAD_RISKS)
def test_risks_that_cannot_be_judged_refuse_the_report(guarddog, errors, bad):
    """Whatever else went wrong, and with GuardDog's own errors kept."""
    guarddog.answer("pkg", "1.0.1", clean_report("pkg", errors=errors, risks=bad))
    entry = gc.scan_package("pkg", "1.0.1", "2.9.0")
    refusal = entry["errors"].pop("guarddog-cached")
    assert "unrecognised report shape" in refusal and "'risks'" in refusal
    assert entry["errors"] == errors
    assert not gc.reports_dir().exists()


@pytest.mark.parametrize("bad", BAD_RISKS)
def test_risks_that_cannot_be_judged_are_refused_without_results_too(guarddog, bad):
    """Only a report with neither key is a failed download."""
    guarddog.answer("pkg", "1.0.1", without(
        "results", clean_report("pkg", errors={"a": "boom"}, risks=bad)))
    entry = gc.scan_package("pkg", "1.0.1", "2.9.0")
    assert entry["errors"].pop("a") == "boom"
    assert "unrecognised report shape — 'risks'" in entry["errors"].pop("guarddog-cached")
    assert entry["errors"] == {}


@pytest.mark.parametrize("exit", FAILURES)
def test_a_refusal_is_still_explained_when_guarddog_also_fails(guarddog, exit):
    guarddog.answer("pkg", "1.0.1", clean_report("pkg", risks=["threat-x"]), exit=exit)
    entry = gc.scan_package("pkg", "1.0.1", "2.9.0")
    assert "'risks' holds something" in entry["errors"]["guarddog-cached"]


@pytest.mark.parametrize("field", ["errors", "results"])
@pytest.mark.parametrize("exit", FAILURES)
def test_a_refusal_of_another_field_is_not_replaced_by_the_exit_code(guarddog, field, exit):
    guarddog.answer("pkg", "1.0.1", without(field, clean_report("pkg")), exit=exit)
    entry = gc.scan_package("pkg", "1.0.1", "2.9.0")
    assert f"'{field}' is missing" in entry["errors"]["guarddog-cached"]


@pytest.mark.parametrize("results", [{}, None, []])
def test_missing_risks_beside_results_refuse_the_report(guarddog, results):
    """GuardDog leaves both out when a scan fails, so one alone is a changed format."""
    guarddog.answer("pkg", "1.0.1", {"issues": 0, "errors": {"a": "boom"}, "results": results})
    entry = gc.scan_package("pkg", "1.0.1", "2.9.0")
    assert set(entry["errors"]) == {"a", "guarddog-cached"}
    assert "'risks' is missing" in entry["errors"]["guarddog-cached"]


def test_a_refused_report_still_shows_the_risks_that_can_be_read(guarddog):
    """Else a waiver for the refusal would clear a high risk nobody was shown."""
    guarddog.answer("pkg", "1.0.1", clean_report("pkg", risks=["threat-x", risk("high")]))
    entry = gc.scan_package("pkg", "1.0.1", "2.9.0")
    verdict, rules = gc.verdict_for(entry, set())
    assert (verdict, rules) == (gc.INCOMPLETE, ["guarddog-cached"])
    shown = gc.render("pkg==1.0.1", entry, verdict, rules)
    assert "threat-network-exfiltration [high]" in shown
    assert "pkg/net.py:12 sends data out" in shown
    assert gc.verdict_for(entry, {"guarddog-cached"}) == (
        gc.BLOCKED, ["threat-network-exfiltration"])


@pytest.mark.parametrize("exit", FAILURES)
def test_a_nonzero_exit_with_a_readable_report_is_still_a_failure(guarddog, exit):
    guarddog.answer("pkg", "1.0", clean_report("pkg"), exit=exit)
    entry = gc.scan_package("pkg", "1.0", "2.9.0")
    assert entry["errors"] == {"guarddog-cached": f"guarddog exited {exit}"}


def test_a_scan_that_does_not_return_is_killed(guarddog):
    guarddog.answer("pkg", "1.0", clean_report("pkg"), sleep=10)
    entry = gc.scan_package("pkg", "1.0", "2.9.0", timeout=0.5)
    assert entry["errors"] == {"guarddog-cached": "no result after 0.5s; scan killed"}


def test_a_lock_spelling_pypi_does_not_use_is_retried_canonically(guarddog):
    guarddog.answer("cuda-toolkit", "13.0.3", clean_report("cuda-toolkit"))
    entry = gc.scan_package("cuda-toolkit", "13.0.3.0", "2.9.0")
    assert entry["errors"] == {}
    assert entry["scanned_version"] == "13.0.3"
    assert guarddog.scans() == ["cuda-toolkit==13.0.3.0", "cuda-toolkit==13.0.3"]
    # Filed under the lock's spelling, with the one it was fetched under noted.
    stored = json.loads(gc.report_path("cuda-toolkit", "13.0.3.0", "2.9.0").read_text())
    assert stored[gc.REPORT_PROVENANCE_KEY]["scanned_version"] == "13.0.3"


@pytest.mark.parametrize("retry, beside", [
    (None, {}),                                        # PyPI does not have it either
    ({"report": clean_report("cuda-toolkit"), "exit": 1},
     {"guarddog-cached": "retried as 13.0.3: guarddog exited 1"}),
    ({"raw": "Traceback: boom\n"},
     {"guarddog-cached": "retried as 13.0.3: exit 0, unparseable output: Traceback: boom"}),
])
def test_a_failed_retry_keeps_the_first_error(guarddog, retry, beside):
    if retry:
        guarddog.answer("cuda-toolkit", "13.0.3", **retry)
    entry = gc.scan_package("cuda-toolkit", "13.0.3.0", "2.9.0")
    assert guarddog.scans() == ["cuda-toolkit==13.0.3.0", "cuda-toolkit==13.0.3"]
    assert entry["errors"] == {"fetch": "no release 13.0.3.0", **beside}
    assert "scanned_version" not in entry


@pytest.mark.parametrize("first, second, message", [
    ("boom", "boom", "boom"),
    ("boom", "bang", "boom; retried as 1: bang"),
])
def test_two_attempts_that_fail_the_same_rule_are_both_explained(
        guarddog, first, second, message):
    low, high = risk("low", rule="threat-a"), risk("high", rule="threat-b")
    guarddog.answer("pkg", "1.0", {"issues": 0, "errors": {"a": first}})
    guarddog.answer("pkg", "1", clean_report("pkg", errors={"a": second}, risks=[low, high]))
    entry = gc.scan_package("pkg", "1.0", "2.9.0")
    assert entry["errors"] == {"a": message}
    assert [r["threat_rule"] for r in entry["risks"]] == ["threat-a", "threat-b"]


def test_a_first_attempt_that_reached_the_release_keeps_what_it_showed(guarddog):
    guarddog.answer("pkg", "1.0", clean_report("pkg", errors={"a": "boom"}, risks=[risk("high")]))
    entry = gc.scan_package("pkg", "1.0", "2.9.0")
    assert guarddog.scans() == ["pkg==1.0"]
    assert entry["errors"] == {"a": "boom"}
    assert [r["severity"] for r in entry["risks"]] == ["high"]


def test_a_canonical_version_is_not_retried(guarddog):
    gc.scan_package("pkg", "1.0.1", "2.9.0")
    assert guarddog.scans() == ["pkg==1.0.1"]


def test_a_first_report_with_only_results_is_not_retried(guarddog):
    guarddog.answer("pkg", "1.0", {"issues": 0, "errors": {"a": "boom"}, "results": {}})
    gc.scan_package("pkg", "1.0", "2.9.0")
    assert guarddog.scans() == ["pkg==1.0"]


def test_a_first_report_with_only_risks_is_not_retried(guarddog):
    guarddog.answer("pkg", "1.0", {"issues": 0, "errors": {"a": "boom"}, "risks": []})
    gc.scan_package("pkg", "1.0", "2.9.0")
    assert guarddog.scans() == ["pkg==1.0"]


def test_get_guarddog_version(guarddog):
    guarddog.version("2.9.0\nextra line")
    assert gc.get_guarddog_version() == "2.9.0"


def test_a_version_check_that_does_not_return_is_killed(guarddog):
    guarddog.version("2.9.0", sleep=3)
    with pytest.raises(subprocess.TimeoutExpired):
        gc.get_guarddog_version(timeout=0.3)


# --- the whole sweep ----------------------------------------------------------

@pytest.fixture
def requirements(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def write(*pins: str):
        path = tmp_path / "req.txt"
        path.write_text("".join(f"{pin}\n" for pin in pins))
        return path
    return write


def run(path, *flags):
    return gc.main(["guarddog-cached", *flags, str(path)])


def write_accepted(cache_dir, content: bytes) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / "accepted.json").write_bytes(content)


def waive(cache_dir, waivers: dict[str, list[str]]) -> None:
    write_accepted(cache_dir, json.dumps(
        {"schema": 1, "accepted": {pin: {"rules": rules} for pin, rules in waivers.items()}}
    ).encode())


def test_a_clean_sweep_passes_and_the_second_run_scans_nothing(guarddog, requirements, capsys):
    guarddog.answer("a", "1.0", clean_report("a"))
    guarddog.answer("b", "2.0", clean_report("b"))
    path = requirements("a==1.0", "b==2.0")
    assert run(path) == 0
    assert run(path) == 0
    assert guarddog.scans() == ["a==1.0", "b==2.0"]
    assert "[cached] a==1.0" in capsys.readouterr().out


def test_a_blocking_finding_fails_and_points_at_the_report(guarddog, requirements, capsys):
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    assert run(requirements("bad==1.0")) == 1
    out = capsys.readouterr().out
    assert "BLOCKED    bad==1.0  (threat-network-exfiltration)" in out
    assert f"matched code: {gc.report_path('bad', '1.0', '2.9.0')}" in out
    # A complete scan is cached even when it blocks: the verdict is recomputed
    # on every read, so a waiver can clear it without a re-scan.
    assert "bad==1.0@2.9.0" in gc.load_cache()["entries"]


# The same rule can fire twice at two severities: GuardDog lowers a risk whose
# two halves are in different files.
@pytest.mark.parametrize("rules", [("a", "b"), ("same", "same")])
@pytest.mark.parametrize("severities", [("low", "high"), ("high", "low"), ("low", "critical")])
def test_one_blocking_risk_among_others_fails_when_scanned_and_when_cached(
        guarddog, requirements, capsys, severities, rules):
    guarddog.answer("mixed", "1.0", clean_report(
        "mixed", risks=[risk(s, rule=r) for s, r in zip(severities, rules)]))
    path = requirements("mixed==1.0")
    for source in ("[scanning]", "[cached]"):
        assert run(path) == 1
        out = capsys.readouterr().out
        assert f"{source} mixed==1.0" in out
        for severity, rule in zip(severities, rules):
            assert f" {rule} [{severity}]" in out


@pytest.mark.parametrize("waived, left", [
    ([], "a, b"), (["a"], "b"), (["b"], "a"), (["a", "b"], None)])
def test_every_rule_that_did_not_run_has_to_be_waived(
        guarddog, requirements, isolated_cache, capsys, waived, left):
    guarddog.answer("pkg", "1.0.1", clean_report("pkg", errors={"a": "boom", "b": "bang"}))
    waive(isolated_cache, {"pkg==1.0.1": waived})
    assert run(requirements("pkg==1.0.1")) == (1 if left else 0)
    out = capsys.readouterr().out
    if left:
        assert f"INCOMPLETE pkg==1.0.1  ({left})" in out
    assert ("a: boom" in out, "b: bang" in out) == ("a" not in waived, "b" not in waived)


def test_a_waived_error_does_not_hide_a_blocking_risk(
        guarddog, requirements, isolated_cache, capsys):
    guarddog.answer("bad", "1.0.1", clean_report(
        "bad", errors={"repository_integrity_mismatch": "no repo"}, risks=[risk("high")]))
    waive(isolated_cache, {"bad==1.0.1": ["repository_integrity_mismatch"]})
    assert run(requirements("bad==1.0.1")) == 1
    assert "BLOCKED    bad==1.0.1  (threat-network-exfiltration)" in capsys.readouterr().out


def test_a_waiver_covers_its_own_package_and_no_other(
        guarddog, requirements, isolated_cache, capsys):
    for name in ("a", "b", "c"):
        guarddog.answer(name, "1.0", clean_report(name, risks=[risk("high")]))
    waive(isolated_cache, {"a==1.0": ["threat-network-exfiltration"],
                           "c==1.0": ["threat-network-exfiltration"]})
    path = requirements("a==1.0", "b==1.0", "c==1.0")
    for source in ("[scanning]", "[cached]"):
        assert run(path) == 1
        out = capsys.readouterr().out
        assert f"{source} b==1.0" in out
        assert "clean 2 · advisory findings 0 · BLOCKED 1 · INCOMPLETE 0" in out
        assert "BLOCKED    b==1.0" in out.split("Not passed:")[1]


def test_the_summary_counts_every_package_once(guarddog, requirements, capsys):
    guarddog.answer("ok", "1.0", clean_report("ok"))
    guarddog.answer("noisy", "1.0", clean_report("noisy", risks=[risk("low")]))
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    run(requirements("ok==1.0"))
    capsys.readouterr()
    assert run(requirements("ok==1.0", "gone==1.2.3", "bad==1.0", "noisy==1.0")) == 1
    out = capsys.readouterr().out
    assert "Summary: 1 cached, 3 scanned." in out
    assert "clean 1 · advisory findings 1 · BLOCKED 1 · INCOMPLETE 1" in out


def test_every_failing_package_is_listed(guarddog, requirements, capsys):
    for name in ("bad", "worse"):
        guarddog.answer(name, "1.0", clean_report(name, risks=[risk("high")]))
    assert run(requirements("bad==1.0", "worse==1.0", "gone==1.2.3")) == 1
    listed = capsys.readouterr().out.split("Not passed:")[1]
    assert "BLOCKED    bad==1.0" in listed
    assert "BLOCKED    worse==1.0" in listed
    assert "INCOMPLETE gone==1.2.3" in listed


def test_each_failing_package_has_a_heading_that_says_how_it_failed(
        guarddog, requirements, capsys):
    for name in ("bad", "worse"):
        guarddog.answer(name, "1.0", clean_report(
            name, risks=[risk("high", rule="threat-b"), risk("high", rule="threat-a")]))
    run(requirements("bad==1.0", "gone==1.2.3", "worse==1.0", "gone-too==1.0"))
    lines = capsys.readouterr().out.splitlines()
    for label in ("bad==1.0", "worse==1.0"):
        assert f"  ✗ BLOCKED — {label} matched threat-a, threat-b" in lines
    for label in ("gone==1.2.3", "gone-too==1.0"):
        assert f"  ⚠ INCOMPLETE — {label} was not fully checked:" in lines


#: The first ten of twelve skipped packages, as the end of a sweep names them.
TEN_NAMED = [f"  p{n:02}==1.0" for n in range(10)]


@pytest.mark.parametrize("skipped, named", [
    (2, TEN_NAMED[:2]), (10, TEN_NAMED),
    (11, [*TEN_NAMED, "  … and 1 more"]), (12, [*TEN_NAMED, "  … and 2 more"])])
def test_the_packages_never_scanned_are_named(guarddog, requirements, capsys, skipped, named):
    """Ten by name, and how many are left over. A cached package is not one of them."""
    guarddog.answer("done", "1.0", clean_report("done"))
    run(requirements("done==1.0"))
    path = requirements("done==1.0", *(f"p{n:02}==1.0" for n in range(skipped)))
    capsys.readouterr()
    assert run(path, "--time-budget", "0") == gc.EXIT_UNFINISHED
    listed = capsys.readouterr().out.split(f"{skipped} package(s) never scanned:\n")[1]
    assert listed.split("\n\n")[0].splitlines() == named


def at(hour: int) -> str:
    """The time the `clock` gives on its reading number `hour`, as it is written."""
    return f"2026-12-18T{hour:02}:00:00+00:00"


@pytest.fixture
def clock(monkeypatch):
    """A clock that gives an hour more at each reading, from `at(0)`.

    With the real one, two scans in a test often fall in the same second and
    look like one.
    """
    ticks = count()

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 12, 18, tzinfo=timezone.utc) + timedelta(hours=next(ticks))
    monkeypatch.setattr(gc, "datetime", Clock)


def test_every_failing_package_is_pointed_at_its_own_report(
        guarddog, requirements, isolated_cache, capsys, clock):
    """Every one that has a report, however it failed: blocked by this run's scan
    or by a cached one, or not fully checked while an earlier report is still
    there, which is said to be another scan's. One with no report is given no
    path."""
    for name in ("bad", "cached", "bare", "lost"):
        guarddog.answer(name, "1.0", clean_report(name, risks=[risk("high")]))
    # `lost` keeps its report and loses its cache entry, then fails to scan.
    run(requirements("lost==1.0"))
    (isolated_cache / "cache.json").unlink()
    guarddog.answer("lost", "1.0", clean_report("lost", errors={"a": "boom"}))
    # `bare` is cached with no report, as entries from before reports were kept.
    run(requirements("cached==1.0", "bare==1.0"))
    gc.report_path("bare", "1.0", "2.9.0").unlink()
    capsys.readouterr()

    assert run(requirements(
        "bad==1.0", "cached==1.0", "lost==1.0", "bare==1.0", "gone==1.2.3")) == 1
    listed = capsys.readouterr().out.split("Not passed:\n")[1].split("\n\n")[0]

    def pointer(name):
        return f"matched code: {gc.report_path(name, '1.0', '2.9.0')}"
    assert [line.strip() for line in listed.splitlines()] == [
        "BLOCKED    bad==1.0  (threat-network-exfiltration)", pointer("bad"),
        "BLOCKED    cached==1.0  (threat-network-exfiltration)", pointer("cached"),
        "INCOMPLETE lost==1.0  (a)",
        f"matched code (from another scan, {at(0)}): {gc.report_path('lost', '1.0', '2.9.0')}",
        "BLOCKED    bare==1.0  (threat-network-exfiltration)",
        "INCOMPLETE gone==1.2.3  (fetch)"]


def test_an_incomplete_package_is_not_pointed_at_a_report_it_does_not_have(
        guarddog, requirements, capsys):
    assert run(requirements("gone==1.2.3")) == 1
    out = capsys.readouterr().out
    assert "INCOMPLETE gone==1.2.3" in out
    assert "matched code:" not in out


# --- which scan the report it is pointed at is from ----------------------------

#: A report's or an entry's `scanned_at`, when there is none at all.
MISSING = object()
#: The time of the entry's scan in the tests below, and of one that is another.
MINE = "2026-12-18T00:00:00+00:00"
OTHER = "2026-12-17T08:30:00+00:00"
#: What a `scanned_at` can be that is not a time with a UTC offset.
NOT_TIMES = [MISSING, None, 1766016000, [MINE], "yesterday", "",
             "2026-12-18T00:00:00", "2026-12-18"]
UNKNOWN = " (from an unknown scan)"


def another(time: str) -> str:
    return f" (from another scan, {time})"


def report_of(name: str) -> Path:
    return gc.report_path(name, "1.0", "2.9.0")


def listed(out: str) -> list[str]:
    """The lines under "Not passed"."""
    return [line.strip() for line in out.split("Not passed:\n")[1].split("\n\n")[0].splitlines()]


def pointer(name: str, said: str = "") -> str:
    return f"matched code{said}: {report_of(name)}"


def blocked(name: str) -> str:
    return f"BLOCKED    {name}==1.0  (threat-network-exfiltration)"


def with_time(holder: dict, time: object) -> dict:
    kept = {k: v for k, v in holder.items() if k != "scanned_at"}
    return kept if time is MISSING else {**kept, "scanned_at": time}


def set_report_time(name: str, time: object) -> None:
    """As in a report brought in from outside: what it says of when it was scanned."""
    report = json.loads(report_of(name).read_text())
    report[gc.REPORT_PROVENANCE_KEY] = with_time(report[gc.REPORT_PROVENANCE_KEY], time)
    report_of(name).write_text(json.dumps(report))


def sweep_of_times(guarddog, requirements, isolated_cache, capsys,
                   entry: object = MINE, report: object = MINE) -> str:
    """The output of a sweep of a cached, blocked `bad==1.0` whose entry and
    report say they were scanned at these times."""
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    path = requirements("bad==1.0")
    run(path)
    cache = isolated_cache / "cache.json"
    stored = json.loads(cache.read_text())
    stored["entries"]["bad==1.0@2.9.0"] = with_time(stored["entries"]["bad==1.0@2.9.0"], entry)
    cache.write_text(json.dumps(stored))
    set_report_time("bad", report)
    capsys.readouterr()
    assert run(path) == 1
    out = capsys.readouterr().out
    assert "[cached] bad==1.0" in out
    return out


@pytest.mark.parametrize("entry, report, said", [
    (MINE, MINE, ""),
    # One instant, written with another offset.
    (MINE, "2026-12-18T01:00:00+01:00", ""),
    (MINE, OTHER, another(OTHER)),
    # Newer than the entry: two projects can scan one package at once.
    (MINE, "2026-12-19T08:30:00+00:00", another("2026-12-19T08:30:00+00:00")),
    (MISSING, OTHER, another(OTHER)),
    ("yesterday", OTHER, another(OTHER)),
    (MINE, MISSING, UNKNOWN),
    # Two missing times are not one time.
    (MISSING, MISSING, UNKNOWN),
    ("yesterday", "yesterday", UNKNOWN),
])
def test_the_line_says_which_scan_the_report_is_from(
        guarddog, requirements, isolated_cache, capsys, clock, entry, report, said):
    out = sweep_of_times(guarddog, requirements, isolated_cache, capsys, entry, report)
    assert listed(out) == [blocked("bad"), pointer("bad", said)]


@pytest.mark.parametrize("time", NOT_TIMES, ids=repr)
def test_a_report_whose_time_is_not_one_is_from_an_unknown_scan(
        guarddog, requirements, isolated_cache, capsys, clock, time):
    out = sweep_of_times(guarddog, requirements, isolated_cache, capsys, report=time)
    assert listed(out) == [blocked("bad"), pointer("bad", UNKNOWN)]


@pytest.mark.parametrize("time", NOT_TIMES, ids=repr)
def test_an_entry_whose_time_is_not_one_matches_no_report(
        guarddog, requirements, isolated_cache, capsys, clock, time):
    out = sweep_of_times(guarddog, requirements, isolated_cache, capsys, entry=time)
    assert listed(out) == [blocked("bad"), pointer("bad", another(MINE))]


@pytest.mark.parametrize("separator", ["\x1b", "\n"], ids=["esc", "newline"])
def test_the_reports_time_is_printed_as_read_and_never_as_stored(
        guarddog, requirements, isolated_cache, capsys, clock, separator):
    """Any one character may stand between the date and the time of a string that parses."""
    stored = OTHER.replace("T", separator)
    assert datetime.fromisoformat(stored) == datetime.fromisoformat(OTHER)
    out = sweep_of_times(guarddog, requirements, isolated_cache, capsys, report=stored)
    assert stored not in out and "\x1b" not in out
    assert listed(out) == [blocked("bad"), pointer("bad", another(OTHER))]


@pytest.mark.parametrize("provenance", [MISSING, None, "text", 3, [], ["scanned_at"]], ids=repr)
def test_a_report_with_no_provenance_to_read_is_from_an_unknown_scan(
        guarddog, requirements, capsys, provenance):
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    path = requirements("bad==1.0")
    run(path)
    report = without(gc.REPORT_PROVENANCE_KEY, json.loads(report_of("bad").read_text()))
    if provenance is not MISSING:
        report[gc.REPORT_PROVENANCE_KEY] = provenance
    report_of("bad").write_text(json.dumps(report))
    capsys.readouterr()
    assert run(path) == 1
    assert listed(capsys.readouterr().out) == [blocked("bad"), pointer("bad", UNKNOWN)]


#: Provenance that would be read, so that the rest of the file is what cannot be.
PROVENANCE = f'"{gc.REPORT_PROVENANCE_KEY}": {{"scanned_at": "{MINE}"}}'.encode()
UNREADABLE_REPORTS = {
    "not-json": b"{",
    "not-utf-8": b"{" + PROVENANCE + b', "n": "\xff"}',
    "a-number-too-long": b"{" + PROVENANCE + b', "n": ' + b"1" * 5000 + b"}",
    "nested-too-deeply": b"{" + PROVENANCE + b', "n": ' + b"[" * 100000 + b"]" * 100000 + b"}",
    "a-list": b"[]",
    "a-number": b"3",
    "a-string": b'"text"',
    "null": b"null",
    # In its place, so that reading it is an OSError.
    "a-directory": None,
}


@pytest.mark.parametrize("content", UNREADABLE_REPORTS.values(), ids=UNREADABLE_REPORTS)
def test_a_report_that_cannot_be_read_does_not_end_the_sweep(
        guarddog, requirements, capsys, content):
    for name in ("bad", "worse"):
        guarddog.answer(name, "1.0", clean_report(name, risks=[risk("high")]))
    path = requirements("bad==1.0", "worse==1.0", "gone==1.2.3")
    readable = run(path)
    report_of("bad").unlink()
    if content is None:
        report_of("bad").mkdir()
    else:
        report_of("bad").write_bytes(content)
    capsys.readouterr()

    assert run(path) == readable == 1
    assert listed(capsys.readouterr().out) == [
        blocked("bad"), pointer("bad", UNKNOWN), blocked("worse"), pointer("worse"),
        "INCOMPLETE gone==1.2.3  (fetch)"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root searches any directory")
def test_a_reports_directory_that_cannot_be_searched_does_not_end_the_sweep(
        guarddog, requirements, capsys):
    """Whether there is a report cannot be told, so no path is named."""
    for name in ("bad", "worse"):
        guarddog.answer(name, "1.0", clean_report(name, risks=[risk("high")]))
    path = requirements("bad==1.0", "worse==1.0")
    run(path)
    capsys.readouterr()
    gc.reports_dir().chmod(0)
    try:
        assert run(path) == 1
    finally:
        gc.reports_dir().chmod(0o755)
    assert listed(capsys.readouterr().out) == [blocked("bad"), blocked("worse")]


@pytest.mark.parametrize("report, said", [(MINE, another(MINE)), (MISSING, UNKNOWN)],
                         ids=["a-time", "no-time"])
@pytest.mark.parametrize("failure", [
    {"raw": "Traceback: boom\n"},
    {"report": clean_report("bad"), "sleep": 8},
], ids=["unreadable-output", "killed"])
def test_a_scan_that_left_no_time_matches_no_report(
        guarddog, requirements, isolated_cache, capsys, clock, failure, report, said):
    """An entry with no `scanned_at`, beside the report an earlier scan stored."""
    guarddog.answer("bad", "1.0", clean_report("bad"))
    path = requirements("bad==1.0")
    assert run(path) == 0
    set_report_time("bad", report)
    (isolated_cache / "cache.json").unlink()
    guarddog.answer("bad", "1.0", **failure)
    capsys.readouterr()
    assert run(path, "--scan-timeout", "2") == 1
    assert listed(capsys.readouterr().out) == [
        "INCOMPLETE bad==1.0  (guarddog-cached)", pointer("bad", said)]


def test_a_blocked_package_whose_new_report_cannot_be_stored_has_another_scans(
        guarddog, requirements, isolated_cache, capsys, monkeypatch, clock):
    """The report there is a clean scan's, with none of the risks that block."""
    guarddog.answer("bad", "1.0", clean_report("bad"))
    path = requirements("bad==1.0")
    assert run(path) == 0
    (isolated_cache / "cache.json").unlink()
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    replace = gc.os.replace

    def no_room_for_reports(source, target):
        if Path(target).parent == gc.reports_dir():
            raise OSError("no room")
        replace(source, target)
    monkeypatch.setattr(gc.os, "replace", no_room_for_reports)
    capsys.readouterr()

    for source in ("[scanning]", "[cached]"):
        assert run(path) == 1
        out = capsys.readouterr().out
        assert f"{source} bad==1.0" in out
        assert listed(out) == [blocked("bad"), pointer("bad", another(at(0)))]


def test_an_incomplete_git_source_with_its_own_report_is_not_said_to_have_another(
        server, guarddog, requirements, capsys, clock):
    """Content that is not fetched makes it INCOMPLETE, and the rest was scanned."""
    oid = "4" * 64
    commit = server.commit("pkg", {"big.bin": "version https://git-lfs.github.com/spec/v1\n"
                                              f"oid sha256:{oid}\nsize 5\n"})
    guarddog.answer_tree("pkg", commit, clean_report("pkg"))
    url = f"git+{server.url('pkg')}@{commit}"
    identity = f"pkg @ git+ssh://example.test/pkg.git@{commit}"
    path = requirements(f"pkg @ {url}")
    for source in ("[scanning]", "[cached]"):
        assert run(path) == 1
        out = capsys.readouterr().out
        assert f"{source} {identity}" in out
        assert listed(out) == [
            f"INCOMPLETE {identity}  (git-lfs)",
            f"matched code: {gc.report_path(identity, None, '2.9.0')}"]


def test_an_incomplete_package_is_shown_with_guarddogs_own_message(guarddog, requirements, capsys):
    run(requirements("gone==1.2.3"))
    assert "fetch: no release 1.2.3" in capsys.readouterr().out


def test_advisory_findings_are_shown_from_the_scan_and_from_the_cache(
        guarddog, requirements, capsys):
    guarddog.answer("noisy", "1.0", clean_report("noisy", risks=[risk("medium")]))
    path = requirements("noisy==1.0")
    for source in ("[scanning]", "[cached]"):
        assert run(path) == 0
        out = capsys.readouterr().out
        assert f"{source} noisy==1.0" in out
        assert "threat-network-exfiltration [medium]" in out


@pytest.mark.parametrize("risks", [[], [risk("medium")]])
def test_guarddogs_headline_score_is_shown_and_decides_nothing(
        guarddog, requirements, capsys, risks):
    # tqdm 4.67.1 really scores this, for naming api.telegram.org.
    guarddog.answer("tqdm", "4.67.1", clean_report(
        "tqdm", risks=risks, risk_score={"score": 7.2, "label": "high_risk"}))
    assert run(requirements("tqdm==4.67.1")) == 0
    assert "GuardDog score 7.2/10 (high_risk)" in capsys.readouterr().out


#: What `mitre_tactics` can hold that is not a list of strings, and how it is shown.
ODD_TACTICS = [
    (5, "5"), (0, "0"), (False, "False"), ([1], "[1]"), (["a", 1], "['a', 1]"),
    ("abc", "'abc'"), ({"a": "b"}, "{'a': 'b'}"),
    (True, "True"), (1.5, "1.5"), ([None], "[None]"),
]


@pytest.mark.parametrize("severity, code", [("high", 1), ("low", 0)])
@pytest.mark.parametrize("tactics, shown", ODD_TACTICS)
def test_odd_tactics_are_shown_and_decide_nothing_when_scanned_and_when_cached(
        guarddog, requirements, capsys, tactics, shown, severity, code):
    odd = {**risk(severity), "mitre_tactics": tactics}
    guarddog.answer("odd", "1.0", clean_report("odd", risks=[odd]))
    guarddog.answer("next", "1.0", clean_report("next"))
    path = requirements("odd==1.0", "next==1.0")
    for source in ("[scanning]", "[cached]"):
        assert run(path) == code
        out = capsys.readouterr().out
        assert f"{source} odd==1.0" in out and f"{source} next==1.0" in out
        assert f" threat-network-exfiltration [{severity}] · {shown}\n" in out
        assert "INCOMPLETE 0" in out
    assert guarddog.scans() == ["odd==1.0", "next==1.0"]


@pytest.mark.parametrize("tactics, ending", [
    (["a", "b"], " · a, b"), ([], ""), (None, ""), ({}, ""), ("", ""),
    # Not characters a terminal can be sent: each half of a surrogate pair.
    (["a\ud800"], " · a\\ud800"), (["a\udfff"], " · a\\udfff"),
])
def test_tactics_are_listed_and_empty_ones_are_not(tactics, ending):
    entry = {"errors": {}, "risks": [{**risk("low"), "mitre_tactics": tactics}]}
    shown = gc.render("pkg==1.0", entry, *gc.verdict_for(entry, set()))
    assert f"  · threat-network-exfiltration [low]{ending}\n" in shown
    shown.encode()


@pytest.mark.parametrize("severity, code", [("high", 1), ("low", 0)])
@pytest.mark.parametrize("score, shown", [
    (["a", "b"], "['a', 'b']"), ("9/10", "'9/10'"), (7.2, "7.2"), (0, "0"),
    (True, "True"), (False, "False"),
    # An object that names no label says nothing in the usual form.
    ({"score": 9}, "{'score': 9}"), ({"label": ""}, "{'label': ''}"),
    ({"label": None}, "{'label': None}"), ({"label": 0}, "{'label': 0}"),
])
def test_an_odd_cached_score_is_shown_and_decides_nothing(
        guarddog, requirements, capsys, score, shown, severity, code):
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"odd==1.0@2.9.0": {
        "errors": {}, "risks": [risk(severity)], "risk_score": score}}})
    guarddog.answer("next", "1.0", clean_report("next"))
    assert run(requirements("odd==1.0", "next==1.0")) == code
    out = capsys.readouterr().out
    assert "[cached] odd==1.0" in out and "[scanning] next==1.0" in out
    assert f"  · GuardDog score {shown}\n" in out
    assert "INCOMPLETE 0" in out


@pytest.mark.parametrize("score", [
    {}, None, [], "", {"score": 0, "label": "no_risks_detected"}])
def test_a_score_that_says_nothing_is_not_shown(score):
    entry = {"errors": {}, "risks": [], "risk_score": score}
    assert gc.render("pkg==1.0", entry, *gc.verdict_for(entry, set())) == ""


def test_a_score_that_cannot_be_sent_to_a_terminal_is_escaped():
    entry = {"errors": {}, "risks": [], "risk_score": {"score": 1, "label": "\ud800"}}
    shown = gc.render("pkg==1.0", entry, *gc.verdict_for(entry, set()))
    assert shown == "  · GuardDog score 1/10 (\\ud800)"


def test_scanning_pypis_spelling_of_a_version_is_announced(guarddog, requirements, capsys):
    guarddog.answer("cuda-toolkit", "13.0.3", clean_report("cuda-toolkit"))
    assert run(requirements("cuda-toolkit==13.0.3.0")) == 0
    assert "PyPI has this release as 13.0.3; scanned that" in capsys.readouterr().out


def test_a_respelled_version_is_cached_under_the_locks_spelling(guarddog, requirements):
    guarddog.answer("cuda-toolkit", "13.0.3", clean_report("cuda-toolkit"))
    run(requirements("cuda-toolkit==13.0.3.0"))
    assert list(gc.load_cache()["entries"]) == ["cuda-toolkit==13.0.3.0@2.9.0"]


@pytest.mark.parametrize("waived_version, status", [("13.0.3.0", 0), ("13.0.3", 1)])
def test_a_waiver_applies_only_to_the_locks_spelling(
        guarddog, requirements, isolated_cache, waived_version, status):
    """A reviewer waives the version they can see in `uv.lock`."""
    guarddog.answer("cuda-toolkit", "13.0.3", clean_report("cuda-toolkit", risks=[risk("high")]))
    isolated_cache.mkdir(parents=True)
    (isolated_cache / "accepted.json").write_text(json.dumps({"schema": 1, "accepted": {
        f"cuda-toolkit=={waived_version}": {"rules": ["threat-network-exfiltration"]}}}))
    assert run(requirements("cuda-toolkit==13.0.3.0")) == status


def test_a_report_that_cannot_be_stored_does_not_fail_the_scan(
        guarddog, requirements, isolated_cache, capsys):
    guarddog.answer("a", "1.0", clean_report("a"))
    isolated_cache.mkdir(parents=True)
    (isolated_cache / "reports").write_text("a file where the directory should be")
    assert run(requirements("a==1.0")) == 0
    assert "could not store the raw report" in capsys.readouterr().err
    assert list(gc.load_cache()["entries"]) == ["a==1.0@2.9.0"]


@pytest.mark.parametrize("exit", FAILURES)
def test_a_failing_version_check_stops_the_sweep(guarddog, requirements, exit):
    guarddog.version("2.9.0", exit=exit)
    with pytest.raises(subprocess.CalledProcessError):
        run(requirements("a==1.0"))
    assert guarddog.scans() == []


def test_a_waiver_clears_a_cached_block_without_rescanning(guarddog, requirements, isolated_cache):
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    path = requirements("bad==1.0")
    assert run(path) == 1
    (isolated_cache / "accepted.json").write_text(json.dumps(
        {"schema": 1, "accepted": {"bad==1.0": {"rules": ["threat-network-exfiltration"]}}}))
    assert run(path) == 0
    assert guarddog.scans() == ["bad==1.0"]


def test_a_withdrawn_waiver_blocks_again_without_rescanning(
        guarddog, requirements, isolated_cache):
    """The cache holds what was found, not what was waived when it was found."""
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    waive(isolated_cache, {"bad==1.0": ["threat-network-exfiltration"]})
    path = requirements("bad==1.0")
    assert run(path) == 0
    (isolated_cache / "accepted.json").unlink()
    assert run(path) == 1
    assert guarddog.scans() == ["bad==1.0"]


#: A waiver that clears `bad==1.0`, wherever the rest of the file lets it.
WAIVER = {"bad==1.0": {"rules": ["threat-network-exfiltration"]}}


@pytest.mark.parametrize("schema", [
    {"schema": 99}, {"schema": 0}, {"schema": "1"}, {"schema": None}, {}])
def test_a_waiver_under_another_schema_or_none_clears_nothing(
        guarddog, requirements, isolated_cache, capsys, schema):
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    write_accepted(isolated_cache, json.dumps({**schema, "accepted": WAIVER}).encode())
    assert run(requirements("bad==1.0")) == 1
    assert "BLOCKED    bad==1.0" in capsys.readouterr().out


def said_of_waivers(out: str) -> list[str]:
    return [line for line in out.splitlines() if "Waivers are not applied" in line]


#: A waiver file that cannot be used, and what the run says is wrong with it.
UNUSABLE = {
    "another schema": (b'{"schema": 99, "accepted": {}}', 'its "schema" is 99, and 1 is expected'),
    "schema as text": (b'{"schema": "1", "accepted": {}}',
                       'its "schema" is "1", and 1 is expected'),
    "null schema": (b'{"schema": null, "accepted": {}}',
                    'its "schema" is null, and 1 is expected'),
    "no schema": (b'{"accepted": {}}', 'it has no "schema", and 1 is expected'),
    "another schema and shape": (b'{"schema": 99, "accepted": []}',
                                 'its "schema" is 99, and 1 is expected'),
    "not JSON": (b"nope", "it is not JSON (Expecting value: line 1 column 1"),
    "empty": (b"", "it is not JSON (Expecting value: line 1 column 1"),
    "not an object": (b"[]", "it is not a JSON object"),
    "accepted a list": (b'{"schema": 1, "accepted": []}', 'it has no "accepted" object'),
    "no accepted": (b'{"schema": 1}', 'it has no "accepted" object'),
    "not UTF-8": (b'{"schema": 1, "accepted": {"a==1.0": {"note": "\xff"}}}',
                  "it is not UTF-8 text"),
    "nested too deeply": (b"[" * 100_000, "it is nested too deeply to read"),
}


@pytest.mark.parametrize("content, reason", UNUSABLE.values(), ids=UNUSABLE)
def test_an_ignored_waiver_file_is_named_once_with_the_reason(
        guarddog, requirements, isolated_cache, capsys, content, reason):
    """Also when every package is clean, and the exit stays 0."""
    guarddog.answer("a", "1.0", clean_report("a"))
    guarddog.answer("b", "2.0", clean_report("b"))
    write_accepted(isolated_cache, content)
    assert run(requirements("a==1.0", "b==2.0")) == 0
    [said] = said_of_waivers(capsys.readouterr().out)
    assert f"{isolated_cache / 'accepted.json'} is ignored: {reason}" in said
    assert (isolated_cache / "accepted.json").read_bytes() == content


def test_the_waiver_file_is_read_as_utf8_under_any_locale(
        guarddog, requirements, isolated_cache):
    """A note need not be ASCII, and `read_text()` defaults to the locale's encoding."""
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    noted = {pin: {**record, "note": "read — harmless"} for pin, record in WAIVER.items()}
    write_accepted(isolated_cache, json.dumps(
        {"schema": 1, "accepted": noted}, ensure_ascii=False).encode())
    ascii_locale = {"LC_ALL": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0",
                    # What the sweep prints is not ASCII either.
                    "PYTHONIOENCODING": "utf-8"}
    proc = subprocess.run([sys.executable, "-m", "supply_chain_guards.guarddog_cached",
                           str(requirements("bad==1.0"))], capture_output=True,
                          encoding="utf-8", env={**os.environ, **ascii_locale})
    assert proc.returncode == 0, proc.stdout + proc.stderr


def directory_in_its_place(path):
    path.mkdir()


def dangling_link(path):
    path.symlink_to(path.parent / "gone.json")


@pytest.mark.parametrize("make, reason", [
    (directory_in_its_place, "it cannot be read (Is a directory)"),
    (dangling_link, "it is a link to a file that is not there"),
])
def test_a_waiver_file_that_cannot_be_opened_is_named(
        guarddog, requirements, isolated_cache, capsys, make, reason):
    guarddog.answer("a", "1.0", clean_report("a"))
    isolated_cache.mkdir(parents=True)
    make(isolated_cache / "accepted.json")
    assert run(requirements("a==1.0")) == 0
    [said] = said_of_waivers(capsys.readouterr().out)
    assert f"{isolated_cache / 'accepted.json'} is ignored: {reason}" in said


def test_an_ignored_waiver_file_is_not_offered_for_a_new_waiver(
        guarddog, requirements, isolated_cache, capsys):
    """Adding to it would change nothing, and invites editing its `schema` unread."""
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    write_accepted(isolated_cache, json.dumps({"schema": 99, "accepted": WAIVER}).encode())
    assert run(requirements("bad==1.0")) == 1
    out = capsys.readouterr().out
    assert len(said_of_waivers(out)) == 1
    assert "adding it to" not in out
    assert "Read the matched code before accepting one" in out


def test_with_no_waiver_file_nothing_is_said_of_one_and_it_is_named_for_a_waiver(
        guarddog, requirements, isolated_cache, capsys):
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    assert run(requirements("bad==1.0")) == 1
    out = capsys.readouterr().out
    assert said_of_waivers(out) == []
    assert (f"Accept a reviewed finding by adding it to {isolated_cache / 'accepted.json'}"
            in out)


@pytest.mark.parametrize("pin, status", [("bad==1.0", 0), ("other==1.0", 1)])
def test_a_waiver_file_that_is_used_is_not_said_to_be_ignored(
        guarddog, requirements, isolated_cache, capsys, pin, status):
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    waive(isolated_cache, {pin: ["threat-network-exfiltration"]})
    assert run(requirements("bad==1.0")) == status
    out = capsys.readouterr().out
    assert said_of_waivers(out) == []
    assert ("adding it to" in out) == bool(status)


#: What a repository could commit to pass a package with a high-severity risk.
PLANTED = {
    "accepted.json": {"schema": 1, "accepted": {
        "bad==1.0": {"rules": ["threat-network-exfiltration"]}}},
    "cache.json": {"schema": gc.CACHE_SCHEMA, "entries": {
        "bad==1.0@2.9.0": {"errors": {}, "risks": []}}},
}


@pytest.mark.parametrize("planted", PLANTED)
@pytest.mark.parametrize("value", RELATIVE)
def test_a_relative_xdg_cache_home_reads_nothing_from_the_repository(
        guarddog, requirements, tmp_path, monkeypatch, capsys, value, planted):
    """The `requirements` fixture makes `tmp_path` the working directory: the repository."""
    monkeypatch.setenv("XDG_CACHE_HOME", value)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    theirs = tmp_path / value / "guarddog-cached" / planted
    theirs.parent.mkdir(parents=True)
    theirs.write_text(json.dumps(PLANTED[planted]))
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    assert run(requirements("bad==1.0")) == 1
    assert guarddog.scans() == ["bad==1.0"]
    assert "BLOCKED    bad==1.0" in capsys.readouterr().out


@pytest.mark.parametrize("planted", PLANTED)
def test_what_is_planted_would_pass_the_package_where_it_is_read(
        guarddog, requirements, isolated_cache, planted):
    """Without this a planted file could go stale, and the test above pass anyway."""
    isolated_cache.mkdir(parents=True)
    (isolated_cache / planted).write_text(json.dumps(PLANTED[planted]))
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    assert run(requirements("bad==1.0")) == 0


def test_an_incomplete_scan_fails_and_is_not_cached(guarddog, requirements):
    path = requirements("gone==1.2.3")
    assert run(path) == 1
    assert gc.load_cache()["entries"] == {}
    assert run(path) == 1
    assert guarddog.scans() == ["gone==1.2.3", "gone==1.2.3"]


@pytest.mark.parametrize("report", [
    *(clean_report("odd", risks=bad) for bad in BAD_RISKS),
    *(clean_report("odd", errors={"a": "boom"}, risks=bad) for bad in BAD_RISKS),
    *(without("results", clean_report("odd", errors={"a": "boom"}, risks=bad))
      for bad in BAD_RISKS),
    {"issues": 0, "errors": {"a": "boom"}, "results": {}},
])
def test_a_refused_report_fails_the_sweep_and_is_not_kept(
        guarddog, requirements, isolated_cache, capsys, report):
    """A waiver for GuardDog's own error does not clear the refusal."""
    guarddog.answer("odd", "1.0.1", report)
    waive(isolated_cache, {"odd==1.0.1": ["a"]})
    path = requirements("odd==1.0.1")
    for _ in range(2):
        assert run(path) == 1
        assert "INCOMPLETE odd==1.0.1  (guarddog-cached)" in capsys.readouterr().out
    assert guarddog.scans() == ["odd==1.0.1"] * 2
    assert gc.load_cache()["entries"] == {}
    assert not gc.reports_dir().exists()


HIGH = clean_report("odd", risks=[risk("high")])


@pytest.mark.parametrize("retry, failed, shown", [
    *(({"report": clean_report("odd", risks=bad)}, {"guarddog-cached"}, False)
      for bad in BAD_RISKS),
    ({"report": without("risks", HIGH)}, {"guarddog-cached"}, False),
    ({"report": without("errors", HIGH)}, {"guarddog-cached"}, True),
    ({"report": without("results", HIGH)}, {"guarddog-cached"}, True),
    ({"raw": "Traceback: boom\n"}, {"guarddog-cached"}, False),
    ({"report": HIGH, "sleep": 5}, {"guarddog-cached"}, False),
    ({"report": HIGH, "exit": 1}, {"guarddog-cached"}, True),
    ({"report": clean_report("odd", risks=["threat-x", risk("high")])},
     {"guarddog-cached"}, True),
    ({"report": clean_report("odd", errors={"a": "boom"}, risks=[risk("high")])}, {"a"}, True),
    ({"report": clean_report("odd", errors={"a": "boom"}, risks=["threat-x", risk("high")])},
     {"a", "guarddog-cached"}, True),
])
def test_waiving_the_first_attempts_error_does_not_clear_a_failed_retry(
        guarddog, requirements, isolated_cache, capsys, retry, failed, shown):
    """Nor does waiving every error clear a high risk that the retry showed."""
    guarddog.answer("odd", "1", **retry)
    path = requirements("odd==1.0")
    waive(isolated_cache, {"odd==1.0": ["fetch"]})
    assert run(path, *(("--scan-timeout", "2") if "sleep" in retry else ())) == 1
    out = capsys.readouterr().out
    assert f"INCOMPLETE odd==1.0  ({', '.join(sorted(failed))})" in out
    assert "retried as 1: " in out
    assert ("threat-network-exfiltration [high]" in out) is shown
    assert gc.load_cache()["entries"] == {}
    assert not gc.reports_dir().exists()
    if shown:
        waive(isolated_cache, {"odd==1.0": ["fetch", *failed]})
        assert run(path) == 1
        assert "BLOCKED    odd==1.0  (threat-network-exfiltration)" in capsys.readouterr().out


@pytest.mark.parametrize("bad", BAD_RISKS)
def test_a_refused_report_is_not_cleared_by_asking_again(guarddog, requirements, bad):
    """PyPI had the release, so its other spelling has nothing to add."""
    guarddog.answer("odd", "1.0", clean_report("odd", risks=bad))
    guarddog.answer("odd", "1", clean_report("odd"))
    assert run(requirements("odd==1.0")) == 1
    assert guarddog.scans() == ["odd==1.0"]


#: A high risk, alone and beside something in `risks` that is not one.
HIGH_RISKS = [[risk("high")], ["threat-x", risk("high")]]


def refused_for_errors(risks: list) -> list[dict]:
    report = clean_report("odd", risks=risks)
    return [without("errors", report),
            *({**report, "errors": bad} for bad in (None, [], ["a"]))]


def refused_for_results(risks: list) -> list[dict]:
    report = clean_report("odd", risks=risks)
    return [without("results", report),
            *({**report, "results": bad} for bad in (None, [], "a"))]


def assert_the_high_risk_survives_the_refusal(
        guarddog, requirements, isolated_cache, capsys, report, refusal):
    guarddog.answer("odd", "1.0.1", report)
    path = requirements("odd==1.0.1")
    assert run(path) == 1
    out = capsys.readouterr().out
    assert "INCOMPLETE odd==1.0.1  (guarddog-cached)" in out
    assert refusal in out
    assert "threat-network-exfiltration [high]" in out
    waive(isolated_cache, {"odd==1.0.1": ["guarddog-cached"]})
    assert run(path) == 1
    assert "BLOCKED    odd==1.0.1  (threat-network-exfiltration)" in capsys.readouterr().out
    assert gc.load_cache()["entries"] == {}
    assert not gc.reports_dir().exists()


@pytest.mark.parametrize("report", [
    report for risks in HIGH_RISKS for report in refused_for_errors(risks)])
def test_a_report_refused_for_its_errors_keeps_its_high_risk(
        guarddog, requirements, isolated_cache, capsys, report):
    assert_the_high_risk_survives_the_refusal(
        guarddog, requirements, isolated_cache, capsys, report,
        "'errors' is missing or not an object")


@pytest.mark.parametrize("report", [
    report for risks in HIGH_RISKS for report in refused_for_results(risks)])
def test_a_report_refused_for_its_results_keeps_its_high_risk(
        guarddog, requirements, isolated_cache, capsys, report):
    assert_the_high_risk_survives_the_refusal(
        guarddog, requirements, isolated_cache, capsys, report,
        "'results' is missing or not an object on a scan that reported no errors")


@pytest.mark.parametrize("report", [
    *refused_for_errors([risk("high")]), *refused_for_results([risk("high")])])
def test_a_report_refused_for_another_field_is_not_cleared_by_asking_again(
        guarddog, requirements, capsys, report):
    guarddog.answer("odd", "1.0", report)
    guarddog.answer("odd", "1", clean_report("odd"))
    assert run(requirements("odd==1.0")) == 1
    out = capsys.readouterr().out
    assert "INCOMPLETE odd==1.0  (guarddog-cached)" in out
    assert "threat-network-exfiltration [high]" in out
    assert guarddog.scans() == ["odd==1.0"]


#: Refused, and holding only one of the keys a scan fills in, with whatever in it.
REFUSED_WITH_ONE_KEY = [
    {"issues": 0, key: value, **errors}
    for key in ("results", "risks")
    for value in (None, [], {}, "a")
    for errors in ({}, {"errors": {}})
]


@pytest.mark.parametrize("report", REFUSED_WITH_ONE_KEY)
def test_either_key_of_a_scan_stops_the_retry_whatever_it_holds(guarddog, requirements, report):
    guarddog.answer("odd", "1.0", report)
    guarddog.answer("odd", "1", clean_report("odd"))
    assert run(requirements("odd==1.0")) == 1
    assert guarddog.scans() == ["odd==1.0"]


#: Refused, with neither `results` nor `risks`: `errors` does not say why they are absent.
REFUSED_WITH_NEITHER = [
    {"issues": 0}, *({"issues": 0, "errors": bad} for bad in ({}, None, [], ["a"], "a"))]


@pytest.mark.parametrize("report", REFUSED_WITH_NEITHER)
def test_a_refused_report_with_neither_key_is_asked_for_again(guarddog, requirements, report):
    guarddog.answer("odd", "1.0", report)
    guarddog.answer("odd", "1", clean_report("odd"))
    assert run(requirements("odd==1.0")) == 0
    assert guarddog.scans() == ["odd==1.0", "odd==1"]


@pytest.mark.parametrize("report", REFUSED_WITH_NEITHER)
def test_a_refused_retry_with_neither_key_is_not_taken_for_a_failed_download(
        guarddog, requirements, isolated_cache, capsys, report):
    guarddog.answer("odd", "1", report)
    waive(isolated_cache, {"odd==1.0": ["fetch"]})
    assert run(requirements("odd==1.0")) == 1
    out = capsys.readouterr().out
    assert "INCOMPLETE odd==1.0  (guarddog-cached)" in out
    assert "guarddog-cached: retried as 1: unrecognised report shape" in out
    assert gc.load_cache()["entries"] == {}


#: A first attempt that failed without saying anything about the spelling: its
#: report has a key that a scan fills in, or there is no report.
NOT_ABOUT_THE_SPELLING = [
    *(({"report": clean_report("odd", errors={"a": "boom"}, risks=risks)}, "a", high)
      for risks, high in (([risk("high")], True), ([risk("low")], False), ([], False))),
    *(({"report": clean_report("odd", risks=risks), "exit": exit}, "guarddog-cached", bool(risks))
      for exit in (1, -9) for risks in ([risk("high")], [])),
    ({"report": clean_report("odd"), "sleep": 5}, "guarddog-cached", False),
    ({"raw": "Traceback: boom\n"}, "guarddog-cached", False),
    ({"raw": "[1, 2]"}, "guarddog-cached", False),
]


@pytest.mark.parametrize("first, rule, high", NOT_ABOUT_THE_SPELLING)
def test_a_first_attempt_that_says_nothing_of_the_spelling_is_not_retried(
        guarddog, requirements, isolated_cache, capsys, first, rule, high):
    """So a clean answer for the other spelling cannot clear it."""
    guarddog.answer("odd", "1.0", **first)
    guarddog.answer("odd", "1", clean_report("odd"))
    path = requirements("odd==1.0")
    flags = ("--scan-timeout", "2") if "sleep" in first else ()
    assert run(path, *flags) == 1
    out = capsys.readouterr().out
    assert f"INCOMPLETE odd==1.0  ({rule})" in out
    assert ("threat-network-exfiltration [high]" in out) is high
    assert guarddog.scans() == ["odd==1.0"]
    assert gc.load_cache()["entries"] == {}
    assert not gc.reports_dir().exists()
    if high:
        waive(isolated_cache, {"odd==1.0": [rule]})
        assert run(path) == 1
        assert "BLOCKED    odd==1.0  (threat-network-exfiltration)" in capsys.readouterr().out


def neither_key(message: object, *, rule: str = "download-package") -> dict:
    """The report of a release GuardDog could not get."""
    return {"issues": 0, "errors": {rule: message}}


@pytest.mark.parametrize("exit", [-9, 1])
def test_a_retry_that_could_not_get_the_release_either_keeps_its_message_and_exit_code(
        guarddog, requirements, isolated_cache, capsys, exit):
    """Waiving the download does not clear how the retry exited."""
    guarddog.answer("p", "1.0", neither_key("no such version"))
    guarddog.answer("p", "1", neither_key("tar corrupt"), exit=exit)
    path = requirements("p==1.0")
    assert run(path) == 1
    out = capsys.readouterr().out
    assert "download-package: no such version; retried as 1: tar corrupt\n" in out
    assert f"guarddog-cached: retried as 1: guarddog exited {exit}\n" in out
    waive(isolated_cache, {"p==1.0": ["download-package"]})
    assert run(path) == 1
    assert "INCOMPLETE p==1.0  (guarddog-cached)" in capsys.readouterr().out
    assert gc.load_cache()["entries"] == {}


def test_a_waiver_for_the_download_covers_a_retry_that_fails_the_same_way(
        guarddog, requirements, isolated_cache):
    """The two failures have one name, whatever their messages say."""
    guarddog.answer("p", "1.0", neither_key("no such version"))
    guarddog.answer("p", "1", neither_key("tar corrupt"))
    waive(isolated_cache, {"p==1.0": ["download-package"]})
    assert run(requirements("p==1.0")) == 0


@pytest.mark.parametrize("first, second, shown", [
    ("404 from PyPI", "404 from PyPI", "404 from PyPI"),
    # Equal once the lock's spelling is read as the retry's, everywhere in it.
    ("no p 1.0 at /p/1.0/json", "no p 1 at /p/1/json", "no p 1.0 at /p/1.0/json"),
    # Any other difference, and a difference the other way round, shows both.
    ("no p 1.0", "no p 2", "no p 1.0; retried as 1: no p 2"),
    ("no p 1", "no p 1.0", "no p 1; retried as 1: no p 1.0"),
    ("no p 1.0", "no p 1.0.", "no p 1.0; retried as 1: no p 1.0."),
    # Exactly: neither message may be a part of the other, at either end.
    ("gone: killed", "gone", "gone: killed; retried as 1: gone"),
    ("gone", "gone.", "gone; retried as 1: gone."),
    ("tar: gone", "gone", "tar: gone; retried as 1: gone"),
    ("gone", "tar: gone", "gone; retried as 1: tar: gone"),
    # Nor is case or spacing set aside.
    ("Gone", "gone", "Gone; retried as 1: gone"),
    (" gone", "gone", " gone; retried as 1: gone"),
    ("gone ", "gone", "gone ; retried as 1: gone"),
    ("not found", "not  found", "not found; retried as 1: not  found"),
    # Nor is any part of a long message or of one with several lines.
    ("gone\nin a", "gone\nin b", "gone\nin a; retried as 1: gone\nin b"),
    ("a\ngone", "b\ngone", "a\ngone; retried as 1: b\ngone"),
    ("x" * 1000 + "a" + "x" * 1000, "x" * 1000 + "b" + "x" * 1000,
     "x" * 1000 + "a" + "x" * 1000 + "; retried as 1: " + "x" * 1000 + "b" + "x" * 1000),
    # Not strings.
    (503, 503, "503"),
    (503, 504, "503; retried as 1: 504"),
    (503, "503", "503; retried as 1: 503"),
    (None, "gone", "None; retried as 1: gone"),
    (["1.0"], ["1"], "['1.0']; retried as 1: ['1']"),
    ({"v": "1.0"}, "gone", "{'v': '1.0'}; retried as 1: gone"),
    ("gone 1.0", None, "gone 1.0; retried as 1: None"),
])
def test_two_messages_are_shown_once_only_when_they_differ_in_the_spelling_alone(
        guarddog, requirements, capsys, first, second, shown):
    guarddog.answer("p", "1.0", neither_key(first))
    guarddog.answer("p", "1", neither_key(second))
    assert run(requirements("p==1.0")) == 1
    assert f"      download-package: {shown}\n" in capsys.readouterr().out


@pytest.mark.parametrize("first, second, shown", [
    (1, 1, "guarddog exited 1"),
    (1, -9, "guarddog exited 1; retried as 1: guarddog exited -9"),
])
def test_a_nonzero_exit_of_both_attempts_is_shown_once_only_when_it_is_the_same(
        guarddog, requirements, capsys, first, second, shown):
    guarddog.answer("p", "1.0", neither_key("gone"), exit=first)
    guarddog.answer("p", "1", neither_key("gone"), exit=second)
    assert run(requirements("p==1.0")) == 1
    assert f"      guarddog-cached: {shown}\n" in capsys.readouterr().out


def test_an_empty_risk_of_a_failed_retry_blocks(guarddog, requirements, isolated_cache, capsys):
    """Waiving both attempts' errors does not clear it."""
    guarddog.answer("p", "1.0", neither_key("gone"))
    guarddog.answer("p", "1", clean_report("p", errors={"rule-a": "boom"}, risks=[{}]))
    waive(isolated_cache, {"p==1.0": ["download-package", "rule-a"]})
    assert run(requirements("p==1.0")) == 1
    assert "BLOCKED    p==1.0  (unnamed-risk)" in capsys.readouterr().out


def test_an_empty_risk_blocks(guarddog, requirements, capsys):
    """An object with nothing in it is a risk of no known severity."""
    guarddog.answer("odd", "1.0", clean_report("odd", risks=[{}]))
    assert run(requirements("odd==1.0")) == 1
    assert "BLOCKED    odd==1.0  (unnamed-risk)" in capsys.readouterr().out


@pytest.mark.parametrize("entry", [None, *DAMAGED])
def test_a_damaged_cached_entry_is_rescanned_and_replaced(guarddog, requirements, capsys, entry):
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"a==1.0@2.9.0": entry}})
    guarddog.answer("a", "1.0", clean_report("a", risks=[risk("low")]))
    path = requirements("a==1.0")
    # With no time to scan it, it is as unscanned as any other package.
    assert run(path, "--time-budget", "0") == gc.EXIT_UNFINISHED
    assert "[skipped] a==1.0" in capsys.readouterr().out
    assert guarddog.scans() == []
    assert run(path) == 0
    assert "Summary: 0 cached, 1 scanned" in capsys.readouterr().out
    assert gc.load_cache()["entries"]["a==1.0@2.9.0"]["risks"][0]["severity"] == "low"
    assert run(path) == 0
    assert guarddog.scans() == ["a==1.0"]


def test_a_damaged_cached_entry_does_not_pass_when_its_rescan_fails(guarddog, requirements):
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"gone==1.2.3@2.9.0": {"errors": {}}}})
    path = requirements("gone==1.2.3")
    assert [run(path), run(path)] == [1, 1]
    assert guarddog.scans() == ["gone==1.2.3"] * 2


def test_a_trailing_zero_is_retried_without_it(guarddog):
    # canonicalize_version drops trailing zeros: `2.0` is asked for again as `2`.
    gc.scan_package("gone", "2.0", "2.9.0")
    assert guarddog.scans() == ["gone==2.0", "gone==2"]


def test_advisory_findings_pass(guarddog, requirements):
    guarddog.answer("noisy", "1.0", clean_report("noisy", risks=[risk("medium")]))
    assert run(requirements("noisy==1.0")) == 0


def test_a_new_guarddog_version_rescans(guarddog, requirements):
    guarddog.answer("a", "1.0", clean_report("a"))
    path = requirements("a==1.0")
    run(path)
    guarddog.version("3.0.0")
    run(path)
    assert guarddog.scans() == ["a==1.0", "a==1.0"]


def test_a_spent_budget_skips_unscanned_packages_and_exits_75(guarddog, requirements, capsys):
    guarddog.answer("a", "1.0", clean_report("a"))
    run(requirements("a==1.0"))
    path = requirements("a==1.0", "b==1.0")
    assert run(path, "--time-budget", "0") == gc.EXIT_UNFINISHED
    out = capsys.readouterr().out
    assert "[cached] a==1.0" in out and "[skipped] b==1.0" in out
    assert guarddog.scans() == ["a==1.0"]


def test_a_spent_budget_still_evaluates_cached_packages_after_a_skipped_one(
        guarddog, requirements, capsys):
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    run(requirements("bad==1.0"))
    capsys.readouterr()
    assert run(requirements("new==1.0", "bad==1.0"), "--time-budget", "0") == 1
    out = capsys.readouterr().out
    assert "[skipped] new==1.0" in out and "[cached] bad==1.0" in out
    assert guarddog.scans() == ["bad==1.0"]


def test_a_budget_that_is_enough_finishes_and_none_is_needed_after_that(guarddog, requirements):
    guarddog.answer("a", "1.0", clean_report("a"))
    guarddog.answer("b", "1.0", clean_report("b"))
    path = requirements("a==1.0", "b==1.0")
    assert run(path, "--time-budget", "600") == 0
    assert guarddog.scans() == ["a==1.0", "b==1.0"]
    assert run(path, "--time-budget", "0") == 0


def test_a_failure_outranks_an_unfinished_run(guarddog, requirements):
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    run(requirements("bad==1.0"))
    assert run(requirements("bad==1.0", "later==1.0"), "--time-budget", "0") == 1


def test_a_slow_scan_within_its_limit_passes(guarddog, requirements):
    guarddog.answer("slow", "1.0", clean_report("slow"), sleep=0.3)
    assert run(requirements("slow==1.0"), "--scan-timeout", "30") == 0


def test_a_retry_that_does_not_return_is_killed(guarddog, requirements):
    guarddog.answer("cuda-toolkit", "13.0.3", clean_report("cuda-toolkit"), sleep=3)
    assert run(requirements("cuda-toolkit==13.0.3.0"), "--scan-timeout", "0.5") == 1
    assert gc.load_cache()["entries"] == {}


@pytest.mark.parametrize("flags, limit", [
    ((), gc.SCAN_TIMEOUT_SECONDS), (("--scan-timeout", "30"), 30.0),
    (("--scan-timeout", "0"), None),   # the one way to wait forever
])
def test_every_guarddog_call_is_given_its_limit(
        guarddog, requirements, monkeypatch, flags, limit):
    """Every call, in order: each package's first scan and its retry."""
    calls = []
    real = subprocess.run

    def record(cmd, **kwargs):
        calls.append((" ".join(cmd[1:5]), kwargs.get("timeout")))
        return real(cmd, **kwargs)
    monkeypatch.setattr(gc.subprocess, "run", record)
    assert run(requirements("a==1.0", "b==1.0"), *flags) == 1
    assert calls == [
        ("--version", gc.VERSION_TIMEOUT_SECONDS),
        ("pypi scan a --version", limit), ("pypi scan a --version", limit),
        ("pypi scan b --version", limit), ("pypi scan b --version", limit),
    ]
    assert guarddog.scans() == ["a==1.0", "a==1", "b==1.0", "b==1"]


def test_a_missing_requirements_file_exits_2(guarddog, tmp_path):
    assert run(tmp_path / "nope.txt") == 2


def test_the_sweep_removes_a_legacy_cache(guarddog, requirements, tmp_path):
    (tmp_path / gc.LEGACY_CACHE_NAME).write_text("{}")
    run(requirements())
    assert not (tmp_path / gc.LEGACY_CACHE_NAME).exists()


def test_each_completed_scan_is_saved_before_the_next_begins(guarddog, requirements, monkeypatch):
    """Read while the second scan runs: the saves at the end and on Ctrl-C come later."""
    guarddog.answer("a", "1.0", clean_report("a"))
    guarddog.answer("b", "1.0", clean_report("b"))
    on_disk = {}
    real = gc.scan_package

    def look_then_scan(name, *rest):
        on_disk[name] = set(gc.load_cache()["entries"])
        return real(name, *rest)
    monkeypatch.setattr(gc, "scan_package", look_then_scan)
    assert run(requirements("a==1.0", "b==1.0")) == 0
    assert on_disk == {"a": set(), "b": {"a==1.0@2.9.0"}}


def test_an_interrupt_saves_completed_scans_and_exits_130(guarddog, requirements, monkeypatch):
    guarddog.answer("a", "1.0", clean_report("a"))
    real = gc.scan_package

    def interrupt_on_b(name, version, *rest):
        if name == "b":
            raise KeyboardInterrupt
        return real(name, version, *rest)
    monkeypatch.setattr(gc, "scan_package", interrupt_on_b)
    assert run(requirements("a==1.0", "b==1.0")) == 130
    assert list(gc.load_cache()["entries"]) == ["a==1.0@2.9.0"]


def test_the_command_runs_as_installed(guarddog, requirements):
    """The `guarddog-cached` entry point, run as a process, gives the same exit."""
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    path = requirements("bad==1.0")
    proc = subprocess.run([sys.executable, "-m", "supply_chain_guards.guarddog_cached",
                           str(path)], capture_output=True, text=True, env=os.environ)
    assert proc.returncode == 1, proc.stderr


# --- what the sweep tells the reader ------------------------------------------
#
# A line can be printed in one situation and lost in another. So each is tried in
# a run where little happens and again in one where much does.

def lines_without(out: str, tmp_path) -> list[str]:
    """The output's lines without the test's own directory, whose name holds the
    test's name and with it words that a test looks for."""
    return out.replace(str(tmp_path), "").splitlines()


#: Fewer skipped packages than the end of a sweep names, and more.
SKIPPED = [2, 12]


@pytest.mark.parametrize("skipped", SKIPPED)
def test_an_unfinished_run_says_that_running_again_continues(
        guarddog, requirements, capsys, skipped):
    path = requirements(*(f"p{n:02}==1.0" for n in range(skipped)))
    assert run(path, "--time-budget", "0") == gc.EXIT_UNFINISHED
    last = capsys.readouterr().out.rstrip().splitlines()[-1]
    for fact in ("cached", "re-run", "continue"):
        assert fact in last


@pytest.mark.parametrize("done", [(), ("done==1.0",)])
@pytest.mark.parametrize("skipped", SKIPPED)
def test_the_summary_says_how_many_packages_were_skipped(
        guarddog, requirements, capsys, skipped, done):
    """All of them, and not the cached one, if there is one."""
    guarddog.answer("done", "1.0", clean_report("done"))
    run(requirements(*done))
    path = requirements(*done, *(f"p{n:02}==1.0" for n in range(skipped)))
    capsys.readouterr()
    assert run(path, "--time-budget", "0") == gc.EXIT_UNFINISHED
    summary = [line for line in capsys.readouterr().out.splitlines()
               if line.startswith("Summary:")]
    assert len(summary) == 1
    assert f" {skipped} skipped" in summary[0]


@pytest.mark.parametrize("severity, code", [("medium", gc.EXIT_UNFINISHED), ("high", 1)])
def test_a_budget_that_runs_out_after_some_work_still_says_what_was_skipped(
        guarddog, requirements, monkeypatch, capsys, severity, code):
    """One package cached with a finding, one scanned, and one left over."""
    guarddog.answer("old", "1.0", clean_report("old", risks=[risk(severity)]))
    guarddog.answer("new", "1.0", clean_report("new"))
    run(requirements("old==1.0"))
    capsys.readouterr()
    now = [0.0]
    real = gc.scan_package

    def take_a_minute(*args):
        now[0] += 60
        return real(*args)
    monkeypatch.setattr(gc, "time", SimpleNamespace(monotonic=lambda: now[0]))
    monkeypatch.setattr(gc, "scan_package", take_a_minute)
    path = requirements("old==1.0", "new==1.0", "late==1.0")
    assert run(path, "--time-budget", "30") == code
    out = capsys.readouterr().out
    for progress in ("[cached] old==1.0", "[scanning] new==1.0", "[skipped] late==1.0"):
        assert progress in out
    assert any(line.startswith("Summary:") and " 1 skipped" in line
               for line in out.splitlines())
    if code == gc.EXIT_UNFINISHED:
        last = out.rstrip().splitlines()[-1]
        for fact in ("cached", "re-run", "continue"):
            assert fact in last
    else:  # a failure outranks the unfinished run, and ends it another way
        assert "before accepting" in out


@pytest.mark.parametrize("pins", [(), ("a==1.0",)])
def test_the_requirements_file_being_read_is_named(guarddog, requirements, capsys, pins):
    guarddog.answer("a", "1.0", clean_report("a"))
    path = requirements(*pins)
    assert run(path) == 0
    naming = [line.replace(str(path), "") for line in capsys.readouterr().out.splitlines()
              if str(path) in line]
    assert any("Requirements file" in line for line in naming)


def test_a_requirements_file_that_is_not_there_is_named(guarddog, tmp_path, capsys):
    path = tmp_path / "nope.txt"
    assert run(path) == 2
    err = capsys.readouterr().err
    assert str(path) in err
    assert "not found" in err.replace(str(path), "")


@pytest.mark.parametrize("pins", [(), ("a==1.0",)])
def test_removing_a_legacy_cache_is_said(guarddog, requirements, tmp_path, capsys, pins):
    """Also where the new cache already holds something."""
    guarddog.answer("a", "1.0", clean_report("a"))
    path = requirements(*pins)
    run(path)
    capsys.readouterr()
    (tmp_path / gc.LEGACY_CACHE_NAME).write_text("{}")
    run(path)
    about_it = [line for line in lines_without(capsys.readouterr().out, tmp_path)
                if gc.LEGACY_CACHE_NAME in line]
    assert len(about_it) == 1
    assert "Removed" in about_it[0] and "re-scanned" in about_it[0]


#: One of each kind of source that is not scanned, with a rule that says why.
UNSCANNABLE = [
    (sources.UNKNOWN, "unpinned>=1.0", sources.NOT_UNDERSTOOD),
    (sources.GIT, "g @ git+http://example.com/g@0", sources.REFUSED),
    (sources.ARCHIVE, "a @ https://example.com/a.tar.gz", sources.UNIDENTIFIED),
    (sources.ARCHIVE, "b @ https://example.com/b.tar.gz#sha256=0", sources.UNREADABLE),
    (sources.DIRECTORY, "d @ path:../d", sources.UNREADABLE),
    (sources.INDEX, "i==1.0 @ registry+https://example.com/simple", sources.UNREADABLE),
]


def test_a_source_that_cannot_be_read_is_announced_as_not_scanned(
        guarddog, requirements, isolated_cache, capsys):
    """Every kind of one, whether or not its being unread has been accepted."""
    found = [sources.Source(kind, key, key, problem=(rule, "not scanned"))
             for kind, key, rule in UNSCANNABLE]
    waive(isolated_cache, {"d @ path:../d": [sources.UNREADABLE]})
    with gc.told(found):
        assert run(requirements()) == 1
    said = [line for line in capsys.readouterr().out.splitlines() if "[not scanned]" in line]
    for _, key, _ in UNSCANNABLE:
        assert any(key in line for line in said), key


@pytest.mark.parametrize("pins", [
    ("bad==1.0",),                 # blocked
    ("gone==1.2.3",),              # not fully checked, and with no report
    ("bad==1.0", "gone==1.2.3"),
])
def test_what_did_not_pass_comes_with_a_warning_to_read_before_accepting(
        guarddog, requirements, capsys, pins):
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    path = requirements(*pins)
    for _ in range(2):  # the second time, `bad` comes from the cache
        assert run(path) == 1
        warned = [line for line in capsys.readouterr().out.splitlines()
                  if "before accepting" in line]
        assert len(warned) == 1
        assert "matched code" in warned[0]


@pytest.mark.parametrize("pins, flags, during, said", [
    # Between two packages, so that every scan counted is a finished one.
    (("a==1.0", "b==1.0", "c==1.0", "d==1.0"), (), "waived_rules", ("1 cached", "2 scanned")),
    # Before anything was done.
    (("d==1.0",), (), "waived_rules", ("0 cached", "0 scanned")),
    # After a package that did not pass and one that was skipped.
    (("b==1.0", "c==1.0", "d==1.0"), ("--time-budget", "0"), "waived_rules",
     ("1 cached", "0 scanned")),
    # During a scan. Whether that one counts as scanned is not asked here.
    (("d==1.0",), (), "scan_package", ("0 cached",)),
])
def test_an_interrupted_run_says_how_far_it_got(
        guarddog, requirements, tmp_path, monkeypatch, capsys, pins, flags, during, said):
    for name in ("a", "c"):
        guarddog.answer(name, "1.0", clean_report(name))
    guarddog.answer("b", "1.0", clean_report("b", risks=[risk("high")]))
    run(requirements("b==1.0"))
    capsys.readouterr()
    real = getattr(gc, during)

    def interrupt_at_d(*args):
        if "d" in args[:2]:  # the package's name, in either function
            raise KeyboardInterrupt
        return real(*args)
    monkeypatch.setattr(gc, during, interrupt_at_d)
    assert run(requirements(*pins), *flags) == 130
    told = [line for line in lines_without(capsys.readouterr().out, tmp_path)
            if "Interrupted" in line]
    assert len(told) == 1
    for fact in (*said, "saved"):
        assert fact in told[0]


def test_the_risks_that_block_are_marked_apart_from_the_others(
        guarddog, requirements, isolated_cache, capsys):
    """A waived risk does not block, however severe. Each line keeps its tactics."""
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[
        risk("high", rule="threat-a"), risk("low", rule="threat-b"),
        risk("high", rule="threat-c"), risk("medium", rule="threat-d"),
        risk("high", rule="threat-waived")]))
    waive(isolated_cache, {"bad==1.0": ["threat-waived"]})
    assert run(requirements("bad==1.0")) == 1
    rules = ("threat-a", "threat-b", "threat-c", "threat-d", "threat-waived")
    lines = {rule: line for line in capsys.readouterr().out.splitlines()
             for rule in rules if f"{rule} [" in line}
    assert {rule: line.split()[0] for rule, line in lines.items()} == {
        "threat-a": "✗", "threat-b": "·", "threat-c": "✗", "threat-d": "·",
        "threat-waived": "·"}
    assert all(line.endswith(" · exfiltration") for line in lines.values())


def test_the_tactics_of_a_package_not_fully_checked_are_listed(guarddog, requirements, capsys):
    guarddog.answer("half", "1.0", clean_report(
        "half", errors={"a": "boom"}, risks=[risk("high", rule="threat-a")]))
    assert run(requirements("half==1.0")) == 1
    lines = [line for line in capsys.readouterr().out.splitlines() if "threat-a [" in line]
    assert len(lines) == 1
    assert lines[0].endswith(" · exfiltration")
