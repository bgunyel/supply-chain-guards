"""The GuardDog wrapper: its verdict, its cache, its reports, its exit codes.

The rule under test throughout is the one the module's docstring states:
anything the wrapper does not understand blocks rather than passes, and
"not checked" is never reported as "no problems found".
"""
from __future__ import annotations

import json
import os

import pytest

from conftest import clean_report, risk
from supply_chain_guards import guarddog_cached as gc


# --- the verdict ------------------------------------------------------------

@pytest.mark.parametrize("severity, blocks", [
    ("low", False), ("medium", False), ("high", True),
    # Unknown severities block: a vocabulary change must make the gate noisy,
    # never silent.
    ("critical", True), ("HIGH", True), (None, True), ("", True),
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


def test_low_and_medium_risks_are_advisory():
    entry = {"errors": {}, "risks": [risk("low", rule="a"), risk("medium", rule="b")]}
    assert gc.verdict_for(entry, set()) == (gc.ADVISORY, ["a", "b"])


def test_no_errors_and_no_risks_is_clean():
    assert gc.verdict_for({"errors": {}, "risks": []}, set()) == (gc.CLEAN, [])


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
    )
    assert gc.parse_requirements(path) == [
        ("requests", "2.32.3"), ("colorama", "0.4.6"), ("some_pkg.name", "1.0.0rc1"),
    ]


# --- where things are kept ----------------------------------------------------

def test_locations_follow_xdg_cache_home(isolated_cache):
    assert gc.cache_path() == isolated_cache / "cache.json"
    assert gc.accepted_path() == isolated_cache / "accepted.json"
    assert gc.reports_dir() == isolated_cache / "reports"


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
])
def test_an_unusable_cache_is_discarded(isolated_cache, content):
    isolated_cache.mkdir(parents=True)
    (isolated_cache / "cache.json").write_text(content)
    assert gc.load_cache() == {"schema": gc.CACHE_SCHEMA, "entries": {}}


def test_save_merges_what_another_project_wrote(isolated_cache):
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"theirs": {"errors": {}}}})
    ours = {"schema": gc.CACHE_SCHEMA, "entries": {"ours": {"errors": {}}}}
    entries = ours["entries"]
    gc.save_cache(ours)
    on_disk = json.loads((isolated_cache / "cache.json").read_text())
    assert set(on_disk["entries"]) == {"theirs", "ours"}
    # Merged into the caller's dict in place, not rebound.
    assert set(entries) == {"theirs", "ours"}


def test_on_conflict_this_run_wins(isolated_cache):
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"k": {"v": "old"}}})
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"k": {"v": "new"}}})
    assert gc.load_cache()["entries"]["k"] == {"v": "new"}


def test_the_cache_is_replaced_whole_and_leaves_no_temp_file(isolated_cache):
    gc.save_cache({"schema": gc.CACHE_SCHEMA, "entries": {"k": {}}})
    assert sorted(p.name for p in isolated_cache.iterdir()) == ["cache.json", "cache.json.lock"]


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


def test_without_a_guarddog_version_no_report_is_stored(guarddog):
    guarddog.answer("pkg", "1.0", clean_report("pkg"))
    gc.scan_package("pkg", "1.0")
    assert not gc.reports_dir().exists()


def test_a_scan_that_reports_errors_keeps_guarddogs_message_and_stores_nothing(guarddog):
    guarddog.answer("pkg", "1.0", {"package": "pkg", "issues": 0,
                                   "errors": {"fetch": "HTTP 503"}})
    entry = gc.scan_package("pkg", "1.0", "2.9.0")
    assert entry["errors"] == {"fetch": "HTTP 503"}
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


def test_a_nonzero_exit_with_a_readable_report_is_still_a_failure(guarddog):
    guarddog.answer("pkg", "1.0", clean_report("pkg"), exit=1)
    entry = gc.scan_package("pkg", "1.0", "2.9.0")
    assert entry["errors"] == {"guarddog-cached": "guarddog exited 1"}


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


def test_a_failed_retry_keeps_the_first_error(guarddog):
    entry = gc.scan_package("cuda-toolkit", "13.0.3.0", "2.9.0")
    assert entry["errors"] == {"fetch": "no release 13.0.3.0"}
    assert "scanned_version" not in entry


def test_a_canonical_version_is_not_retried(guarddog):
    gc.scan_package("pkg", "1.0.1", "2.9.0")
    assert guarddog.scans() == ["pkg==1.0.1"]


def test_get_guarddog_version(guarddog):
    guarddog.version("2.9.0\nextra line")
    assert gc.get_guarddog_version() == "2.9.0"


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


def test_a_waiver_clears_a_cached_block_without_rescanning(guarddog, requirements, isolated_cache):
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    path = requirements("bad==1.0")
    assert run(path) == 1
    (isolated_cache / "accepted.json").write_text(json.dumps(
        {"schema": 1, "accepted": {"bad==1.0": {"rules": ["threat-network-exfiltration"]}}}))
    assert run(path) == 0
    assert guarddog.scans() == ["bad==1.0"]


def test_an_incomplete_scan_fails_and_is_not_cached(guarddog, requirements):
    path = requirements("gone==1.2.3")
    assert run(path) == 1
    assert gc.load_cache()["entries"] == {}
    assert run(path) == 1
    assert guarddog.scans() == ["gone==1.2.3", "gone==1.2.3"]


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


def test_a_failure_outranks_an_unfinished_run(guarddog, requirements):
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    run(requirements("bad==1.0"))
    assert run(requirements("bad==1.0", "later==1.0"), "--time-budget", "0") == 1


def test_scan_timeout_zero_waits_forever(guarddog, requirements, monkeypatch):
    seen = []
    real = gc.scan_package
    monkeypatch.setattr(gc, "scan_package",
                        lambda n, v, g, t: seen.append(t) or real(n, v, g, t))
    guarddog.answer("a", "1.0", clean_report("a"))
    run(requirements("a==1.0"), "--scan-timeout", "0")
    assert seen == [None]


def test_a_missing_requirements_file_exits_2(guarddog, tmp_path):
    assert run(tmp_path / "nope.txt") == 2


def test_the_sweep_removes_a_legacy_cache(guarddog, requirements, tmp_path):
    (tmp_path / gc.LEGACY_CACHE_NAME).write_text("{}")
    run(requirements())
    assert not (tmp_path / gc.LEGACY_CACHE_NAME).exists()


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
    import subprocess
    import sys
    guarddog.answer("bad", "1.0", clean_report("bad", risks=[risk("high")]))
    path = requirements("bad==1.0")
    proc = subprocess.run([sys.executable, "-m", "supply_chain_guards.guarddog_cached",
                           str(path)], capture_output=True, text=True, env=os.environ)
    assert proc.returncode == 1, proc.stderr
