"""The review ledger: what has been adjudicated, and when that goes stale.

The rule under test: a ledger entry records that a person looked, and never
changes a verdict; a review covers exactly the findings that were seen.
"""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone

import pytest

from conftest import NOT_RISKS, clean_report, risk
from supply_chain_guards import guarddog_cached as gc
from supply_chain_guards import guarddog_review as gr


def store(name: str, version: str, report: dict, guarddog_version: str = "2.9.0"):
    return gc.save_report(name, version, guarddog_version, report, "2026-12-07T09:00:00+00:00")


def finding_report(name: str, *risks: dict, results: dict | None = None) -> dict:
    return clean_report(name, risks=list(risks), results=results or {})


# --- what a reviewer judges ---------------------------------------------------

def test_the_subject_carries_the_text_each_rule_matched():
    report = finding_report(
        "google-genai", risk("high", rule="threat-runtime-obfuscation", location="a.py:9"),
        results={"threat-runtime-obfuscation": [{"match": "eval("}, {"match": "eval("},
                                                {"match": None}, "junk"]})
    assert gr.review_subject(report) == [{
        "rule": "threat-runtime-obfuscation", "severity": "high", "location": "a.py:9",
        "matched": ["eval("], "detail": "sends data out",
        "unread": [{"match": "eval("}, {"match": "eval("}, {"match": None}, "junk"],
    }]


def test_the_subject_is_ordered_whatever_order_guarddog_used():
    a, b = risk("low", rule="a-rule"), risk("high", rule="b-rule")
    assert gr.review_subject(finding_report("p", b, a)) == gr.review_subject(finding_report("p", a, b))


def test_a_finding_without_a_location_is_described_by_its_detail():
    bare = {"name": "risk.bundled_binary", "severity": "medium",
            "threat_description": "ships   a\nbinary"}
    assert gr.describe(gr.review_subject(finding_report("p", bare))) == [
        "risk.bundled_binary [medium] — ships a binary"]


def test_a_located_finding_is_described_by_where_and_what_matched():
    report = finding_report("p", risk("high"), results={
        "threat-network-exfiltration": [{"match": "post("}]})
    assert gr.describe(gr.review_subject(report)) == [
        "threat-network-exfiltration [high] at pkg/net.py:12 matched 'post('"]


@pytest.mark.parametrize("change", [
    lambda r: r["risks"][0].update(severity="medium"),
    lambda r: r["risks"][0].update(threat_location="pkg/other.py:1"),
    lambda r: r["results"].update({"threat-network-exfiltration": [{"match": "get("}]}),
    lambda r: r["results"]["threat-network-exfiltration"].append({"match": "get("}),
    lambda r: r["risks"].append(risk("low", rule="another")),
])
def test_any_change_to_what_was_seen_changes_the_digest(change):
    report = finding_report("p", risk("high"), results={
        "threat-network-exfiltration": [{"match": "post("}]})
    before = gr.subject_digest(gr.review_subject(report))
    change(report)
    assert gr.subject_digest(gr.review_subject(report)) != before


RULE = "threat-network-exfiltration"
AT = f"{RULE} [high] at pkg/net.py:12"
UNREAD = " — matched text could not be read, see the report"


def with_recorded(value) -> dict:
    return finding_report("p", risk("high"), results={RULE: value})


def described(report: dict) -> list[str]:
    return gr.describe(gr.review_subject(report))


def digest(report: dict) -> str:
    return gr.subject_digest(gr.review_subject(report))


#: Recorded values that are neither a list of matches nor a plain string.
ODD_RECORDED = [
    5, 0, True, False, 1.5, ["eval("], {"match": "eval("}, [{"code": "eval(x)"}],
    [{"match": None}], [None], [[]],
]


@pytest.mark.parametrize("value", ODD_RECORDED)
def test_a_recorded_value_that_cannot_be_read_is_said_to_be(value):
    assert described(with_recorded(value)) == [AT + UNREAD]


@pytest.mark.parametrize("odd", ["junk", None, {}, {"code": "x"}, {"match": None}])
def test_what_can_be_read_beside_an_odd_element_is_still_shown(odd):
    report = with_recorded([{"match": "eval("}, odd])
    assert described(report) == [AT + " matched 'eval('" + UNREAD]


#: Values of `results` itself that are not an object. The empty ones count too.
ODD_RESULTS = [
    [], ["eval("], ["exec("], "", "eval(", "exec(", 0, 1, 1.5, 5, True, False,
]


@pytest.mark.parametrize("results", ODD_RESULTS)
def test_results_that_are_not_an_object_are_said_to_be_unreadable(results):
    report = finding_report("p", risk("high"), risk("low", rule="z", location=""))
    report["results"] = results
    assert described(report) == [
        AT + UNREAD, "z [low] — sends data out" + UNREAD]


@pytest.mark.parametrize("before, after", [
    (5, 6), (1, True), (["eval("], ["exec("]), ({"match": "a"}, {"match": "b"}),
    ([{"match": "eval("}, "junk"], [{"match": "eval("}, "other"]),
    ([{"match": "eval("}, "junk"], [{"match": "eval("}]),
    ([{"code": "a"}], [{"code": "b"}]),
    (1.5, 1),
])
def test_each_change_of_an_odd_value_changes_the_digest(before, after):
    assert digest(with_recorded(before)) != digest(with_recorded(after))


def test_each_change_of_results_that_are_not_an_object_changes_the_digest():
    report = finding_report("p", risk("high"))
    digests = {digest(report)}  # nothing recorded
    for results in ODD_RESULTS:
        report["results"] = results
        digests.add(digest(report))
    assert len(digests) == len(ODD_RESULTS) + 1


@pytest.mark.parametrize("flags", [(), ("--all",)])
@pytest.mark.parametrize("results", [{RULE: 5}, {RULE: True}, ["eval("]])
def test_an_odd_value_keeps_no_report_from_being_listed(capsys, results, flags):
    report = finding_report("p", risk("high"))
    report["results"] = results
    store("p", "1.0", report)
    store("q", "1.0", finding_report("q", risk("high"), results={RULE: [{"match": "post("}]}))
    assert gr.main(["guarddog-review", *flags]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert f"      {AT}{UNREAD}" in lines
    assert f"      {AT} matched 'post('" in lines


NOTHING = " — no matched text was recorded, see the report"
BARE = {"name": "risk.bundled_binary", "severity": "medium",
        "threat_description": "ships   a\nbinary"}


@pytest.mark.parametrize("results", [
    {}, None, {"other": [{"match": "x"}]},
    *({RULE: nothing} for nothing in (None, {}, [], "")),
])
def test_a_located_finding_with_nothing_recorded_says_so(results):
    report = finding_report("p", risk("high"))
    report["results"] = results
    assert described(report) == [AT + NOTHING]


def test_a_report_with_no_results_says_so_of_its_located_findings():
    report = finding_report("p", risk("high"))
    del report["results"]
    assert described(report) == [AT + NOTHING]


@pytest.mark.parametrize("finding", [
    risk("high"), risk("high", location=""),
    {**risk("high", location=""), "file_path": "setup.py"},
])
def test_a_file_path_alone_locates_a_finding(finding):
    located = bool(finding["threat_location"] or finding["file_path"])
    [line] = described(finding_report("p", finding))
    assert (NOTHING in line) is located


def test_a_finding_without_a_location_or_anything_recorded_is_shown_as_before():
    assert described(finding_report("p", BARE)) == [
        "risk.bundled_binary [medium] — ships a binary"]


@pytest.mark.parametrize("finding, recorded, line", [
    (risk("high"), "sends data out", AT + " — sends data out"),
    (risk("high", location=""), "sends data out", f"{RULE} [high] — sends data out"),
    (risk("high"), "eval(", AT + " recorded 'eval('"),
    (risk("high", location=""), "eval(\n",
     f"{RULE} [high] recorded 'eval(\\n' — sends data out"),
    ({**risk("high"), "threat_description": None}, "eval(", AT + " recorded 'eval('"),
])
def test_a_plain_string_is_shown_once_and_gets_no_notice(finding, recorded, line):
    assert described(finding_report("p", finding, results={RULE: recorded})) == [line]


#: Strings close to the description, "sends data out", and not equal to it.
NEARLY_THE_DESCRIPTION = [
    "sends data", "data out", "sends data out, and more", "Sends data out",
    "sends  data out", "sends data out\n", " sends data out",
]


@pytest.mark.parametrize("recorded", NEARLY_THE_DESCRIPTION)
def test_a_string_close_to_the_description_is_another_string(recorded):
    assert described(with_recorded(recorded)) == [f"{AT} recorded {recorded!r}"]


#: Matches that are empty, false or no string. Each is read as text, as before.
UNUSUAL_MATCHES = ["", 0, False, 1.5, ["a"], {"a": "b"}]

#: Reports whose recorded reviews must stand: a well-formed list, a string equal
#: to the description and nothing recorded, each with the digest the code gave it
#: before odd values and other strings counted.
REVIEWED_BEFORE = [
    (with_recorded([{"match": "post("}, {"match": 5}]), "ec46bd774966aae2"),
    (with_recorded("sends data out"), "da07d9a655b774e6"),
    (finding_report("p", BARE, results={"risk.bundled_binary": "ships   a\nbinary"}),
     "4e8843f6c4a03752"),
    (finding_report("p", risk("high")), "da07d9a655b774e6"),
    (with_recorded([{"match": ""}]), "e8739fd9f1e809b4"),
    (with_recorded([{"match": match} for match in UNUSUAL_MATCHES]), "48bdd450a0fce29e"),
]


@pytest.mark.parametrize("report, before", REVIEWED_BEFORE)
def test_a_review_already_recorded_is_not_reopened(report, before):
    assert digest(report) == before


def test_a_string_other_than_the_description_counts_towards_the_digest():
    values = ["sends data out", "eval(", "exec(", *NEARLY_THE_DESCRIPTION]
    assert len({digest(with_recorded(value)) for value in values}) == len(values)


CUT = " (cut, see the report)"


@pytest.mark.parametrize("length, shown, mark", [(119, 119, ""), (120, 120, ""), (121, 120, CUT)])
def test_a_description_that_is_cut_says_so(length, shown, mark):
    bare = {**BARE, "threat_description": "d" * length}
    assert described(finding_report("p", bare)) == [
        f"risk.bundled_binary [medium] — {'d' * shown}{mark}"]


def test_a_located_finding_marks_the_cut_of_a_string_equal_to_its_description():
    long = "d" * 121
    finding = {**risk("high"), "threat_description": long}
    assert described(finding_report("p", finding, results={RULE: long})) == [
        f"{AT} — {'d' * 120}{CUT}"]


def test_a_description_is_measured_as_it_is_shown():
    """Runs of white space are shown as one space."""
    bare = {**BARE, "threat_description": "d" * 60 + " " * 9 + "d" * 59}
    assert CUT not in described(finding_report("p", bare))[0]


@pytest.mark.parametrize("description", ["d" * 121, "half a pair \ud800"])
def test_the_ledger_and_the_terminal_carry_the_same_notices(capsys, description):
    bare = {**BARE, "threat_description": description}
    store("p", "1.0", finding_report("p", bare, risk("high"), risk("low", rule="odd"),
                                     results={"odd": [5, {"match": "\ud800"}]}))
    assert gr.main(["guarddog-review"]) == 0
    out = capsys.readouterr().out
    assert gr.main(["guarddog-review", "--record", "p==1.0@2.9.0",
                    "--outcome", "rejected", "--note", "real"]) == 0
    findings = gr.load_reviewed()["reviewed"]["p==1.0@2.9.0"]["findings"]
    assert len(findings) == 3
    assert [line for line in out.splitlines() if line.strip() in findings] == [
        f"      {line}" for line in findings]
    assert findings[0] == "odd [low] at pkg/net.py:12 matched '\\ud800'" + UNREAD
    assert findings[2] == AT + NOTHING


# --- what is pending ----------------------------------------------------------

def test_reports_without_findings_are_never_pending():
    store("quiet", "1.0", clean_report("quiet"))
    reports, unreadable = gr.stored_reports()
    assert len(reports) == 1 and unreadable == []
    assert gr.pending(reports, gr.load_reviewed()) == []


def test_blocking_reports_come_first():
    store("aaa", "1.0", finding_report("aaa", risk("low")))
    # Its blocking finding is the second of two.
    store("zzz", "1.0", finding_report("zzz", risk("low", rule="a"), risk("high", rule="b")))
    reports, _ = gr.stored_reports()
    assert [r.key for r in gr.pending(reports, gr.load_reviewed())] == [
        "zzz==1.0@2.9.0", "aaa==1.0@2.9.0"]


def test_a_review_covers_the_report_until_its_findings_change():
    store("p", "1.0", finding_report("p", risk("high")))
    ledger = gr.load_reviewed()
    reports, _ = gr.stored_reports()
    gr.record_review(ledger, reports[0], "waived", "rule defect: matched a docstring")
    gr.save_reviewed(ledger)
    assert gr.pending(gr.stored_reports()[0], gr.load_reviewed()) == []

    store("p", "1.0", finding_report("p", risk("high"), risk("low", rule="new-rule")))
    assert [r.key for r in gr.pending(gr.stored_reports()[0], gr.load_reviewed())] == [
        "p==1.0@2.9.0"]


def test_a_review_is_of_one_guarddog_version():
    store("p", "1.0", finding_report("p", risk("high")))
    ledger = gr.load_reviewed()
    gr.record_review(ledger, gr.stored_reports()[0][0], "rejected", "real exfiltration")
    gr.save_reviewed(ledger)
    store("p", "1.0", finding_report("p", risk("high")), guarddog_version="3.0.0")
    assert [r.key for r in gr.pending(gr.stored_reports()[0], gr.load_reviewed())] == [
        "p==1.0@3.0.0"]


def test_unreadable_reports_are_returned_not_skipped(isolated_cache):
    reports_dir = isolated_cache / "reports"
    reports_dir.mkdir(parents=True)
    (reports_dir / "broken.json").write_text("{")
    (reports_dir / "list.json").write_text("[]")
    (reports_dir / "anonymous.json").write_text(json.dumps(clean_report("x")))
    reports, unreadable = gr.stored_reports()
    assert reports == []
    reasons = {path.name: why for path, why in unreadable}
    assert set(reasons) == {"broken.json", "list.json", "anonymous.json"}
    assert reasons["list.json"] == "not a JSON object"
    assert reasons["anonymous.json"] == f"no {gc.REPORT_PROVENANCE_KEY}.cache_key"


@pytest.mark.parametrize("bad, reason", [
    *((bad, "'risks' is missing or not a list") for bad in (None, {}, "threat-x")),
    *((bad, "'risks' holds something that is not an object")
      for bad in (*([item] for item in NOT_RISKS), [risk("low"), "threat-x"])),
])
def test_a_report_whose_risks_cannot_be_judged_is_unreadable(bad, reason):
    """It can come from outside the wrapper, or from a version that stored it."""
    path = store("odd", "1.0", clean_report("odd", risks=bad))
    store("p", "1.0", finding_report("p", risk("high")))
    reports, unreadable = gr.stored_reports()
    assert [r.key for r in reports] == ["p==1.0@2.9.0"]
    assert unreadable == [(path, reason)]


def test_a_report_without_risks_is_unreadable():
    report = clean_report("odd")
    del report["risks"]
    path = store("odd", "1.0", report)
    assert gr.stored_reports() == ([], [(path, "'risks' is missing or not a list")])


def test_the_key_comes_from_the_report_not_its_filename():
    """A filename is sanitised, so it can differ from the key it was made from."""
    path = store("evil", "1.0/x", finding_report("evil", risk("high")))
    assert path.name.startswith("evil==1.0_x@2.9.0.")
    assert [r.key for r in gr.stored_reports()[0]] == ["evil==1.0/x@2.9.0"]


# --- recording a decision -----------------------------------------------------

def test_a_review_needs_a_known_outcome_and_a_note():
    store("p", "1.0", finding_report("p", risk("high")))
    report = gr.stored_reports()[0][0]
    ledger = gr.load_reviewed()
    with pytest.raises(ValueError, match="outcome"):
        gr.record_review(ledger, report, "fine", "looked at it")
    with pytest.raises(ValueError, match="note"):
        gr.record_review(ledger, report, "waived", "   ")
    assert ledger["reviewed"] == {}


def test_the_ledger_keeps_the_findings_a_decision_was_about_and_when():
    """A row has to be legible without opening the report again."""
    store("p", "1.0", finding_report("p", risk("high"), risk("low", rule="z-rule"), results={
        "threat-network-exfiltration": [{"match": "post("}]}))
    ledger = gr.load_reviewed()
    before = datetime.now(timezone.utc).replace(microsecond=0)
    gr.record_review(ledger, gr.stored_reports()[0][0], "rejected", "real exfiltration")
    gr.save_reviewed(ledger)
    entry = gr.load_reviewed()["reviewed"]["p==1.0@2.9.0"]
    assert entry["findings"] == [
        "threat-network-exfiltration [high] at pkg/net.py:12 matched 'post('",
        "z-rule [low] at pkg/net.py:12 — no matched text was recorded, see the report"]
    assert before <= datetime.fromisoformat(entry["reviewed_at"]) <= datetime.now(timezone.utc)


def test_the_ledger_is_replaced_by_rename_not_rewritten_in_place():
    gr.save_reviewed(gr.load_reviewed())
    before = gr.reviewed_path().stat().st_ino
    gr.save_reviewed(gr.load_reviewed())
    assert gr.reviewed_path().stat().st_ino != before


@pytest.mark.parametrize("content", [
    "nope", json.dumps({"schema": 99, "reviewed": {"k": {}}}),
    json.dumps({"schema": gr.REVIEW_SCHEMA, "reviewed": []}),
])
def test_an_unusable_ledger_starts_empty(isolated_cache, content):
    isolated_cache.mkdir(parents=True)
    (isolated_cache / "reviewed.json").write_text(content)
    assert gr.load_reviewed() == {"schema": gr.REVIEW_SCHEMA, "reviewed": {}}


# --- the command ----------------------------------------------------------------

def test_listing_reports_counts_and_unreadable_files(isolated_cache, capsys):
    store("p", "1.0", finding_report("p", risk("high")))
    store("q", "1.0", clean_report("q"))
    (isolated_cache / "reports" / "broken.json").write_text("{")
    assert gr.main(["guarddog-review"]) == 0
    out = capsys.readouterr().out
    assert "2 stored reports · 1 with findings · 1 awaiting review" in out
    assert "1 report(s) could not be read" in out
    assert "p==1.0@2.9.0  ← fails the gate" in out


@pytest.mark.parametrize("flags", [(), ("--all",)])
def test_every_unreadable_file_is_listed_with_its_own_reason(isolated_cache, capsys, flags):
    reports_dir = isolated_cache / "reports"
    reports_dir.mkdir(parents=True)
    (reports_dir / "a.json").write_text("[]")
    (reports_dir / "b.json").write_text(json.dumps(clean_report("b")))
    (reports_dir / "c.json").write_text(json.dumps(
        clean_report("c", risks=None, **{gc.REPORT_PROVENANCE_KEY: {"cache_key": "c"}})))
    (reports_dir / "d.json").write_text("{")
    assert gr.main(["guarddog-review", *flags]) == 0
    lines = capsys.readouterr().out.splitlines()
    at = lines.index("⚠ 4 report(s) could not be read:")
    assert lines[at + 1:at + 4] == [
        "    a.json: not a JSON object",
        f"    b.json: no {gc.REPORT_PROVENANCE_KEY}.cache_key",
        "    c.json: 'risks' is missing or not a list"]
    assert lines[at + 4].startswith("    d.json: Expecting property name")


@pytest.mark.parametrize("flags", [(), ("--all",)])
def test_every_report_is_listed_with_everything_it_matched(capsys, flags):
    """Those that fail the gate and those that do not, down to one with only low
    findings. Each finding, located or not, and each text it matched."""
    matched = {
        "threat-network-exfiltration": [
            {"match": "post("}, {"match": "send("}, {"match": "put("}],
        "z-rule": [{"match": "eval("}],
        "m-rule": [{"match": "exec("}]}
    reports = [("p", "high", "  ← fails the gate"), ("q", "high", "  ← fails the gate"),
               ("r", "medium", ""), ("s", "medium", ""), ("t", "low", "")]
    for name, severity, _ in reports:
        store(name, "1.0", finding_report(
            name, risk(severity), risk("low", rule="z-rule"),
            risk("low", rule="m-rule", location=""), results=matched))
    assert gr.main(["guarddog-review", *flags]) == 0
    lines = capsys.readouterr().out.splitlines()
    for name, severity, mark in reports:
        at = lines.index(f"  {name}==1.0@2.9.0{mark}")
        assert lines[at + 1:at + 4] == [
            "      m-rule [low] matched 'exec(' — sends data out",
            f"      threat-network-exfiltration [{severity}] at pkg/net.py:12 "
            "matched 'post(', 'put(', 'send('",
            "      z-rule [low] at pkg/net.py:12 matched 'eval('"]


def test_recording_a_waiver_does_not_write_one(isolated_cache, capsys):
    store("p", "1.0", finding_report("p", risk("high")))
    assert gr.main(["guarddog-review", "--record", "p==1.0@2.9.0",
                    "--outcome", "waived", "--note", "matched a comment"]) == 0
    out = capsys.readouterr().out
    assert "still blocks until a waiver is written into accepted.json" in out
    assert not (isolated_cache / "accepted.json").exists()
    entry = gr.load_reviewed()["reviewed"]["p==1.0@2.9.0"]
    assert entry["outcome"] == "waived" and entry["note"] == "matched a comment"
    # The gate still blocks: only accepted.json waives.
    cached = {"errors": {}, "risks": [risk("high")]}
    assert gc.verdict_for(cached, gc.waived_rules(gc.load_accepted(), "p", "1.0"))[0] == gc.BLOCKED


def test_each_decision_is_kept_and_is_about_the_report_it_names(capsys):
    for name in ("p", "q"):
        store(name, "1.0", finding_report(name, risk("high")))
    for done, name in enumerate(("q", "p"), start=1):
        assert gr.main(["guarddog-review", "--record", f"{name}==1.0@2.9.0",
                        "--outcome", "rejected", "--note", f"about {name}"]) == 0
        reviewed = gr.load_reviewed()["reviewed"]
        assert reviewed[f"{name}==1.0@2.9.0"]["note"] == f"about {name}"
        assert len(reviewed) == done


@pytest.mark.parametrize("argv, message", [
    (["--record", "p==1.0@2.9.0", "--outcome", "waived"], "needs both --outcome and --note"),
    (["--record", "nobody==1@2", "--outcome", "rejected", "--note", "x"], "no stored report"),
])
def test_a_bad_record_request_exits_2(capsys, argv, message):
    store("p", "1.0", finding_report("p", risk("high")))
    assert gr.main(["guarddog-review", *argv]) == 2
    assert message in capsys.readouterr().err


def test_the_command_exits_with_what_main_returns():
    proc = subprocess.run([sys.executable, "-m", "supply_chain_guards.guarddog_review",
                           "--record", "nobody==1@2"], capture_output=True, text=True)
    assert proc.returncode == 2, proc.stderr


def test_all_lists_reviewed_reports_too(capsys):
    store("p", "1.0", finding_report("p", risk("high")))
    gr.main(["guarddog-review", "--record", "p==1.0@2.9.0", "--outcome", "rejected",
             "--note", "real"])
    capsys.readouterr()
    gr.main(["guarddog-review"])
    assert "Nothing awaiting review." in capsys.readouterr().out
    gr.main(["guarddog-review", "--all"])
    assert "p==1.0@2.9.0" in capsys.readouterr().out


# --- what the review list tells the reader --------------------------------------

#: A report that is not a PyPI release's: its key holds spaces and a second '@'.
GIT_KEY = "tool @ git+https://example.com/tool@" + "a" * 40


def store_git(*risks: dict):
    return gc.save_report(GIT_KEY, None, "2.9.0", finding_report("tool", *risks),
                          "2026-12-07T09:00:00+00:00", package="tool")


def listed(out: str) -> dict[str, list[str]]:
    """The lines under each report of a list, in the order listed, by cache key."""
    reports: dict[str, list[str]] = {}
    under = None
    for line in out.splitlines():
        if line.startswith("    "):
            if under is not None:
                under.append(line.strip())
        elif line.startswith("  "):
            under = reports.setdefault(line.strip().partition("  ←")[0], [])
    return reports


@pytest.mark.parametrize("flags", [(), ("--all",)])
def test_each_listed_report_says_where_it_is(capsys, flags):
    """The whole path: of a report that fails the gate and of one that does not,
    with one finding or two, of a PyPI release or a git source."""
    paths = {
        "bad==1.0@2.9.0": store("bad", "1.0", finding_report(
            "bad", risk("high"), risk("low", rule="another"))),
        "mild==1.0@2.9.0": store("mild", "1.0", finding_report("mild", risk("low"))),
        f"{GIT_KEY}@2.9.0": store_git(risk("low")),
    }
    assert gr.main(["guarddog-review", *flags]) == 0
    reports = listed(capsys.readouterr().out)
    for key, path in paths.items():
        assert any(str(path) in line for line in reports.get(key, [])), key


@pytest.mark.parametrize("flags", [(), ("--all",)])
def test_the_reports_that_fail_the_gate_are_listed_first(capsys, flags):
    # By key, and so by filename, one that passes stands before each that fails.
    for name, severity in (("a", "low"), ("b", "high"), ("c", "medium"), ("d", "high")):
        store(name, "1.0", finding_report(name, risk(severity)))
    if flags:  # one of those that fail has been reviewed, and still stands first
        assert gr.main(["guarddog-review", "--record", "d==1.0@2.9.0",
                        "--outcome", "rejected", "--note", "real"]) == 0
        capsys.readouterr()
    assert gr.main(["guarddog-review", *flags]) == 0
    order = [key.partition("==")[0] for key in listed(capsys.readouterr().out)]
    assert len(order) == 4
    assert set(order[:2]) == {"b", "d"}


@pytest.mark.parametrize("busy", [False, True])
@pytest.mark.parametrize("flags, says", [((), "Awaiting review"), (("--all",), "All reports")])
def test_the_list_says_which_reports_it_holds(capsys, flags, says, busy):
    """Also when nothing fails the gate, a report cannot be read and, under --all,
    nothing is left to review."""
    path = store("p", "1.0", finding_report("p", risk("low" if busy else "high")))
    if busy:
        path.with_name("broken.json").write_text("not JSON")
        if flags:
            assert gr.main(["guarddog-review", "--record", "p==1.0@2.9.0",
                            "--outcome", "rejected", "--note", "real"]) == 0
            capsys.readouterr()
    assert gr.main(["guarddog-review", *flags]) == 0
    lines = capsys.readouterr().out.splitlines()
    first = [at for at, line in enumerate(lines) if line.startswith("  p==1.0@2.9.0")]
    assert len(first) == 1
    # The counts further up also say "awaiting review", in lower case.
    assert says in [line for line in lines[:first[0]] if line.strip()][-1]


@pytest.mark.parametrize("outcome", gr.OUTCOMES)
def test_recording_a_review_says_what_was_recorded(capsys, outcome):
    """A report that fails the gate, then one that does not, of a git source."""
    store("p", "1.0", finding_report("p", risk("high")))
    store_git(risk("low"))
    for key in ("p==1.0@2.9.0", f"{GIT_KEY}@2.9.0"):
        assert gr.main(["guarddog-review", "--record", key,
                        "--outcome", outcome, "--note", "matched a docstring"]) == 0
        confirmed = [line for line in capsys.readouterr().out.splitlines() if key in line]
        assert len(confirmed) == 1
        assert outcome in confirmed[0] and "matched a docstring" in confirmed[0]
