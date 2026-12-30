"""The advisories a person has accepted, and what osv-scanner reports.

supply-chain/accepted-advisories.toml is committed in the repository under
check. Each entry accepts one advisory, for one package at one version, with a
reason, until a date. Nothing here writes to it.
"""
from __future__ import annotations

import json
import os
import stat
import tomllib
from dataclasses import dataclass, replace
from datetime import date, timedelta
from pathlib import Path

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from supply_chain_guards import sources

FILE = Path("supply-chain/accepted-advisories.toml")
SCHEMA = 1
#: How long after `accepted` an entry may still work.
LONGEST = timedelta(days=90)
#: The fields of an entry, all of them required, and nothing else.
STRINGS = ("id", "package", "version", "reason")
DATES = ("accepted", "expires")


class Malformed(Exception):
    """A file that accepts nothing, and why."""


class Unreadable(Exception):
    """A report that cannot say what was found."""


@dataclass(frozen=True)
class Entry:
    id: str
    package: str
    version: str
    reason: str
    accepted: date
    expires: date


@dataclass(frozen=True)
class Finding:
    """One advisory osv-scanner reports for one package of the lock."""

    package: str
    version: str
    #: Every ID of the advisory: those reported, then its other aliases.
    ids: tuple[str, ...]
    #: The highest CVSS score reported, or "" when there is none.
    severity: str
    #: The versions of this package that are listed as fixing it, oldest first.
    fixed: tuple[str, ...]


def _identity(entry: Entry) -> tuple[str, str, str]:
    """What no two entries of a file may share, and what one is in another file."""
    return entry.id, canonicalize_name(entry.package), entry.version


def load(today: date, root: Path = Path()) -> list[Entry] | None:
    """The entries of the file in the tree at `root`, or None when there is none.

    Whatever else stands there, and whatever cannot be looked at, is Malformed
    and never taken for no file. A link is followed, to a regular file only:
    reading a FIFO would not end.
    """
    file = root / FILE
    try:
        os.lstat(file)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise Malformed(f"it cannot be read ({exc.strerror})") from None
    try:
        if not stat.S_ISREG(os.stat(file).st_mode):
            raise Malformed("it cannot be read (it is not a regular file)")
        data = file.read_bytes()
    except OSError as exc:
        raise Malformed(f"it cannot be read ({exc.strerror})") from None
    return parse(data, today)


def parse(data: bytes, today: date) -> list[Entry]:
    """The entries of a file of these bytes, or Malformed: all of them or none."""
    try:
        document = tomllib.loads(data.decode("utf-8"))
    except UnicodeDecodeError:
        raise Malformed("it is not UTF-8") from None
    except (ValueError, RecursionError) as exc:
        raise Malformed(f"it is not TOML ({exc})") from None
    if "schema" not in document:
        raise Malformed("schema is missing")
    # `true` and `1.0` are equal to 1, and neither is it.
    if type(document["schema"]) is not int or document["schema"] != SCHEMA:
        raise Malformed(f"schema is not {SCHEMA}")
    for key in document:
        if key not in ("schema", "accepted"):
            raise Malformed(f"unknown key {key!r}")
    tables = document.get("accepted", [])
    if not isinstance(tables, list) or not all(isinstance(table, dict) for table in tables):
        raise Malformed("accepted is not an array of tables")
    entries, seen = [], set()
    for number, table in enumerate(tables, 1):
        try:
            entry = _entry(table, today)
            if _identity(entry) in seen:
                raise Malformed("the same id, package and version as an earlier entry")
        except Malformed as exc:
            raise Malformed(f"entry {number}: {exc}") from None
        seen.add(_identity(entry))
        entries.append(entry)
    return entries


def _entry(table: dict, today: date) -> Entry:
    kinds = dict.fromkeys(STRINGS, str) | dict.fromkeys(DATES, date)
    for key in table:
        if key not in kinds:
            raise Malformed(f"unknown field {key!r}")
    for key, kind in kinds.items():
        if key not in table:
            raise Malformed(f"{key} is missing")
        value = table[key]
        # Not isinstance: a date-time is a date too, to Python.
        if type(value) is not kind:
            raise Malformed(f"{key} is not a {'string' if kind is str else 'date'}")
        if isinstance(value, str) and not value.strip():
            raise Malformed(f"{key} is empty")
    entry = Entry(**table)
    if entry.reason.splitlines() != [entry.reason]:
        raise Malformed("reason is longer than one line")
    if entry.accepted > today:
        raise Malformed("accepted is in the future")
    if entry.expires < entry.accepted:
        raise Malformed("expires is before accepted")
    # From `accepted`, not from today: otherwise an entry too long to be valid
    # now would become valid later.
    if entry.expires - entry.accepted > LONGEST:
        raise Malformed(f"expires is more than {LONGEST.days} days after accepted")
    return entry


def read_report(data: bytes) -> list[Finding]:
    """What an `osv-scanner --format=json` report finds: at least one advisory.

    For a run that exited 1, so a report that names none is Unreadable, and so
    is one with any part not understood: what is skipped is an advisory that
    nothing would have to cover.
    """
    findings = []
    try:
        for result in json.loads(data.decode("utf-8"))["results"]:
            for package in result["packages"]:
                findings += _findings(package)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise Unreadable(f"{type(exc).__name__}: {exc}") from None
    if not findings:
        raise Unreadable("it names no advisory")
    return findings


def _findings(package: dict) -> list[Finding]:
    name = canonicalize_name(_text(package["package"]["name"]))
    version = _text(package["package"]["version"])
    records = package["vulnerabilities"]
    findings, grouped = [], set()
    for group in package["groups"]:
        ids = [_text(i) for i in group["ids"]]
        if not ids:
            raise Unreadable(f"an advisory of {name} has no ID")
        grouped.update(ids)
        known = tuple(dict.fromkeys([*ids, *(_text(i) for i in group["aliases"])]))
        findings.append(Finding(name, version, known, str(group.get("max_severity") or ""),
                                _fixed(records, name, ids)))
    if any(record["id"] not in grouped for record in records):
        raise Unreadable(f"a record of {name} belongs to no advisory")
    return findings


def _fixed(records: list[dict], name: str, ids: list[str]) -> tuple[str, ...]:
    """The versions of `name` that the records of one advisory list as fixing it.

    One advisory can list fixed versions for several packages, and a range of
    git commits, which are no versions.
    """
    found: set[str] = set()
    for record in records:
        if record["id"] not in ids:
            continue
        for affected in record.get("affected") or []:
            package = affected.get("package") or {}
            if (package.get("ecosystem") != "PyPI"
                    or canonicalize_name(_text(package.get("name"))) != name):
                continue
            for span in affected.get("ranges") or []:
                if span.get("type") != "GIT":
                    found.update(_text(event["fixed"]) for event in span.get("events") or []
                                 if "fixed" in event)
    return tuple(sorted(found, key=_in_order))


def _in_order(version: str) -> tuple[bool, Version, str]:
    try:
        return False, Version(version), version
    except InvalidVersion:
        return True, Version("0"), version


def _text(value: object) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{value!r} is not a string")
    return value


def covers(entry: Entry, finding: Finding) -> bool:
    return (entry.id in finding.ids and canonicalize_name(entry.package) == finding.package
            and entry.version == finding.version)


def shown(line: str) -> str:
    """`line`, holding text of the file or the report, as it can be printed.

    Every such line starts with words of ours, so with no line break in it none
    of that text starts a line, where GitHub Actions reads `::` as a command.
    It reads `##[` as one anywhere in a line, so that is broken up.
    """
    return sources.printable(line).replace("##[", "## [")


def marks(entries: list[Entry], base: list[Entry], ref: str) -> dict[tuple, str]:
    """Whether each entry was added, changed or left as it was since `ref`."""
    def spelled_one_way(entry: Entry) -> Entry:
        return replace(entry, package=canonicalize_name(entry.package))

    before = {_identity(entry): spelled_one_way(entry) for entry in base}
    found = {}
    for entry in entries:
        key = _identity(entry)
        if key not in before:
            what = "added"
        else:
            what = "unchanged" if before[key] == spelled_one_way(entry) else "changed"
        found[key] = f"{what} since {ref}"
    return found


def judge(entries: list[Entry], findings: list[Finding], today: date,
          marked: dict[tuple, str]) -> tuple[bool, list[str]]:
    """Whether an entry that has not expired covers every finding, and what is said.

    Every entry is named, as used, unused or expired, and then every finding
    nothing covers, with an entry a person can paste to accept it.
    """
    lines, live = [], []
    for entry in entries:
        used = [finding for finding in findings if covers(entry, finding)]
        if today > entry.expires:
            lines.append(_expired_line(entry))
            continue
        live.append(entry)
        mark = marked.get(_identity(entry))
        lines.append(_accepted_line(entry, used, mark) if used else _unused_line(entry))
    refused = [finding for finding in dict.fromkeys(findings)
               if not any(covers(entry, finding) for entry in live)]
    lines += [_refused_line(finding) for finding in refused]
    if refused:
        lines += ["",
                  f"To accept one, a person puts its entry in {FILE}, in place of an",
                  "expired one for it, writes the reason, and has the change reviewed:"]
        for finding in refused:
            lines += ["", *_offered(finding, today)]
        lines.append("")
    elif findings:
        lines.append(f"✓ Every advisory osv-scanner found is accepted in {FILE}.")
    return not refused, [shown(line) for line in lines]


def _also(ids: tuple[str, ...], named: str) -> str:
    others = [i for i in ids if i != named]
    return f" (also {', '.join(others)})" if others else ""


def _accepted_line(entry: Entry, used: list[Finding], mark: str | None) -> str:
    ids = tuple(dict.fromkeys(i for finding in used for i in finding.ids))
    fixed = list(dict.fromkeys(version for finding in used for version in finding.fixed))
    fix = (f" Fixed in {', '.join(fixed)}, so remove this entry once you can take a fixed version."
           if fixed else "")
    since = f", {mark}" if mark else ""
    return (f"⚠ Accepted until {entry.expires}{since}: {entry.id}{_also(ids, entry.id)} in "
            f"{entry.package} {entry.version}.{fix} Reason: {entry.reason}")


def _expired_line(entry: Entry) -> str:
    return (f"⚠ Expired, its last day was {entry.expires}: {entry.id} in {entry.package} "
            f"{entry.version} accepts nothing. Renew it in a new pull request, or remove it. "
            f"Reason: {entry.reason}")


def _unused_line(entry: Entry) -> str:
    return (f"⚠ Unused until {entry.expires}, it matches nothing osv-scanner found: {entry.id} "
            f"in {entry.package} {entry.version}. Remove it from {FILE}. Reason: {entry.reason}")


def _refused_line(finding: Finding) -> str:
    fix = f"fixed in {', '.join(finding.fixed)}" if finding.fixed else "no fixed version"
    return (f"✗ Not accepted: {finding.ids[0]}{_also(finding.ids, finding.ids[0])} in "
            f"{finding.package} {finding.version}, severity "
            f"{finding.severity or 'unknown'}, {fix}")


def _offered(finding: Finding, today: date) -> list[str]:
    """An entry for this finding, malformed until a reason is written in it."""
    named = next((i for i in finding.ids if i.startswith("GHSA-")), finding.ids[0])
    text = {"id": named, "package": finding.package, "version": finding.version}
    return ["[[accepted]]",
            *(f"{key} = {json.dumps(value, ensure_ascii=False)}" for key, value in text.items()),
            'reason = ""',
            f"accepted = {today}",
            f"expires = {today + LONGEST}"]
